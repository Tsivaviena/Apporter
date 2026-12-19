package com.example

import com.example.core.analyzer.PolicyAndScriptGenerator
import com.example.core.analyzer.PortingDecisionEngine
import com.example.core.analyzer.SocFamily
import com.example.core.analyzer.TargetOem
import com.example.core.builder.MagiskModuleZipBuilder
import com.example.core.parser.ApkInspector
import com.example.core.parser.AxmlManifestParser
import com.example.core.parser.DeviceFeatureParser
import com.example.core.parser.ElfParser
import com.example.core.parser.VintfParser
import com.example.domain.model.AnalysisLayer
import com.example.domain.model.AnalysisSummary
import com.example.domain.model.ApkSummary
import com.example.domain.model.BootloopVerdict
import com.example.domain.model.CameraFeatureDiagnostic
import com.example.domain.model.DependencyItem
import com.example.domain.model.DependencyKind
import com.example.domain.model.MatchStatus
import com.example.domain.model.ModuleEditableConfig
import com.example.domain.model.ProjectConfig
import com.example.domain.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

class MagiskPortCoreTest {

    @Test
    fun elfParser_parsesSyntheticElf64WithDtNeededAndSoname() {
        val strTab = "\u0000libcam_dep.so\u0000libmialgo.so\u0000libtest.so\u0000".toByteArray(Charsets.UTF_8)
        val elfSize = 512
        val bytes = ByteArray(elfSize)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

        // ELF header (64 bytes)
        bytes[0] = 0x7F
        bytes[1] = 'E'.code.toByte()
        bytes[2] = 'L'.code.toByte()
        bytes[3] = 'F'.code.toByte()
        bytes[4] = 2 // ELFCLASS64
        bytes[5] = 1 // ELFDATA2LSB
        buf.putShort(18, 183.toShort()) // EM_AARCH64
        buf.putLong(32, 64L) // e_phoff
        buf.putShort(54, 56.toShort()) // e_phentsize
        buf.putShort(56, 2.toShort()) // e_phnum

        val dynOff = 200L
        val strOff = 320L
        val dynSize = 96L

        // Program header 0: PT_LOAD covering the whole file
        buf.putInt(64, 1) // PT_LOAD
        buf.putLong(64 + 8, 0L) // p_offset
        buf.putLong(64 + 16, 0L) // p_vaddr
        buf.putLong(64 + 32, elfSize.toLong()) // p_filesz

        // Program header 1: PT_DYNAMIC
        val ph1 = 64 + 56
        buf.putInt(ph1, 2) // PT_DYNAMIC
        buf.putLong(ph1 + 8, dynOff) // p_offset
        buf.putLong(ph1 + 16, dynOff) // p_vaddr
        buf.putLong(ph1 + 32, dynSize) // p_filesz

        // Dynamic entries (16 bytes each)
        var d = dynOff.toInt()
        buf.putLong(d, 5L); buf.putLong(d + 8, strOff); d += 16 // DT_STRTAB
        buf.putLong(d, 10L); buf.putLong(d + 8, strTab.size.toLong()); d += 16 // DT_STRSZ
        buf.putLong(d, 1L); buf.putLong(d + 8, 1L); d += 16 // DT_NEEDED libcam_dep.so
        buf.putLong(d, 1L); buf.putLong(d + 8, 15L); d += 16 // DT_NEEDED libmialgo.so
        buf.putLong(d, 14L); buf.putLong(d + 8, 28L); d += 16 // DT_SONAME libtest.so
        buf.putLong(d, 0L); buf.putLong(d + 8, 0L) // DT_NULL

        System.arraycopy(strTab, 0, bytes, strOff.toInt(), strTab.size)

        val meta = ElfParser.parse(bytes)
        assertTrue(meta.isValidElf)
        assertTrue(meta.is64Bit)
        assertEquals("arm64-v8a", meta.abi)
        assertEquals("libtest.so", meta.soName)
        assertEquals(listOf("libcam_dep.so", "libmialgo.so"), meta.dtNeeded)
    }

    @Test
    fun elfParser_parseReadelfDynamicOutput() {
        val sample = """
            0x0000000000000001 (NEEDED)   Shared library: [libmiui_camera.so]
            0x0000000000000001 (NEEDED)   Shared library: [libarcsoft.so]
        """.trimIndent()
        val libs = ElfParser.parseReadelfDynamicOutput(sample)
        assertEquals(listOf("libmiui_camera.so", "libarcsoft.so"), libs)
    }

    @Test
    fun vintfParser_extractsHalsAndFiltersCameraRelated() {
        val xml = """
            <manifest version="2.0" type="device">
                <hal format="hidl">
                    <name>android.hardware.camera.provider</name>
                    <transport>hwbinder</transport>
                    <version>2.4</version>
                    <interface>
                        <name>ICameraProvider</name>
                        <instance>legacy/0</instance>
                    </interface>
                </hal>
                <hal format="aidl">
                    <name>vendor.xiaomi.hardware.campostproc</name>
                    <interface>
                        <name>IMiPostProcService</name>
                    </interface>
                </hal>
                <hal format="hidl">
                    <name>android.hardware.bluetooth</name>
                    <version>1.0</version>
                </hal>
            </manifest>
        """.trimIndent()

        val hals = VintfParser.parseManifestXml(xml, "/vendor/etc/vintf/manifest.xml")
        assertEquals(3, hals.size)
        assertTrue(VintfParser.isCameraOrVendorRelated(hals[0].name))
        assertTrue(VintfParser.isCameraOrVendorRelated(hals[1].name))
        assertFalse(VintfParser.isCameraOrVendorRelated(hals[2].name))
    }

    @Test
    fun axmlParser_plainTextFallbackExtractsPackageAndLibraries() {
        val xml = """
            <manifest package="com.android.camera" android:versionName="5.0" android:versionCode="500">
                <uses-library android:name="miui.camera.extensions" />
                <uses-permission android:name="android.permission.CAMERA" />
            </manifest>
        """.trimIndent()
        val parsed = AxmlManifestParser.parse(xml.toByteArray(Charsets.UTF_8))
        assertEquals("com.android.camera", parsed.packageName)
        assertEquals("5.0", parsed.versionName)
        assertEquals(500L, parsed.versionCode)
        assertEquals(listOf("miui.camera.extensions"), parsed.usesLibraries)
        assertEquals(listOf("android.permission.CAMERA"), parsed.permissions)
    }

    @Test
    fun policyGenerator_producesCompleteModuleFilesAndGuide() {
        val items = listOf(
            DependencyItem(
                id = "1",
                name = "libmialgo.so",
                layer = AnalysisLayer.ELF_LIB,
                kind = DependencyKind.ELF_LIBRARY,
                status = MatchStatus.MISSING,
                risk = RiskLevel.HIGH,
                sourcePath = "/src/vendor/lib64/libmialgo.so",
                targetPath = "/vendor/lib64/libmialgo.so",
                magiskRelativePath = "system/vendor/lib64/libmialgo.so",
                included = true
            ),
            DependencyItem(
                id = "2",
                name = "persist.vendor.camera.privapp.list",
                layer = AnalysisLayer.CONFIG_XML,
                kind = DependencyKind.SYSTEM_PROP,
                status = MatchStatus.MISSING,
                risk = RiskLevel.MEDIUM,
                sourcePath = "/src/system/build.prop",
                targetPath = "",
                magiskRelativePath = "system.prop",
                virtualContent = "persist.vendor.camera.privapp.list=com.android.camera",
                included = true
            )
        )

        val prop = PolicyAndScriptGenerator.generateModuleProp(
            "Miui Camera!", "MiuiCamera Port", "v1.0", 100, "Dev", "Desc\nline2"
        )
        assertTrue(prop.contains("id=miui_camera_"))
        assertTrue(prop.contains("description=Desc line2"))

        val sysProp = PolicyAndScriptGenerator.generateSystemProp(items)
        assertTrue(sysProp.contains("persist.vendor.camera.privapp.list=com.android.camera"))

        val sepolicy = PolicyAndScriptGenerator.generateSepolicyRules(items, listOf("vendor.xiaomi.hardware.campostproc@1.0"))
        assertTrue(sepolicy.contains("allow priv_app vendor_file"))

        val customize = PolicyAndScriptGenerator.generateCustomizeSh("MiuiCamera Port", listOf("/system/priv-app/MiuiCamera"), items)
        assertTrue(customize.contains("REPLACE=\""))
        assertTrue(customize.contains("same_process_hal_file"))

        val guide = PolicyAndScriptGenerator.generatePortingGuideMarkdown(
            ProjectConfig(),
            items,
            listOf("Attention test"),
            "abcdef"
        )
        assertTrue(guide.contains("libmialgo.so"))
        assertTrue(guide.contains("Intégration directe future"))

        val fullReport = PolicyAndScriptGenerator.generateFullTextReport(
            config = ProjectConfig(),
            summary = null,
            items = items,
            moduleProp = prop,
            systemProp = sysProp,
            sepolicyRule = sepolicy,
            customizeSh = customize,
            moduleZipPath = "/sdcard/APPORTER/miui_camera_port_v1.0.zip",
            moduleSha256 = "abcdef123456",
            moduleSizeBytes = 1024L
        )
        assertEquals("/sdcard/APPORTER", ProjectConfig().outputDir)
        assertTrue(fullReport.contains("RAPPORT COMPLET D'ANALYSE"))
        assertTrue(fullReport.contains("/sdcard/APPORTER/miui_camera_port_v1.0.zip"))
        assertTrue(fullReport.contains("libmialgo.so"))
        assertTrue(fullReport.contains("FIN DU RAPPORT"))
    }

    @Test
    fun zipBuilder_sha256AndAuditJsonWork() {
        val temp = File.createTempFile("magiskport_test", ".txt")
        try {
            temp.writeText("magiskport")
            val sha = MagiskModuleZipBuilder.computeSha256(temp)
            assertEquals(64, sha.length)
            val json = MagiskModuleZipBuilder.buildAuditJson(
                ProjectConfig(),
                ModuleEditableConfig(),
                emptyList(),
                listOf("warn1")
            )
            assertTrue(json.contains("\"moduleId\""))
            assertTrue(json.contains("warn1"))
        } finally {
            temp.delete()
        }
    }

    @Test
    fun apkInspector_scanTextForHintsDetectsLoadLibraryDlopenPropsConfigsAndFeatures() {
        val sample = """
            System.loadLibrary("mialgo_engine");
            dlopen("/vendor/lib64/libarcsoft_hdr.so");
            prop = vendor.camera.aux.packagelist;
            hal = vendor.xiaomi.hardware.campostproc@1.0;
            cfg = /odm/etc/camera/tuning.bin;
            flag = support_camera_ultra_wide;
        """.trimIndent()

        val result = ApkInspector.scanTextForHints(sample)
        assertTrue(result.dexLibHints.contains("libmialgo_engine.so"))
        assertTrue(result.dexLibHints.contains("libarcsoft_hdr.so"))
        assertTrue(result.propHints.contains("vendor.camera.aux.packagelist"))
        assertTrue(result.halHints.contains("vendor.xiaomi.hardware.campostproc@1.0"))
        assertTrue(result.configPathHints.contains("/odm/etc/camera/tuning.bin"))
        assertTrue(result.featureHints.contains("support_camera_ultra_wide"))
    }

    @Test
    fun deviceFeatureParser_parsesCameraFlagsAndBuildsLensDiagnostics() {
        val xml = """
            <features>
                <bool name="support_camera_ultra_wide">true</bool>
                <bool name="support_leica_watermark">true</bool>
                <integer name="camera_supported_ai_scene">1</integer>
                <string name="camera_zoom_ratio">0.6,1,2,5</string>
                <bool name="support_nfc">true</bool>
            </features>
        """.trimIndent()

        val flags = DeviceFeatureParser.parseCameraFlags(xml)
        assertEquals(4, flags.size)
        assertTrue(flags.any { it.name == "support_camera_ultra_wide" && it.value == "true" })
        assertTrue(flags.any { it.name == "support_leica_watermark" })
        assertFalse(flags.any { it.name == "support_nfc" })

        val deps = listOf(
            DependencyItem(
                id = "a1",
                name = "vendor.camera.aux.packagelist",
                layer = AnalysisLayer.CONFIG_XML,
                kind = DependencyKind.SYSTEM_PROP,
                status = MatchStatus.MATCH,
                risk = RiskLevel.LOW,
                sourcePath = "/src/vendor/build.prop",
                targetPath = "/vendor/build.prop",
                magiskRelativePath = "system.prop"
            ),
            DependencyItem(
                id = "a2",
                name = "com.qti.sensor.ov8856.so",
                layer = AnalysisLayer.ELF_LIB,
                kind = DependencyKind.SENSOR_MODULE,
                status = MatchStatus.MISSING,
                risk = RiskLevel.HIGH,
                sourcePath = "/src/vendor/lib64/camera/com.qti.sensor.ov8856.so",
                targetPath = "/vendor/lib64/camera/com.qti.sensor.ov8856.so",
                magiskRelativePath = "system/vendor/lib64/camera/com.qti.sensor.ov8856.so"
            )
        )

        val diagnostics = DeviceFeatureParser.buildFeatureDiagnostics(deps, flags.map { "${it.name}=${it.value}" })
        assertEquals(14, diagnostics.size)
        val auxDiag = diagnostics.first { it.name.contains("auxiliaires", ignoreCase = true) }
        assertEquals(MatchStatus.MATCH, auxDiag.status)
        val uwDiag = diagnostics.first { it.name.contains("Ultra grand-angle", ignoreCase = true) }
        assertEquals(MatchStatus.MISSING, uwDiag.status)
        val leicaDiag = diagnostics.first { it.name.contains("Leica", ignoreCase = true) }
        assertEquals(MatchStatus.MATCH, leicaDiag.status)
    }

    @Test
    fun policyGenerator_fullTextReportIncludesLensDiagnosticsAndDeviceFeatures() {
        val summary = AnalysisSummary(
            projectName = "Portage MiuiCamera",
            readinessScore = 88,
            totalCount = 2,
            missingCount = 1,
            matchCount = 1,
            platformComparison = "Source: taro (SM8450) ↔ Cible: taro (SM8450)",
            extraPartitionsScanned = listOf("system_ext", "product", "odm"),
            deviceFeatureFlags = listOf("support_camera_ultra_wide=true", "support_leica_watermark=true"),
            featureDiagnostics = listOf(
                CameraFeatureDiagnostic(
                    name = "Ultra grand-angle (UW)",
                    category = "Objectif",
                    status = MatchStatus.MISSING,
                    detail = "1 élem. • 1 flag(s) • 1 manquant(s)",
                    matchedCount = 2
                )
            )
        )
        val report = PolicyAndScriptGenerator.generateFullTextReport(
            config = ProjectConfig(),
            summary = summary,
            items = emptyList(),
            moduleProp = "id=miui_camera_port",
            systemProp = "vendor.camera.aux.packagelist=com.android.camera",
            sepolicyRule = "",
            customizeSh = "",
            moduleZipPath = "/sdcard/APPORTER/miui_camera_port_v1.0.zip",
            moduleSha256 = "abcdef",
            moduleSizeBytes = 2048L
        )
        assertTrue(report.contains("Plateforme / SoC"))
        assertTrue(report.contains("taro (SM8450)"))
        assertTrue(report.contains("system_ext"))
        assertTrue(report.contains("DIAGNOSTIC DES OBJECTIFS"))
        assertTrue(report.contains("Ultra grand-angle (UW)"))
        assertTrue(report.contains("DRAPEAUX DEVICE_FEATURES"))
        assertTrue(report.contains("support_leica_watermark=true"))
    }

    @Test
    fun apkInspector_filtersBogusDexLibraryNames() {
        assertFalse(ApkInspector.isPlausibleNativeLibName("libdualcamera.png.so"))
        assertFalse(ApkInspector.isPlausibleNativeLibName("libsupernight.mode.so"))
        assertFalse(ApkInspector.isPlausibleNativeLibName("libsupernight.availableLimitStreamConfigurations.so"))
        assertFalse(ApkInspector.isPlausibleNativeLibName("libdualcamera_watermark_padding_x_ratio.so"))
        assertTrue(ApkInspector.isPlausibleNativeLibName("libmialgo_ambt.so"))
        assertTrue(ApkInspector.isPlausibleNativeLibName("libarcsoft_hdr.so"))
        assertTrue(ApkInspector.isPlausibleNativeLibName("libcom.xiaomi.camera.requestutil.so"))
    }

    @Test
    fun decisionEngine_canonicalizesSelinuxAndFiltersOemAndSocNoise() {
        assertEquals(
            "u:object_r:system_file:s0",
            PortingDecisionEngine.resolveCanonicalSeContext(
                "system/priv-app/MiuiCamera/MiuiCamera.apk",
                "u:object_r:system_data_file:s0"
            )
        )
        assertEquals(
            "u:object_r:same_process_hal_file:s0",
            PortingDecisionEngine.resolveCanonicalSeContext(
                "system/vendor/lib64/camera/com.qti.sensor.so",
                "u:object_r:system_data_file:s0"
            )
        )
        assertEquals(
            "u:object_r:hal_camera_default_exec:s0",
            PortingDecisionEngine.resolveCanonicalSeContext(
                "system/vendor/bin/hw/android.hardware.camera.provider@2.4-service_64",
                "u:object_r:system_data_file:s0",
                "0755"
            )
        )
        assertEquals(
            "u:object_r:vendor_configs_file:s0",
            PortingDecisionEngine.resolveCanonicalSeContext(
                "system/vendor/etc/camera/model.dat",
                "u:object_r:unlabeled:s0"
            )
        )

        assertTrue(
            PortingDecisionEngine.isUnrelatedOemConfig(
                "privapp-permissions-com.samsung.android.knox.containercore.xml",
                TargetOem.XIAOMI
            )
        )
        assertTrue(
            PortingDecisionEngine.isUnrelatedOemConfig(
                "public.libraries-knox.samsung.txt",
                TargetOem.XIAOMI
            )
        )
        assertFalse(
            PortingDecisionEngine.isUnrelatedOemConfig(
                "miuicamera-cloud-common.xml",
                TargetOem.XIAOMI
            )
        )
        assertFalse(
            PortingDecisionEngine.isUnrelatedOemConfig(
                "public.libraries-arcsoft.txt",
                TargetOem.XIAOMI
            )
        )

        val soc = PortingDecisionEngine.detectSocFamily("Source: tucana (sm6150) ↔ Cible: tucana (sm6150)")
        assertEquals(SocFamily.QUALCOMM, soc)
        assertTrue(PortingDecisionEngine.isOppositeSoc("libarcsoft_sn_mtk_apu.so", soc))
        assertTrue(PortingDecisionEngine.isOppositeSoc("libcamera_ambilight_ambt_mtk.so", soc))
        assertFalse(PortingDecisionEngine.isOppositeSoc("libcamera_ambilight_ambt_qcom.so", soc))
        assertEquals(
            "camera",
            PortingDecisionEngine.cleanSelinuxDisplayName("/vendor/etc/camera(/.*)?")
        )
    }

    @Test
    fun decisionEngine_classifiesApkRolesDetectsCollisionAndProtectsTargetCoreLibs() {
        val apks = listOf(
            ApkSummary(
                path = "/src/system/priv-app/MiuiCamera/MiuiCamera.apk",
                packageName = "com.android.camera",
                versionName = "4.3",
                versionCode = 6,
                sharedUserId = "",
                sizeBytes = 1000L,
                usesLibraries = emptyList(),
                usesNativeLibraries = emptyList(),
                permissions = listOf("android.permission.CAMERA", "android.permission.SYSTEM_CAMERA"),
                embeddedLibs = emptyList(),
                siblingLibs = listOf("/src/system/priv-app/MiuiCamera/lib/arm64/libDollyZoom.so"),
                oatArtifacts = emptyList(),
                dexLibHints = emptyList(),
                halHints = emptyList(),
                propHints = emptyList(),
                isPrivileged = true,
                exists = true
            ),
            ApkSummary(
                path = "/src/system/app/miui/miui.apk",
                packageName = "com.miui.core",
                versionName = "1.20",
                versionCode = 120,
                sharedUserId = "",
                sizeBytes = 1000L,
                usesLibraries = emptyList(),
                usesNativeLibraries = emptyList(),
                permissions = emptyList(),
                embeddedLibs = emptyList(),
                siblingLibs = listOf("/src/system/app/miui/lib/arm64/libmiuicore.so"),
                oatArtifacts = emptyList(),
                dexLibHints = emptyList(),
                halHints = emptyList(),
                propHints = emptyList(),
                isPrivileged = false,
                exists = true
            ),
            ApkSummary(
                path = "/src/system/framework/miuicamera-res.apk",
                packageName = "com.miui.core",
                versionName = "1.20",
                versionCode = 120,
                sharedUserId = "",
                sizeBytes = 900L,
                usesLibraries = emptyList(),
                usesNativeLibraries = emptyList(),
                permissions = emptyList(),
                embeddedLibs = emptyList(),
                siblingLibs = emptyList(),
                oatArtifacts = emptyList(),
                dexLibHints = emptyList(),
                halHints = emptyList(),
                propHints = emptyList(),
                isPrivileged = false,
                exists = true
            )
        )
        val deps = listOf(
            DependencyItem(
                id = "elf:libdollyzoom.so",
                name = "libDollyZoom.so",
                layer = AnalysisLayer.ELF_LIB,
                kind = DependencyKind.ELF_LIBRARY,
                status = MatchStatus.CRITICAL_CONFLICT,
                risk = RiskLevel.CRITICAL,
                sourcePath = "",
                targetPath = "",
                magiskRelativePath = "",
                requiredBy = listOf("MiuiCamera.apk"),
                included = false
            ),
            DependencyItem(
                id = "elf:libarcsoft_sn_mtk_apu.so",
                name = "libarcsoft_sn_mtk_apu.so",
                layer = AnalysisLayer.ELF_LIB,
                kind = DependencyKind.ELF_LIBRARY,
                status = MatchStatus.CRITICAL_CONFLICT,
                risk = RiskLevel.CRITICAL,
                sourcePath = "",
                targetPath = "",
                magiskRelativePath = "",
                requiredBy = listOf("MiuiCamera.apk"),
                included = false
            ),
            DependencyItem(
                id = "elf:vendor.display.config@1.0.so",
                name = "vendor.display.config@1.0.so",
                layer = AnalysisLayer.ELF_LIB,
                kind = DependencyKind.ELF_LIBRARY,
                status = MatchStatus.MISMATCH,
                risk = RiskLevel.HIGH,
                sourcePath = "/src/vendor/lib64/vendor.display.config@1.0.so",
                targetPath = "/vendor/lib64/vendor.display.config@1.0.so",
                magiskRelativePath = "system/vendor/lib64/vendor.display.config@1.0.so",
                included = true
            ),
            DependencyItem(
                id = "perm:samsung",
                name = "privapp-permissions-com.samsung.android.knox.containercore.xml",
                layer = AnalysisLayer.CONFIG_XML,
                kind = DependencyKind.PRIVAPP_PERMISSION,
                status = MatchStatus.MISSING,
                risk = RiskLevel.CRITICAL,
                sourcePath = "/src/system/etc/permissions/privapp-permissions-com.samsung.android.knox.containercore.xml",
                targetPath = "/system/etc/permissions/privapp-permissions-com.samsung.android.knox.containercore.xml",
                magiskRelativePath = "system/etc/permissions/privapp-permissions-com.samsung.android.knox.containercore.xml",
                included = true
            ),
            DependencyItem(
                id = "virt:privapp_camera",
                name = "privapp-permissions-com.android.camera.xml",
                layer = AnalysisLayer.CONFIG_XML,
                kind = DependencyKind.PRIVAPP_PERMISSION,
                status = MatchStatus.MISSING,
                risk = RiskLevel.CRITICAL,
                sourcePath = "Synthesized",
                targetPath = "/system/etc/permissions/privapp-permissions-com.android.camera.xml",
                magiskRelativePath = "system/etc/permissions/privapp-permissions-com.android.camera.xml",
                included = true,
                virtualContent = PolicyAndScriptGenerator.generatePrivappPermissionsXml(
                    "com.android.camera",
                    listOf("android.permission.CAMERA", "android.permission.SYSTEM_CAMERA")
                )
            )
        )

        val eval = PortingDecisionEngine.evaluate(
            platformComparison = "Source: tucana (sm6150) ↔ Cible: tucana (sm6150)",
            apkSummaries = apks,
            rawDeps = deps
        )

        assertEquals(3, eval.apkSummaries.size)
        assertTrue(eval.apkSummaries[0].roleLabel.contains("principale", ignoreCase = true))
        assertTrue(eval.apkSummaries[1].roleLabel.contains("com.miui.core", ignoreCase = true))
        assertTrue(eval.apkSummaries[2].collisionWarning.isNotBlank())
        assertEquals(BootloopVerdict.CAUTION, eval.verdict)
        assertFalse(eval.items.any { it.name == "libDollyZoom.so" })
        assertFalse(eval.items.any { it.name == "libarcsoft_sn_mtk_apu.so" })
        assertFalse(eval.items.any { it.name.contains("samsung", ignoreCase = true) })
        val displayLib = eval.items.first { it.name == "vendor.display.config@1.0.so" }
        assertFalse(displayLib.included)
        assertEquals("CONSERVER CIBLE", displayLib.decisionLabel)
        assertTrue(eval.readinessScore >= 70)
    }

    @Test
    fun policyGenerator_customizeShDeduplicatesAndNeverEmitsSystemDataFile() {
        val dupItems = listOf(
            DependencyItem(
                id = "1",
                name = "eyelineblush.cng",
                layer = AnalysisLayer.CONFIG_XML,
                kind = DependencyKind.TUNING_DATA,
                status = MatchStatus.MISSING,
                risk = RiskLevel.HIGH,
                sourcePath = "/src/vendor/etc/camera/eyelineblush.cng",
                targetPath = "/vendor/etc/camera/eyelineblush.cng",
                magiskRelativePath = "system/vendor/etc/camera/eyelineblush.cng",
                seContext = "u:object_r:system_data_file:s0",
                included = true
            ),
            DependencyItem(
                id = "2",
                name = "eyelineblush.cng",
                layer = AnalysisLayer.CONFIG_XML,
                kind = DependencyKind.CAMERA_CONFIG,
                status = MatchStatus.MISSING,
                risk = RiskLevel.MEDIUM,
                sourcePath = "/src/vendor/etc/camera/eyelineblush.cng",
                targetPath = "/vendor/etc/camera/eyelineblush.cng",
                magiskRelativePath = "system/vendor/etc/camera/eyelineblush.cng",
                seContext = "u:object_r:vendor_configs_file:s0",
                included = true
            )
        )
        val script = PolicyAndScriptGenerator.generateCustomizeSh("MiuiCamera Port", listOf("/system/priv-app/MiuiCamera"), dupItems)
        assertFalse(script.contains("system_data_file"))
        assertEquals(1, Regex("eyelineblush\\.cng").findAll(script).count())

        val privXml = PolicyAndScriptGenerator.generatePrivappPermissionsXml(
            "com.android.camera",
            listOf("android.permission.CAMERA", "android.permission.SYSTEM_CAMERA", "android.permission.WRITE_SECURE_SETTINGS")
        )
        assertTrue(privXml.contains("android.permission.SYSTEM_CAMERA"))
        assertTrue(privXml.contains("android.permission.WRITE_SECURE_SETTINGS"))
        assertFalse(privXml.contains("android.permission.CAMERA\""))
    }
}
