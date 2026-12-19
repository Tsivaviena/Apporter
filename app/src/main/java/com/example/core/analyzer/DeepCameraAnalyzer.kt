package com.example.core.analyzer

import com.example.core.parser.DeviceFeatureParser
import com.example.core.root.RootShellClient
import com.example.domain.model.AnalysisLayer
import com.example.domain.model.DependencyItem
import com.example.domain.model.DependencyKind
import com.example.domain.model.LogLevel
import com.example.domain.model.MatchStatus
import com.example.domain.model.RiskLevel
import java.util.Locale

data class DeepCameraScanOutput(
    val extraPartitionsFound: List<String>,
    val deviceFeatureFlags: List<String>,
    val platformComparison: String
)

/**
 * Scanner spécialisé MiuiCamera / HyperOS Camera / multi-lens :
 * - Capteurs & modules caméra (vendor/lib64/camera, components, camx, chromatix, mtkcam)
 * - Pipelines AI / Bokeh / Night / Portrait / Leica / Watermark (mialgo, arcsoft, anc, megvii, libleica)
 * - Calibration & tuning complets (vendor/etc/camera, odm/etc/camera, system/etc/camera)
 * - device_features XML (ultra_wide, tele, macro, portrait, 8k, leica, sat...)
 * - DSP / Hexagon / CDSP (vendor/lib64/rfsa/adsp, libOpenCL, libcdsprpc, libadsprpc)
 * - Overlays RRO, media_codecs/media_profiles (4K/8K/Ralenti/HEVC)
 * - Comparaison SoC / plateforme & propriétés auxiliaires multi-lens obligatoires.
 */
class DeepCameraAnalyzer(
    private val root: RootShellClient,
    private val onLog: (LogLevel, String, String) -> Unit
) {

    private val cameraLibKeywords = listOf(
        "camera", "camx", "chromatix", "chi", "mialgo", "mibokeh", "arcsoft",
        "anc_", "megvii", "leica", "dualcam", "supernight", "videobokeh",
        "watermark", "mivi", "mtkcam", "imgsensor", "sensor.", "face",
        "hdr", "mfnr", "eis", "ois", "vidhance", "opencl", "cdsprpc", "adsprpc",
        "snpe", "qnn", "xiaomi", "miui", "sat_", "bayer", "isp"
    )

    private val tuningExtensions = setOf(
        ".xml", ".json", ".bin", ".dat", ".cfg", ".conf", ".lut", ".dlc",
        ".tflite", ".onnx", ".model", ".tuning", ".so", ".txt", ".pb"
    )

    suspend fun runDeepScan(
        srcSys: String,
        srcVendor: String,
        dstVendor: String,
        dstSys: String,
        deps: LinkedHashMap<String, DependencyItem>,
        discoveredPackages: Set<String>,
        onEnqueueElf: (String, String) -> Unit
    ): DeepCameraScanOutput {
        val unpackerRoot = srcVendor.substringBeforeLast('/', "")
        val extraPartitions = listOf("system_ext", "product", "odm").mapNotNull { part ->
            val candidate = if (unpackerRoot.isNotEmpty()) "$unpackerRoot/$part" else ""
            if (candidate.isNotEmpty() && root.dirExists(candidate)) candidate else null
        }
        if (extraPartitions.isNotEmpty()) {
            onLog(LogLevel.OK, "DEEP", "Partitions additionnelles détectées : ${extraPartitions.joinToString(", ")}")
        }

        val featureFlags = mutableListOf<String>()

        scanCameraSensorAndPluginLibs(srcVendor, dstVendor, deps, onEnqueueElf)
        scanTuningAndCalibrationDirs(srcSys, srcVendor, dstVendor, dstSys, extraPartitions, deps)
        scanDeviceFeaturesXml(srcSys, srcVendor, dstSys, dstVendor, extraPartitions, deps, featureFlags)
        scanDspMediaAndOverlays(srcSys, srcVendor, dstSys, dstVendor, extraPartitions, deps)
        val platformInfo = comparePlatformAndEnsureAuxProps(srcSys, srcVendor, deps, discoveredPackages)

        return DeepCameraScanOutput(
            extraPartitionsFound = extraPartitions,
            deviceFeatureFlags = featureFlags.distinct(),
            platformComparison = platformInfo
        )
    }

    private suspend fun scanCameraSensorAndPluginLibs(
        srcVendor: String,
        dstVendor: String,
        deps: LinkedHashMap<String, DependencyItem>,
        onEnqueueElf: (String, String) -> Unit
    ) {
        val camLibDirs = listOf(
            "$srcVendor/lib64/camera" to "lib64/camera",
            "$srcVendor/lib/camera" to "lib/camera"
        )
        var discoveredCount = 0
        camLibDirs.forEach { (srcDir, relBase) ->
            if (!root.dirExists(srcDir)) return@forEach
            val files = root.findFiles(srcDir, maxDepth = 4)
            files.take(220).forEach { srcPath ->
                val name = srcPath.substringAfterLast('/')
                val lower = name.lowercase(Locale.ROOT)
                val isSo = lower.endsWith(".so")
                val isData = tuningExtensions.any { lower.endsWith(it) }
                if (!isSo && !isData) return@forEach

                val rel = "$relBase/${srcPath.removePrefix("$srcDir/")}"
                val dstPath = "$dstVendor/$rel"
                val key = "camlib:$rel"
                if (deps.containsKey(key)) return@forEach

                val dstExists = root.fileExists(dstPath)
                val srcSize = root.fileSize(srcPath)
                val dstSize = if (dstExists) root.fileSize(dstPath) else 0L
                val status = when {
                    !dstExists -> MatchStatus.MISSING
                    srcSize > 0 && srcSize == dstSize -> MatchStatus.MATCH
                    else -> MatchStatus.MISMATCH
                }

                val isSensor = lower.contains("sensor") || lower.contains("chromatix") || lower.contains("imgsensor") || lower.contains("camx.module")
                val kind = when {
                    isSensor -> DependencyKind.SENSOR_MODULE
                    isSo -> DependencyKind.NATIVE_PLUGIN
                    else -> DependencyKind.TUNING_DATA
                }
                val risk = when {
                    isSensor && status == MatchStatus.MISMATCH -> RiskLevel.HIGH
                    status == MatchStatus.MISSING -> RiskLevel.HIGH
                    else -> RiskLevel.MEDIUM
                }

                deps[key] = DependencyItem(
                    id = key,
                    name = name,
                    layer = AnalysisLayer.ELF_LIB,
                    kind = kind,
                    status = status,
                    risk = risk,
                    sourcePath = srcPath,
                    targetPath = dstPath,
                    magiskRelativePath = "system/vendor/$rel",
                    sourceSize = srcSize,
                    targetSize = dstSize,
                    abi = if (relBase.startsWith("lib64")) "arm64-v8a" else "armeabi-v7a",
                    seContext = "u:object_r:same_process_hal_file:s0",
                    fileMode = "0644",
                    requiredBy = listOf("pipeline caméra ($relBase)"),
                    note = when {
                        isSensor && status == MatchStatus.MISMATCH ->
                            "Module capteur/lens divergent de /vendor cible : conservez le module cible sauf si les capteurs sont strictement identiques."
                        isSensor -> "Module capteur / optique détecté pour la prise en charge multi-lens."
                        isSo -> "Plugin natif caméra (algorithmes, AI, bokeh, nuit, Leica)."
                        else -> "Fichier binaire / calibration associé aux capteurs caméra."
                    },
                    included = status == MatchStatus.MISSING
                )
                if (isSo && status != MatchStatus.MATCH) {
                    onEnqueueElf(name, "camera_plugin:$name")
                }
                discoveredCount++
            }
        }

        // Recherche ciblée des libs caméra/algos dans vendor/lib64 racine (sans plafonner aux seuls hints DEX)
        val rootCamLibs = root.findFiles("$srcVendor/lib64", maxDepth = 1, namePattern = "*.so")
            .filter { p ->
                val l = p.substringAfterLast('/').lowercase(Locale.ROOT)
                cameraLibKeywords.any { kw -> l.contains(kw) }
            }
            .take(180)
        rootCamLibs.forEach { srcPath ->
            val name = srcPath.substringAfterLast('/')
            if (!deps.containsKey("elf:${name.lowercase(Locale.ROOT)}")) {
                onEnqueueElf(name, "vendor_camera_scan")
            }
        }

        onLog(LogLevel.OK, "DEEP", "Scan capteurs & plugins caméra terminé : $discoveredCount modules/tunings, ${rootCamLibs.size} libs vendor caméra ciblées.")
    }

    private suspend fun scanTuningAndCalibrationDirs(
        srcSys: String,
        srcVendor: String,
        dstVendor: String,
        dstSys: String,
        extraPartitions: List<String>,
        deps: LinkedHashMap<String, DependencyItem>
    ) {
        val candidates = buildList {
            add(Triple("$srcVendor/etc/camera", "$dstVendor/etc/camera", "system/vendor/etc/camera"))
            add(Triple("$srcSys/etc/camera", "$dstSys/etc/camera", "system/etc/camera"))
            extraPartitions.forEach { part ->
                val partName = part.substringAfterLast('/')
                add(Triple("$part/etc/camera", "/$partName/etc/camera", "system/$partName/etc/camera"))
            }
        }

        var totalFound = 0
        candidates.forEach { (srcDir, dstDir, magiskBase) ->
            if (!root.dirExists(srcDir)) return@forEach
            val files = root.findFiles(srcDir, maxDepth = 4).take(250)
            files.forEach { srcPath ->
                val relSub = srcPath.removePrefix("$srcDir/")
                val key = "camcfg:$magiskBase/$relSub"
                if (deps.containsKey(key)) return@forEach
                val dstPath = "$dstDir/$relSub"
                val dstExists = root.fileExists(dstPath)
                val srcSize = root.fileSize(srcPath)
                val dstSize = if (dstExists) root.fileSize(dstPath) else 0L
                val srcSha = if (dstExists && srcSize == dstSize && srcSize <= 16L * 1024 * 1024) root.sha256(srcPath) else ""
                val dstSha = if (dstExists && srcSize == dstSize && srcSize <= 16L * 1024 * 1024) root.sha256(dstPath) else ""
                val status = when {
                    !dstExists -> MatchStatus.MISSING
                    srcSha.isNotEmpty() && srcSha == dstSha -> MatchStatus.MATCH
                    srcSize > 0 && srcSize == dstSize -> MatchStatus.MATCH
                    else -> MatchStatus.MISMATCH
                }
                val magiskRel = "$magiskBase/$relSub"
                deps[key] = DependencyItem(
                    id = key,
                    name = srcPath.substringAfterLast('/'),
                    layer = AnalysisLayer.CONFIG_XML,
                    kind = DependencyKind.TUNING_DATA,
                    status = status,
                    risk = if (status == MatchStatus.MISSING) RiskLevel.HIGH else RiskLevel.MEDIUM,
                    sourcePath = srcPath,
                    targetPath = dstPath,
                    magiskRelativePath = magiskRel,
                    sourceSize = srcSize,
                    targetSize = dstSize,
                    sourceSha256 = srcSha,
                    targetSha256 = dstSha,
                    seContext = PortingDecisionEngine.resolveCanonicalSeContext(magiskRel),
                    fileMode = "0644",
                    note = "Calibration optique, LUT, profil capteur ou modèle IA issu de $srcDir.",
                    included = status == MatchStatus.MISSING
                )
                totalFound++
            }
        }
        if (totalFound > 0) {
            onLog(LogLevel.OK, "DEEP", "Configs de calibration & tuning caméra détectées : $totalFound fichiers.")
        }
    }

    private suspend fun scanDeviceFeaturesXml(
        srcSys: String,
        srcVendor: String,
        dstSys: String,
        dstVendor: String,
        extraPartitions: List<String>,
        deps: LinkedHashMap<String, DependencyItem>,
        featureFlagsOut: MutableList<String>
    ) {
        val dirs = buildList {
            add(Triple("$srcSys/etc/device_features", "$dstSys/etc/device_features", "system/etc/device_features"))
            add(Triple("$srcVendor/etc/device_features", "$dstVendor/etc/device_features", "system/vendor/etc/device_features"))
            extraPartitions.forEach { part ->
                val pName = part.substringAfterLast('/')
                add(Triple("$part/etc/device_features", "/$pName/etc/device_features", "system/$pName/etc/device_features"))
                add(Triple("$part/system/etc/device_features", "/$pName/etc/device_features", "system/$pName/etc/device_features"))
            }
        }.distinct()

        dirs.forEach { (srcDir, dstDir, magiskBase) ->
            if (!root.dirExists(srcDir)) return@forEach
            val xmls = root.findFiles(srcDir, maxDepth = 2, namePattern = "*.xml")
            xmls.forEach { xmlPath ->
                val name = xmlPath.substringAfterLast('/')
                val dstPath = "$dstDir/$name"
                val dstExists = root.fileExists(dstPath)
                val srcSize = root.fileSize(xmlPath)
                val dstSize = if (dstExists) root.fileSize(dstPath) else 0L
                val srcSha = if (dstExists) root.sha256(xmlPath) else ""
                val dstSha = if (dstExists) root.sha256(dstPath) else ""
                val status = when {
                    !dstExists -> MatchStatus.MISSING
                    srcSha.isNotEmpty() && srcSha == dstSha -> MatchStatus.MATCH
                    srcSize > 0 && srcSize == dstSize -> MatchStatus.MATCH
                    else -> MatchStatus.MISMATCH
                }
                val xmlText = root.readTextFile(xmlPath, 256 * 1024).orEmpty()
                val flags = DeviceFeatureParser.parseCameraFlags(xmlText)
                flags.forEach { f ->
                    featureFlagsOut.add("${f.name}=${f.value}")
                }
                val magiskRel = "$magiskBase/$name"
                deps["devfeat:$magiskRel"] = DependencyItem(
                    id = "devfeat:$magiskRel",
                    name = name,
                    layer = AnalysisLayer.CONFIG_XML,
                    kind = DependencyKind.DEVICE_FEATURE_XML,
                    status = status,
                    risk = if (status == MatchStatus.MISSING) RiskLevel.HIGH else RiskLevel.MEDIUM,
                    sourcePath = xmlPath,
                    targetPath = dstPath,
                    magiskRelativePath = magiskRel,
                    sourceSize = srcSize,
                    targetSize = dstSize,
                    sourceSha256 = srcSha,
                    targetSha256 = dstSha,
                    seContext = PortingDecisionEngine.resolveCanonicalSeContext(magiskRel),
                    fileMode = "0644",
                    note = "Déclare les objectifs et modes MiuiCamera (${flags.size} drapeaux caméra/lens trouvés).",
                    included = status == MatchStatus.MISSING
                )
            }
        }
    }

    private suspend fun scanDspMediaAndOverlays(
        srcSys: String,
        srcVendor: String,
        dstSys: String,
        dstVendor: String,
        extraPartitions: List<String>,
        deps: LinkedHashMap<String, DependencyItem>
    ) {
        // 1. DSP / Hexagon / ADSP (algorithmes caméra déportés : Nuit, Portrait, AI, HDR)
        val dspDirs = listOf("$srcVendor/lib64/rfsa/adsp" to "lib64/rfsa/adsp", "$srcVendor/lib/rfsa/adsp" to "lib/rfsa/adsp")
        dspDirs.forEach { (srcDir, relBase) ->
            if (!root.dirExists(srcDir)) return@forEach
            root.findFilesAndSymlinks(srcDir, maxDepth = 2).filter { p ->
                val l = p.substringAfterLast('/').lowercase(Locale.ROOT)
                l.contains("camera") || l.contains("mialgo") || l.contains("arcsoft") || l.contains("skel") || l.contains("isp") || l.contains("cvp") || l.contains("snpe")
            }.take(60).forEach { srcPath ->
                val name = srcPath.substringAfterLast('/')
                val rel = "$relBase/${srcPath.removePrefix("$srcDir/")}"
                val dstPath = "$dstVendor/$rel"
                val dstExists = root.fileExistsOrSymlink(dstPath)
                val srcSize = root.fileSize(srcPath)
                val dstSize = if (dstExists) root.fileSize(dstPath) else 0L
                val srcSha = if (dstExists && srcSize > 0 && srcSize == dstSize && srcSize <= 16L * 1024 * 1024) root.sha256(srcPath) else ""
                val dstSha = if (dstExists && srcSize > 0 && srcSize == dstSize && srcSize <= 16L * 1024 * 1024) root.sha256(dstPath) else ""
                val status = when {
                    !dstExists -> MatchStatus.MISSING
                    srcSha.isNotEmpty() && srcSha == dstSha -> MatchStatus.MATCH
                    srcSize > 0 && srcSize == dstSize -> MatchStatus.MATCH
                    else -> MatchStatus.MISMATCH
                }
                val magiskRel = "system/vendor/$rel"
                deps["dsp:$rel"] = DependencyItem(
                    id = "dsp:$rel",
                    name = name,
                    layer = AnalysisLayer.ELF_LIB,
                    kind = DependencyKind.DSP_FIRMWARE,
                    status = status,
                    risk = if (status == MatchStatus.MISSING) RiskLevel.HIGH else RiskLevel.LOW,
                    sourcePath = srcPath,
                    targetPath = dstPath,
                    magiskRelativePath = magiskRel,
                    sourceSize = srcSize,
                    targetSize = dstSize,
                    sourceSha256 = srcSha,
                    targetSha256 = dstSha,
                    seContext = PortingDecisionEngine.resolveCanonicalSeContext(magiskRel),
                    fileMode = "0644",
                    note = if (status == MatchStatus.MATCH) {
                        "Module Hexagon/DSP identique déjà présent sur la cible."
                    } else {
                        "Module Hexagon/DSP utilisé pour l'accélération Nuit, HDR, Portrait et AI."
                    },
                    included = status == MatchStatus.MISSING
                )
            }
        }

        // 2. Media codecs & profiles (indispensables pour 4K/8K, 60fps, Ralenti, HEVC)
        val mediaFiles = root.findFiles("$srcVendor/etc", maxDepth = 2, namePattern = "media_*").filter { p ->
            val l = p.substringAfterLast('/').lowercase(Locale.ROOT)
            l.contains("codec") || l.contains("profile")
        }.take(24)
        mediaFiles.forEach { srcPath ->
            val name = srcPath.substringAfterLast('/')
            val rel = srcPath.removePrefix("$srcVendor/")
            val dstPath = "$dstVendor/$rel"
            val dstExists = root.fileExists(dstPath)
            val srcSize = root.fileSize(srcPath)
            val dstSize = if (dstExists) root.fileSize(dstPath) else 0L
            val srcSha = if (dstExists && srcSize == dstSize) root.sha256(srcPath) else ""
            val dstSha = if (dstExists && srcSize == dstSize) root.sha256(dstPath) else ""
            val status = when {
                !dstExists -> MatchStatus.MISSING
                srcSha.isNotEmpty() && srcSha == dstSha -> MatchStatus.MATCH
                srcSize > 0 && srcSize == dstSize -> MatchStatus.MATCH
                else -> MatchStatus.MISMATCH
            }
            val magiskRel = "system/vendor/$rel"
            deps["media:$rel"] = DependencyItem(
                id = "media:$rel",
                name = name,
                layer = AnalysisLayer.CONFIG_XML,
                kind = DependencyKind.MEDIA_CODEC,
                status = status,
                risk = RiskLevel.MEDIUM,
                sourcePath = srcPath,
                targetPath = dstPath,
                magiskRelativePath = magiskRel,
                sourceSize = srcSize,
                targetSize = dstSize,
                sourceSha256 = srcSha,
                targetSha256 = dstSha,
                seContext = PortingDecisionEngine.resolveCanonicalSeContext(magiskRel),
                fileMode = "0644",
                note = "Profils vidéo/encodeurs utilisés pour la capture 4K/8K, 60fps et ralenti.",
                included = false
            )
        }

        // 3. Overlays RRO liés à MiuiCamera / MIUI
        val overlayDirs = buildList {
            add(Triple("$srcVendor/overlay", "$dstVendor/overlay", "system/vendor/overlay"))
            add(Triple("$srcSys/overlay", "$dstSys/overlay", "system/overlay"))
            extraPartitions.forEach { part ->
                val pName = part.substringAfterLast('/')
                add(Triple("$part/overlay", "/$pName/overlay", "system/$pName/overlay"))
            }
        }
        overlayDirs.forEach { (srcDir, dstDir, magiskBase) ->
            if (!root.dirExists(srcDir)) return@forEach
            root.findFiles(srcDir, maxDepth = 3, namePattern = "*.apk").filter { p ->
                val l = p.lowercase(Locale.ROOT)
                l.contains("camera") || l.contains("miui") || l.contains("leica")
            }.take(30).forEach { srcPath ->
                val name = srcPath.substringAfterLast('/')
                val relSub = srcPath.removePrefix("$srcDir/")
                val dstPath = "$dstDir/$relSub"
                val dstExists = root.fileExists(dstPath)
                val srcSize = root.fileSize(srcPath)
                val dstSize = if (dstExists) root.fileSize(dstPath) else 0L
                val status = when {
                    !dstExists -> MatchStatus.MISSING
                    srcSize > 0 && srcSize == dstSize -> MatchStatus.MATCH
                    else -> MatchStatus.MISMATCH
                }
                val magiskRel = "$magiskBase/$relSub"
                deps["rro:$magiskRel"] = DependencyItem(
                    id = "rro:$magiskRel",
                    name = name,
                    layer = AnalysisLayer.CONFIG_XML,
                    kind = DependencyKind.OVERLAY_RRO,
                    status = status,
                    risk = RiskLevel.LOW,
                    sourcePath = srcPath,
                    targetPath = dstPath,
                    magiskRelativePath = magiskRel,
                    sourceSize = srcSize,
                    targetSize = dstSize,
                    seContext = PortingDecisionEngine.resolveCanonicalSeContext(magiskRel),
                    fileMode = "0644",
                    note = "Overlay RRO personnalisant l'interface, les icônes ou les profils de la caméra.",
                    included = status == MatchStatus.MISSING
                )
            }
        }
    }

    private suspend fun comparePlatformAndEnsureAuxProps(
        srcSys: String,
        srcVendor: String,
        deps: LinkedHashMap<String, DependencyItem>,
        discoveredPackages: Set<String>
    ): String {
        val vendorBuildProp = root.readTextFile("$srcVendor/build.prop", 128 * 1024).orEmpty()
        val sysBuildProp = root.readTextFile("$srcSys/build.prop", 128 * 1024).orEmpty()
        val combined = "$vendorBuildProp\n$sysBuildProp"

        fun findProp(key: String): String {
            return combined.lineSequence()
                .map { it.trim() }
                .firstOrNull { it.startsWith("$key=") }
                ?.substringAfter('=')
                ?.trim()
                .orEmpty()
        }

        val srcPlatform = findProp("ro.board.platform")
        val srcDevice = findProp("ro.product.vendor.device").ifEmpty { findProp("ro.product.device") }
        val dstPlatform = root.exec("getprop ro.board.platform", silent = true).stdout.trim()
        val dstDevice = root.exec("getprop ro.product.device", silent = true).stdout.trim()

        // Propriétés critiques pour débloquer TOUTES les caméras auxiliaires (UW, Tele, Macro)
        val camPkg = discoveredPackages.firstOrNull { it.contains("camera", ignoreCase = true) } ?: "com.android.camera"
        val recommendedProps = listOf(
            "vendor.camera.aux.packagelist" to camPkg,
            "persist.vendor.camera.privapp.list" to camPkg
        )
        recommendedProps.forEach { (key, value) ->
            val currentVal = root.exec("getprop ${root.escapeShellArg(key)}", silent = true).stdout.trim()
            val existingList = currentVal.split(',').map { it.trim() }.filter { it.isNotEmpty() }
            val alreadyContains = existingList.any { it.equals(value, ignoreCase = true) }
            val mergedValue = if (existingList.isNotEmpty()) {
                (existingList + value).distinct().joinToString(",")
            } else {
                value
            }
            deps["prop:$key"] = DependencyItem(
                id = "prop:$key",
                name = key,
                layer = AnalysisLayer.CONFIG_XML,
                kind = DependencyKind.SYSTEM_PROP,
                status = if (alreadyContains) MatchStatus.MATCH else MatchStatus.MISSING,
                risk = if (alreadyContains) RiskLevel.LOW else RiskLevel.HIGH,
                sourcePath = "Vérification multi-lens",
                targetPath = "getprop $key ($currentVal)",
                magiskRelativePath = "system.prop",
                note = if (alreadyContains) {
                    "Déjà autorisé sur la cible ($currentVal) — aucune modification destructive nécessaire."
                } else {
                    "Indispensable pour autoriser les objectifs auxiliaires (fusion sans écraser les paquets existants : $mergedValue)."
                },
                included = !alreadyContains,
                virtualContent = "$key=$mergedValue"
            )
        }

        return "Source: ${srcDevice.ifEmpty { "?" }} (${srcPlatform.ifEmpty { "?" }}) ↔ Cible: ${dstDevice.ifEmpty { "?" }} (${dstPlatform.ifEmpty { "?" }})"
    }
}
