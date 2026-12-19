package com.example.core.analyzer

import com.example.core.parser.ApkInspector
import com.example.core.parser.DeviceFeatureParser
import com.example.core.parser.ElfParser
import com.example.core.parser.VintfParser
import com.example.core.root.RootShellClient
import com.example.domain.model.AnalysisLayer
import com.example.domain.model.AnalysisSummary
import com.example.domain.model.ApkSummary
import com.example.domain.model.DependencyItem
import com.example.domain.model.DependencyKind
import com.example.domain.model.LogLevel
import com.example.domain.model.MatchStatus
import com.example.domain.model.ProjectConfig
import com.example.domain.model.RiskLevel
import com.example.domain.model.ScanProgress
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.ArrayDeque
import java.util.Locale

data class FullAnalysisResult(
    val summary: AnalysisSummary,
    val dependencies: List<DependencyItem>
)

private class ScanContext(
    val config: ProjectConfig,
    val srcSys: String,
    val srcVendor: String,
    val dstVendor: String,
    val dstSys: String,
    val srcSysExists: Boolean,
    val srcVendorExists: Boolean,
    val dstVendorExists: Boolean,
    val tempDir: File
) {
    val deps = LinkedHashMap<String, DependencyItem>()
    val warnings = mutableListOf<String>()
    val apkSummaries = mutableListOf<ApkSummary>()
    val discoveredPackages = linkedSetOf<String>()
    val discoveredUsesLibs = linkedSetOf<String>()
    val discoveredHalHints = linkedSetOf<String>()
    val discoveredPropHints = linkedSetOf<String>()
    val elfQueue = ArrayDeque<Pair<String, String>>()
    val srcHalNames = mutableListOf<String>()
    val deviceFeatureFlags = mutableListOf<String>()
    val extraPartitions = mutableListOf<String>()
    var platformComparison: String = ""

    var srcVendorLib64Index: Map<String, Long> = emptyMap()
    var srcVendorLib32Index: Map<String, Long> = emptyMap()
    var dstVendorLib64Index: Map<String, Long> = emptyMap()
    var dstVendorLib32Index: Map<String, Long> = emptyMap()
    var srcSysLib64Index: Map<String, Long> = emptyMap()
    var srcSysLib32Index: Map<String, Long> = emptyMap()
    var dstSysLib64Index: Map<String, Long> = emptyMap()
    var extraLib64Indexes: List<Pair<String, Map<String, Long>>> = emptyList()
    val bundledLibNames = linkedSetOf<String>()
    var filteredNoiseCount: Int = 0
}

/**
 * Moteur d'analyse croisée sur 4 couches :
 * 1) APKs + sous-dossiers lib/ + libs internes + graphe ELF DT_NEEDED (source vs /vendor/)
 * 2) Manifests VINTF, HALs caméra HIDL/AIDL, binaires hw/ et scripts init.rc
 * 3) Configs XML, privapp-permissions, sysconfig, public.libraries, framework JAR et props
 * 4) Contextes SELinux (ls -Z / file_contexts) et génération de règles sepolicy.rule
 */
class VendorCrossAnalyzer(
    private val root: RootShellClient,
    private val cacheDir: File,
    private val onLog: (LogLevel, String, String) -> Unit,
    private val onProgress: (ScanProgress) -> Unit
) {

    private val platformStandardLibs = setOf(
        "libc.so", "libm.so", "libdl.so", "liblog.so", "libstdc++.so", "libz.so",
        "libandroid.so", "libjnigraphics.so", "libmediandk.so", "libcamera2ndk.so",
        "libOpenSLES.so", "libOpenMAXAL.so", "libGLESv1_CM.so", "libGLESv2.so",
        "libGLESv3.so", "libEGL.so", "libvulkan.so", "libnativewindow.so",
        "libnativehelper.so", "libsync.so", "libbinder_ndk.so", "libaaudio.so",
        "libneuralnetworks.so", "libcutils.so", "libutils.so", "libbase.so",
        "libbinder.so", "libhidlbase.so", "libhidltransport.so", "libhwbinder.so",
        "libhardware.so", "libgui.so", "libui.so", "libvndksupport.so",
        "libunwindstack.so", "libbacktrace.so", "libdl_android.so",
        "ld-android.so", "libclang_rt.asan-aarch64-android.so", "libc++.so",
        "libcrypto.so", "libssl.so", "libexpat.so", "libicuuc.so", "libicui18n.so",
        "libjpeg.so", "libpng.so", "libsqlite.so", "libart.so", "libandroid_runtime.so"
    )

    suspend fun analyze(config: ProjectConfig): FullAnalysisResult = withContext(Dispatchers.IO) {
        val tempDir = File(cacheDir, "analysis_tmp").apply {
            deleteRecursively()
            mkdirs()
        }
        val srcSys = config.sourceSystemRoot.trimEnd('/')
        val srcVendor = config.sourceVendorRoot.trimEnd('/')
        val dstVendor = config.targetVendorRoot.trimEnd('/')
        val dstSys = config.targetSystemRoot.trimEnd('/')

        try {
            onProgress(ScanProgress(true, "Indexation des partitions…", srcVendor, 0.06f, 0))
            val ctx = ScanContext(
                config = config,
                srcSys = srcSys,
                srcVendor = srcVendor,
                dstVendor = dstVendor,
                dstSys = dstSys,
                srcSysExists = root.dirExists(srcSys),
                srcVendorExists = root.dirExists(srcVendor),
                dstVendorExists = root.dirExists(dstVendor),
                tempDir = tempDir
            )

            phaseIndexPartitions(ctx)
            phaseInspectApks(ctx)
            phaseRunDeepCameraScan(ctx)
            phaseResolveElfGraph(ctx)
            phaseScanVintfAndHals(ctx)
            phaseScanConfigsAndProps(ctx)
            phaseScanSelinux(ctx)

            buildSummaryResult(ctx)
        } finally {
            tempDir.deleteRecursively()
        }
    }

    private suspend fun phaseIndexPartitions(ctx: ScanContext) {
        val activeApks = ctx.config.targetApks.filter { it.enabled && it.path.isNotBlank() }
        onLog(LogLevel.INFO, "SCAN", "Démarrage de l'analyse croisée (${activeApks.size} APKs cibles)")

        if (!ctx.srcSysExists) {
            ctx.warnings.add("Dossier système source introuvable : ${ctx.srcSys}")
            onLog(LogLevel.WARN, "SCAN", "Système source absent: ${ctx.srcSys}")
        }
        if (!ctx.srcVendorExists) {
            ctx.warnings.add("Dossier vendor source introuvable : ${ctx.srcVendor}")
            onLog(LogLevel.WARN, "SCAN", "Vendor source absent: ${ctx.srcVendor}")
        }
        if (!ctx.dstVendorExists) {
            ctx.warnings.add("Dossier vendor cible introuvable : ${ctx.dstVendor}")
            onLog(LogLevel.ERROR, "SCAN", "Vendor cible inaccessible: ${ctx.dstVendor}")
        }

        ctx.srcVendorLib64Index = if (ctx.srcVendorExists) root.listFilesWithSizes("${ctx.srcVendor}/lib64", 3, "*.so") else emptyMap()
        ctx.srcVendorLib32Index = if (ctx.srcVendorExists) root.listFilesWithSizes("${ctx.srcVendor}/lib", 3, "*.so") else emptyMap()
        ctx.dstVendorLib64Index = if (ctx.dstVendorExists) root.listFilesWithSizes("${ctx.dstVendor}/lib64", 3, "*.so") else emptyMap()
        ctx.dstVendorLib32Index = if (ctx.dstVendorExists) root.listFilesWithSizes("${ctx.dstVendor}/lib", 3, "*.so") else emptyMap()
        ctx.srcSysLib64Index = if (ctx.srcSysExists) root.listFilesWithSizes("${ctx.srcSys}/lib64", 3, "*.so") else emptyMap()
        ctx.srcSysLib32Index = if (ctx.srcSysExists) root.listFilesWithSizes("${ctx.srcSys}/lib", 3, "*.so") else emptyMap()
        ctx.dstSysLib64Index = root.listFilesWithSizes("${ctx.dstSys}/lib64", 3, "*.so")

        val unpackerRoot = ctx.srcVendor.substringBeforeLast('/', "")
        if (unpackerRoot.isNotEmpty()) {
            ctx.extraLib64Indexes = listOf("system_ext", "product", "odm").mapNotNull { part ->
                val partLib64 = "$unpackerRoot/$part/lib64"
                if (root.dirExists(partLib64)) {
                    part to root.listFilesWithSizes(partLib64, 3, "*.so")
                } else {
                    null
                }
            }
        }

        onLog(
            LogLevel.OK,
            "INDEX",
            "Libs indexées — vendor src(64): ${ctx.srcVendorLib64Index.size}, cible(64): ${ctx.dstVendorLib64Index.size}, sys src(64): ${ctx.srcSysLib64Index.size}, extra: ${ctx.extraLib64Indexes.sumOf { it.second.size }}"
        )
    }

    private suspend fun phaseInspectApks(ctx: ScanContext) {
        val activeApks = ctx.config.targetApks.filter { it.enabled && it.path.isNotBlank() }
        activeApks.forEachIndexed { idx, target ->
            val apkPath = target.path.trim()
            val apkName = apkPath.substringAfterLast('/')
            onProgress(
                ScanProgress(
                    true,
                    "Inspection APK (${idx + 1}/${activeApks.size})…",
                    apkName,
                    0.15f + 0.22f * (idx.toFloat() / activeApks.size.coerceAtLeast(1)),
                    ctx.deps.size
                )
            )
            inspectSingleApk(ctx, idx, apkPath, apkName)
        }
    }

    private suspend fun inspectSingleApk(ctx: ScanContext, idx: Int, apkPath: String, apkName: String) {
        if (!root.fileExists(apkPath)) {
            ctx.warnings.add("APK introuvable : $apkPath")
            onLog(LogLevel.ERROR, "APK", "Introuvable : $apkPath")
            ctx.apkSummaries.add(
                ApkSummary(
                    path = apkPath, packageName = "", versionName = "", versionCode = 0,
                    sharedUserId = "", sizeBytes = 0, usesLibraries = emptyList(),
                    usesNativeLibraries = emptyList(), permissions = emptyList(),
                    embeddedLibs = emptyList(), siblingLibs = emptyList(), oatArtifacts = emptyList(),
                    dexLibHints = emptyList(), halHints = emptyList(), propHints = emptyList(),
                    isPrivileged = apkPath.contains("/priv-app/"), exists = false,
                    error = "Fichier introuvable via su"
                )
            )
            ctx.deps["apk:$apkPath"] = DependencyItem(
                id = "apk:$apkPath",
                name = apkName,
                layer = AnalysisLayer.ELF_LIB,
                kind = DependencyKind.APK,
                status = MatchStatus.MISSING,
                risk = RiskLevel.CRITICAL,
                sourcePath = apkPath,
                targetPath = toTargetSystemPath(apkPath, ctx.srcSys, ctx.dstSys),
                magiskRelativePath = toMagiskPath(apkPath, ctx.srcSys, ctx.srcVendor),
                note = "Fichier APK introuvable à l'emplacement configuré.",
                included = false
            )
            return
        }

        val size = root.fileSize(apkPath)
        val apkDir = apkPath.substringBeforeLast('/')
        val relMagisk = toMagiskPath(apkPath, ctx.srcSys, ctx.srcVendor)
        val targetApkPath = toTargetSystemPath(apkPath, ctx.srcSys, ctx.dstSys)
        val apkSeCtx = PortingDecisionEngine.resolveCanonicalSeContext(relMagisk)

        val localApk = File(ctx.tempDir, "apk_${idx}_$apkName")
        val copied = root.copyToLocalFile(apkPath, localApk)
        val inspection = if (copied && localApk.length() > 0) {
            try {
                ApkInspector.inspect(localApk)
            } catch (e: Exception) {
                onLog(LogLevel.WARN, "APK", "Erreur lecture ZIP/AXML sur $apkName: ${e.message}")
                null
            }
        } else {
            null
        }

        // Ne JAMAIS scanner /system/framework/oat ou /system/framework/lib comme si c'était le dossier dédié de l'APK !
        val isDedicatedDir = isDedicatedApkFolder(apkDir)
        val siblingLibFiles = if (isDedicatedDir) {
            (root.findFilesAndSymlinks("$apkDir/lib", maxDepth = 4, namePattern = "*.so") +
                root.findFilesAndSymlinks("$apkDir/lib64", maxDepth = 4, namePattern = "*.so"))
                .distinct()
        } else {
            emptyList()
        }
        val oatFiles = if (isDedicatedDir) {
            root.findFiles("$apkDir/oat", maxDepth = 4)
        } else {
            emptyList()
        }

        // Indexer immédiatement les libs embarquées et adjacentes pour éviter les faux "introuvables"
        siblingLibFiles.forEach { ctx.bundledLibNames.add(it.substringAfterLast('/').lowercase(Locale.ROOT)) }
        inspection?.embeddedLibs?.forEach { ctx.bundledLibNames.add(it.substringAfterLast('/').lowercase(Locale.ROOT)) }
        inspection?.featureHints?.forEach { hint ->
            if (hint.contains('=')) ctx.deviceFeatureFlags.add(hint)
        }

        val manifest = inspection?.manifest
        val pkg = manifest?.packageName.orEmpty()
        if (pkg.isNotBlank()) ctx.discoveredPackages.add(pkg)
        manifest?.usesLibraries?.let { ctx.discoveredUsesLibs.addAll(it) }
        manifest?.usesNativeLibraries?.forEach { ctx.elfQueue.add(it to "uses-native:$apkName") }
        inspection?.dexLibHints?.forEach { ctx.elfQueue.add(it to apkName) }
        inspection?.halHints?.let { ctx.discoveredHalHints.addAll(it) }
        inspection?.propHints?.let { ctx.discoveredPropHints.addAll(it) }

        val isPriv = apkPath.contains("/priv-app/")
        val targetApkExists = root.fileExists(targetApkPath)
        val srcSha = if (size <= 180L * 1024 * 1024) root.sha256(apkPath) else ""
        val dstSha = if (targetApkExists && size <= 180L * 1024 * 1024) root.sha256(targetApkPath) else ""

        val apkStatus = when {
            !targetApkExists -> MatchStatus.MISSING
            srcSha.isNotEmpty() && srcSha == dstSha -> MatchStatus.MATCH
            else -> MatchStatus.MISMATCH
        }

        ctx.deps["apk:$apkPath"] = DependencyItem(
            id = "apk:$apkPath",
            name = apkName,
            layer = AnalysisLayer.ELF_LIB,
            kind = DependencyKind.APK,
            status = apkStatus,
            risk = if (isPriv) RiskLevel.HIGH else RiskLevel.MEDIUM,
            sourcePath = apkPath,
            targetPath = targetApkPath,
            magiskRelativePath = relMagisk,
            sourceSize = size,
            targetSize = if (targetApkExists) root.fileSize(targetApkPath) else 0L,
            sourceSha256 = srcSha,
            targetSha256 = dstSha,
            seContext = apkSeCtx,
            fileMode = "0644",
            dtNeeded = inspection?.dexLibHints?.take(12).orEmpty(),
            note = buildString {
                if (pkg.isNotBlank()) append("Package: $pkg")
                if (!manifest?.versionName.isNullOrBlank()) append(" (${manifest?.versionName})")
                if (!manifest?.sharedUserId.isNullOrBlank()) append(" • sharedUserId=${manifest?.sharedUserId}")
                if (isPriv) append(" • privilèges privapp requis")
                if (oatFiles.isNotEmpty()) append(" • ${oatFiles.size} fichier(s) oat/odex ignorés")
            },
            included = apkStatus != MatchStatus.MATCH
        )

        inspectSiblingLibs(ctx, apkName, apkSeCtx, siblingLibFiles)

        inspection?.embeddedLibs?.forEach { entryName ->
            val libName = entryName.substringAfterLast('/')
            val entryAbi = entryName.substringAfter("lib/").substringBefore('/')
            ctx.deps["embl:$apkName:$entryName"] = DependencyItem(
                id = "embl:$apkName:$entryName",
                name = "$libName ($entryAbi)",
                layer = AnalysisLayer.ELF_LIB,
                kind = DependencyKind.APK_EMBEDDED_LIB,
                status = MatchStatus.EXTERNAL_REF,
                risk = RiskLevel.LOW,
                sourcePath = "$apkPath!/$entryName",
                targetPath = "",
                magiskRelativePath = "",
                abi = entryAbi,
                requiredBy = listOf(apkName),
                note = "Déjà embarquée à l'intérieur de $apkName.",
                included = false
            )
        }

        ctx.apkSummaries.add(
            ApkSummary(
                path = apkPath,
                packageName = pkg,
                versionName = manifest?.versionName.orEmpty(),
                versionCode = manifest?.versionCode ?: 0L,
                sharedUserId = manifest?.sharedUserId.orEmpty(),
                sizeBytes = size,
                usesLibraries = manifest?.usesLibraries.orEmpty(),
                usesNativeLibraries = manifest?.usesNativeLibraries.orEmpty(),
                permissions = manifest?.permissions.orEmpty(),
                embeddedLibs = inspection?.embeddedLibs.orEmpty(),
                siblingLibs = siblingLibFiles,
                oatArtifacts = oatFiles,
                dexLibHints = inspection?.dexLibHints.orEmpty(),
                halHints = inspection?.halHints.orEmpty(),
                propHints = inspection?.propHints.orEmpty(),
                isPrivileged = isPriv,
                exists = true
            )
        )

        localApk.delete()
        onLog(
            LogLevel.OK,
            "APK",
            "$apkName (${pkg.ifBlank { "sans package" }}) : ${siblingLibFiles.size} libs adjacentes, ${inspection?.embeddedLibs?.size ?: 0} internes"
        )
    }

    private suspend fun inspectSiblingLibs(
        ctx: ScanContext,
        apkName: String,
        apkSeCtx: String,
        siblingLibFiles: List<String>
    ) {
        siblingLibFiles.forEach { libPath ->
            val libName = libPath.substringAfterLast('/')
            val isLink = root.isSymlink(libPath)
            val linkTarget = if (isLink) root.resolveSymlink(libPath) else ""
            val resolvedSrcPath = if (isLink && linkTarget.isNotBlank()) {
                resolveSourceSymlinkTarget(ctx, libPath, linkTarget)
            } else {
                libPath
            }
            val effectiveReadPath = if (resolvedSrcPath.isNotBlank() && root.fileExists(resolvedSrcPath)) resolvedSrcPath else libPath
            val libSize = root.fileSize(effectiveReadPath)
            val libRel = toMagiskPath(libPath, ctx.srcSys, ctx.srcVendor)
            val libTarget = toTargetSystemPath(libPath, ctx.srcSys, ctx.dstSys)
            val libAbi = when {
                libPath.contains("/arm64/") || libPath.contains("/arm64-v8a/") -> "arm64-v8a"
                libPath.contains("/arm/") || libPath.contains("/armeabi") -> "armeabi-v7a"
                else -> ""
            }
            val dtNeeded = if (libSize > 0L) readDtNeeded(effectiveReadPath) else emptyList()
            dtNeeded.forEach { ctx.elfQueue.add(it to libName) }
            if (isLink && linkTarget.isNotBlank()) {
                ctx.elfQueue.add(linkTarget.substringAfterLast('/') to libName)
            }

            val dstExists = root.fileExistsOrSymlink(libTarget)
            val dstSize = if (dstExists) root.fileSize(libTarget) else 0L
            val srcSha = if (!isLink && libSize in 1L..(32L * 1024 * 1024)) root.sha256(effectiveReadPath) else ""
            val dstSha = if (dstExists && !isLink && srcSha.isNotEmpty() && dstSize == libSize) root.sha256(libTarget) else ""
            val status = when {
                !dstExists -> MatchStatus.MISSING
                srcSha.isNotEmpty() && srcSha == dstSha -> MatchStatus.MATCH
                libSize > 0 && libSize == dstSize -> MatchStatus.MATCH
                else -> MatchStatus.MISMATCH
            }

            // Si c'est un symlink vers /system/lib64/..., vérifier que le fichier réel est bien copiable
            val packSource = if (isLink && resolvedSrcPath.isNotBlank() && root.fileExists(resolvedSrcPath)) {
                resolvedSrcPath
            } else {
                libPath
            }

            ctx.deps["siblib:$libPath"] = DependencyItem(
                id = "siblib:$libPath",
                name = libName,
                layer = AnalysisLayer.ELF_LIB,
                kind = DependencyKind.SIBLING_LIB,
                status = status,
                risk = if (status == MatchStatus.MISSING) RiskLevel.HIGH else RiskLevel.LOW,
                sourcePath = packSource,
                targetPath = libTarget,
                magiskRelativePath = libRel,
                sourceSize = libSize,
                targetSize = dstSize,
                sourceSha256 = srcSha,
                targetSha256 = dstSha,
                abi = libAbi,
                seContext = PortingDecisionEngine.resolveCanonicalSeContext(libRel, apkSeCtx),
                fileMode = "0644",
                requiredBy = listOf(apkName),
                dtNeeded = dtNeeded,
                isSymlink = isLink,
                symlinkTarget = linkTarget,
                note = if (isLink) {
                    "Lien symbolique dans le sous-dossier de $apkName → ${linkTarget.ifBlank { "cible inconnue" }}."
                } else {
                    "Bibliothèque native située dans le sous-dossier de $apkName."
                },
                included = status != MatchStatus.MATCH && (!isLink || root.fileExists(packSource))
            )
        }
    }

    private fun isDedicatedApkFolder(apkDir: String): Boolean {
        val norm = apkDir.trimEnd('/').lowercase(Locale.ROOT)
        return !norm.endsWith("/framework") &&
            !norm.endsWith("/priv-app") &&
            !norm.endsWith("/app") &&
            !norm.endsWith("/system") &&
            !norm.endsWith("/vendor") &&
            !norm.endsWith("/product") &&
            !norm.endsWith("/system_ext") &&
            !norm.endsWith("/odm")
    }

    private fun resolveSourceSymlinkTarget(ctx: ScanContext, linkPath: String, target: String): String {
        return when {
            target.startsWith("/system/") -> "${ctx.srcSys}/${target.removePrefix("/system/")}"
            target.startsWith("/vendor/") -> "${ctx.srcVendor}/${target.removePrefix("/vendor/")}"
            target.startsWith("/") -> {
                val unpackerRoot = ctx.srcVendor.substringBeforeLast('/', "")
                if (unpackerRoot.isNotEmpty()) "$unpackerRoot$target" else target
            }
            else -> {
                val parent = linkPath.substringBeforeLast('/', "")
                if (parent.isNotEmpty()) "$parent/$target" else target
            }
        }
    }

    private suspend fun phaseRunDeepCameraScan(ctx: ScanContext) {
        onProgress(ScanProgress(true, "Scan profond capteurs, lens & features…", "${ctx.srcVendor}/lib64/camera", 0.36f, ctx.deps.size))
        val deep = DeepCameraAnalyzer(root, onLog)
        val out = deep.runDeepScan(
            srcSys = ctx.srcSys,
            srcVendor = ctx.srcVendor,
            dstVendor = ctx.dstVendor,
            dstSys = ctx.dstSys,
            deps = ctx.deps,
            discoveredPackages = ctx.discoveredPackages,
            onEnqueueElf = { lib, parent -> ctx.elfQueue.add(lib to parent) }
        )
        ctx.extraPartitions.addAll(out.extraPartitionsFound)
        ctx.deviceFeatureFlags.addAll(out.deviceFeatureFlags)
        ctx.platformComparison = out.platformComparison
    }

    private suspend fun phaseResolveElfGraph(ctx: ScanContext) {
        onProgress(ScanProgress(true, "Résolution ELF & DT_NEEDED…", "Graphe de dépendances…", 0.48f, ctx.deps.size))
        val visited = mutableSetOf<String>()
        val maxNodes = 450

        while (ctx.elfQueue.isNotEmpty() && visited.size < maxNodes) {
            val (rawName, parent) = ctx.elfQueue.poll() ?: break
            val libName = rawName.substringAfterLast('/').trim()
            if (!libName.endsWith(".so") || libName in platformStandardLibs) continue
            val key = libName.lowercase(Locale.ROOT)
            if (!visited.add(key)) {
                ctx.deps["elf:$key"]?.let { existing ->
                    if (parent !in existing.requiredBy) {
                        ctx.deps["elf:$key"] = existing.copy(requiredBy = existing.requiredBy + parent)
                    }
                }
                continue
            }

            resolveSingleElf(ctx, key, libName, parent, visited)
        }
    }

    private suspend fun resolveSingleElf(
        ctx: ScanContext,
        key: String,
        libName: String,
        parent: String,
        visited: Set<String>
    ) {
        val key = libName.lowercase(Locale.ROOT)
        // Si cette bibliothèque est déjà incluse comme lib adjacente/embarquée d'une APK, inutile de la recenser comme "introuvable"
        if (key in ctx.bundledLibNames) {
            ctx.filteredNoiseCount++
            return
        }

        val srcVendorMatch = findInIndex(ctx.srcVendorLib64Index, libName)
        val srcSysMatch = findInIndex(ctx.srcSysLib64Index, libName)
        val srcVendor32Match = findInIndex(ctx.srcVendorLib32Index, libName)
        val srcSys32Match = findInIndex(ctx.srcSysLib32Index, libName)
        val extraMatch = ctx.extraLib64Indexes.firstNotNullOfOrNull { (part, idx) ->
            findInIndex(idx, libName)?.let { Triple(part, it.first, it.second) }
        }

        val dstVendorMatch = findInIndex(ctx.dstVendorLib64Index, libName)
        val dstSysMatch = findInIndex(ctx.dstSysLib64Index, libName)
        val dstVendor32Match = findInIndex(ctx.dstVendorLib32Index, libName)

        val isVendorSource = srcVendorMatch != null || (srcSysMatch == null && extraMatch == null && srcVendor32Match != null)
        val unpackerRoot = ctx.srcVendor.substringBeforeLast('/', "")
        val chosenSrcPath = when {
            srcVendorMatch != null -> "${ctx.srcVendor}/lib64/${srcVendorMatch.first}"
            srcSysMatch != null -> "${ctx.srcSys}/lib64/${srcSysMatch.first}"
            extraMatch != null && unpackerRoot.isNotEmpty() -> "$unpackerRoot/${extraMatch.first}/lib64/${extraMatch.second}"
            srcVendor32Match != null -> "${ctx.srcVendor}/lib/${srcVendor32Match.first}"
            srcSys32Match != null -> "${ctx.srcSys}/lib/${srcSys32Match.first}"
            else -> ""
        }
        val chosenDstPath = when {
            isVendorSource && dstVendorMatch != null -> "${ctx.dstVendor}/lib64/${dstVendorMatch.first}"
            !isVendorSource && dstSysMatch != null -> "${ctx.dstSys}/lib64/${dstSysMatch.first}"
            dstVendorMatch != null -> "${ctx.dstVendor}/lib64/${dstVendorMatch.first}"
            dstSysMatch != null -> "${ctx.dstSys}/lib64/${dstSysMatch.first}"
            dstVendor32Match != null -> "${ctx.dstVendor}/lib/${dstVendor32Match.first}"
            isVendorSource && srcVendorMatch != null -> "${ctx.dstVendor}/lib64/${srcVendorMatch.first}"
            isVendorSource && srcVendor32Match != null -> "${ctx.dstVendor}/lib/${srcVendor32Match.first}"
            extraMatch != null -> "/${extraMatch.first}/lib64/${extraMatch.second}"
            srcSysMatch != null -> "${ctx.dstSys}/lib64/${srcSysMatch.first}"
            srcSys32Match != null -> "${ctx.dstSys}/lib/${srcSys32Match.first}"
            else -> ""
        }

        val srcSize = srcVendorMatch?.second ?: srcSysMatch?.second ?: extraMatch?.third ?: srcVendor32Match?.second ?: srcSys32Match?.second ?: 0L
        val dstSize = dstVendorMatch?.second ?: dstSysMatch?.second ?: dstVendor32Match?.second ?: 0L
        val hasSrc = chosenSrcPath.isNotEmpty()
        val hasDst = dstVendorMatch != null || dstSysMatch != null || dstVendor32Match != null

        var srcSha = ""
        var dstSha = ""
        var elfAbi = if (srcVendorMatch == null && srcSysMatch == null && extraMatch == null && (srcVendor32Match != null || srcSys32Match != null)) "armeabi-v7a" else "arm64-v8a"
        var dtNeeded = emptyList<String>()
        var seCtx = ""

        if (hasSrc) {
            val header = root.readBytes(chosenSrcPath, maxBytes = 512 * 1024)
            val meta = header?.let { ElfParser.parse(it) }
            if (meta?.isValidElf == true) {
                elfAbi = meta.abi
                dtNeeded = meta.dtNeeded
            } else {
                val readelf = root.exec("readelf -d ${root.escapeShellArg(chosenSrcPath)} 2>/dev/null", silent = true).stdout
                dtNeeded = ElfParser.parseReadelfDynamicOutput(readelf)
            }
            dtNeeded.forEach { child ->
                if (child.lowercase(Locale.ROOT) !in visited) {
                    ctx.elfQueue.add(child to libName)
                }
            }
            seCtx = root.seContext(chosenSrcPath)
            if (hasDst) {
                srcSha = root.sha256(chosenSrcPath)
                dstSha = root.sha256(chosenDstPath)
            } else if (srcSize <= 25L * 1024 * 1024) {
                srcSha = root.sha256(chosenSrcPath)
            }
        }

        val status = when {
            !hasSrc && !hasDst -> MatchStatus.CRITICAL_CONFLICT
            hasSrc && !hasDst -> MatchStatus.MISSING
            hasSrc && hasDst && srcSha.isNotEmpty() && srcSha == dstSha -> MatchStatus.MATCH
            hasSrc && hasDst -> MatchStatus.MISMATCH
            else -> MatchStatus.EXTERNAL_REF
        }

        val risk = when {
            status == MatchStatus.CRITICAL_CONFLICT -> RiskLevel.CRITICAL
            (status == MatchStatus.MISMATCH || status == MatchStatus.MISSING) && isVendorSource -> RiskLevel.HIGH
            status == MatchStatus.MISSING -> RiskLevel.MEDIUM
            else -> RiskLevel.LOW
        }

        val magiskRel = when {
            !hasSrc -> ""
            isVendorSource -> "system/vendor/${chosenSrcPath.removePrefix("${ctx.srcVendor}/")}"
            extraMatch != null && unpackerRoot.isNotEmpty() && chosenSrcPath.startsWith("$unpackerRoot/") ->
                "system/${chosenSrcPath.removePrefix("$unpackerRoot/")}"
            else -> "system/${chosenSrcPath.removePrefix("${ctx.srcSys}/")}"
        }

        ctx.deps["elf:$key"] = DependencyItem(
            id = "elf:$key",
            name = libName,
            layer = AnalysisLayer.ELF_LIB,
            kind = DependencyKind.ELF_LIBRARY,
            status = status,
            risk = risk,
            sourcePath = chosenSrcPath,
            targetPath = chosenDstPath,
            magiskRelativePath = magiskRel,
            sourceSize = srcSize,
            targetSize = dstSize,
            sourceSha256 = srcSha,
            targetSha256 = dstSha,
            abi = elfAbi,
            seContext = PortingDecisionEngine.resolveCanonicalSeContext(magiskRel, seCtx),
            fileMode = "0644",
            requiredBy = listOf(parent),
            dtNeeded = dtNeeded,
            note = when (status) {
                MatchStatus.CRITICAL_CONFLICT -> "Bibliothèque référencée mais introuvable ni dans la ROM source ni sur l'appareil cible."
                MatchStatus.MISSING -> if (isVendorSource) "Absente de /vendor cible. À inclure en overlay system/vendor/." else "Absente de /system cible."
                MatchStatus.MISMATCH -> "Présente sur la cible mais SHA-256 ou taille différente. Tester avec la version cible avant remplacement."
                MatchStatus.MATCH -> "Strictement identique à la bibliothèque déjà présente sur l'appareil cible."
                MatchStatus.EXTERNAL_REF -> "Résolue uniquement sur le système cible."
            },
            included = status == MatchStatus.MISSING && hasSrc
        )
    }

    private suspend fun phaseScanVintfAndHals(ctx: ScanContext) {
        onProgress(ScanProgress(true, "Analyse VINTF, HALs & init.rc…", "${ctx.srcVendor}/etc/vintf", 0.62f, ctx.deps.size))
        val srcVintfFiles = buildList {
            if (ctx.srcVendorExists) {
                add("${ctx.srcVendor}/etc/vintf/manifest.xml")
                addAll(root.findFiles("${ctx.srcVendor}/etc/vintf/manifest", 2, "*.xml"))
            }
        }.distinct()
        val dstVintfFiles = buildList {
            if (ctx.dstVendorExists) {
                add("${ctx.dstVendor}/etc/vintf/manifest.xml")
                addAll(root.findFiles("${ctx.dstVendor}/etc/vintf/manifest", 2, "*.xml"))
            }
        }.distinct()

        val srcHals = linkedMapOf<String, com.example.core.parser.VintfHalEntry>()
        val dstHals = linkedMapOf<String, com.example.core.parser.VintfHalEntry>()

        srcVintfFiles.forEach { path ->
            val xml = root.readTextFile(path, maxBytes = 256 * 1024) ?: return@forEach
            VintfParser.parseManifestXml(xml, path).forEach { entry ->
                if (VintfParser.isCameraOrVendorRelated(entry.name, ctx.discoveredHalHints)) {
                    srcHals[entry.signatureKey] = entry
                }
            }
        }
        dstVintfFiles.forEach { path ->
            val xml = root.readTextFile(path, maxBytes = 256 * 1024) ?: return@forEach
            VintfParser.parseManifestXml(xml, path).forEach { entry ->
                if (VintfParser.isCameraOrVendorRelated(entry.name, ctx.discoveredHalHints)) {
                    dstHals[entry.signatureKey] = entry
                }
            }
        }

        ctx.srcHalNames.addAll(srcHals.values.map { it.name })

        srcHals.forEach { (sig, hal) ->
            val dstExact = dstHals.containsKey(sig)
            val dstSameName = dstHals.values.any { it.name == hal.name }
            val status = when {
                dstExact -> MatchStatus.MATCH
                dstSameName -> MatchStatus.MISMATCH
                else -> MatchStatus.MISSING
            }
            val isFragment = hal.sourceFile.contains("/manifest/")
            val rel = hal.sourceFile.removePrefix("${ctx.srcVendor}/")
            ctx.deps["vintf:$sig"] = DependencyItem(
                id = "vintf:$sig",
                name = "${hal.name} (${hal.format.uppercase(Locale.ROOT)} ${hal.versions.joinToString("/")})",
                layer = AnalysisLayer.VINTF_HAL,
                kind = DependencyKind.VINTF_MANIFEST,
                status = status,
                risk = if (status == MatchStatus.MISSING) RiskLevel.HIGH else RiskLevel.MEDIUM,
                sourcePath = hal.sourceFile,
                targetPath = "${ctx.dstVendor}/$rel",
                magiskRelativePath = if (isFragment) "system/vendor/$rel" else "",
                seContext = "u:object_r:vendor_configs_file:s0",
                fileMode = "0644",
                note = when (status) {
                    MatchStatus.MATCH -> "HAL présent avec version identique dans le vendor cible."
                    MatchStatus.MISMATCH -> "HAL présent mais avec une version ou interface différente sur la cible."
                    MatchStatus.MISSING -> "HAL absent du manifest VINTF cible (${hal.interfaces.joinToString(", ")})."
                    MatchStatus.CRITICAL_CONFLICT, MatchStatus.EXTERNAL_REF -> "Référence HAL détectée dans le manifest VINTF."
                },
                included = status == MatchStatus.MISSING && isFragment
            )
        }

        scanHwBinariesAndInit(ctx)
    }

    private suspend fun scanHwBinariesAndInit(ctx: ScanContext) {
        if (!ctx.srcVendorExists) return

        val hwBins = root.findFiles("${ctx.srcVendor}/bin/hw", 2).filter { path ->
            PortingDecisionEngine.isCameraRelevantHal(path)
        }
        hwBins.forEach { binPath ->
            val rel = binPath.removePrefix("${ctx.srcVendor}/")
            val dstPath = "${ctx.dstVendor}/$rel"
            val dstExists = root.fileExists(dstPath)
            val srcSize = root.fileSize(binPath)
            val dstSize = if (dstExists) root.fileSize(dstPath) else 0L
            val srcSha = if (dstExists) root.sha256(binPath) else ""
            val dstSha = if (dstExists) root.sha256(dstPath) else ""
            val status = when {
                !dstExists -> MatchStatus.MISSING
                srcSha.isNotEmpty() && srcSha == dstSha -> MatchStatus.MATCH
                else -> MatchStatus.MISMATCH
            }
            val magiskRel = "system/vendor/$rel"
            ctx.deps["hwbin:$binPath"] = DependencyItem(
                id = "hwbin:$binPath",
                name = binPath.substringAfterLast('/'),
                layer = AnalysisLayer.VINTF_HAL,
                kind = DependencyKind.HW_BINARY,
                status = status,
                risk = if (status == MatchStatus.MISSING) RiskLevel.CRITICAL else RiskLevel.LOW,
                sourcePath = binPath,
                targetPath = dstPath,
                magiskRelativePath = magiskRel,
                sourceSize = srcSize,
                targetSize = dstSize,
                sourceSha256 = srcSha,
                targetSha256 = dstSha,
                seContext = PortingDecisionEngine.resolveCanonicalSeContext(magiskRel, fileMode = "0755"),
                fileMode = "0755",
                note = "Binaire de service HAL caméra détecté dans vendor/bin/hw/.",
                included = status == MatchStatus.MISSING
            )
        }

        val initScripts = root.findFiles("${ctx.srcVendor}/etc/init", 2, "*.rc").filter { path ->
            PortingDecisionEngine.isCameraRelevantHal(path)
        }
        initScripts.forEach { rcPath ->
            val rel = rcPath.removePrefix("${ctx.srcVendor}/")
            val dstPath = "${ctx.dstVendor}/$rel"
            val dstExists = root.fileExists(dstPath)
            val srcSize = root.fileSize(rcPath)
            val dstSize = if (dstExists) root.fileSize(dstPath) else 0L
            val srcSha = if (dstExists) root.sha256(rcPath) else ""
            val dstSha = if (dstExists) root.sha256(dstPath) else ""
            val status = when {
                !dstExists -> MatchStatus.MISSING
                srcSha.isNotEmpty() && srcSha == dstSha -> MatchStatus.MATCH
                srcSize > 0 && srcSize == dstSize -> MatchStatus.MATCH
                else -> MatchStatus.MISMATCH
            }
            val magiskRel = "system/vendor/$rel"
            ctx.deps["rc:$rcPath"] = DependencyItem(
                id = "rc:$rcPath",
                name = rcPath.substringAfterLast('/'),
                layer = AnalysisLayer.VINTF_HAL,
                kind = DependencyKind.INIT_RC,
                status = status,
                risk = if (status == MatchStatus.MISSING) RiskLevel.HIGH else RiskLevel.MEDIUM,
                sourcePath = rcPath,
                targetPath = dstPath,
                magiskRelativePath = magiskRel,
                sourceSize = srcSize,
                targetSize = dstSize,
                sourceSha256 = srcSha,
                targetSha256 = dstSha,
                seContext = PortingDecisionEngine.resolveCanonicalSeContext(magiskRel),
                fileMode = "0644",
                note = "Service init.rc déclenchant les daemons caméra/constructeur.",
                included = status == MatchStatus.MISSING
            )
        }
    }

    private suspend fun phaseScanConfigsAndProps(ctx: ScanContext) {
        onProgress(ScanProgress(true, "Scan XML, permissions & props…", "${ctx.srcSys}/etc/", 0.78f, ctx.deps.size))
        val targetOem = PortingDecisionEngine.detectTargetOem(ctx.apkSummaries)
        val keywords = (ctx.discoveredPackages.map { it.substringAfterLast('.').lowercase(Locale.ROOT) } +
            listOf("camera", "miui", "xiaomi", "mialgo")).distinct()

        if (ctx.srcSysExists) {
            val permFiles = (root.findFiles("${ctx.srcSys}/etc/permissions", 2, "*.xml") +
                root.findFiles("${ctx.srcSys}/etc/default-permissions", 2, "*.xml"))
                .filter { path -> keywords.any { kw -> kw.length >= 4 && path.lowercase(Locale.ROOT).contains(kw) } }
                .distinct()

            val keptPermFiles = permFiles.filter { path ->
                val isForeign = PortingDecisionEngine.isUnrelatedOemConfig(path, targetOem)
                if (isForeign) ctx.filteredNoiseCount++
                !isForeign
            }

            keptPermFiles.forEach { permPath ->
                val rel = permPath.removePrefix("${ctx.srcSys}/")
                val dstPath = "${ctx.dstSys}/$rel"
                val dstExists = root.fileExists(dstPath)
                val srcSize = root.fileSize(permPath)
                val dstSize = if (dstExists) root.fileSize(dstPath) else 0L
                val status = when {
                    !dstExists -> MatchStatus.MISSING
                    root.sha256(permPath) == root.sha256(dstPath) -> MatchStatus.MATCH
                    else -> MatchStatus.MISMATCH
                }
                val magiskRel = "system/$rel"
                ctx.deps["perm:$magiskRel"] = DependencyItem(
                    id = "perm:$magiskRel",
                    name = permPath.substringAfterLast('/'),
                    layer = AnalysisLayer.CONFIG_XML,
                    kind = DependencyKind.PRIVAPP_PERMISSION,
                    status = status,
                    risk = RiskLevel.CRITICAL,
                    sourcePath = permPath,
                    targetPath = dstPath,
                    magiskRelativePath = magiskRel,
                    sourceSize = srcSize,
                    targetSize = dstSize,
                    seContext = PortingDecisionEngine.resolveCanonicalSeContext(magiskRel),
                    fileMode = "0644",
                    note = "Indispensable pour éviter un bootloop PrivilegedPermissionException sur Android 9+.",
                    included = status != MatchStatus.MATCH
                )
            }

            // Synthèse automatique d'une whitelist privapp-permissions propre pour l'app caméra principale si absente
            val privCamApk = ctx.apkSummaries.firstOrNull {
                it.exists && it.isPrivileged && it.packageName.contains("camera", ignoreCase = true)
            }
            val hasDedicatedPrivappXml = keptPermFiles.any {
                val l = it.lowercase(Locale.ROOT)
                l.contains("privapp-permissions") && (l.contains("camera") || l.contains("miui"))
            }
            if (privCamApk != null && !hasDedicatedPrivappXml && privCamApk.permissions.isNotEmpty()) {
                val synthesizedXml = PolicyAndScriptGenerator.generatePrivappPermissionsXml(
                    privCamApk.packageName,
                    privCamApk.permissions
                )
                val relXml = "system/etc/permissions/privapp-permissions-${privCamApk.packageName}.xml"
                ctx.deps["virt:privapp_camera"] = DependencyItem(
                    id = "virt:privapp_camera",
                    name = "privapp-permissions-${privCamApk.packageName}.xml",
                    layer = AnalysisLayer.CONFIG_XML,
                    kind = DependencyKind.PRIVAPP_PERMISSION,
                    status = MatchStatus.MISSING,
                    risk = RiskLevel.CRITICAL,
                    sourcePath = "Généré depuis le manifeste de ${privCamApk.path.substringAfterLast('/')}",
                    targetPath = "${ctx.dstSys}/etc/permissions/privapp-permissions-${privCamApk.packageName}.xml",
                    magiskRelativePath = relXml,
                    seContext = "u:object_r:system_file:s0",
                    fileMode = "0644",
                    note = "Synthétisé automatiquement hors-ligne depuis les permissions déclarées afin d'empêcher tout bootloop PrivilegedPermissionException.",
                    included = true,
                    virtualContent = synthesizedXml
                )
            }

            root.findFiles("${ctx.srcSys}/etc/sysconfig", 2, "*.xml")
                .filter { p -> val l = p.lowercase(Locale.ROOT); l.contains("camera") || l.contains("miui") || l.contains("xiaomi") }
                .filter { p ->
                    val foreign = PortingDecisionEngine.isUnrelatedOemConfig(p, targetOem)
                    if (foreign) ctx.filteredNoiseCount++
                    !foreign
                }
                .forEach { cfgPath ->
                    val rel = cfgPath.removePrefix("${ctx.srcSys}/")
                    val dstPath = "${ctx.dstSys}/$rel"
                    val dstExists = root.fileExists(dstPath)
                    val srcSize = root.fileSize(cfgPath)
                    val dstSize = if (dstExists) root.fileSize(dstPath) else 0L
                    val status = when {
                        !dstExists -> MatchStatus.MISSING
                        srcSize > 0 && srcSize == dstSize -> MatchStatus.MATCH
                        else -> MatchStatus.MISMATCH
                    }
                    val magiskRel = "system/$rel"
                    ctx.deps["syscfg:$magiskRel"] = DependencyItem(
                        id = "syscfg:$magiskRel",
                        name = cfgPath.substringAfterLast('/'),
                        layer = AnalysisLayer.CONFIG_XML,
                        kind = DependencyKind.SYSCONFIG,
                        status = status,
                        risk = RiskLevel.MEDIUM,
                        sourcePath = cfgPath,
                        targetPath = dstPath,
                        magiskRelativePath = magiskRel,
                        sourceSize = srcSize,
                        targetSize = dstSize,
                        seContext = PortingDecisionEngine.resolveCanonicalSeContext(magiskRel),
                        fileMode = "0644",
                        note = "Configuration sysconfig système associée à l'application.",
                        included = status == MatchStatus.MISSING
                    )
                }

            val fwSearchDirs = buildList {
                add("${ctx.srcSys}/framework" to "system/framework")
                ctx.extraPartitions.forEach { part ->
                    val pName = part.substringAfterLast('/')
                    add("$part/framework" to "system/$pName/framework")
                }
            }
            val fwJars = fwSearchDirs.flatMap { (dir, magBase) ->
                if (root.dirExists(dir)) root.findFiles(dir, 1, "*.jar").map { it to magBase } else emptyList()
            }
            ctx.discoveredUsesLibs.forEach { libRef ->
                val cleanRef = libRef.removeSuffix(".jar")
                val matchPair = fwJars.firstOrNull { (path, _) ->
                    val base = path.substringAfterLast('/').removeSuffix(".jar")
                    base.equals(cleanRef, ignoreCase = true) || base.lowercase(Locale.ROOT).contains(cleanRef.lowercase(Locale.ROOT))
                }
                if (matchPair != null) {
                    val (matchPath, magBase) = matchPair
                    val jarName = matchPath.substringAfterLast('/')
                    val magiskRel = "$magBase/$jarName"
                    val dstPath = if (magBase == "system/framework") "${ctx.dstSys}/framework/$jarName" else "/${magBase.removePrefix("system/")}/$jarName"
                    val dstExists = root.fileExists(dstPath)
                    val isCoreSystemJar = jarName.equals("org.apache.http.legacy.jar", ignoreCase = true)
                    val srcSize = root.fileSize(matchPath)
                    val dstSize = if (dstExists) root.fileSize(dstPath) else 0L
                    val status = when {
                        !dstExists -> MatchStatus.MISSING
                        isCoreSystemJar -> MatchStatus.MATCH
                        srcSize > 0 && srcSize == dstSize -> MatchStatus.MATCH
                        else -> MatchStatus.MISMATCH
                    }
                    ctx.deps["fw:$magiskRel"] = DependencyItem(
                        id = "fw:$magiskRel",
                        name = jarName,
                        layer = AnalysisLayer.CONFIG_XML,
                        kind = DependencyKind.FRAMEWORK_JAR,
                        status = status,
                        risk = if (isCoreSystemJar && dstExists) RiskLevel.LOW else RiskLevel.HIGH,
                        sourcePath = matchPath,
                        targetPath = dstPath,
                        magiskRelativePath = magiskRel,
                        sourceSize = srcSize,
                        targetSize = dstSize,
                        seContext = PortingDecisionEngine.resolveCanonicalSeContext(magiskRel),
                        fileMode = "0644",
                        note = if (isCoreSystemJar && dstExists) {
                            "Bibliothèque système standard ($libRef) déjà fournie par la ROM cible — ne pas écraser."
                        } else {
                            "Référencé par <uses-library android:name=\"$libRef\"/> dans le manifeste."
                        },
                        included = status == MatchStatus.MISSING
                    )
                } else {
                    ctx.deps["fw_missing:$cleanRef"] = DependencyItem(
                        id = "fw_missing:$cleanRef",
                        name = if (libRef.endsWith(".jar")) libRef else "$libRef.jar",
                        layer = AnalysisLayer.CONFIG_XML,
                        kind = DependencyKind.FRAMEWORK_JAR,
                        status = MatchStatus.EXTERNAL_REF,
                        risk = RiskLevel.LOW,
                        sourcePath = "",
                        targetPath = "${ctx.dstSys}/framework/$cleanRef.jar",
                        magiskRelativePath = "",
                        note = "Déclaré dans <uses-library android:name=\"$libRef\"/> mais absent des partitions framework inspectées (vérifier s'il est fourni en APEX ou optionnel).",
                        included = false
                    )
                }
            }
        }

        scanPublicLibsCameraAndProps(ctx, targetOem)
    }

    private suspend fun scanPublicLibsCameraAndProps(ctx: ScanContext, targetOem: TargetOem) {
        val pubLibFiles = buildList {
            if (ctx.srcVendorExists) addAll(root.findFiles("${ctx.srcVendor}/etc", 1, "public.libraries*.txt"))
            if (ctx.srcSysExists) addAll(root.findFiles("${ctx.srcSys}/etc", 1, "public.libraries*.txt"))
        }.filter { path ->
            val foreign = PortingDecisionEngine.isUnrelatedOemConfig(path, targetOem)
            if (foreign) ctx.filteredNoiseCount++
            !foreign
        }

        pubLibFiles.forEach { pubPath ->
            val isVendor = pubPath.startsWith(ctx.srcVendor)
            val rel = if (isVendor) pubPath.removePrefix("${ctx.srcVendor}/") else pubPath.removePrefix("${ctx.srcSys}/")
            val dstPath = if (isVendor) "${ctx.dstVendor}/$rel" else "${ctx.dstSys}/$rel"
            val dstExists = root.fileExists(dstPath)
            val srcSize = root.fileSize(pubPath)
            val dstSize = if (dstExists) root.fileSize(dstPath) else 0L
            val status = when {
                !dstExists -> MatchStatus.MISSING
                srcSize > 0 && srcSize == dstSize -> MatchStatus.MATCH
                else -> MatchStatus.MISMATCH
            }
            val magiskRel = if (isVendor) "system/vendor/$rel" else "system/$rel"
            ctx.deps["publib:$magiskRel"] = DependencyItem(
                id = "publib:$magiskRel",
                name = pubPath.substringAfterLast('/'),
                layer = AnalysisLayer.CONFIG_XML,
                kind = DependencyKind.PUBLIC_LIBRARIES,
                status = status,
                risk = RiskLevel.HIGH,
                sourcePath = pubPath,
                targetPath = dstPath,
                magiskRelativePath = magiskRel,
                sourceSize = srcSize,
                targetSize = dstSize,
                seContext = PortingDecisionEngine.resolveCanonicalSeContext(magiskRel),
                fileMode = "0644",
                note = "Déclare les bibliothèques natives autorisées par le linker Android.",
                included = status == MatchStatus.MISSING
            )
        }

        val propText = buildString {
            if (ctx.srcSysExists) appendLine(root.readTextFile("${ctx.srcSys}/build.prop", 128 * 1024).orEmpty())
            if (ctx.srcVendorExists) appendLine(root.readTextFile("${ctx.srcVendor}/build.prop", 128 * 1024).orEmpty())
        }
        val camPkg = ctx.discoveredPackages.firstOrNull { it.contains("camera", ignoreCase = true) } ?: "com.android.camera"
        propText.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") && it.contains('=') }
            .forEach { line ->
                val key = line.substringBefore('=').trim()
                val value = line.substringAfter('=').trim()
                val interesting = key.startsWith("persist.vendor.camera.") ||
                    key.startsWith("ro.miui.") ||
                    key.startsWith("ro.camera.") ||
                    key == "vendor.camera.aux.packagelist" ||
                    key == "ro.product.mod_device" ||
                    ctx.discoveredPropHints.any { it.equals(key, ignoreCase = true) }
                if (interesting && !ctx.deps.containsKey("prop:$key")) {
                    val currentVal = root.exec("getprop ${root.escapeShellArg(key)}", silent = true).stdout.trim()
                    val isPkgList = key.contains("packagelist") || key.contains("privapp.list")
                    val alreadySatisfied = if (isPkgList) {
                        currentVal.split(',').any { it.trim().equals(camPkg, ignoreCase = true) }
                    } else {
                        currentVal == value
                    }
                    val status = when {
                        alreadySatisfied -> MatchStatus.MATCH
                        currentVal.isEmpty() -> MatchStatus.MISSING
                        else -> MatchStatus.MISMATCH
                    }
                    val finalValue = if (isPkgList && currentVal.isNotEmpty() && !alreadySatisfied) {
                        (currentVal.split(',').map { it.trim() } + camPkg).filter { it.isNotEmpty() }.distinct().joinToString(",")
                    } else {
                        value
                    }
                    ctx.deps["prop:$key"] = DependencyItem(
                        id = "prop:$key",
                        name = key,
                        layer = AnalysisLayer.CONFIG_XML,
                        kind = DependencyKind.SYSTEM_PROP,
                        status = status,
                        risk = if (key.contains("camera") && status != MatchStatus.MATCH) RiskLevel.MEDIUM else RiskLevel.LOW,
                        sourcePath = "${ctx.srcSys}/build.prop",
                        targetPath = "getprop $key ($currentVal)",
                        magiskRelativePath = "system.prop",
                        note = "Source: $value • Cible: ${currentVal.ifEmpty { "(absente)" }}",
                        included = status == MatchStatus.MISSING || (isPkgList && !alreadySatisfied),
                        virtualContent = "$key=$finalValue"
                    )
                }
            }
    }

    private suspend fun phaseScanSelinux(ctx: ScanContext) {
        onProgress(ScanProgress(true, "Audit SELinux & sepolicy.rule…", "${ctx.srcVendor}/etc/selinux", 0.90f, ctx.deps.size))
        val seFileContextsPath = "${ctx.srcVendor}/etc/selinux/vendor_file_contexts"
        if (ctx.srcVendorExists && root.fileExists(seFileContextsPath)) {
            val fcText = root.readTextFile(seFileContextsPath, 256 * 1024).orEmpty()
            fcText.lineSequence()
                .map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
                .filter { line -> PortingDecisionEngine.isCameraRelevantHal(line) }
                .take(40)
                .forEachIndexed { idx, line ->
                    val parts = line.split(Regex("\\s+"))
                    val pattern = parts.firstOrNull().orEmpty()
                    val seCtx = parts.lastOrNull().orEmpty()
                    val cleanName = PortingDecisionEngine.cleanSelinuxDisplayName(pattern)
                    ctx.deps["se_ctx:$idx:$pattern"] = DependencyItem(
                        id = "se_ctx:$idx:$pattern",
                        name = cleanName,
                        layer = AnalysisLayer.SELINUX,
                        kind = DependencyKind.SELINUX_RULE,
                        status = MatchStatus.EXTERNAL_REF,
                        risk = RiskLevel.LOW,
                        sourcePath = seFileContextsPath,
                        targetPath = "${ctx.dstVendor}/etc/selinux/vendor_file_contexts",
                        magiskRelativePath = "sepolicy.rule",
                        seContext = seCtx,
                        note = "Contexte fichier source : $pattern → $seCtx",
                        included = false
                    )
                }
        }

        ctx.deps["se_rule:priv_app_cam"] = DependencyItem(
            id = "se_rule:priv_app_cam",
            name = "priv_app ↔ hal_camera_default",
            layer = AnalysisLayer.SELINUX,
            kind = DependencyKind.SELINUX_RULE,
            status = MatchStatus.MISSING,
            risk = RiskLevel.HIGH,
            sourcePath = "Généré automatiquement",
            targetPath = "sepolicy.rule",
            magiskRelativePath = "sepolicy.rule",
            note = "Autorise les appels binder/hwservice et la lecture des props caméra en mode Enforcing.",
            included = true,
            virtualContent = "allow priv_app hal_camera_default binder { call transfer }"
        )
    }

    private fun deduplicateDependencies(items: Collection<DependencyItem>): List<DependencyItem> {
        val byKey = LinkedHashMap<String, DependencyItem>()
        for (item in items) {
            val dedupeKey = if (item.magiskRelativePath.isNotBlank() &&
                item.kind != DependencyKind.SYSTEM_PROP &&
                item.kind != DependencyKind.SELINUX_RULE &&
                item.kind != DependencyKind.APK_EMBEDDED_LIB
            ) {
                "path:${item.magiskRelativePath.trimStart('/').lowercase(Locale.ROOT)}"
            } else {
                "id:${item.id}"
            }
            val existing = byKey[dedupeKey]
            if (existing == null) {
                byKey[dedupeKey] = item
            } else {
                val mergedRequiredBy = (existing.requiredBy + item.requiredBy).distinct()
                val preferred = if (existing.sourceSha256.isEmpty() && item.sourceSha256.isNotEmpty()) item else existing
                byKey[dedupeKey] = preferred.copy(
                    requiredBy = mergedRequiredBy,
                    targetSize = maxOf(existing.targetSize, item.targetSize),
                    sourceSize = maxOf(existing.sourceSize, item.sourceSize),
                    included = existing.included || item.included
                )
            }
        }
        return byKey.values.toList()
    }

    private fun buildSummaryResult(ctx: ScanContext): FullAnalysisResult {
        val deduped = deduplicateDependencies(ctx.deps.values)
        val filteredHalNames = ctx.srcHalNames.filter { PortingDecisionEngine.isCameraRelevantHal(it) }
        val eval = PortingDecisionEngine.evaluate(
            platformComparison = ctx.platformComparison,
            apkSummaries = ctx.apkSummaries,
            rawDeps = deduped,
            extraWarnings = ctx.warnings,
            filteredNoiseCountInitial = ctx.filteredNoiseCount
        )

        val allDeps = eval.items.sortedWith(
            compareBy<DependencyItem> { it.status.priority }.thenBy { it.name.lowercase(Locale.ROOT) }
        )
        val missing = allDeps.count { it.status == MatchStatus.MISSING }
        val mismatch = allDeps.count { it.status == MatchStatus.MISMATCH }
        val critical = allDeps.count { it.status == MatchStatus.CRITICAL_CONFLICT }
        val match = allDeps.count { it.status == MatchStatus.MATCH }

        val replacePaths = ctx.config.targetApks.filter { it.enabled }.mapNotNull { apk ->
            val p = toTargetSystemPath(apk.path, ctx.srcSys, ctx.dstSys)
            if (p.contains("/priv-app/") || p.contains("/app/")) p.substringBeforeLast('/') else null
        }.distinct()

        val genSysProp = PolicyAndScriptGenerator.generateSystemProp(allDeps)
        val genSepolicy = PolicyAndScriptGenerator.generateSepolicyRules(allDeps, filteredHalNames)
        val genCustomize = PolicyAndScriptGenerator.generateCustomizeSh(ctx.config.moduleName, replacePaths, allDeps)

        onProgress(ScanProgress(false, "Analyse terminée", "", 1f, allDeps.size))
        onLog(
            LogLevel.OK,
            "DONE",
            "Analyse terminée : ${allDeps.size} éléments utiles (${eval.filteredNoiseCount} bruit/faux positifs filtrés, verdict: ${eval.verdict.name}, score ${eval.readinessScore}%)"
        )

        val featureDiagnostics = DeviceFeatureParser.buildFeatureDiagnostics(allDeps, ctx.deviceFeatureFlags)

        return FullAnalysisResult(
            summary = AnalysisSummary(
                projectName = ctx.config.name,
                timestamp = System.currentTimeMillis(),
                readinessScore = eval.readinessScore,
                totalCount = allDeps.size,
                missingCount = missing,
                mismatchCount = mismatch,
                criticalCount = critical,
                matchCount = match,
                apkSummaries = eval.apkSummaries,
                warnings = eval.warnings,
                featureDiagnostics = featureDiagnostics,
                platformComparison = ctx.platformComparison,
                deviceFeatureFlags = ctx.deviceFeatureFlags.distinct(),
                extraPartitionsScanned = ctx.extraPartitions.distinct(),
                generatedSystemProp = genSysProp,
                generatedSepolicyRule = genSepolicy,
                generatedCustomizeSh = genCustomize,
                generatedReplacePaths = replacePaths,
                bootloopVerdict = eval.verdict,
                bootloopReasons = eval.verdictReasons,
                decisionActions = eval.decisionActions,
                detectedSoc = eval.detectedSoc.label,
                detectedOem = eval.detectedOem.label,
                filteredOutNoiseCount = eval.filteredNoiseCount
            ),
            dependencies = allDeps
        )
    }

    private suspend fun readDtNeeded(libPath: String): List<String> {
        val header = root.readBytes(libPath, maxBytes = 512 * 1024)
        val meta = header?.let { ElfParser.parse(it) }
        if (meta?.isValidElf == true && meta.dtNeeded.isNotEmpty()) {
            return meta.dtNeeded
        }
        val readelfOut = root.exec("readelf -d ${root.escapeShellArg(libPath)} 2>/dev/null", silent = true).stdout
        return ElfParser.parseReadelfDynamicOutput(readelfOut)
    }

    private fun findInIndex(index: Map<String, Long>, libName: String): Pair<String, Long>? {
        index.entries.firstOrNull { (rel, _) ->
            rel.equals(libName, ignoreCase = true) || rel.endsWith("/$libName", ignoreCase = true)
        }?.let { return it.key to it.value }
        return null
    }

    private fun toMagiskPath(path: String, srcSys: String, srcVendor: String): String {
        return when {
            path.startsWith("$srcSys/") -> "system/${path.removePrefix("$srcSys/")}"
            path.startsWith("$srcVendor/") -> "system/vendor/${path.removePrefix("$srcVendor/")}"
            else -> "system/${path.trimStart('/')}"
        }
    }

    private fun toTargetSystemPath(path: String, srcSys: String, dstSys: String): String {
        return when {
            path.startsWith("$srcSys/") -> "$dstSys/${path.removePrefix("$srcSys/")}"
            else -> path
        }
    }
}
