package com.example.core.analyzer

import com.example.domain.model.AnalysisLayer
import com.example.domain.model.ApkSummary
import com.example.domain.model.BootloopVerdict
import com.example.domain.model.DependencyItem
import com.example.domain.model.DependencyKind
import com.example.domain.model.MatchStatus
import com.example.domain.model.RiskLevel
import java.util.Locale

enum class SocFamily(val label: String) {
    QUALCOMM("Qualcomm Snapdragon"),
    MEDIATEK("MediaTek Dimensity / Helio"),
    EXYNOS("Samsung Exynos"),
    TENSOR("Google Tensor"),
    UNKNOWN("Plateforme inconnue")
}

enum class TargetOem(val label: String) {
    XIAOMI("Xiaomi / MIUI / HyperOS"),
    SAMSUNG("Samsung / OneUI"),
    OPPO_REALME("Oppo / Realme / OnePlus"),
    HUAWEI("Huawei / Honor"),
    GENERIC("Générique / AOSP")
}

data class ApkRoleInfo(
    val roleLabel: String,
    val roleDescription: String,
    val criticality: String
)

data class PortingEvaluation(
    val items: List<DependencyItem>,
    val apkSummaries: List<ApkSummary>,
    val verdict: BootloopVerdict,
    val verdictReasons: List<String>,
    val decisionActions: List<String>,
    val readinessScore: Int,
    val filteredNoiseCount: Int,
    val detectedSoc: SocFamily,
    val detectedOem: TargetOem,
    val warnings: List<String>
)

/**
 * Moteur de décision 100% hors-ligne, factuel et déterministe :
 * - Classifie le rôle fonctionnel exact de chaque APK analysée (MiuiCamera, miui.apk, miuicamera-res…)
 * - Détecte les collisions de packageName entre APKs
 * - Identifie le SoC cible et l'OEM des APKs pour isoler le bruit étranger (Samsung/Knox/MTK sur QCOM)
 * - Résout les contextes SELinux canoniques Android (ne conserve jamais system_data_file d'un dump /data)
 * - Applique des décisions anti-bootloop automatiques et produit un verdict global factuel.
 */
object PortingDecisionEngine {

    private val invalidHostSeTypes = setOf(
        "system_data_file",
        "app_data_file",
        "shell_data_file",
        "media_rw_data_file",
        "sdcardfs",
        "fuse",
        "vfat",
        "unlabeled",
        "tmpfs",
        "cache_file"
    )

    private val unrelatedSamsungTokens = listOf(
        "samsung", "knox", "spen", "sec.android", "com.sec.", "scamera",
        "oneui", "semcamera", "bixby", "sbrowser", "smartswitch",
        "quram", "polarr", "dexonpc", "epdg", "ssrm", "vsimmanager"
    )

    private val unrelatedOtherOemTokens = listOf(
        "huawei", "hihonor", "emui", "coloros", "oplus", "heytap",
        "oppo", "vivo", "iqoo", "bbk", "flyme", "oneplus"
    )

    private val coreSystemPreservePrefixes = listOf(
        "android.hardware.",
        "vendor.display.config",
        "vendor.qti.hardware.display",
        "vendor.qti.hardware.perf",
        "vendor.qti.hardware.power",
        "libcamera_client.so",
        "libcamera_metadata.so",
        "libmedia.so",
        "libmediandk.so",
        "libstagefright",
        "libbinder",
        "libhidl",
        "libutils.so",
        "libcutils.so",
        "libbase.so",
        "libgui.so",
        "libui.so",
        "libvndksupport.so",
        "org.apache.http.legacy"
    )

    private val nonCameraHalTokens = listOf(
        "fingerprint", "biometrics", "livedisplay", "touch", "vibrator",
        "nfc", "bluetooth", "wifi", "audio", "radio", "ril", "power",
        "thermal", "health", "light", "charging", "boot"
    )

    fun detectSocFamily(platformComparison: String): SocFamily {
        val lower = platformComparison.lowercase(Locale.ROOT)
        // Extraire prioritairement la plateforme cible (après "Cible:")
        val targetPart = lower.substringAfter("cible:", lower)
        val candidate = if (targetPart.contains("?") || targetPart.isBlank()) lower else targetPart
        return when {
            Regex("\\b(sm\\d{3,4}|sdm\\d{3,4}|msm\\d{3,4}|qcom|qualcomm|kona|lahaina|taro|kalama|pineapple|sun|crow|ukee|bengal|atoll|lito|trinket|sdmmagpie)\\b").containsMatchIn(candidate) ->
                SocFamily.QUALCOMM
            Regex("\\b(mt\\d{4}|mediatek|dimensity|helio)\\b").containsMatchIn(candidate) ->
                SocFamily.MEDIATEK
            Regex("\\b(exynos|s5e\\d{4}|universal\\d{4})\\b").containsMatchIn(candidate) ->
                SocFamily.EXYNOS
            Regex("\\b(gs\\d{3}|zuma|tensor|shiba|husky|panther|cheetah|oriole|raven)\\b").containsMatchIn(candidate) ->
                SocFamily.TENSOR
            else -> SocFamily.UNKNOWN
        }
    }

    fun isSamePlatform(platformComparison: String): Boolean {
        val srcMatch = Regex("source:[^(]+\\(([^)]+)\\)", RegexOption.IGNORE_CASE).find(platformComparison)
        val dstMatch = Regex("cible:[^(]+\\(([^)]+)\\)", RegexOption.IGNORE_CASE).find(platformComparison)
        val src = srcMatch?.groupValues?.getOrNull(1)?.trim()?.lowercase(Locale.ROOT).orEmpty()
        val dst = dstMatch?.groupValues?.getOrNull(1)?.trim()?.lowercase(Locale.ROOT).orEmpty()
        return src.isNotEmpty() && dst.isNotEmpty() && src != "?" && dst != "?" && src == dst
    }

    fun detectTargetOem(apks: List<ApkSummary>): TargetOem {
        val joined = apks.joinToString(" ") { "${it.path} ${it.packageName}" }.lowercase(Locale.ROOT)
        return when {
            joined.contains("miui") || joined.contains("xiaomi") || joined.contains("leica") || joined.contains("com.android.camera") ->
                TargetOem.XIAOMI
            joined.contains("samsung") || joined.contains("com.sec.android") ->
                TargetOem.SAMSUNG
            joined.contains("oplus") || joined.contains("coloros") || joined.contains("oneplus") ->
                TargetOem.OPPO_REALME
            joined.contains("huawei") || joined.contains("honor") ->
                TargetOem.HUAWEI
            else -> TargetOem.GENERIC
        }
    }

    fun isOppositeSoc(nameOrPath: String, socFamily: SocFamily): Boolean {
        val lower = nameOrPath.lowercase(Locale.ROOT)
        return when (socFamily) {
            SocFamily.QUALCOMM -> {
                lower.contains("_mtk") || lower.contains("mtk_") || lower.contains("mtkcam") ||
                    lower.contains("mediatek") || lower.contains("_apu") || lower.contains("apu_") ||
                    lower.contains("neuro_pilot") || lower.contains("libmtk") ||
                    lower.contains("exynos") || lower.contains("libeden")
            }
            SocFamily.MEDIATEK -> {
                lower.contains("_qcom") || lower.contains("qcom_") || lower.contains("qti") ||
                    lower.contains("snpe") || lower.contains("qnn") || lower.contains("adsp") ||
                    lower.contains("cdsprpc") || lower.contains("camx") || lower.contains("exynos")
            }
            SocFamily.EXYNOS -> {
                lower.contains("_mtk") || lower.contains("mtkcam") || lower.contains("_qcom") ||
                    lower.contains("cdsprpc") || lower.contains("snpe")
            }
            else -> false
        }
    }

    fun isUnrelatedOemConfig(pathOrName: String, targetOem: TargetOem): Boolean {
        val lower = pathOrName.lowercase(Locale.ROOT)
        if (targetOem == TargetOem.XIAOMI) {
            if (lower.contains("miui") || lower.contains("xiaomi") || lower.contains("leica") || lower.contains("arcsoft")) {
                return false
            }
            if (unrelatedSamsungTokens.any { lower.contains(it) }) return true
            if (unrelatedOtherOemTokens.any { lower.contains(it) }) return true
        }
        return false
    }

    fun isCameraRelevantHal(pathOrName: String, includeMotor: Boolean = false): Boolean {
        val lower = pathOrName.lowercase(Locale.ROOT)
        if (lower.contains("camera") || lower.contains("camx") || lower.contains("mialgo") ||
            lower.contains("campostproc") || lower.contains("bgservice") || lower.contains("mivi") ||
            lower.contains("isp") || lower.contains("flash") || lower.contains("lens") ||
            lower.contains("camera.provider")
        ) {
            return true
        }
        if (includeMotor && lower.contains("motor")) return true
        if (nonCameraHalTokens.any { lower.contains(it) }) return false
        return lower.contains("camera")
    }

    /**
     * Rejette systématiquement les contextes host (/data/) retournés par `ls -Zd`
     * sur une ROM déballée et calcule le contexte SELinux Android canonique.
     */
    fun resolveCanonicalSeContext(magiskRelPath: String, rawContext: String = "", fileMode: String = "0644"): String {
        val trimmedRaw = rawContext.trim()
        val rawType = trimmedRaw.split(':').getOrNull(2).orEmpty().lowercase(Locale.ROOT)
        val rawIsValid = trimmedRaw.contains(":object_r:") &&
            rawType.isNotEmpty() &&
            rawType !in invalidHostSeTypes &&
            !rawType.startsWith("data_")

        val rel = magiskRelPath.trimStart('/').lowercase(Locale.ROOT)
        if (rel.isBlank() || rel == "system.prop" || rel == "sepolicy.rule") {
            return if (rawIsValid) trimmedRaw else ""
        }

        // Pour les chemins sensibles Android, privilégier le mapping canonique sûr
        return when {
            rel.startsWith("system/vendor/bin/hw/") || rel.startsWith("system/vendor/bin/") -> {
                when {
                    rel.contains("camera") || rel.contains("mialgo") || rel.contains("campostproc") ->
                        "u:object_r:hal_camera_default_exec:s0"
                    rawIsValid -> trimmedRaw
                    else -> "u:object_r:vendor_file:s0"
                }
            }
            rel.startsWith("system/vendor/lib64/camera/") || rel.startsWith("system/vendor/lib/camera/") ||
                rel.startsWith("system/vendor/lib64/hw/") || rel.startsWith("system/vendor/lib/hw/") ->
                "u:object_r:same_process_hal_file:s0"
            rel.startsWith("system/vendor/lib64/rfsa/") || rel.startsWith("system/vendor/lib/rfsa/") ->
                "u:object_r:vendor_file:s0"
            rel.startsWith("system/vendor/lib64/") || rel.startsWith("system/vendor/lib/") ->
                if (rawIsValid && (rawType == "same_process_hal_file" || rawType == "vendor_file")) trimmedRaw else "u:object_r:same_process_hal_file:s0"
            rel.startsWith("system/vendor/etc/selinux/") -> "u:object_r:vendor_configs_file:s0"
            rel.startsWith("system/vendor/etc/") || rel.startsWith("system/odm/etc/") -> "u:object_r:vendor_configs_file:s0"
            rel.startsWith("system/vendor/overlay/") || rel.startsWith("system/odm/overlay/") -> "u:object_r:vendor_overlay_file:s0"
            rel.startsWith("system/vendor/") -> "u:object_r:vendor_file:s0"
            rel.startsWith("system/bin/") || fileMode == "0755" ->
                if (rawIsValid) trimmedRaw else "u:object_r:system_file:s0"
            else -> "u:object_r:system_file:s0"
        }
    }

    fun classifyApk(apk: ApkSummary): ApkRoleInfo {
        val lowerPath = apk.path.lowercase(Locale.ROOT)
        val fileName = lowerPath.substringAfterLast('/')
        val pkg = apk.packageName.lowercase(Locale.ROOT)

        return when {
            pkg == "com.android.camera" || fileName.contains("miuicam") || fileName == "camera.apk" -> ApkRoleInfo(
                roleLabel = "Application caméra principale (MIUI/HyperOS)",
                roleDescription = "Interface utilisateur, pipelines de capture photo/vidéo, modes Portrait/Nuit/Pro/VLOG/Mimoji et appels vers les libs natives.",
                criticality = "INDISPENSABLE"
            )
            fileName == "miuicamera-res.apk" || (lowerPath.contains("/framework/") && fileName.contains("res") && fileName.contains("camera")) -> ApkRoleInfo(
                roleLabel = "Pack de ressources framework caméra",
                roleDescription = "Fournit les ressources partagées (layouts, chaînes, drawables, overlays internes) attendues dans /system/framework/ par MiuiCamera.",
                criticality = "REQUIS"
            )
            fileName == "miui.apk" || (pkg == "com.miui.core" && lowerPath.contains("/app/miui/")) -> ApkRoleInfo(
                roleLabel = "Runtime framework MIUI (com.miui.core)",
                roleDescription = "Socle de compatibilité MIUI/SDK (classes utilitaires, thèmes, contrôles UI, libs partagées et bridge système). Sans lui, MiuiCamera plante au démarrage sur une ROM non-MIUI.",
                criticality = "INDISPENSABLE"
            )
            pkg == "com.xiaomi.camera.parallelservice" || fileName.contains("parallel") || fileName.contains("mialgo") -> ApkRoleInfo(
                roleLabel = "Service de post-traitement parallèle",
                roleDescription = "Exécute en arrière-plan le traitement HDR, Nuit, Bokeh et fusion multi-trames sans bloquer l'aperçu caméra.",
                criticality = "RECOMMANDÉ"
            )
            fileName.contains("mimoji") || pkg.contains("mimoji") -> ApkRoleInfo(
                roleLabel = "Extension Mimoji / Avatars 3D",
                roleDescription = "Fournit le moteur de tracking facial, rendu 3D et création de GIF/vidéos Mimoji.",
                criticality = "OPTIONNEL"
            )
            fileName.contains("scanner") || fileName.contains("doc") -> ApkRoleInfo(
                roleLabel = "Extension Scanner / Document",
                roleDescription = "Module auxiliaire de détection de texte, QR codes et redressement de documents.",
                criticality = "OPTIONNEL"
            )
            lowerPath.contains("/framework/") -> ApkRoleInfo(
                roleLabel = "Ressources / archive framework",
                roleDescription = "Archive de ressources chargée globalement par le framework Android au démarrage.",
                criticality = "REQUIS"
            )
            apk.isPrivileged -> ApkRoleInfo(
                roleLabel = "Application système privilégiée (priv-app)",
                roleDescription = "Exige une liste blanche privapp-permissions pour éviter un bootloop PrivilegedPermissionException.",
                criticality = "REQUIS"
            )
            else -> ApkRoleInfo(
                roleLabel = "Application auxiliaire",
                roleDescription = "Composant compagnon participant au fonctionnement ou à la compatibilité du portage.",
                criticality = "OPTIONNEL"
            )
        }
    }

    fun isCoreSystemOrHalToPreserve(item: DependencyItem): Boolean {
        val lowerName = item.name.lowercase(Locale.ROOT)
        val lowerRel = item.magiskRelativePath.lowercase(Locale.ROOT)
        if (lowerName == "org.apache.http.legacy.jar") return true
        return coreSystemPreservePrefixes.any { prefix ->
            lowerName.startsWith(prefix) || lowerRel.endsWith("/$prefix")
        }
    }

    fun cleanSelinuxDisplayName(pattern: String): String {
        var cleaned = pattern.trim()
        cleaned = cleaned.replace(Regex("\\(/\\.\\*\\)\\??$"), "")
        cleaned = cleaned.replace(Regex("/\\.\\*$"), "")
        cleaned = cleaned.trimEnd('/')
        return cleaned.substringAfterLast('/').ifEmpty { pattern }
    }

    fun evaluate(
        platformComparison: String,
        apkSummaries: List<ApkSummary>,
        rawDeps: List<DependencyItem>,
        extraWarnings: List<String> = emptyList(),
        filteredNoiseCountInitial: Int = 0
    ): PortingEvaluation {
        val soc = detectSocFamily(platformComparison)
        val samePlatform = isSamePlatform(platformComparison)
        val oem = detectTargetOem(apkSummaries)
        val warnings = extraWarnings.toMutableList()
        val actions = mutableListOf<String>()
        var filteredNoise = filteredNoiseCountInitial

        // 1. Classifier les APKs et détecter les collisions de packageName
        val pkgGroups = apkSummaries
            .filter { it.exists && it.packageName.isNotBlank() }
            .groupBy { it.packageName.lowercase(Locale.ROOT) }
        val enrichedApks = apkSummaries.map { apk ->
            val role = classifyApk(apk)
            val dupes = pkgGroups[apk.packageName.lowercase(Locale.ROOT)].orEmpty()
            val collision = if (apk.packageName.isNotBlank() && dupes.size > 1) {
                val others = dupes.filter { it.path != apk.path }.joinToString(", ") { it.path.substringAfterLast('/') }
                "Collision packageName '${apk.packageName}' avec $others : vérifier que l'un est bien une archive framework/ressources et non un doublon d'app installée."
            } else {
                ""
            }
            apk.copy(
                roleLabel = role.roleLabel,
                roleDescription = role.roleDescription,
                roleCriticality = role.criticality,
                collisionWarning = collision
            )
        }
        enrichedApks.filter { it.collisionWarning.isNotBlank() }
            .distinctBy { it.packageName.lowercase(Locale.ROOT) }
            .forEach { apk ->
                warnings.add("Collision détectée sur '${apk.packageName}' : ${apk.collisionWarning}")
            }

        // Construire l'ensemble des noms déjà fournis dans les APKs (sibling / embedded)
        val bundledLibNames = buildSet {
            enrichedApks.forEach { apk ->
                apk.siblingLibs.forEach { add(it.substringAfterLast('/').lowercase(Locale.ROOT)) }
                apk.embeddedLibs.forEach { add(it.substringAfterLast('/').lowercase(Locale.ROOT)) }
            }
        }

        // Indexer si le binaire camera provider cible est déjà IDENTIQUE (MATCH)
        val cameraProviderBinMatches = rawDeps.any {
            it.kind == DependencyKind.HW_BINARY &&
                it.name.lowercase(Locale.ROOT).contains("camera.provider") &&
                it.status == MatchStatus.MATCH
        }

        // 2. Prendre des décisions factuelles anti-bootloop élément par élément
        val evaluatedItems = mutableListOf<DependencyItem>()
        var oppositeSocIgnored = 0
        var oemExcluded = 0
        var corePreserved = 0
        var optionalMissingHints = 0
        var realCriticalMissing = 0

        for (raw in rawDeps) {
            val canonicalCtx = resolveCanonicalSeContext(raw.magiskRelativePath, raw.seContext, raw.fileMode)
            var item = raw.copy(seContext = canonicalCtx)

            val lowerName = item.name.lowercase(Locale.ROOT)
            val isOptionalHintOnly = item.kind == DependencyKind.ELF_LIBRARY &&
                item.status == MatchStatus.CRITICAL_CONFLICT &&
                item.requiredBy.isNotEmpty() &&
                item.requiredBy.all { p -> p.endsWith(".apk", ignoreCase = true) || p == "vendor_camera_scan" }

            when {
                // a) Ignorer totalement les libs d'un SoC opposé (ex: MTK/APU sur Qualcomm sm6150)
                item.layer == AnalysisLayer.ELF_LIB && isOppositeSoc(item.name, soc) && item.status != MatchStatus.MATCH -> {
                    oppositeSocIgnored++
                    filteredNoise++
                    continue
                }

                // b) Exclure les configs/public.libraries d'un autre OEM (Samsung/Knox sur Xiaomi)
                item.layer == AnalysisLayer.CONFIG_XML && isUnrelatedOemConfig(item.name + " " + item.sourcePath, oem) -> {
                    oemExcluded++
                    filteredNoise++
                    continue
                }

                // c) Ne jamais marquer critique une lib déjà fournie dans MiuiCamera/lib/ ou miui/lib/
                item.kind == DependencyKind.ELF_LIBRARY &&
                    item.status == MatchStatus.CRITICAL_CONFLICT &&
                    lowerName in bundledLibNames -> {
                    filteredNoise++
                    continue
                }

                // d) Règle anti-bootloop: ne pas écraser les libs/JARs core système ou HAL déjà présentes
                item.status == MatchStatus.MISMATCH && isCoreSystemOrHalToPreserve(item) -> {
                    corePreserved++
                    item = item.copy(
                        included = false,
                        risk = RiskLevel.LOW,
                        decisionLabel = "CONSERVER CIBLE",
                        decisionReason = "Composant système/HAL fondamental déjà présent sur la cible : l'écraser risque un bootloop."
                    )
                }

                // e) Ne pas écraser le script init.rc du camera provider quand le binaire cible est déjà identique
                item.kind == DependencyKind.INIT_RC &&
                    lowerName.contains("camera.provider") &&
                    cameraProviderBinMatches &&
                    item.status != MatchStatus.MISSING -> {
                    corePreserved++
                    item = item.copy(
                        included = false,
                        risk = RiskLevel.LOW,
                        decisionLabel = "CONSERVER CIBLE",
                        decisionReason = "Le binaire camera.provider cible est déjà identique ; le script init.rc cible est conservé."
                    )
                }

                // f) Lib vendor divergente sur même SoC : conserver le vendor cible par défaut
                item.status == MatchStatus.MISMATCH &&
                    item.magiskRelativePath.startsWith("system/vendor/") &&
                    (item.kind == DependencyKind.ELF_LIBRARY || item.kind == DependencyKind.SENSOR_MODULE || item.kind == DependencyKind.NATIVE_PLUGIN) -> {
                    corePreserved++
                    item = item.copy(
                        included = false,
                        risk = if (samePlatform) RiskLevel.MEDIUM else RiskLevel.HIGH,
                        decisionLabel = "CONSERVER CIBLE",
                        decisionReason = if (samePlatform) {
                            "Même plateforme SoC détectée : la version déjà présente dans /vendor cible est prioritaire (évite crash/bootloop)."
                        } else {
                            "Version /vendor divergente entre deux SoC différents : exclue par défaut pour éviter un bootloop."
                        }
                    )
                }

                // g) Hint DEX optionnel introuvable (non prouvé en DT_NEEDED)
                isOptionalHintOnly -> {
                    optionalMissingHints++
                    item = item.copy(
                        status = MatchStatus.EXTERNAL_REF,
                        risk = RiskLevel.LOW,
                        included = false,
                        decisionLabel = "OPTIONNEL / ABSENT",
                        decisionReason = "Référence chaîne DEX (non vérifiée en DT_NEEDED) : module ou variante optionnelle absente sur ce modèle."
                    )
                }

                // h) Vrai DT_NEEDED manquant ou APK indispensable introuvable
                item.status == MatchStatus.CRITICAL_CONFLICT -> {
                    realCriticalMissing++
                    item = item.copy(
                        included = false,
                        decisionLabel = "MANQUANT CRITIQUE",
                        decisionReason = "Dépendance requise introuvable dans la ROM source et sur l'appareil cible."
                    )
                }

                // i) Fichier IDENTIQUE déjà présent sur la cible
                item.status == MatchStatus.MATCH -> {
                    item = item.copy(
                        included = false,
                        decisionLabel = "DÉJÀ PRÉSENT",
                        decisionReason = "Identique sur l'appareil cible : inutile d'alourdir le module Magisk."
                    )
                }

                // j) Fichier manquant inclus de façon sûre
                item.included && item.status == MatchStatus.MISSING -> {
                    item = item.copy(
                        decisionLabel = "INCLUS (AUTO)",
                        decisionReason = "Absent de la cible et compatible avec la plateforme détectée."
                    )
                }

                // k) Fichier divergent inclus (ex: APK ou privapp XML)
                item.included && item.status == MatchStatus.MISMATCH -> {
                    item = item.copy(
                        decisionLabel = "REMPLACÉ (AUTO)",
                        decisionReason = if (item.kind == DependencyKind.APK) {
                            "Archive APK source requise pour la version ciblée du portage."
                        } else {
                            "Configuration source retenue pour assurer la compatibilité du portage."
                        }
                    )
                }

                else -> {
                    item = item.copy(
                        decisionLabel = if (item.included) "INCLUS" else "CONSERVER CIBLE",
                        decisionReason = item.note.ifBlank { "Décision par défaut selon la comparaison source/cible." }
                    )
                }
            }

            evaluatedItems.add(item)
        }

        if (oppositeSocIgnored > 0) {
            actions.add("$oppositeSocIgnored bibliothèque(s) de SoC opposé (ex: MediaTek/APU) écartée(s) automatiquement pour ${soc.label}.")
        }
        if (oemExcluded > 0) {
            actions.add("$oemExcluded fichier(s) OEM étranger(s) (Samsung/Knox/etc.) exclu(s) pour isoler le portage ${oem.label}.")
        }
        if (corePreserved > 0) {
            actions.add("$corePreserved composant(s) /vendor ou système divergent(s) conservé(s) côté cible afin d'éviter tout bootloop.")
        }
        if (optionalMissingHints > 0) {
            actions.add("$optionalMissingHints référence(s) DEX optionnelle(s) non critique(s) reclassée(s) (non bloquantes).")
        }
        if (evaluatedItems.any { it.id == "virt:privapp_camera" && it.included }) {
            actions.add("Fichier privapp-permissions-com.android.camera.xml synthétisé automatiquement pour éviter PrivilegedPermissionException.")
        }

        val hasMissingApks = enrichedApks.any { !it.exists }
        val hasPrivappProtection = evaluatedItems.any {
            it.kind == DependencyKind.PRIVAPP_PERMISSION && (it.included || it.status == MatchStatus.MATCH)
        }
        val includedCount = evaluatedItems.count { it.included }
        val missingCount = evaluatedItems.count { it.status == MatchStatus.MISSING }
        val mismatchCount = evaluatedItems.count { it.status == MatchStatus.MISMATCH }
        val criticalCount = evaluatedItems.count { it.status == MatchStatus.CRITICAL_CONFLICT }

        // Calcul du verdict anti-bootloop factuel
        val reasons = mutableListOf<String>()
        val hasCollision = enrichedApks.any { it.collisionWarning.isNotBlank() }
        val hasCoreOverride = evaluatedItems.any { it.included && isCoreSystemOrHalToPreserve(it) && it.status == MatchStatus.MISMATCH }

        if (hasMissingApks) reasons.add("Au moins une APK cible est introuvable.")
        if (realCriticalMissing > 0) reasons.add("$realCriticalMissing dépendance(s) DT_NEEDED critique(s) introuvable(s).")
        if (hasCoreOverride) reasons.add("Un composant système/HAL critique est marqué pour remplacement.")
        if (!hasPrivappProtection && enrichedApks.any { it.isPrivileged }) {
            reasons.add("Aucune whitelist privapp-permissions active pour l'APK privilégiée.")
        }
        if (hasCollision) reasons.add("Collision de packageName entre deux APKs sources.")
        if (soc != SocFamily.UNKNOWN && !samePlatform && mismatchCount > 15) {
            reasons.add("Plateformes source et cible différentes avec de nombreuses divergences.")
        }

        val verdict = when {
            hasMissingApks || hasCoreOverride || (!hasPrivappProtection && enrichedApks.any { it.isPrivileged }) ->
                BootloopVerdict.RISKY
            realCriticalMissing > 0 || hasCollision ->
                BootloopVerdict.CAUTION
            else ->
                BootloopVerdict.SAFE
        }

        if (verdict == BootloopVerdict.SAFE) {
            reasons.clear()
            reasons.add("Contextes SELinux canoniques garantis (aucun label system_data_file).")
            reasons.add("Aucun composant core /vendor ou HAL système divergent n'est écrasé.")
            if (samePlatform) reasons.add("Même plateforme SoC détectée (${soc.label}) : compatibilité matérielle maximale.")
            if (hasPrivappProtection) reasons.add("Permissions privilégiées (privapp-permissions) protégées.")
            if (includedCount > 0) reasons.add("$includedCount fichier(s) compatible(s) prêt(s) en overlay Magisk réversible.")
        }

        // Score de compatibilité réaliste calculé uniquement sur les composants pertinents
        val totalRelevant = (evaluatedItems.size - optionalMissingHints).coerceAtLeast(1)
        var score = 100
        if (hasMissingApks) score -= 40
        if (!hasPrivappProtection && enrichedApks.any { it.isPrivileged }) score -= 25
        if (hasCoreOverride) score -= 25
        if (hasCollision) score -= 10
        score -= (realCriticalMissing * 8).coerceAtMost(32)
        if (!samePlatform && soc != SocFamily.UNKNOWN) score -= 15
        val unbundledMissingRatio = evaluatedItems.count { it.status == MatchStatus.MISSING && !it.included }.toFloat() / totalRelevant
        score -= (unbundledMissingRatio * 20).toInt()
        if (samePlatform && verdict == BootloopVerdict.SAFE) {
            score = score.coerceAtLeast(80)
        }
        val readinessScore = score.coerceIn(10, 100)

        if (realCriticalMissing > 0) {
            warnings.add("$realCriticalMissing vraie(s) dépendance(s) DT_NEEDED introuvable(s) : vérifier avant d'utiliser les modes avancés.")
        }
        if (oppositeSocIgnored > 0) {
            warnings.add("$oppositeSocIgnored lib(s) de SoC opposé ignorée(s) automatiquement (${soc.label}).")
        }
        if (oemExcluded > 0) {
            warnings.add("$oemExcluded fichier(s) XML/config OEM étranger(s) filtré(s) automatiquement.")
        }

        return PortingEvaluation(
            items = evaluatedItems,
            apkSummaries = enrichedApks,
            verdict = verdict,
            verdictReasons = reasons,
            decisionActions = actions,
            readinessScore = readinessScore,
            filteredNoiseCount = filteredNoise,
            detectedSoc = soc,
            detectedOem = oem,
            warnings = warnings.distinct()
        )
    }
}
