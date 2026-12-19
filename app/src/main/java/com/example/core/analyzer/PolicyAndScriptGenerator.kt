package com.example.core.analyzer

import com.example.domain.model.AnalysisLayer
import com.example.domain.model.AnalysisSummary
import com.example.domain.model.DependencyItem
import com.example.domain.model.DependencyKind
import com.example.domain.model.MatchStatus
import com.example.domain.model.ProjectConfig
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Génère automatiquement les fichiers de contrôle Magisk :
 * - sepolicy.rule (minimal et commenté)
 * - system.prop (uniquement les propriétés caméra/MIUI pertinentes)
 * - customize.sh (vérifications ABI/SDK, permissions, contextes SELinux et REPLACE)
 * - module.prop
 */
object PolicyAndScriptGenerator {

    fun generateSepolicyRules(items: List<DependencyItem>, targetHalNames: List<String>): String {
        val sb = StringBuilder()
        sb.appendLine("# Règles SELinux générées par MagiskPort")
        sb.appendLine("# Vérifiez chaque règle avant flashage sur une ROM Enforcing.")
        sb.appendLine()

        val hasCameraHal = items.any {
            it.layer == AnalysisLayer.VINTF_HAL && it.included &&
                (it.name.contains("camera", ignoreCase = true) || it.name.contains("xiaomi", ignoreCase = true))
        }
        val hasVendorLib = items.any {
            it.layer == AnalysisLayer.ELF_LIB && it.magiskRelativePath.contains("/vendor/") && it.included
        }

        sb.appendLine("# Accès basique de l'app caméra privilégiée aux propriétés et services HAL")
        sb.appendLine("allow priv_app camera_prop file { read open getattr map }")
        sb.appendLine("allow priv_app vendor_camera_prop file { read open getattr map }")
        sb.appendLine("allow priv_app cameraserver_service service_manager find")
        sb.appendLine("allow priv_app hal_camera_default binder { call transfer }")
        sb.appendLine("allow hal_camera_default priv_app binder { call transfer }")
        sb.appendLine("allow priv_app gpu_device chr_file { read write open ioctl getattr map }")
        sb.appendLine("allow priv_app ion_device chr_file { read open ioctl getattr }")

        if (hasVendorLib) {
            sb.appendLine()
            sb.appendLine("# Chargement des bibliothèques vendor ajoutées en overlay")
            sb.appendLine("allow priv_app vendor_file file { read open getattr execute map }")
            sb.appendLine("allow system_app vendor_file file { read open getattr execute map }")
            sb.appendLine("allow untrusted_app vendor_file file { read open getattr map }")
        }

        if (hasCameraHal) {
            sb.appendLine()
            sb.appendLine("# Services HAL caméra / extensions constructeur")
            sb.appendLine("allow cameraserver hal_camera_hwservice hwservice_manager find")
            sb.appendLine("allow hal_camera_default hal_camera_hwservice hwservice_manager { add find }")
            sb.appendLine("allow hal_camera_default vendor_configs_file file { read open getattr map }")
            sb.appendLine("allow hal_camera_default vendor_data_file dir { read write open add_name remove_name search }")
            sb.appendLine("allow hal_camera_default vendor_data_file file { create read write open getattr setattr unlink }")
        }

        val customDomains = targetHalNames
            .filter { it.contains("xiaomi", ignoreCase = true) || it.contains("mialgo", ignoreCase = true) }
            .map { it.substringBefore('@').replace('.', '_') }
            .distinct()
            .take(8)

        if (customDomains.isNotEmpty()) {
            sb.appendLine()
            sb.appendLine("# Interfaces constructeur détectées (à adapter si le type existe dans votre sepolicy cible) :")
            customDomains.forEach { domain ->
                sb.appendLine("# allow priv_app ${domain}_hwservice hwservice_manager find")
            }
        }

        // Ajout des règles explicites trouvées dans l'analyse SELinux
        val extraRules = items
            .filter { it.layer == AnalysisLayer.SELINUX && it.kind == DependencyKind.SELINUX_RULE && it.included }
            .mapNotNull { it.virtualContent?.trim()?.takeIf { c -> c.isNotEmpty() } }
            .distinct()
        if (extraRules.isNotEmpty()) {
            sb.appendLine()
            sb.appendLine("# Règles spécifiques détectées lors de l'analyse :")
            extraRules.forEach { sb.appendLine(it) }
        }

        return sb.toString().trimEnd() + "\n"
    }

    fun generateSystemProp(propItems: List<DependencyItem>): String {
        val sb = StringBuilder()
        sb.appendLine("# Propriétés extraites / vérifiées pour le portage (100% hors-ligne)")
        val activeLines = propItems
            .filter { it.kind == DependencyKind.SYSTEM_PROP && it.included }
            .mapNotNull { item ->
                val raw = item.virtualContent?.trim()
                if (!raw.isNullOrEmpty() && raw.contains('=')) raw else null
            }
            .distinct()
            .sorted()

        val alreadyOkLines = propItems
            .filter { it.kind == DependencyKind.SYSTEM_PROP && !it.included && it.status == MatchStatus.MATCH }
            .mapNotNull { item ->
                val raw = item.virtualContent?.trim()
                if (!raw.isNullOrEmpty() && raw.contains('=')) "# (Déjà actif sur la cible) $raw" else null
            }
            .distinct()
            .sorted()

        if (activeLines.isEmpty()) {
            sb.appendLine("# Aucune modification destructive requise : les propriétés caméra essentielles sont déjà présentes ou gérées.")
        } else {
            activeLines.forEach { sb.appendLine(it) }
        }
        if (alreadyOkLines.isNotEmpty()) {
            sb.appendLine()
            alreadyOkLines.forEach { sb.appendLine(it) }
        }
        return sb.toString()
    }

    /**
     * Synthétise une whitelist privapp-permissions propre pour éviter tout bootloop
     * PrivilegedPermissionException lorsque la ROM source ne fournit pas de XML dédié.
     */
    fun generatePrivappPermissionsXml(packageName: String, declaredPermissions: List<String>): String {
        val privilegedAllowlist = setOf(
            "android.permission.INTERACT_ACROSS_USERS",
            "android.permission.INTERACT_ACROSS_USERS_FULL",
            "android.permission.WRITE_MEDIA_STORAGE",
            "android.permission.WRITE_SECURE_SETTINGS",
            "android.permission.PACKAGE_USAGE_STATS",
            "android.permission.DEVICE_POWER",
            "android.permission.CONTROL_DISPLAY_BRIGHTNESS",
            "android.permission.LOG_COMPAT_CHANGE",
            "android.permission.READ_COMPAT_CHANGE_CONFIG",
            "android.permission.START_ACTIVITIES_FROM_BACKGROUND",
            "android.permission.SYSTEM_CAMERA",
            "android.permission.MOUNT_UNMOUNT_FILESYSTEMS",
            "android.permission.READ_PRIVILEGED_PHONE_STATE",
            "android.permission.STOP_APP_SWITCHES",
            "android.permission.REAL_GET_TASKS",
            "android.permission.INJECT_EVENTS",
            "android.permission.MODIFY_AUDIO_ROUTING",
            "android.permission.MANAGE_USERS"
        )
        val matched = declaredPermissions
            .map { it.trim() }
            .filter { it in privilegedAllowlist }
            .distinct()
            .sorted()

        return buildString {
            appendLine("<?xml version=\"1.0\" encoding=\"utf-8\"?>")
            appendLine("<!-- Généré automatiquement hors-ligne par MagiskPort -->")
            appendLine("<permissions>")
            appendLine("    <privapp-permissions package=\"$packageName\">")
            matched.forEach { perm ->
                appendLine("        <permission name=\"$perm\" />")
            }
            appendLine("    </privapp-permissions>")
            appendLine("</permissions>")
        }
    }

    fun generateModuleProp(
        moduleId: String,
        name: String,
        version: String,
        versionCode: Int,
        author: String,
        description: String
    ): String {
        val safeId = moduleId.trim().lowercase().replace(Regex("[^a-z0-9_.-]"), "_").ifEmpty { "magisk_port" }
        return buildString {
            appendLine("id=$safeId")
            appendLine("name=${name.trim().ifEmpty { "MagiskPort Module" }}")
            appendLine("version=${version.trim().ifEmpty { "v1.0" }}")
            appendLine("versionCode=$versionCode")
            appendLine("author=${author.trim().ifEmpty { "MagiskPort" }}")
            appendLine("description=${description.replace('\n', ' ').trim()}")
        }
    }

    fun generateCustomizeSh(
        moduleName: String,
        replacePaths: List<String>,
        items: List<DependencyItem>,
        minSdk: Int = 28
    ): String {
        val sb = StringBuilder()
        sb.appendLine("SKIPUNZIP=0")
        sb.appendLine()
        sb.appendLine("ui_print \"***********************************\"")
        sb.appendLine("ui_print \"  $moduleName\"")
        sb.appendLine("ui_print \"  Généré avec MagiskPort\"")
        sb.appendLine("ui_print \"***********************************\"")
        sb.appendLine()
        sb.appendLine("if [ \"\$API\" -lt $minSdk ]; then")
        sb.appendLine("  abort \"! Android API $minSdk+ requis (détecté: \$API)\"")
        sb.appendLine("fi")
        sb.appendLine()
        sb.appendLine("if [ \"\$ARCH\" != \"arm64\" ] && [ \"\$ARCH\" != \"arm\" ]; then")
        sb.appendLine("  abort \"! Architecture non supportée: \$ARCH\"")
        sb.appendLine("fi")
        sb.appendLine()
        if (replacePaths.isNotEmpty()) {
            sb.appendLine("REPLACE=\"")
            replacePaths.forEach { sb.appendLine(it.trim()) }
            sb.appendLine("\"")
            sb.appendLine()
        }
        sb.appendLine("ui_print \"- Application des permissions standard…\"")
        sb.appendLine("set_perm_recursive \$MODPATH 0 0 0755 0644")
        sb.appendLine("if [ -d \$MODPATH/system/vendor ]; then")
        sb.appendLine("  set_perm_recursive \$MODPATH/system/vendor 0 2000 0755 0644 u:object_r:vendor_file:s0")
        sb.appendLine("fi")
        sb.appendLine("if [ -d \$MODPATH/system/vendor/bin ]; then")
        sb.appendLine("  set_perm_recursive \$MODPATH/system/vendor/bin 0 2000 0755 0755 u:object_r:hal_camera_default_exec:s0")
        sb.appendLine("fi")
        sb.appendLine("if [ -d \$MODPATH/system/vendor/lib64 ]; then")
        sb.appendLine("  set_perm_recursive \$MODPATH/system/vendor/lib64 0 0 0755 0644 u:object_r:same_process_hal_file:s0")
        sb.appendLine("fi")
        sb.appendLine("if [ -d \$MODPATH/system/vendor/etc ]; then")
        sb.appendLine("  set_perm_recursive \$MODPATH/system/vendor/etc 0 0 0755 0644 u:object_r:vendor_configs_file:s0")
        sb.appendLine("fi")

        val seenPermPaths = linkedSetOf<String>()

        val execItems = items
            .filter { it.included && it.fileMode == "0755" && it.magiskRelativePath.isNotBlank() }
            .distinctBy { it.magiskRelativePath.trimStart('/') }
        if (execItems.isNotEmpty()) {
            sb.appendLine()
            sb.appendLine("# Exécutables et scripts HAL détectés")
            execItems.take(40).forEach { item ->
                val rel = item.magiskRelativePath.trimStart('/')
                if (seenPermPaths.add(rel)) {
                    val ctx = PortingDecisionEngine.resolveCanonicalSeContext(rel, item.seContext, "0755")
                    sb.appendLine("set_perm \$MODPATH/$rel 0 2000 0755 $ctx")
                }
            }
        }

        val customContexts = items
            .filter {
                it.included &&
                    it.kind != DependencyKind.SELINUX_RULE &&
                    it.kind != DependencyKind.SYSTEM_PROP &&
                    it.magiskRelativePath.isNotBlank() &&
                    it.fileMode != "0755"
            }
            .distinctBy { it.magiskRelativePath.trimStart('/') }
            .take(80)
        if (customContexts.isNotEmpty()) {
            sb.appendLine()
            sb.appendLine("# Contextes SELinux canoniques Android (anti-bootloop : aucun label /data)")
            customContexts.forEach { item ->
                val rel = item.magiskRelativePath.trimStart('/')
                if (seenPermPaths.add(rel)) {
                    val ctx = PortingDecisionEngine.resolveCanonicalSeContext(rel, item.seContext, "0644")
                    sb.appendLine("set_perm \$MODPATH/$rel 0 0 0644 $ctx")
                }
            }
        }

        sb.appendLine()
        sb.appendLine("ui_print \"- Installation terminée. Redémarrez l'appareil.\"")
        return sb.toString()
    }

    fun generatePortingGuideMarkdown(
        config: ProjectConfig,
        items: List<DependencyItem>,
        warnings: List<String>,
        moduleSha256: String
    ): String {
        val included = items.filter { it.included }
        val sb = StringBuilder()
        sb.appendLine("# Guide de portage — ${config.moduleName}")
        sb.appendLine()
        sb.appendLine("Archive générée par **MagiskPort** (`${config.moduleId}` ${config.moduleVersion}).")
        if (moduleSha256.isNotBlank()) {
            sb.appendLine("SHA-256 du module : `$moduleSha256`")
        }
        sb.appendLine()
        sb.appendLine("## Chemins analysés")
        sb.appendLine("- Système source : `${config.sourceSystemRoot}`")
        sb.appendLine("- Vendor source : `${config.sourceVendorRoot}`")
        sb.appendLine("- Vendor cible : `${config.targetVendorRoot}`")
        sb.appendLine()
        sb.appendLine("### APKs sources")
        config.targetApks.filter { it.enabled }.forEach {
            sb.appendLine("- `${it.path}`")
        }
        sb.appendLine()

        if (warnings.isNotEmpty()) {
            sb.appendLine("## Alertes & points de vigilance")
            warnings.forEach { sb.appendLine("- ⚠️ $it") }
            sb.appendLine()
        }

        sb.appendLine("## Résumé par couche (${included.size} éléments inclus)")
        AnalysisLayer.entries.forEach { layer ->
            val layerItems = included.filter { it.layer == layer }
            sb.appendLine("### ${layer.label} (${layerItems.size})")
            if (layerItems.isEmpty()) {
                sb.appendLine("_Aucun élément inclus._")
            } else {
                layerItems.forEach { item ->
                    val statusTag = when (item.status) {
                        MatchStatus.CRITICAL_CONFLICT -> "CRITIQUE"
                        MatchStatus.MISSING -> "MANQUANT"
                        MatchStatus.MISMATCH -> "DIVERGENT"
                        MatchStatus.EXTERNAL_REF -> "REF"
                        MatchStatus.MATCH -> "OK"
                    }
                    val dest = item.magiskRelativePath.ifBlank { item.targetPath }
                    sb.appendLine("- [$statusTag] `${item.name}` → `$dest` (mode `${item.fileMode}`${if (item.seContext.isNotBlank()) ", `${item.seContext}`" else ""})")
                }
            }
            sb.appendLine()
        }

        sb.appendLine("## Intégration directe future dans une custom ROM déballée")
        sb.appendLine("1. Copier tout le contenu de `system/` vers la partition `system/` déballée (hors `system/vendor/`).")
        sb.appendLine("2. Copier `system/vendor/*` vers la partition `vendor/` de votre ROM cible (vérifier les conflits `DIVERGENT` ci-dessus).")
        sb.appendLine("3. Fusionner les lignes de `system.prop` dans `system/build.prop` ou `vendor/build.prop`.")
        sb.appendLine("4. Reporter les règles de `sepolicy.rule` dans vos fichiers `.te` et mettre à jour `file_contexts` selon les contextes listés.")
        sb.appendLine("5. Vérifier que les manifests `etc/vintf/manifest/*.xml` et scripts `etc/init/*.rc` correspondent à vos binaires `vendor/bin/hw/`.")
        return sb.toString()
    }

    /**
     * Génère un rapport texte complet et autonome regroupant l'intégralité de l'analyse,
     * les détails des APKs, les dépendances par couche, les alertes, les scripts générés
     * et la référence du module Magisk ZIP exporté.
     */
    fun generateFullTextReport(
        config: ProjectConfig,
        summary: AnalysisSummary?,
        items: List<DependencyItem>,
        moduleProp: String = "",
        systemProp: String = "",
        sepolicyRule: String = "",
        customizeSh: String = "",
        moduleZipPath: String = "",
        moduleSha256: String = "",
        moduleSizeBytes: Long = 0L
    ): String {
        val dateStr = SimpleDateFormat("dd/MM/yyyy HH:mm:ss", Locale.FRANCE).format(Date())
        val sb = StringBuilder()
        val sep = "=".repeat(78)
        val subSep = "-".repeat(78)

        sb.appendLine(sep)
        sb.appendLine("  RAPPORT COMPLET D'ANALYSE & DE PORTAGE — MAGISKPORT")
        sb.appendLine(sep)
        sb.appendLine("Date du rapport     : $dateStr")
        sb.appendLine("Projet              : ${config.name}")
        sb.appendLine("Module Magisk       : ${config.moduleName} (${config.moduleId} ${config.moduleVersion})")
        sb.appendLine("Dossier de sortie   : ${config.outputDir}")
        if (moduleZipPath.isNotBlank()) {
            sb.appendLine("Archive ZIP         : $moduleZipPath")
            sb.appendLine("Taille ZIP          : $moduleSizeBytes octets")
        }
        if (moduleSha256.isNotBlank()) {
            sb.appendLine("SHA-256 ZIP         : $moduleSha256")
        }
        sb.appendLine()
        sb.appendLine("PARTITIONS ANALYSÉES")
        sb.appendLine(subSep)
        sb.appendLine("Système source      : ${config.sourceSystemRoot}")
        sb.appendLine("Vendor source       : ${config.sourceVendorRoot}")
        sb.appendLine("Vendor cible        : ${config.targetVendorRoot}")
        sb.appendLine("Système cible       : ${config.targetSystemRoot}")
        if (summary?.extraPartitionsScanned?.isNotEmpty() == true) {
            sb.appendLine("Partitions extra    : ${summary.extraPartitionsScanned.joinToString(", ")}")
        }
        if (summary?.platformComparison?.isNotBlank() == true) {
            sb.appendLine("Plateforme / SoC    : ${summary.platformComparison}")
        }
        sb.appendLine()

        val includedCount = items.count { it.included }
        val criticalCount = summary?.criticalCount ?: items.count { it.status == MatchStatus.CRITICAL_CONFLICT }
        val missingCount = summary?.missingCount ?: items.count { it.status == MatchStatus.MISSING }
        val mismatchCount = summary?.mismatchCount ?: items.count { it.status == MatchStatus.MISMATCH }
        val matchCount = summary?.matchCount ?: items.count { it.status == MatchStatus.MATCH }

        sb.appendLine("SYNTHÈSE GLOBALE")
        sb.appendLine(subSep)
        if (summary != null) {
            sb.appendLine("Verdict sécurité    : ${summary.bootloopVerdict.label}")
            sb.appendLine("Score compatibilité : ${summary.readinessScore}%")
            sb.appendLine("SoC détecté         : ${summary.detectedSoc}")
            sb.appendLine("Écosystème cible    : ${summary.detectedOem}")
            if (summary.filteredOutNoiseCount > 0) {
                sb.appendLine("Bruit filtré (auto) : ${summary.filteredOutNoiseCount} faux positifs / OEM étrangers / doublons écartés")
            }
        }
        sb.appendLine("Total éléments      : ${items.size}")
        sb.appendLine("Inclus dans module  : $includedCount")
        sb.appendLine("Conflits critiques  : $criticalCount")
        sb.appendLine("Manquants           : $missingCount")
        sb.appendLine("Divergents          : $mismatchCount")
        sb.appendLine("Identiques          : $matchCount")
        sb.appendLine()

        if (summary != null && (summary.bootloopReasons.isNotEmpty() || summary.decisionActions.isNotEmpty())) {
            sb.appendLine("VERDICT ANTI-BOOTLOOP & DÉCISIONS AUTOMATIQUES (100% HORS-LIGNE)")
            sb.appendLine(subSep)
            summary.bootloopReasons.forEach { reason ->
                sb.appendLine("  • $reason")
            }
            if (summary.decisionActions.isNotEmpty()) {
                sb.appendLine("  Actions automatiques appliquées :")
                summary.decisionActions.forEach { act ->
                    sb.appendLine("    - $act")
                }
            }
            sb.appendLine()
        }

        val diagnostics = summary?.featureDiagnostics.orEmpty()
        if (diagnostics.isNotEmpty()) {
            sb.appendLine("DIAGNOSTIC DES OBJECTIFS (LENS) & FONCTIONNALITÉS CAMÉRA")
            sb.appendLine(subSep)
            diagnostics.forEach { d ->
                val tag = when (d.status) {
                    MatchStatus.MATCH -> "PRET     "
                    MatchStatus.MISSING -> "MANQUANT "
                    MatchStatus.MISMATCH -> "DIVERGENT"
                    MatchStatus.CRITICAL_CONFLICT -> "CRITIQUE "
                    MatchStatus.EXTERNAL_REF -> "VENDOR   "
                }
                sb.appendLine("  [$tag] [${d.category}] ${d.name} — ${d.detail}")
            }
            sb.appendLine()
        }

        val devFlags = summary?.deviceFeatureFlags.orEmpty()
        if (devFlags.isNotEmpty()) {
            sb.appendLine("DRAPEAUX DEVICE_FEATURES CAMÉRA / LENS (${devFlags.size})")
            sb.appendLine(subSep)
            devFlags.forEach { flag -> sb.appendLine("  - $flag") }
            sb.appendLine()
        }

        val warnings = summary?.warnings.orEmpty()
        if (warnings.isNotEmpty()) {
            sb.appendLine("ALERTES & RISQUES DÉTECTÉS (${warnings.size})")
            sb.appendLine(subSep)
            warnings.forEachIndexed { idx, w ->
                sb.appendLine("  [${idx + 1}] ATTENTION : $w")
            }
            sb.appendLine()
        }

        val apkSummaries = summary?.apkSummaries.orEmpty()
        if (apkSummaries.isNotEmpty()) {
            sb.appendLine("DÉTAIL DES APKs ANALYSÉES (${apkSummaries.size})")
            sb.appendLine(subSep)
            apkSummaries.forEach { apk ->
                sb.appendLine("• APK : ${apk.path}")
                if (apk.roleLabel.isNotBlank()) {
                    sb.appendLine("  Rôle fonctionnel  : ${apk.roleLabel} [${apk.roleCriticality.ifBlank { "REQUIS" }}]")
                    sb.appendLine("  Description       : ${apk.roleDescription}")
                }
                if (apk.collisionWarning.isNotBlank()) {
                    sb.appendLine("  ALERTE COLLISION  : ${apk.collisionWarning}")
                }
                sb.appendLine("  Existe            : ${if (apk.exists) "OUI" else "NON"}")
                if (apk.error != null) {
                    sb.appendLine("  Erreur            : ${apk.error}")
                }
                if (apk.packageName.isNotBlank()) {
                    sb.appendLine("  Package           : ${apk.packageName} (v${apk.versionName} / code ${apk.versionCode})")
                }
                if (apk.sharedUserId.isNotBlank()) {
                    sb.appendLine("  sharedUserId      : ${apk.sharedUserId}")
                }
                sb.appendLine("  Privilégiée       : ${if (apk.isPrivileged) "OUI (priv-app)" else "NON"}")
                sb.appendLine("  Taille            : ${apk.sizeBytes} octets")
                if (apk.usesLibraries.isNotEmpty()) {
                    sb.appendLine("  uses-library      : ${apk.usesLibraries.joinToString(", ")}")
                }
                if (apk.usesNativeLibraries.isNotEmpty()) {
                    sb.appendLine("  uses-native-lib   : ${apk.usesNativeLibraries.joinToString(", ")}")
                }
                if (apk.permissions.isNotEmpty()) {
                    sb.appendLine("  Permissions (${apk.permissions.size}) : ${apk.permissions.joinToString(", ")}")
                }
                if (apk.siblingLibs.isNotEmpty()) {
                    sb.appendLine("  Libs dossier APK  : ${apk.siblingLibs.joinToString(", ")}")
                }
                if (apk.embeddedLibs.isNotEmpty()) {
                    sb.appendLine("  Libs internes APK : ${apk.embeddedLibs.joinToString(", ")}")
                }
                if (apk.oatArtifacts.isNotEmpty()) {
                    sb.appendLine("  Fichiers OAT/ODEX : ${apk.oatArtifacts.joinToString(", ")}")
                }
                if (apk.dexLibHints.isNotEmpty()) {
                    sb.appendLine("  Réf. .so DEX (${apk.dexLibHints.size}) : ${apk.dexLibHints.joinToString(", ")}")
                }
                if (apk.halHints.isNotEmpty()) {
                    sb.appendLine("  Réf. HAL DEX (${apk.halHints.size}) : ${apk.halHints.joinToString(", ")}")
                }
                if (apk.propHints.isNotEmpty()) {
                    sb.appendLine("  Réf. Props DEX    : ${apk.propHints.joinToString(", ")}")
                }
                sb.appendLine()
            }
        }

        sb.appendLine("INVENTAIRE COMPLET DES DÉPENDANCES PAR COUCHE")
        sb.appendLine(sep)
        AnalysisLayer.entries.forEach { layer ->
            val layerItems = items.filter { it.layer == layer }
            sb.appendLine()
            sb.appendLine(">>> ${layer.label.uppercase(Locale.ROOT)} (${layerItems.size} éléments, ${layerItems.count { it.included }} inclus)")
            sb.appendLine(subSep)
            if (layerItems.isEmpty()) {
                sb.appendLine("  (Aucun élément détecté dans cette couche)")
            } else {
                layerItems.forEach { item ->
                    val incTag = if (item.included) "INCLUS" else "EXCLU "
                    val stTag = when (item.status) {
                        MatchStatus.CRITICAL_CONFLICT -> "CRITIQUE"
                        MatchStatus.MISSING -> "MANQUANT"
                        MatchStatus.MISMATCH -> "DIVERGENT"
                        MatchStatus.EXTERNAL_REF -> "REF_SYS"
                        MatchStatus.MATCH -> "IDENTIQUE"
                    }
                    sb.appendLine("[$incTag] [$stTag] [${item.risk.label.uppercase(Locale.ROOT)}] ${item.name} (${item.kind.label})")
                    if (item.decisionLabel.isNotBlank()) {
                        sb.appendLine("    Décision    : ${item.decisionLabel}${if (item.decisionReason.isNotBlank()) " — ${item.decisionReason}" else ""}")
                    }
                    if (item.isSymlink) {
                        sb.appendLine("    Symlink     : -> ${item.symlinkTarget.ifBlank { "(cible non résolue)" }}")
                    }
                    if (item.sourcePath.isNotBlank()) sb.appendLine("    Source      : ${item.sourcePath} (${item.sourceSize} o)")
                    if (item.targetPath.isNotBlank()) sb.appendLine("    Cible       : ${item.targetPath} (${item.targetSize} o)")
                    if (item.magiskRelativePath.isNotBlank()) sb.appendLine("    Dest Magisk : ${item.magiskRelativePath}")
                    if (item.abi.isNotBlank()) sb.appendLine("    ABI         : ${item.abi}")
                    sb.appendLine("    Mode/SECtx  : ${item.fileMode} | ${item.seContext.ifBlank { "par défaut" }}")
                    if (item.sourceSha256.isNotBlank()) sb.appendLine("    SHA256 src  : ${item.sourceSha256}")
                    if (item.targetSha256.isNotBlank()) sb.appendLine("    SHA256 cibl : ${item.targetSha256}")
                    if (item.requiredBy.isNotEmpty()) sb.appendLine("    Requis par  : ${item.requiredBy.joinToString(", ")}")
                    if (item.dtNeeded.isNotEmpty()) sb.appendLine("    DT_NEEDED   : ${item.dtNeeded.joinToString(", ")}")
                    if (!item.virtualContent.isNullOrBlank()) sb.appendLine("    Valeur      : ${item.virtualContent}")
                    if (item.note.isNotBlank()) sb.appendLine("    Note        : ${item.note}")
                }
            }
        }

        if (moduleProp.isNotBlank() || systemProp.isNotBlank() || sepolicyRule.isNotBlank() || customizeSh.isNotBlank()) {
            sb.appendLine()
            sb.appendLine(sep)
            sb.appendLine("  FICHIERS DE CONFIGURATION DU MODULE MAGISK")
            sb.appendLine(sep)
            if (moduleProp.isNotBlank()) {
                sb.appendLine()
                sb.appendLine("--- module.prop ---")
                sb.appendLine(moduleProp.trimEnd())
            }
            if (systemProp.isNotBlank()) {
                sb.appendLine()
                sb.appendLine("--- system.prop ---")
                sb.appendLine(systemProp.trimEnd())
            }
            if (sepolicyRule.isNotBlank()) {
                sb.appendLine()
                sb.appendLine("--- sepolicy.rule ---")
                sb.appendLine(sepolicyRule.trimEnd())
            }
            if (customizeSh.isNotBlank()) {
                sb.appendLine()
                sb.appendLine("--- customize.sh ---")
                sb.appendLine(customizeSh.trimEnd())
            }
        }

        sb.appendLine()
        sb.appendLine(sep)
        sb.appendLine("  PROCÉDURE D'INTÉGRATION DIRECTE DANS UNE CUSTOM ROM DÉBALLÉE")
        sb.appendLine(sep)
        sb.appendLine("1. Copier system/ (hors system/vendor/) dans la partition system déballée.")
        sb.appendLine("2. Copier system/vendor/* dans la partition vendor cible (vérifier les DIVERGENTS).")
        sb.appendLine("3. Fusionner les propriétés de system.prop dans system/build.prop ou vendor/build.prop.")
        sb.appendLine("4. Reporter les règles de sepolicy.rule dans vos fichiers .te et mettre à jour file_contexts.")
        sb.appendLine("5. Vérifier que les manifests etc/vintf/manifest/*.xml et etc/init/*.rc correspondent aux binaires hw/.")
        sb.appendLine()
        sb.appendLine(sep)
        sb.appendLine("FIN DU RAPPORT")
        sb.appendLine(sep)
        return sb.toString()
    }
}
