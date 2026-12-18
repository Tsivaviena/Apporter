package com.example.core.analyzer

import com.example.domain.model.AnalysisLayer
import com.example.domain.model.DependencyItem
import com.example.domain.model.DependencyKind
import com.example.domain.model.MatchStatus
import com.example.domain.model.ProjectConfig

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
        sb.appendLine("# Propriétés extraites de la ROM source (éditable avant génération ZIP)")
        val lines = propItems
            .filter { it.kind == DependencyKind.SYSTEM_PROP && it.included }
            .mapNotNull { item ->
                val raw = item.virtualContent?.trim()
                if (!raw.isNullOrEmpty() && raw.contains('=')) raw else null
            }
            .distinct()
            .sorted()

        if (lines.isEmpty()) {
            sb.appendLine("# Aucune propriété divergente détectée automatiquement.")
            sb.appendLine("# Exemple : persist.vendor.camera.privapp.list=com.android.camera")
        } else {
            lines.forEach { sb.appendLine(it) }
        }
        return sb.toString()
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

        val execItems = items.filter { it.included && it.fileMode == "0755" && it.magiskRelativePath.isNotBlank() }
        if (execItems.isNotEmpty()) {
            sb.appendLine()
            sb.appendLine("# Exécutables et scripts HAL détectés")
            execItems.take(40).forEach { item ->
                val ctx = item.seContext.ifBlank { "u:object_r:vendor_file:s0" }
                sb.appendLine("set_perm \$MODPATH/${item.magiskRelativePath.trimStart('/')} 0 2000 0755 $ctx")
            }
        }

        val customContexts = items
            .filter { it.included && it.seContext.isNotBlank() && it.kind != DependencyKind.SELINUX_RULE && it.magiskRelativePath.isNotBlank() && it.fileMode != "0755" }
            .take(60)
        if (customContexts.isNotEmpty()) {
            sb.appendLine()
            sb.appendLine("# Contextes SELinux explicites hérités de la ROM source")
            customContexts.forEach { item ->
                sb.appendLine("set_perm \$MODPATH/${item.magiskRelativePath.trimStart('/')} 0 0 0644 ${item.seContext}")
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
}
