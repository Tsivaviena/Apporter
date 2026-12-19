package com.example.core.builder

import com.example.core.analyzer.PolicyAndScriptGenerator
import com.example.core.root.RootShellClient
import com.example.domain.model.AnalysisSummary
import com.example.domain.model.BuildProgress
import com.example.domain.model.DependencyItem
import com.example.domain.model.DependencyKind
import com.example.domain.model.GeneratedModuleRecord
import com.example.domain.model.LogLevel
import com.example.domain.model.ModuleEditableConfig
import com.example.domain.model.ProjectConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.zip.Deflater
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

data class ZipBuildOutcome(
    val success: Boolean,
    val record: GeneratedModuleRecord? = null,
    val reportPath: String? = null,
    val error: String? = null
)

/**
 * Assemble un module Magisk flashable au format ZIP complet.
 * Inclut META-INF, module.prop, customize.sh, system.prop, sepolicy.rule,
 * post-fs-data.sh (optionnel), PORTING_GUIDE.md et port_audit_report.json.
 */
class MagiskModuleZipBuilder(
    private val root: RootShellClient,
    private val cacheDir: File,
    private val onLog: (LogLevel, String, String) -> Unit,
    private val onProgress: (BuildProgress) -> Unit
) {

    suspend fun buildModuleZip(
        projectConfig: ProjectConfig,
        moduleConfig: ModuleEditableConfig,
        summary: AnalysisSummary?,
        dependencies: List<DependencyItem>,
        warnings: List<String>
    ): ZipBuildOutcome = withContext(Dispatchers.IO) {
        val safeId = moduleConfig.moduleId.trim().lowercase(Locale.ROOT)
            .replace(Regex("[^a-z0-9_.-]"), "_")
            .ifEmpty { "magisk_port" }
        val safeVersion = moduleConfig.version.trim()
            .replace(Regex("[^a-zA-Z0-9_.-]"), "_")
            .ifEmpty { "v1.0" }
        val timestamp = SimpleDateFormat("yyyyMMdd_HHmm", Locale.US).format(Date())
        val zipFileName = "${safeId}_${safeVersion}_${timestamp}.zip"
        val outDir = moduleConfig.outputDir.trimEnd('/').ifEmpty { "/sdcard/APPORTER" }
        val finalZipPath = "$outDir/$zipFileName"
        val finalReportPath = "$outDir/rapport_analyse_${safeId}.txt"

        val stagingDir = File(cacheDir, "magisk_build_tmp").apply {
            deleteRecursively()
            mkdirs()
        }
        val localZipFile = File(cacheDir, zipFileName)
        if (localZipFile.exists()) localZipFile.delete()

        val fileEntries = dependencies.filter {
            it.included &&
                it.magiskRelativePath.isNotBlank() &&
                (it.sourcePath.isNotBlank() || !it.virtualContent.isNullOrBlank()) &&
                it.kind != DependencyKind.SYSTEM_PROP &&
                it.kind != DependencyKind.SELINUX_RULE &&
                it.kind != DependencyKind.APK_EMBEDDED_LIB
        }

        try {
            onProgress(BuildProgress(true, "Préparation de l'archive…", zipFileName, 0.05f))
            onLog(LogLevel.INFO, "BUILD", "Construction de $zipFileName (${fileEntries.size} fichiers inclus)")

            val replaceList = moduleConfig.replacePathsText
                .lineSequence()
                .map { it.trim() }
                .filter { it.startsWith("/") }
                .toList()

            val moduleProp = PolicyAndScriptGenerator.generateModuleProp(
                moduleId = safeId,
                name = moduleConfig.moduleName,
                version = moduleConfig.version,
                versionCode = moduleConfig.versionCode,
                author = moduleConfig.author,
                description = moduleConfig.description
            )
            val customizeSh = moduleConfig.customizeShContent.ifBlank {
                PolicyAndScriptGenerator.generateCustomizeSh(moduleConfig.moduleName, replaceList, dependencies)
            }
            val systemProp = moduleConfig.systemPropContent.ifBlank {
                PolicyAndScriptGenerator.generateSystemProp(dependencies)
            }
            val sepolicyRule = moduleConfig.sepolicyRuleContent.ifBlank {
                PolicyAndScriptGenerator.generateSepolicyRules(dependencies, emptyList())
            }

            var writtenFiles = 0
            val addedPaths = linkedSetOf<String>()

            ZipOutputStream(BufferedOutputStream(FileOutputStream(localZipFile))).use { zos ->
                zos.setLevel(Deflater.DEFAULT_COMPRESSION)

                fun addTextEntry(entryPath: String, content: String) {
                    val normalized = entryPath.trimStart('/')
                    if (!addedPaths.add(normalized)) return
                    zos.putNextEntry(ZipEntry(normalized))
                    zos.write(content.toByteArray(Charsets.UTF_8))
                    zos.closeEntry()
                    writtenFiles++
                }

                // 1. Structure obligatoire Magisk
                addTextEntry("META-INF/com/google/android/update-binary", STANDARD_UPDATE_BINARY)
                addTextEntry("META-INF/com/google/android/updater-script", "#MAGISK\n")
                addTextEntry("module.prop", moduleProp)
                addTextEntry("customize.sh", customizeSh)
                addTextEntry("system.prop", systemProp)
                addTextEntry("sepolicy.rule", sepolicyRule)

                if (moduleConfig.includePostFsResetProp) {
                    addTextEntry("post-fs-data.sh", buildPostFsDataScript(systemProp))
                }

                // 2. Fichiers de payload copiés via root
                fileEntries.forEachIndexed { idx, item ->
                    val entryPath = item.magiskRelativePath.trimStart('/')
                    if (entryPath in addedPaths) return@forEachIndexed
                    val pct = 0.12f + 0.72f * (idx.toFloat() / fileEntries.size.coerceAtLeast(1))
                    onProgress(BuildProgress(true, "Empaquetage (${idx + 1}/${fileEntries.size})…", item.name, pct))

                    val virtualBody = item.virtualContent
                    if (!virtualBody.isNullOrBlank() && item.id.startsWith("virt:")) {
                        addTextEntry(entryPath, virtualBody)
                        return@forEachIndexed
                    }

                    val tempFile = File(stagingDir, "f_${idx}_${item.name.replace('/', '_')}")
                    val copied = root.copyToLocalFile(item.sourcePath, tempFile)
                    if (!copied || !tempFile.exists()) {
                        onLog(LogLevel.WARN, "BUILD", "Impossible de lire ${item.sourcePath} — ignoré.")
                        return@forEachIndexed
                    }

                    addedPaths.add(entryPath)
                    zos.putNextEntry(ZipEntry(entryPath))
                    FileInputStream(tempFile).buffered().use { fis ->
                        fis.copyTo(zos, bufferSize = 64 * 1024)
                    }
                    zos.closeEntry()
                    tempFile.delete()
                    writtenFiles++
                }

                // 3. Documentation & rapport complet unique TXT (dans le ZIP + dans /sdcard/APPORTER)
                if (moduleConfig.includeReportInZip) {
                    onProgress(BuildProgress(true, "Génération du rapport complet…", "rapport_analyse_complet.txt", 0.88f))
                    val reportInZip = PolicyAndScriptGenerator.generateFullTextReport(
                        config = projectConfig.copy(
                            moduleId = safeId,
                            moduleName = moduleConfig.moduleName,
                            moduleVersion = moduleConfig.version,
                            outputDir = outDir
                        ),
                        summary = summary,
                        items = dependencies,
                        moduleProp = moduleProp,
                        systemProp = systemProp,
                        sepolicyRule = sepolicyRule,
                        customizeSh = customizeSh,
                        moduleZipPath = finalZipPath
                    )
                    addTextEntry("rapport_analyse_complet.txt", reportInZip)
                    addTextEntry("port_audit_report.json", buildAuditJson(projectConfig, moduleConfig, dependencies, warnings))
                }
            }

            // 4. Calcul SHA-256 et copie finale vers /sdcard/APPORTER via root
            onProgress(BuildProgress(true, "Vérification SHA-256 & export…", finalZipPath, 0.94f))
            val zipSize = localZipFile.length()
            val sha256 = computeSha256(localZipFile)

            val copiedFinal = root.copyLocalFileViaRoot(localZipFile, finalZipPath, mode = "0644")
            val resolvedPath = if (copiedFinal) finalZipPath else localZipFile.absolutePath

            if (!copiedFinal) {
                onLog(LogLevel.WARN, "BUILD", "Écriture vers $finalZipPath échouée ; archive conservée dans ${localZipFile.absolutePath}")
            } else {
                localZipFile.delete()
                onLog(LogLevel.OK, "BUILD", "Module Magisk créé : $finalZipPath ($writtenFiles entrées, SHA-256: ${sha256.take(12)}…)")
            }

            // 5. Écriture du fichier unique rapport TXT complet dans /sdcard/APPORTER/
            val fullReportText = PolicyAndScriptGenerator.generateFullTextReport(
                config = projectConfig.copy(
                    moduleId = safeId,
                    moduleName = moduleConfig.moduleName,
                    moduleVersion = moduleConfig.version,
                    outputDir = outDir
                ),
                summary = summary,
                items = dependencies,
                moduleProp = moduleProp,
                systemProp = systemProp,
                sepolicyRule = sepolicyRule,
                customizeSh = customizeSh,
                moduleZipPath = resolvedPath,
                moduleSha256 = sha256,
                moduleSizeBytes = zipSize
            )
            val localReportFile = File(stagingDir, "rapport_analyse_${safeId}.txt")
            localReportFile.writeText(fullReportText, Charsets.UTF_8)
            val copiedReport = root.copyLocalFileViaRoot(localReportFile, finalReportPath, mode = "0644")
            val resolvedReportPath = if (copiedReport) {
                onLog(LogLevel.OK, "REPORT", "Rapport complet TXT enregistré : $finalReportPath")
                finalReportPath
            } else {
                val fallback = File(cacheDir, "exports").apply { mkdirs() }.resolve("rapport_analyse_${safeId}.txt")
                fallback.writeText(fullReportText, Charsets.UTF_8)
                onLog(LogLevel.WARN, "REPORT", "Copie vers $finalReportPath échouée ; rapport conservé dans ${fallback.absolutePath}")
                fallback.absolutePath
            }

            val record = GeneratedModuleRecord(
                moduleId = safeId,
                moduleName = moduleConfig.moduleName,
                version = moduleConfig.version,
                zipPath = resolvedPath,
                sha256 = sha256,
                fileCount = writtenFiles,
                sizeBytes = zipSize,
                createdAt = System.currentTimeMillis()
            )

            onProgress(
                BuildProgress(
                    running = false,
                    phaseLabel = "ZIP et rapport générés",
                    currentEntry = zipFileName,
                    progress = 1f,
                    completedZipPath = resolvedPath,
                    completedReportPath = resolvedReportPath,
                    completedSha256 = sha256,
                    completedSize = zipSize
                )
            )

            ZipBuildOutcome(success = true, record = record, reportPath = resolvedReportPath)
        } catch (e: Exception) {
            val msg = e.message ?: "Erreur lors de la création de l'archive ZIP"
            onLog(LogLevel.ERROR, "BUILD", msg)
            onProgress(BuildProgress(running = false, phaseLabel = "Échec du build", error = msg))
            ZipBuildOutcome(success = false, error = msg)
        } finally {
            stagingDir.deleteRecursively()
        }
    }

    private fun buildPostFsDataScript(systemProp: String): String {
        val sb = StringBuilder()
        sb.appendLine("#!/system/bin/sh")
        sb.appendLine("# Applique les propriétés tôt au boot via resetprop")
        sb.appendLine("MODDIR=${'$'}{0%/*}")
        systemProp.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") && it.contains('=') }
            .forEach { line ->
                val key = line.substringBefore('=').trim()
                val value = line.substringAfter('=').trim().replace("\"", "\\\"")
                sb.appendLine("resetprop -n \"$key\" \"$value\"")
            }
        return sb.toString()
    }

    companion object {
        const val STANDARD_UPDATE_BINARY = """#!/sbin/sh
#################
# Initialization
#################
umask 022

ui_print() { echo "${'$'}1"; }

require_new_magisk() {
  ui_print "*******************************"
  ui_print " Please install Magisk v20.4+! "
  ui_print "*******************************"
  exit 1
}

OUTFD=${'$'}2
ZIPFILE=${'$'}3

mount /data 2>/dev/null

[ -f /data/adb/magisk/util_functions.sh ] || require_new_magisk
. /data/adb/magisk/util_functions.sh
[ ${'$'}MAGISK_VER_CODE -lt 20400 ] && require_new_magisk

install_module
exit 0
"""

        fun computeSha256(file: File): String {
            val digest = MessageDigest.getInstance("SHA-256")
            FileInputStream(file).buffered().use { fis ->
                val buf = ByteArray(64 * 1024)
                while (true) {
                    val read = fis.read(buf)
                    if (read <= 0) break
                    digest.update(buf, 0, read)
                }
            }
            return digest.digest().joinToString("") { "%02x".format(it) }
        }

        private fun jsonEsc(value: String): String {
            val sb = StringBuilder(value.length + 2)
            sb.append('"')
            value.forEach { ch ->
                when (ch) {
                    '"' -> sb.append("\\\"")
                    '\\' -> sb.append("\\\\")
                    '\b' -> sb.append("\\b")
                    '\u000C' -> sb.append("\\f")
                    '\n' -> sb.append("\\n")
                    '\r' -> sb.append("\\r")
                    '\t' -> sb.append("\\t")
                    else -> if (ch.code < 0x20) sb.append("\\u%04x".format(ch.code)) else sb.append(ch)
                }
            }
            sb.append('"')
            return sb.toString()
        }

        fun buildAuditJson(
            projectConfig: ProjectConfig,
            moduleConfig: ModuleEditableConfig,
            dependencies: List<DependencyItem>,
            warnings: List<String>
        ): String {
            val sb = StringBuilder()
            sb.appendLine("{")
            sb.appendLine("  \"moduleId\": ${jsonEsc(moduleConfig.moduleId)},")
            sb.appendLine("  \"moduleName\": ${jsonEsc(moduleConfig.moduleName)},")
            sb.appendLine("  \"version\": ${jsonEsc(moduleConfig.version)},")
            sb.appendLine("  \"sourceSystemRoot\": ${jsonEsc(projectConfig.sourceSystemRoot)},")
            sb.appendLine("  \"sourceVendorRoot\": ${jsonEsc(projectConfig.sourceVendorRoot)},")
            sb.appendLine("  \"targetVendorRoot\": ${jsonEsc(projectConfig.targetVendorRoot)},")
            sb.appendLine("  \"generatedAt\": ${System.currentTimeMillis()},")
            sb.append("  \"warnings\": [")
            sb.append(warnings.joinToString(", ") { jsonEsc(it) })
            sb.appendLine("],")
            val included = dependencies.filter { it.included }
            if (included.isEmpty()) {
                sb.appendLine("  \"includedDependencies\": []")
            } else {
                sb.appendLine("  \"includedDependencies\": [")
                included.forEachIndexed { idx, item ->
                    sb.appendLine("    {")
                    sb.appendLine("      \"name\": ${jsonEsc(item.name)},")
                    sb.appendLine("      \"layer\": ${jsonEsc(item.layer.name)},")
                    sb.appendLine("      \"kind\": ${jsonEsc(item.kind.name)},")
                    sb.appendLine("      \"status\": ${jsonEsc(item.status.name)},")
                    sb.appendLine("      \"risk\": ${jsonEsc(item.risk.name)},")
                    sb.appendLine("      \"sourcePath\": ${jsonEsc(item.sourcePath)},")
                    sb.appendLine("      \"targetPath\": ${jsonEsc(item.targetPath)},")
                    sb.appendLine("      \"magiskPath\": ${jsonEsc(item.magiskRelativePath)},")
                    sb.appendLine("      \"mode\": ${jsonEsc(item.fileMode)},")
                    sb.appendLine("      \"seContext\": ${jsonEsc(item.seContext)},")
                    sb.appendLine("      \"sha256\": ${jsonEsc(item.sourceSha256)}")
                    sb.append("    }")
                    if (idx < included.lastIndex) sb.appendLine(",") else sb.appendLine()
                }
                sb.appendLine("  ]")
            }
            sb.appendLine("}")
            return sb.toString()
        }
    }
}
