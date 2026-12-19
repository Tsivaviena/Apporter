package com.example.domain.model

/**
 * Les 4 couches d'analyse croisée demandées pour un portage Magisk sans crash.
 */
enum class AnalysisLayer(val label: String, val shortLabel: String) {
    ELF_LIB("Bibliothèques natives ELF", "Libs ELF"),
    VINTF_HAL("Manifests VINTF, HALs & init.rc", "VINTF / HAL"),
    CONFIG_XML("Configs XML, permissions & props", "Configs XML"),
    SELINUX("Contextes & règles SELinux", "SELinux")
}

/**
 * Statut comparatif entre la ROM source et l'appareil cible.
 */
enum class MatchStatus(val label: String, val priority: Int) {
    CRITICAL_CONFLICT("Conflit critique", 0),
    MISSING("Manquant", 1),
    MISMATCH("Divergent", 2),
    EXTERNAL_REF("Réf. système", 3),
    MATCH("Identique", 4)
}

enum class RiskLevel(val label: String) {
    CRITICAL("Critique"),
    HIGH("Élevé"),
    MEDIUM("Moyen"),
    LOW("Faible")
}

enum class DependencyKind(val label: String) {
    APK("APK"),
    SIBLING_LIB("Lib dossier APK"),
    APK_EMBEDDED_LIB("Lib interne APK"),
    ELF_LIBRARY("Lib native .so"),
    HW_BINARY("Binaire HAL"),
    VINTF_MANIFEST("Manifest VINTF"),
    INIT_RC("Script init.rc"),
    PRIVAPP_PERMISSION("Privapp Perm"),
    SYSCONFIG("Sysconfig"),
    PUBLIC_LIBRARIES("Public libs"),
    CAMERA_CONFIG("Config caméra"),
    SENSOR_MODULE("Module capteur/lens"),
    TUNING_DATA("Calibration / Tuning"),
    DEVICE_FEATURE_XML("Device features XML"),
    OVERLAY_RRO("Overlay RRO"),
    MEDIA_CODEC("Media / Codec vidéo"),
    DSP_FIRMWARE("DSP / Hexagon / AI"),
    NATIVE_PLUGIN("Plugin caméra .so"),
    FRAMEWORK_JAR("Framework JAR"),
    SYSTEM_PROP("Propriété sys/vendor"),
    SELINUX_RULE("Règle SELinux")
}

enum class LogLevel {
    INFO,
    CMD,
    OK,
    WARN,
    ERROR
}

enum class AppTab(val label: String) {
    PROJECT("Projet"),
    ANALYSIS("Analyse"),
    MODULE("Module"),
    LOGS("Journal")
}

data class ToolStatus(
    val name: String,
    val available: Boolean,
    val detail: String = ""
)

data class RootEnvironment(
    val checking: Boolean = true,
    val isRooted: Boolean = false,
    val idOutput: String = "",
    val magiskVersion: String = "",
    val androidVersion: String = "",
    val sdkInt: Int = 0,
    val deviceAbi: String = "",
    val seLinuxMode: String = "",
    val tools: List<ToolStatus> = emptyList(),
    val errorMessage: String? = null
)

data class TargetApkConfig(
    val path: String,
    val enabled: Boolean = true
)

data class ProjectConfig(
    val id: Long = 1L,
    val name: String = "Portage MiuiCamera",
    val targetApks: List<TargetApkConfig> = defaultMiuiApks(),
    val sourceSystemRoot: String = "/data/local/UnpackerSystem/erofs/system/system",
    val sourceVendorRoot: String = "/data/local/UnpackerSystem/erofs/vendor",
    val targetVendorRoot: String = "/vendor",
    val targetSystemRoot: String = "/system",
    val outputDir: String = "/sdcard/APPORTER",
    val moduleId: String = "miui_camera_port",
    val moduleName: String = "MiuiCamera Port",
    val moduleVersion: String = "v1.0",
    val moduleVersionCode: Int = 100,
    val moduleAuthor: String = "MagiskPort",
    val moduleDescription: String = "Portage MiuiCamera avec dépendances ELF, HAL/VINTF, XML et règles SELinux vérifiées."
) {
    companion object {
        fun defaultMiuiApks(): List<TargetApkConfig> = listOf(
            TargetApkConfig("/data/local/UnpackerSystem/erofs/system/system/priv-app/MiuiCamera/MiuiCamera.apk"),
            TargetApkConfig("/data/local/UnpackerSystem/erofs/system/system/app/miui/miui.apk"),
            TargetApkConfig("/data/local/UnpackerSystem/erofs/system/system/framework/miuicamera-res.apk")
        )
    }
}

data class DependencyItem(
    val id: String,
    val name: String,
    val layer: AnalysisLayer,
    val kind: DependencyKind,
    val status: MatchStatus,
    val risk: RiskLevel,
    val sourcePath: String,
    val targetPath: String,
    val magiskRelativePath: String,
    val sourceSize: Long = 0L,
    val targetSize: Long = 0L,
    val sourceSha256: String = "",
    val targetSha256: String = "",
    val abi: String = "",
    val seContext: String = "",
    val fileMode: String = "0644",
    val requiredBy: List<String> = emptyList(),
    val dtNeeded: List<String> = emptyList(),
    val note: String = "",
    val included: Boolean = true,
    val virtualContent: String? = null,
    val decisionLabel: String = "",
    val decisionReason: String = "",
    val isSymlink: Boolean = false,
    val symlinkTarget: String = ""
)

data class ApkSummary(
    val path: String,
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    val sharedUserId: String,
    val sizeBytes: Long,
    val usesLibraries: List<String>,
    val usesNativeLibraries: List<String>,
    val permissions: List<String>,
    val embeddedLibs: List<String>,
    val siblingLibs: List<String>,
    val oatArtifacts: List<String>,
    val dexLibHints: List<String>,
    val halHints: List<String>,
    val propHints: List<String>,
    val isPrivileged: Boolean,
    val exists: Boolean,
    val error: String? = null,
    val roleLabel: String = "",
    val roleDescription: String = "",
    val roleCriticality: String = "",
    val collisionWarning: String = ""
)

data class CameraFeatureDiagnostic(
    val name: String,
    val category: String,
    val status: MatchStatus,
    val detail: String,
    val matchedCount: Int = 0
)

enum class BootloopVerdict(val label: String) {
    SAFE("SÛR — Sans risque de bootloop"),
    CAUTION("PRUDENCE — Vérifier les points signalés"),
    RISKY("RISQUÉ — Conflits critiques détectés")
}

data class AnalysisSummary(
    val projectName: String = "",
    val timestamp: Long = 0L,
    val readinessScore: Int = 0,
    val totalCount: Int = 0,
    val missingCount: Int = 0,
    val mismatchCount: Int = 0,
    val criticalCount: Int = 0,
    val matchCount: Int = 0,
    val apkSummaries: List<ApkSummary> = emptyList(),
    val warnings: List<String> = emptyList(),
    val featureDiagnostics: List<CameraFeatureDiagnostic> = emptyList(),
    val platformComparison: String = "",
    val deviceFeatureFlags: List<String> = emptyList(),
    val extraPartitionsScanned: List<String> = emptyList(),
    val generatedSystemProp: String = "",
    val generatedSepolicyRule: String = "",
    val generatedCustomizeSh: String = "",
    val generatedReplacePaths: List<String> = emptyList(),
    val bootloopVerdict: BootloopVerdict = BootloopVerdict.CAUTION,
    val bootloopReasons: List<String> = emptyList(),
    val decisionActions: List<String> = emptyList(),
    val detectedSoc: String = "Inconnu",
    val detectedOem: String = "Générique",
    val filteredOutNoiseCount: Int = 0
)

data class ScanProgress(
    val running: Boolean = false,
    val phaseLabel: String = "",
    val currentFile: String = "",
    val progress: Float = 0f,
    val discoveredCount: Int = 0
)

data class BuildProgress(
    val running: Boolean = false,
    val phaseLabel: String = "",
    val currentEntry: String = "",
    val progress: Float = 0f,
    val error: String? = null,
    val completedZipPath: String? = null,
    val completedReportPath: String? = null,
    val completedSha256: String? = null,
    val completedSize: Long = 0L
)

data class LogMessage(
    val id: Long,
    val timestamp: Long,
    val level: LogLevel,
    val tag: String,
    val message: String
)

data class GeneratedModuleRecord(
    val id: Long = 0L,
    val moduleId: String,
    val moduleName: String,
    val version: String,
    val zipPath: String,
    val sha256: String,
    val fileCount: Int,
    val sizeBytes: Long,
    val createdAt: Long
)

data class SavedSessionRecord(
    val id: Long = 0L,
    val projectName: String,
    val sourceVendorRoot: String,
    val targetVendorRoot: String,
    val readinessScore: Int,
    val totalDeps: Int,
    val missingDeps: Int,
    val conflictDeps: Int,
    val createdAt: Long
)

data class ModuleEditableConfig(
    val moduleId: String = "miui_camera_port",
    val moduleName: String = "MiuiCamera Port",
    val version: String = "v1.0",
    val versionCode: Int = 100,
    val author: String = "MagiskPort",
    val description: String = "Portage MiuiCamera avec dépendances vérifiées.",
    val outputDir: String = "/sdcard/APPORTER",
    val systemPropContent: String = "",
    val sepolicyRuleContent: String = "",
    val customizeShContent: String = "",
    val replacePathsText: String = "/system/priv-app/MiuiCamera\n",
    val includeReportInZip: Boolean = true,
    val includePostFsResetProp: Boolean = false
)
