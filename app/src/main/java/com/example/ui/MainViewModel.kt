package com.example.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.core.analyzer.PolicyAndScriptGenerator
import com.example.core.analyzer.VendorCrossAnalyzer
import com.example.core.builder.MagiskModuleZipBuilder
import com.example.core.root.RootShellClient
import com.example.data.local.AppDatabase
import com.example.data.repository.MagiskPortRepository
import com.example.domain.model.AnalysisLayer
import com.example.domain.model.AnalysisSummary
import com.example.domain.model.AppTab
import com.example.domain.model.BuildProgress
import com.example.domain.model.DependencyItem
import com.example.domain.model.GeneratedModuleRecord
import com.example.domain.model.LogLevel
import com.example.domain.model.LogMessage
import com.example.domain.model.MatchStatus
import com.example.domain.model.ModuleEditableConfig
import com.example.domain.model.ProjectConfig
import com.example.domain.model.RootEnvironment
import com.example.domain.model.SavedSessionRecord
import com.example.domain.model.ScanProgress
import com.example.domain.model.TargetApkConfig
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.io.File
import java.util.concurrent.atomic.AtomicLong

class MainViewModel(application: Application) : AndroidViewModel(application) {

    private val db = AppDatabase.getInstance(application)
    private val repository = MagiskPortRepository(db)
    private val logIdGen = AtomicLong(1L)

    private val rootClient = RootShellClient { tag, message, isError ->
        appendLog(if (isError) LogLevel.WARN else LogLevel.CMD, tag, message)
    }

    private val _selectedTab = MutableStateFlow(AppTab.PROJECT)
    val selectedTab: StateFlow<AppTab> = _selectedTab.asStateFlow()

    private val _rootEnv = MutableStateFlow(RootEnvironment(checking = true))
    val rootEnv: StateFlow<RootEnvironment> = _rootEnv.asStateFlow()

    private val _projectConfig = MutableStateFlow(ProjectConfig())
    val projectConfig: StateFlow<ProjectConfig> = _projectConfig.asStateFlow()

    private val _scanProgress = MutableStateFlow(ScanProgress())
    val scanProgress: StateFlow<ScanProgress> = _scanProgress.asStateFlow()

    private val _buildProgress = MutableStateFlow(BuildProgress())
    val buildProgress: StateFlow<BuildProgress> = _buildProgress.asStateFlow()

    private val _analysisSummary = MutableStateFlow<AnalysisSummary?>(null)
    val analysisSummary: StateFlow<AnalysisSummary?> = _analysisSummary.asStateFlow()

    private val _dependencies = MutableStateFlow<List<DependencyItem>>(emptyList())
    val dependencies: StateFlow<List<DependencyItem>> = _dependencies.asStateFlow()

    private val _selectedLayer = MutableStateFlow(AnalysisLayer.ELF_LIB)
    val selectedLayer: StateFlow<AnalysisLayer> = _selectedLayer.asStateFlow()

    private val _searchQuery = MutableStateFlow("")
    val searchQuery: StateFlow<String> = _searchQuery.asStateFlow()

    private val _statusFilter = MutableStateFlow<MatchStatus?>(null)
    val statusFilter: StateFlow<MatchStatus?> = _statusFilter.asStateFlow()

    private val _moduleConfig = MutableStateFlow(ModuleEditableConfig())
    val moduleConfig: StateFlow<ModuleEditableConfig> = _moduleConfig.asStateFlow()

    private val _logs = MutableStateFlow<List<LogMessage>>(emptyList())
    val logs: StateFlow<List<LogMessage>> = _logs.asStateFlow()

    private val _messages = MutableSharedFlow<String>()
    val messages = _messages.asSharedFlow()

    val savedSessions: StateFlow<List<SavedSessionRecord>> = repository.sessions
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val generatedModules: StateFlow<List<GeneratedModuleRecord>> = repository.modules
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    private var scanJob: Job? = null
    private var buildJob: Job? = null

    init {
        viewModelScope.launch {
            val stored = repository.projectConfig.first()
            if (stored != null) {
                _projectConfig.value = stored
                _moduleConfig.update {
                    it.copy(
                        moduleId = stored.moduleId,
                        moduleName = stored.moduleName,
                        version = stored.moduleVersion,
                        versionCode = stored.moduleVersionCode,
                        author = stored.moduleAuthor,
                        description = stored.moduleDescription,
                        outputDir = stored.outputDir
                    )
                }
            }
        }
        checkRootEnvironment()
    }

    fun selectTab(tab: AppTab) {
        _selectedTab.value = tab
    }

    fun selectLayer(layer: AnalysisLayer) {
        _selectedLayer.value = layer
    }

    fun updateSearchQuery(query: String) {
        _searchQuery.value = query
    }

    fun toggleStatusFilter(status: MatchStatus?) {
        _statusFilter.value = if (_statusFilter.value == status) null else status
    }

    fun checkRootEnvironment() {
        viewModelScope.launch {
            _rootEnv.update { it.copy(checking = true, errorMessage = null) }
            appendLog(LogLevel.INFO, "ROOT", "Vérification de l'accès shell su…")
            val env = rootClient.detectEnvironment()
            _rootEnv.value = env
            if (env.isRooted) {
                appendLog(
                    LogLevel.OK,
                    "ROOT",
                    "Accès root accordé (${env.idOutput}) • Android ${env.androidVersion} (API ${env.sdkInt}, ${env.deviceAbi}, SELinux: ${env.seLinuxMode})"
                )
            } else {
                appendLog(LogLevel.ERROR, "ROOT", env.errorMessage ?: "Accès su refusé.")
            }
        }
    }

    fun addTargetApk(path: String) {
        val cleaned = path.trim()
        if (cleaned.isEmpty()) return
        updateProjectConfig { cfg ->
            if (cfg.targetApks.any { it.path == cleaned }) cfg
            else cfg.copy(targetApks = cfg.targetApks + TargetApkConfig(cleaned, true))
        }
    }

    fun toggleTargetApk(path: String) {
        updateProjectConfig { cfg ->
            cfg.copy(
                targetApks = cfg.targetApks.map {
                    if (it.path == path) it.copy(enabled = !it.enabled) else it
                }
            )
        }
    }

    fun removeTargetApk(path: String) {
        updateProjectConfig { cfg ->
            cfg.copy(targetApks = cfg.targetApks.filterNot { it.path == path })
        }
    }

    fun resetDefaultMiuiApks() {
        updateProjectConfig { cfg ->
            cfg.copy(targetApks = ProjectConfig.defaultMiuiApks())
        }
        emitMessage("Chemins MiuiCamera par défaut restaurés.")
    }

    fun updatePaths(
        sourceSystem: String,
        sourceVendor: String,
        targetVendor: String,
        targetSystem: String,
        outputDir: String
    ) {
        updateProjectConfig { cfg ->
            cfg.copy(
                sourceSystemRoot = sourceSystem.trim(),
                sourceVendorRoot = sourceVendor.trim(),
                targetVendorRoot = targetVendor.trim(),
                targetSystemRoot = targetSystem.trim(),
                outputDir = outputDir.trim()
            )
        }
        _moduleConfig.update { it.copy(outputDir = outputDir.trim()) }
    }

    private fun updateProjectConfig(transform: (ProjectConfig) -> ProjectConfig) {
        val updated = transform(_projectConfig.value)
        _projectConfig.value = updated
        viewModelScope.launch {
            repository.saveProjectConfig(updated)
        }
    }

    fun startFullAnalysis() {
        if (!_rootEnv.value.isRooted) {
            emitMessage("Accès root (su) requis pour lancer l'analyse.")
            return
        }
        if (_scanProgress.value.running) return
        val cfg = _projectConfig.value
        if (cfg.targetApks.none { it.enabled }) {
            emitMessage("Activez au moins un APK cible avant de lancer l'analyse.")
            return
        }

        scanJob = viewModelScope.launch {
            val analyzer = VendorCrossAnalyzer(
                root = rootClient,
                cacheDir = getApplication<Application>().cacheDir,
                onLog = { level, tag, msg -> appendLog(level, tag, msg) },
                onProgress = { progress -> _scanProgress.value = progress }
            )
            try {
                val result = analyzer.analyze(cfg)
                _dependencies.value = result.dependencies
                _analysisSummary.value = result.summary
                _moduleConfig.update {
                    it.copy(
                        moduleId = cfg.moduleId,
                        moduleName = cfg.moduleName,
                        version = cfg.moduleVersion,
                        versionCode = cfg.moduleVersionCode,
                        author = cfg.moduleAuthor,
                        description = cfg.moduleDescription,
                        outputDir = cfg.outputDir,
                        systemPropContent = result.summary.generatedSystemProp,
                        sepolicyRuleContent = result.summary.generatedSepolicyRule,
                        customizeShContent = result.summary.generatedCustomizeSh,
                        replacePathsText = result.summary.generatedReplacePaths.joinToString("\n")
                    )
                }
                repository.saveSession(
                    SavedSessionRecord(
                        projectName = cfg.name,
                        sourceVendorRoot = cfg.sourceVendorRoot,
                        targetVendorRoot = cfg.targetVendorRoot,
                        readinessScore = result.summary.readinessScore,
                        totalDeps = result.summary.totalCount,
                        missingDeps = result.summary.missingCount,
                        conflictDeps = result.summary.criticalCount,
                        createdAt = result.summary.timestamp
                    )
                )
                val savedReportPath = writeFullTextReportToOutputDir(
                    cfg = cfg,
                    summary = result.summary,
                    deps = result.dependencies,
                    systemProp = result.summary.generatedSystemProp,
                    sepolicyRule = result.summary.generatedSepolicyRule,
                    customizeSh = result.summary.generatedCustomizeSh
                )
                _selectedTab.value = AppTab.ANALYSIS
                if (savedReportPath != null) {
                    emitMessage("Analyse terminée • Rapport enregistré : $savedReportPath")
                } else {
                    emitMessage("Analyse terminée : ${result.summary.totalCount} éléments détectés.")
                }
            } catch (e: Exception) {
                appendLog(LogLevel.ERROR, "SCAN", "Analyse interrompue : ${e.message}")
                _scanProgress.value = ScanProgress(running = false, phaseLabel = "Erreur d'analyse")
                emitMessage("Erreur d'analyse : ${e.message}")
            }
        }
    }

    fun cancelAnalysis() {
        scanJob?.cancel()
        scanJob = null
        _scanProgress.value = ScanProgress(running = false, phaseLabel = "Analyse annulée")
        appendLog(LogLevel.WARN, "SCAN", "Analyse annulée par l'utilisateur.")
    }

    fun toggleDependencyIncluded(id: String) {
        _dependencies.update { list ->
            list.map { item ->
                if (item.id == id) item.copy(included = !item.included) else item
            }
        }
    }

    fun applyBulkSelection(mode: String) {
        _dependencies.update { list ->
            list.map { item ->
                val canInclude = item.magiskRelativePath.isNotBlank() &&
                    item.sourcePath.isNotBlank() &&
                    item.status != MatchStatus.CRITICAL_CONFLICT
                when (mode) {
                    "missing_only" -> item.copy(included = item.status == MatchStatus.MISSING && canInclude)
                    "missing_and_mismatch" -> item.copy(
                        included = (item.status == MatchStatus.MISSING || item.status == MatchStatus.MISMATCH) && canInclude
                    )
                    "none" -> item.copy(included = false)
                    else -> item
                }
            }
        }
        regenerateDynamicScripts()
    }

    fun updateModuleConfig(transform: (ModuleEditableConfig) -> ModuleEditableConfig) {
        val updated = transform(_moduleConfig.value)
        _moduleConfig.value = updated
        updateProjectConfig {
            it.copy(
                moduleId = updated.moduleId,
                moduleName = updated.moduleName,
                moduleVersion = updated.version,
                moduleVersionCode = updated.versionCode,
                moduleAuthor = updated.author,
                moduleDescription = updated.description,
                outputDir = updated.outputDir
            )
        }
    }

    fun regenerateDynamicScripts() {
        val deps = _dependencies.value
        val cfg = _moduleConfig.value
        val replaceList = cfg.replacePathsText.lineSequence().map { it.trim() }.filter { it.startsWith("/") }.toList()
        _moduleConfig.update {
            it.copy(
                systemPropContent = PolicyAndScriptGenerator.generateSystemProp(deps),
                sepolicyRuleContent = PolicyAndScriptGenerator.generateSepolicyRules(deps, emptyList()),
                customizeShContent = PolicyAndScriptGenerator.generateCustomizeSh(cfg.moduleName, replaceList, deps)
            )
        }
        emitMessage("Scripts customize.sh, system.prop et sepolicy.rule régénérés.")
    }

    fun buildMagiskZip() {
        if (!_rootEnv.value.isRooted) {
            emitMessage("Accès root (su) requis pour extraire et générer le ZIP.")
            return
        }
        if (_buildProgress.value.running) return
        val deps = _dependencies.value
        if (deps.none { it.included }) {
            emitMessage("Aucun élément sélectionné pour le module Magisk.")
            return
        }

        buildJob = viewModelScope.launch {
            val builder = MagiskModuleZipBuilder(
                root = rootClient,
                cacheDir = getApplication<Application>().cacheDir,
                onLog = { level, tag, msg -> appendLog(level, tag, msg) },
                onProgress = { progress -> _buildProgress.value = progress }
            )
            val outcome = builder.buildModuleZip(
                projectConfig = _projectConfig.value,
                moduleConfig = _moduleConfig.value,
                summary = _analysisSummary.value,
                dependencies = deps,
                warnings = _analysisSummary.value?.warnings.orEmpty()
            )
            if (outcome.success && outcome.record != null) {
                repository.saveModule(outcome.record)
                val msg = if (outcome.reportPath != null) {
                    "ZIP et rapport prêts dans ${_moduleConfig.value.outputDir}"
                } else {
                    "Archive ZIP prête : ${outcome.record.zipPath}"
                }
                emitMessage(msg)
            } else {
                emitMessage("Échec de génération : ${outcome.error}")
            }
        }
    }

    private suspend fun writeFullTextReportToOutputDir(
        cfg: ProjectConfig,
        summary: AnalysisSummary?,
        deps: List<DependencyItem>,
        systemProp: String,
        sepolicyRule: String,
        customizeSh: String
    ): String? {
        val safeId = cfg.moduleId.trim().lowercase().replace(Regex("[^a-z0-9_.-]"), "_").ifEmpty { "magisk_port" }
        val outDir = cfg.outputDir.trimEnd('/').ifEmpty { "/sdcard/APPORTER" }
        val targetPath = "$outDir/rapport_analyse_${safeId}.txt"
        val moduleProp = PolicyAndScriptGenerator.generateModuleProp(
            moduleId = safeId,
            name = cfg.moduleName,
            version = cfg.moduleVersion,
            versionCode = cfg.moduleVersionCode,
            author = cfg.moduleAuthor,
            description = cfg.moduleDescription
        )
        val content = PolicyAndScriptGenerator.generateFullTextReport(
            config = cfg,
            summary = summary,
            items = deps,
            moduleProp = moduleProp,
            systemProp = systemProp,
            sepolicyRule = sepolicyRule,
            customizeSh = customizeSh
        )
        val exportsDir = File(getApplication<Application>().cacheDir, "exports").apply { mkdirs() }
        val localFile = File(exportsDir, "rapport_analyse_${safeId}.txt")
        localFile.writeText(content, Charsets.UTF_8)
        val ok = rootClient.copyLocalFileViaRoot(localFile, targetPath, mode = "0644")
        return if (ok) {
            appendLog(LogLevel.OK, "REPORT", "Rapport complet TXT enregistré : $targetPath")
            targetPath
        } else {
            appendLog(LogLevel.WARN, "REPORT", "Impossible d'écrire dans $targetPath — copie locale : ${localFile.absolutePath}")
            null
        }
    }

    fun exportPortingGuideToFile(): File? {
        val summary = _analysisSummary.value ?: return null
        val cfg = _projectConfig.value
        val mod = _moduleConfig.value
        val safeId = mod.moduleId.trim().lowercase().replace(Regex("[^a-z0-9_.-]"), "_").ifEmpty { "magisk_port" }
        val exportsDir = File(getApplication<Application>().cacheDir, "exports").apply { mkdirs() }
        val file = File(exportsDir, "rapport_analyse_${safeId}.txt")
        val moduleProp = PolicyAndScriptGenerator.generateModuleProp(
            moduleId = safeId,
            name = mod.moduleName,
            version = mod.version,
            versionCode = mod.versionCode,
            author = mod.author,
            description = mod.description
        )
        val content = PolicyAndScriptGenerator.generateFullTextReport(
            config = cfg.copy(
                moduleId = safeId,
                moduleName = mod.moduleName,
                moduleVersion = mod.version,
                outputDir = mod.outputDir
            ),
            summary = summary,
            items = _dependencies.value,
            moduleProp = moduleProp,
            systemProp = mod.systemPropContent,
            sepolicyRule = mod.sepolicyRuleContent,
            customizeSh = mod.customizeShContent,
            moduleZipPath = _buildProgress.value.completedZipPath.orEmpty(),
            moduleSha256 = _buildProgress.value.completedSha256.orEmpty(),
            moduleSizeBytes = _buildProgress.value.completedSize
        )
        file.writeText(content, Charsets.UTF_8)
        viewModelScope.launch {
            val outDir = mod.outputDir.trimEnd('/').ifEmpty { "/sdcard/APPORTER" }
            val dst = "$outDir/rapport_analyse_${safeId}.txt"
            if (rootClient.copyLocalFileViaRoot(file, dst, mode = "0644")) {
                appendLog(LogLevel.OK, "EXPORT", "Rapport complet TXT copié dans $dst")
            }
        }
        appendLog(LogLevel.OK, "EXPORT", "Rapport complet TXT exporté : ${file.name}")
        return file
    }

    fun deleteSession(id: Long) {
        viewModelScope.launch { repository.deleteSession(id) }
    }

    fun deleteModuleRecord(id: Long) {
        viewModelScope.launch { repository.deleteModule(id) }
    }

    fun clearLogs() {
        _logs.value = emptyList()
    }

    private fun appendLog(level: LogLevel, tag: String, message: String) {
        val entry = LogMessage(
            id = logIdGen.getAndIncrement(),
            timestamp = System.currentTimeMillis(),
            level = level,
            tag = tag,
            message = message
        )
        _logs.update { current ->
            (current + entry).takeLast(400)
        }
    }

    private fun emitMessage(text: String) {
        viewModelScope.launch { _messages.emit(text) }
    }
}
