package com.example.data.repository

import com.example.data.local.AppDatabase
import com.example.data.local.GeneratedModuleEntity
import com.example.data.local.ProjectSettingsEntity
import com.example.data.local.ScanSessionEntity
import com.example.domain.model.GeneratedModuleRecord
import com.example.domain.model.ProjectConfig
import com.example.domain.model.SavedSessionRecord
import com.example.domain.model.TargetApkConfig
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

class MagiskPortRepository(db: AppDatabase) {
    private val sessionDao = db.scanSessionDao()
    private val moduleDao = db.generatedModuleDao()
    private val settingsDao = db.projectSettingsDao()

    val sessions: Flow<List<SavedSessionRecord>> = sessionDao.observeSessions().map { list ->
        list.map {
            SavedSessionRecord(
                id = it.id,
                projectName = it.projectName,
                sourceVendorRoot = it.sourceVendorRoot,
                targetVendorRoot = it.targetVendorRoot,
                readinessScore = it.readinessScore,
                totalDeps = it.totalDeps,
                missingDeps = it.missingDeps,
                conflictDeps = it.conflictDeps,
                createdAt = it.createdAt
            )
        }
    }

    val modules: Flow<List<GeneratedModuleRecord>> = moduleDao.observeModules().map { list ->
        list.map {
            GeneratedModuleRecord(
                id = it.id,
                moduleId = it.moduleId,
                moduleName = it.moduleName,
                version = it.version,
                zipPath = it.zipPath,
                sha256 = it.sha256,
                fileCount = it.fileCount,
                sizeBytes = it.sizeBytes,
                createdAt = it.createdAt
            )
        }
    }

    val projectConfig: Flow<ProjectConfig?> = settingsDao.observeSettings().map { entity ->
        entity?.let {
            val apks = it.apkPathsJoined.split("\n")
                .mapNotNull { line ->
                    val trimmed = line.trim()
                    if (trimmed.isEmpty()) null else {
                        val enabled = !trimmed.startsWith("0|")
                        val path = trimmed.removePrefix("1|").removePrefix("0|")
                        TargetApkConfig(path = path, enabled = enabled)
                    }
                }
                .ifEmpty { ProjectConfig.defaultMiuiApks() }
            ProjectConfig(
                id = it.id,
                name = it.name,
                targetApks = apks,
                sourceSystemRoot = it.sourceSystemRoot,
                sourceVendorRoot = it.sourceVendorRoot,
                targetVendorRoot = it.targetVendorRoot,
                targetSystemRoot = it.targetSystemRoot,
                outputDir = it.outputDir,
                moduleId = it.moduleId,
                moduleName = it.moduleName,
                moduleVersion = it.moduleVersion,
                moduleVersionCode = it.moduleVersionCode,
                moduleAuthor = it.moduleAuthor,
                moduleDescription = it.moduleDescription
            )
        }
    }

    suspend fun saveProjectConfig(config: ProjectConfig) {
        val joined = config.targetApks.joinToString("\n") {
            "${if (it.enabled) "1" else "0"}|${it.path.trim()}"
        }
        settingsDao.upsert(
            ProjectSettingsEntity(
                id = 1L,
                name = config.name,
                apkPathsJoined = joined,
                sourceSystemRoot = config.sourceSystemRoot,
                sourceVendorRoot = config.sourceVendorRoot,
                targetVendorRoot = config.targetVendorRoot,
                targetSystemRoot = config.targetSystemRoot,
                outputDir = config.outputDir,
                moduleId = config.moduleId,
                moduleName = config.moduleName,
                moduleVersion = config.moduleVersion,
                moduleVersionCode = config.moduleVersionCode,
                moduleAuthor = config.moduleAuthor,
                moduleDescription = config.moduleDescription
            )
        )
    }

    suspend fun saveSession(record: SavedSessionRecord) {
        sessionDao.insert(
            ScanSessionEntity(
                projectName = record.projectName,
                sourceVendorRoot = record.sourceVendorRoot,
                targetVendorRoot = record.targetVendorRoot,
                readinessScore = record.readinessScore,
                totalDeps = record.totalDeps,
                missingDeps = record.missingDeps,
                conflictDeps = record.conflictDeps,
                createdAt = record.createdAt
            )
        )
    }

    suspend fun deleteSession(id: Long) = sessionDao.deleteById(id)

    suspend fun saveModule(record: GeneratedModuleRecord) {
        moduleDao.insert(
            GeneratedModuleEntity(
                moduleId = record.moduleId,
                moduleName = record.moduleName,
                version = record.version,
                zipPath = record.zipPath,
                sha256 = record.sha256,
                fileCount = record.fileCount,
                sizeBytes = record.sizeBytes,
                createdAt = record.createdAt
            )
        )
    }

    suspend fun deleteModule(id: Long) = moduleDao.deleteById(id)
}
