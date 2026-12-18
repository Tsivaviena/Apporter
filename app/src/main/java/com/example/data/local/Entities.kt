package com.example.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "scan_sessions")
data class ScanSessionEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val projectName: String,
    val sourceVendorRoot: String,
    val targetVendorRoot: String,
    val readinessScore: Int,
    val totalDeps: Int,
    val missingDeps: Int,
    val conflictDeps: Int,
    val createdAt: Long
)

@Entity(tableName = "generated_modules")
data class GeneratedModuleEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val moduleId: String,
    val moduleName: String,
    val version: String,
    val zipPath: String,
    val sha256: String,
    val fileCount: Int,
    val sizeBytes: Long,
    val createdAt: Long
)

@Entity(tableName = "project_settings")
data class ProjectSettingsEntity(
    @PrimaryKey val id: Long = 1L,
    val name: String,
    val apkPathsJoined: String,
    val sourceSystemRoot: String,
    val sourceVendorRoot: String,
    val targetVendorRoot: String,
    val targetSystemRoot: String,
    val outputDir: String,
    val moduleId: String,
    val moduleName: String,
    val moduleVersion: String,
    val moduleVersionCode: Int,
    val moduleAuthor: String,
    val moduleDescription: String
)
