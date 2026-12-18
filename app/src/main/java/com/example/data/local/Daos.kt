package com.example.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface ScanSessionDao {
    @Query("SELECT * FROM scan_sessions ORDER BY createdAt DESC LIMIT 30")
    fun observeSessions(): Flow<List<ScanSessionEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(session: ScanSessionEntity)

    @Query("DELETE FROM scan_sessions WHERE id = :id")
    suspend fun deleteById(id: Long)
}

@Dao
interface GeneratedModuleDao {
    @Query("SELECT * FROM generated_modules ORDER BY createdAt DESC LIMIT 30")
    fun observeModules(): Flow<List<GeneratedModuleEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(module: GeneratedModuleEntity)

    @Query("DELETE FROM generated_modules WHERE id = :id")
    suspend fun deleteById(id: Long)
}

@Dao
interface ProjectSettingsDao {
    @Query("SELECT * FROM project_settings WHERE id = 1 LIMIT 1")
    fun observeSettings(): Flow<ProjectSettingsEntity?>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(settings: ProjectSettingsEntity)
}
