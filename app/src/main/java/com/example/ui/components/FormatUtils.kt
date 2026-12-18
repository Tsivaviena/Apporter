package com.example.ui.components

import android.content.Context
import android.content.Intent
import androidx.core.content.FileProvider
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

fun formatBytes(bytes: Long): String {
    if (bytes <= 0L) return "0 o"
    val kb = 1024.0
    val mb = kb * 1024.0
    val gb = mb * 1024.0
    return when {
        bytes >= gb -> String.format(Locale.FRANCE, "%.2f Go", bytes / gb)
        bytes >= mb -> String.format(Locale.FRANCE, "%.2f Mo", bytes / mb)
        bytes >= kb -> String.format(Locale.FRANCE, "%.1f Ko", bytes / kb)
        else -> "$bytes o"
    }
}

fun formatTimeShort(timestamp: Long): String {
    if (timestamp <= 0L) return "--:--"
    return SimpleDateFormat("HH:mm:ss", Locale.FRANCE).format(Date(timestamp))
}

fun formatDateTime(timestamp: Long): String {
    if (timestamp <= 0L) return "—"
    return SimpleDateFormat("dd/MM/yyyy HH:mm", Locale.FRANCE).format(Date(timestamp))
}

fun shareFileViaProvider(context: Context, file: File, mimeType: String, chooserTitle: String): Boolean {
    return try {
        val uri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            file
        )
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = mimeType
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(Intent.createChooser(intent, chooserTitle))
        true
    } catch (_: Exception) {
        false
    }
}
