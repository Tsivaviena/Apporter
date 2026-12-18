package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Build
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.domain.model.LogLevel
import com.example.domain.model.LogMessage
import com.example.domain.model.RootEnvironment
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.components.TechCard
import com.example.ui.components.formatTimeShort
import com.example.ui.components.shareFileViaProvider
import com.example.ui.theme.CyanPrimary
import com.example.ui.theme.MonoSmallStyle
import com.example.ui.theme.ObsidianBg
import com.example.ui.theme.SlateBorder
import com.example.ui.theme.StatusError
import com.example.ui.theme.StatusErrorBg
import com.example.ui.theme.StatusInfo
import com.example.ui.theme.StatusOk
import com.example.ui.theme.StatusOkBg
import com.example.ui.theme.StatusWarn
import com.example.ui.theme.StatusWarnBg
import com.example.ui.theme.TextSecondary
import java.io.File

@Composable
fun LogsScreen(
    rootEnv: RootEnvironment,
    logs: List<LogMessage>,
    hasAnalysis: Boolean,
    onClearLogs: () -> Unit,
    onExportGuide: () -> File?,
    onShowMessage: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current

    Box(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 820.dp),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                SectionHeader(
                    title = stringResource(R.string.logs_tools_title),
                    icon = Icons.Rounded.Build
                )
            }

            item {
                TechCard {
                    val tools = rootEnv.tools
                    if (tools.isEmpty()) {
                        Text("Aucun diagnostic d'outils disponible.", style = MaterialTheme.typography.bodyMedium, color = TextSecondary)
                    } else {
                        tools.forEachIndexed { idx, tool ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 4.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(tool.name, style = MonoSmallStyle, color = MaterialTheme.colorScheme.onSurface)
                                    if (tool.detail.isNotBlank()) {
                                        Text(tool.detail, style = MaterialTheme.typography.labelSmall, color = TextSecondary)
                                    }
                                }
                                StatusPill(
                                    label = if (tool.available) "OK" else "Fallback",
                                    foreground = if (tool.available) StatusOk else StatusWarn,
                                    background = if (tool.available) StatusOkBg else StatusWarnBg
                                )
                            }
                            if (idx < tools.lastIndex) {
                                Spacer(Modifier.height(2.dp))
                            }
                        }
                    }
                }
            }

            item {
                OutlinedButton(
                    onClick = {
                        val file = onExportGuide()
                        if (file != null) {
                            val shared = shareFileViaProvider(
                                context = context,
                                file = file,
                                mimeType = "text/plain",
                                chooserTitle = "Exporter le rapport complet (.txt)"
                            )
                            if (!shared) onShowMessage("Exporté dans ${file.absolutePath}")
                        } else {
                            onShowMessage("Lancez d'abord une analyse avant d'exporter le rapport.")
                        }
                    },
                    enabled = hasAnalysis,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .testTag("export_guide_button"),
                    border = BorderStroke(1.dp, CyanPrimary),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Icon(Icons.Rounded.Description, contentDescription = null, tint = CyanPrimary, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Exporter le rapport complet (.txt)", color = CyanPrimary)
                }
            }

            item {
                SectionHeader(
                    title = "Console root (${logs.size})",
                    icon = Icons.Rounded.Terminal,
                    trailing = {
                        IconButton(
                            onClick = onClearLogs,
                            modifier = Modifier.testTag("clear_logs_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.DeleteSweep,
                                contentDescription = stringResource(R.string.logs_action_clear),
                                tint = TextSecondary
                            )
                        }
                    }
                )
            }

            if (logs.isEmpty()) {
                item {
                    TechCard {
                        Text(
                            text = "Journal vide. Les commandes su et les résultats d'analyse apparaîtront ici en direct.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = TextSecondary
                        )
                    }
                }
            } else {
                items(logs.asReversed(), key = { it.id }) { log ->
                    val color = when (log.level) {
                        LogLevel.OK -> StatusOk
                        LogLevel.WARN -> StatusWarn
                        LogLevel.ERROR -> StatusError
                        LogLevel.CMD -> CyanPrimary
                        LogLevel.INFO -> StatusInfo
                    }
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = ObsidianBg,
                        border = BorderStroke(1.dp, if (log.level == LogLevel.ERROR) StatusError.copy(alpha = 0.4f) else SlateBorder),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = "[${log.tag}]",
                                    style = MonoSmallStyle,
                                    color = color
                                )
                                Text(
                                    text = formatTimeShort(log.timestamp),
                                    style = MonoSmallStyle,
                                    color = TextSecondary
                                )
                            }
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = log.message,
                                style = MonoSmallStyle,
                                color = if (log.level == LogLevel.ERROR) StatusError else MaterialTheme.colorScheme.onSurface
                            )
                        }
                    }
                }
            }

            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}
