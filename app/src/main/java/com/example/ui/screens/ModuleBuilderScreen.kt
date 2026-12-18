package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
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
import androidx.compose.material.icons.rounded.Archive
import androidx.compose.material.icons.rounded.AutoFixHigh
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Inventory2
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.domain.model.BuildProgress
import com.example.domain.model.DependencyItem
import com.example.domain.model.DependencyKind
import com.example.domain.model.GeneratedModuleRecord
import com.example.domain.model.ModuleEditableConfig
import com.example.ui.components.MetricMiniTile
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.components.TechCard
import com.example.ui.components.formatBytes
import com.example.ui.components.formatDateTime
import com.example.ui.components.shareFileViaProvider
import com.example.ui.theme.CyanContainer
import com.example.ui.theme.CyanPrimary
import com.example.ui.theme.IndigoVendor
import com.example.ui.theme.MonoSmallStyle
import com.example.ui.theme.SlateElevated
import com.example.ui.theme.StatusError
import com.example.ui.theme.StatusOk
import com.example.ui.theme.StatusOkBg
import com.example.ui.theme.TextSecondary
import java.io.File

@Composable
fun ModuleBuilderScreen(
    moduleConfig: ModuleEditableConfig,
    dependencies: List<DependencyItem>,
    buildProgress: BuildProgress,
    history: List<GeneratedModuleRecord>,
    onUpdateConfig: ((ModuleEditableConfig) -> ModuleEditableConfig) -> Unit,
    onRegenerateScripts: () -> Unit,
    onBuildZip: () -> Unit,
    onDeleteHistory: (Long) -> Unit,
    onShowMessage: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current

    val payloadFiles = remember(dependencies) {
        dependencies.filter {
            it.included &&
                it.magiskRelativePath.isNotBlank() &&
                it.sourcePath.isNotBlank() &&
                it.kind != DependencyKind.SYSTEM_PROP &&
                it.kind != DependencyKind.SELINUX_RULE &&
                it.kind != DependencyKind.APK_EMBEDDED_LIB
        }
    }
    val payloadSize = remember(payloadFiles) { payloadFiles.sumOf { it.sourceSize } }
    val seRuleCount = remember(dependencies) {
        dependencies.count { it.included && it.kind == DependencyKind.SELINUX_RULE }
    }

    Box(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 760.dp),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            // Résumé du payload
            item {
                TechCard(borderColor = CyanPrimary.copy(alpha = 0.35f)) {
                    SectionHeader(
                        title = stringResource(R.string.module_title),
                        icon = Icons.Rounded.Inventory2,
                        trailing = {
                            IconButton(
                                onClick = onRegenerateScripts,
                                modifier = Modifier.testTag("regenerate_scripts_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.AutoFixHigh,
                                    contentDescription = "Régénérer scripts",
                                    tint = CyanPrimary
                                )
                            }
                        }
                    )
                    Spacer(Modifier.height(12.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        MetricMiniTile(payloadFiles.size.toString(), "Fichiers ZIP", CyanPrimary, Modifier.weight(1f))
                        MetricMiniTile(formatBytes(payloadSize), "Payload brut", IndigoVendor, Modifier.weight(1f))
                        MetricMiniTile(seRuleCount.toString(), "Règles SE", StatusOk, Modifier.weight(1f))
                    }
                    Spacer(Modifier.height(14.dp))
                    Button(
                        onClick = onBuildZip,
                        enabled = !buildProgress.running && dependencies.any { it.included },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(52.dp)
                            .testTag("build_zip_button"),
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = CyanPrimary)
                    ) {
                        Icon(Icons.Rounded.Archive, contentDescription = null, modifier = Modifier.size(20.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = if (buildProgress.running) "Assemblage du ZIP…" else stringResource(R.string.module_action_build),
                            style = MaterialTheme.typography.labelLarge
                        )
                    }

                    AnimatedVisibility(visible = buildProgress.running) {
                        Column(modifier = Modifier.padding(top = 12.dp)) {
                            Text(
                                text = buildProgress.phaseLabel,
                                style = MaterialTheme.typography.titleSmall,
                                color = CyanPrimary
                            )
                            Text(
                                text = buildProgress.currentEntry,
                                style = MonoSmallStyle,
                                color = TextSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Spacer(Modifier.height(6.dp))
                            LinearProgressIndicator(
                                progress = { buildProgress.progress.coerceIn(0f, 1f) },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(6.dp)
                                    .clip(RoundedCornerShape(999.dp)),
                                color = CyanPrimary,
                                trackColor = SlateElevated
                            )
                        }
                    }

                    AnimatedVisibility(visible = !buildProgress.running && buildProgress.completedZipPath != null) {
                        val zipPath = buildProgress.completedZipPath.orEmpty()
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = StatusOkBg,
                            border = BorderStroke(1.dp, StatusOk.copy(alpha = 0.4f)),
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 12.dp)
                        ) {
                            Column(modifier = Modifier.padding(12.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(Icons.Rounded.CheckCircle, contentDescription = null, tint = StatusOk, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(8.dp))
                                    Text("Module ZIP prêt à flasher", style = MaterialTheme.typography.titleSmall, color = StatusOk)
                                }
                                Spacer(Modifier.height(6.dp))
                                Text(zipPath, style = MonoSmallStyle, color = MaterialTheme.colorScheme.onSurface)
                                buildProgress.completedReportPath?.let { reportPath ->
                                    Spacer(Modifier.height(4.dp))
                                    Text("Rapport : $reportPath", style = MonoSmallStyle, color = CyanPrimary)
                                }
                                Text(
                                    "Taille: ${formatBytes(buildProgress.completedSize)} • SHA-256: ${buildProgress.completedSha256?.take(20)}…",
                                    style = MonoSmallStyle,
                                    color = TextSecondary
                                )
                                Spacer(Modifier.height(8.dp))
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedButton(
                                        onClick = {
                                            val ok = shareFileViaProvider(context, File(zipPath), "application/zip", "Partager le module Magisk")
                                            if (!ok) onShowMessage("Utilisez votre gestionnaire de fichiers pour ouvrir $zipPath")
                                        },
                                        modifier = Modifier.height(48.dp),
                                        border = BorderStroke(1.dp, StatusOk),
                                        shape = RoundedCornerShape(10.dp)
                                    ) {
                                        Icon(Icons.Rounded.Share, contentDescription = null, tint = StatusOk, modifier = Modifier.size(16.dp))
                                        Spacer(Modifier.width(6.dp))
                                        Text("ZIP", color = StatusOk)
                                    }
                                    buildProgress.completedReportPath?.let { reportPath ->
                                        OutlinedButton(
                                            onClick = {
                                                val ok = shareFileViaProvider(context, File(reportPath), "text/plain", "Partager le rapport complet TXT")
                                                if (!ok) onShowMessage("Rapport disponible dans $reportPath")
                                            },
                                            modifier = Modifier.height(48.dp),
                                            border = BorderStroke(1.dp, CyanPrimary),
                                            shape = RoundedCornerShape(10.dp)
                                        ) {
                                            Icon(Icons.Rounded.Share, contentDescription = null, tint = CyanPrimary, modifier = Modifier.size(16.dp))
                                            Spacer(Modifier.width(6.dp))
                                            Text("Rapport .txt", color = CyanPrimary)
                                        }
                                    }
                                }
                            }
                        }
                    }

                    AnimatedVisibility(visible = buildProgress.error != null) {
                        Text(
                            text = buildProgress.error.orEmpty(),
                            style = MonoSmallStyle,
                            color = StatusError,
                            modifier = Modifier.padding(top = 10.dp)
                        )
                    }
                }
            }

            // Métadonnées module.prop
            item {
                TechCard {
                    SectionHeader(title = "Métadonnées module.prop", icon = Icons.Rounded.Tune)
                    Spacer(Modifier.height(12.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        OutlinedTextField(
                            value = moduleConfig.moduleId,
                            onValueChange = { v -> onUpdateConfig { it.copy(moduleId = v) } },
                            label = { Text("id") },
                            textStyle = MonoSmallStyle,
                            singleLine = true,
                            modifier = Modifier
                                .weight(1f)
                                .testTag("module_id_input")
                        )
                        OutlinedTextField(
                            value = moduleConfig.version,
                            onValueChange = { v -> onUpdateConfig { it.copy(version = v) } },
                            label = { Text("version") },
                            textStyle = MonoSmallStyle,
                            singleLine = true,
                            modifier = Modifier
                                .weight(0.7f)
                                .testTag("module_version_input")
                        )
                    }
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = moduleConfig.moduleName,
                        onValueChange = { v -> onUpdateConfig { it.copy(moduleName = v) } },
                        label = { Text("name") },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("module_name_input")
                    )
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = moduleConfig.description,
                        onValueChange = { v -> onUpdateConfig { it.copy(description = v) } },
                        label = { Text("description") },
                        maxLines = 3,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Inclure rapport TXT & JSON dans le ZIP", style = MaterialTheme.typography.titleSmall)
                            Text("Copie aussi le rapport unique dans /sdcard/APPORTER/", style = MaterialTheme.typography.bodySmall, color = TextSecondary)
                        }
                        Switch(
                            checked = moduleConfig.includeReportInZip,
                            onCheckedChange = { v -> onUpdateConfig { it.copy(includeReportInZip = v) } },
                            colors = SwitchDefaults.colors(checkedThumbColor = CyanPrimary)
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Ajouter post-fs-data.sh (resetprop)", style = MaterialTheme.typography.titleSmall)
                            Text("Force les propriétés caméra tôt au démarrage", style = MaterialTheme.typography.bodySmall, color = TextSecondary)
                        }
                        Switch(
                            checked = moduleConfig.includePostFsResetProp,
                            onCheckedChange = { v -> onUpdateConfig { it.copy(includePostFsResetProp = v) } },
                            colors = SwitchDefaults.colors(checkedThumbColor = CyanPrimary)
                        )
                    }
                }
            }

            // Édition des scripts générés
            item {
                TechCard {
                    SectionHeader(title = "Scripts & règles éditables", icon = Icons.Rounded.Code)
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = moduleConfig.replacePathsText,
                        onValueChange = { v -> onUpdateConfig { it.copy(replacePathsText = v) } },
                        label = { Text("REPLACE (dossiers à masquer sur la cible)") },
                        textStyle = MonoSmallStyle,
                        minLines = 2,
                        maxLines = 5,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = moduleConfig.systemPropContent,
                        onValueChange = { v -> onUpdateConfig { it.copy(systemPropContent = v) } },
                        label = { Text("system.prop") },
                        textStyle = MonoSmallStyle,
                        minLines = 3,
                        maxLines = 8,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = moduleConfig.sepolicyRuleContent,
                        onValueChange = { v -> onUpdateConfig { it.copy(sepolicyRuleContent = v) } },
                        label = { Text("sepolicy.rule") },
                        textStyle = MonoSmallStyle,
                        minLines = 4,
                        maxLines = 10,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = moduleConfig.customizeShContent,
                        onValueChange = { v -> onUpdateConfig { it.copy(customizeShContent = v) } },
                        label = { Text("customize.sh") },
                        textStyle = MonoSmallStyle,
                        minLines = 5,
                        maxLines = 12,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            }

            // Historique des ZIP générés
            item {
                SectionHeader(title = stringResource(R.string.module_history_title), icon = Icons.Rounded.Archive)
            }
            if (history.isEmpty()) {
                item {
                    TechCard {
                        Text(
                            text = stringResource(R.string.module_empty_history),
                            style = MaterialTheme.typography.bodyMedium,
                            color = TextSecondary
                        )
                    }
                }
            } else {
                items(history, key = { it.id }) { mod ->
                    TechCard {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "${mod.moduleName} (${mod.version})",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Text(
                                    text = mod.zipPath,
                                    style = MonoSmallStyle,
                                    color = CyanPrimary,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = "${formatDateTime(mod.createdAt)} • ${mod.fileCount} entrées • ${formatBytes(mod.sizeBytes)}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = TextSecondary
                                )
                            }
                            Row {
                                StatusPill(label = "ZIP", foreground = CyanPrimary, background = CyanContainer)
                                IconButton(onClick = { onDeleteHistory(mod.id) }) {
                                    Icon(
                                        imageVector = Icons.Rounded.DeleteOutline,
                                        contentDescription = stringResource(R.string.action_delete),
                                        tint = TextSecondary,
                                        modifier = Modifier.size(20.dp)
                                    )
                                }
                            }
                        }
                    }
                }
            }

            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}
