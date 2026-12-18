package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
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
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.CompareArrows
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.RestartAlt
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.domain.model.ProjectConfig
import com.example.domain.model.RootEnvironment
import com.example.domain.model.SavedSessionRecord
import com.example.domain.model.ScanProgress
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.components.TechCard
import com.example.ui.components.formatDateTime
import com.example.ui.theme.CyanContainer
import com.example.ui.theme.CyanPrimary
import com.example.ui.theme.IndigoVendor
import com.example.ui.theme.MonoSmallStyle
import com.example.ui.theme.SlateBorder
import com.example.ui.theme.SlateElevated
import com.example.ui.theme.StatusError
import com.example.ui.theme.StatusOk
import com.example.ui.theme.StatusOkBg
import com.example.ui.theme.StatusWarn
import com.example.ui.theme.TextSecondary

@Composable
fun ProjectScreen(
    rootEnv: RootEnvironment,
    config: ProjectConfig,
    scanProgress: ScanProgress,
    sessions: List<SavedSessionRecord>,
    onAddApk: (String) -> Unit,
    onToggleApk: (String) -> Unit,
    onRemoveApk: (String) -> Unit,
    onResetDefaultApks: () -> Unit,
    onUpdatePaths: (sourceSystem: String, sourceVendor: String, targetVendor: String, targetSystem: String, outputDir: String) -> Unit,
    onStartScan: () -> Unit,
    onCancelScan: () -> Unit,
    modifier: Modifier = Modifier
) {
    var showAddDialog by remember { mutableStateOf(false) }
    var srcSys by remember(config.sourceSystemRoot) { mutableStateOf(config.sourceSystemRoot) }
    var srcVendor by remember(config.sourceVendorRoot) { mutableStateOf(config.sourceVendorRoot) }
    var dstVendor by remember(config.targetVendorRoot) { mutableStateOf(config.targetVendorRoot) }
    var dstSys by remember(config.targetSystemRoot) { mutableStateOf(config.targetSystemRoot) }
    var outDir by remember(config.outputDir) { mutableStateOf(config.outputDir) }
    var pathsDirty by remember { mutableStateOf(false) }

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
            // Bandeau statut Root
            item {
                TechCard(
                    borderColor = StatusOk.copy(alpha = 0.4f),
                    backgroundColor = StatusOkBg.copy(alpha = 0.55f)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.VerifiedUser,
                                contentDescription = "Root actif",
                                tint = StatusOk,
                                modifier = Modifier.size(22.dp)
                            )
                            Spacer(Modifier.width(10.dp))
                            Column {
                                Text(
                                    text = "Shell Root actif (${rootEnv.magiskVersion})",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = StatusOk
                                )
                                Text(
                                    text = "Android ${rootEnv.androidVersion} • API ${rootEnv.sdkInt} • ${rootEnv.deviceAbi} • SELinux ${rootEnv.seLinuxMode}",
                                    style = MonoSmallStyle,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                        StatusPill(
                            label = "uid=0",
                            foreground = StatusOk,
                            background = StatusOkBg,
                            showDot = true
                        )
                    }
                }
            }

            // Progression du scan en direct
            item {
                AnimatedVisibility(visible = scanProgress.running) {
                    TechCard(borderColor = CyanPrimary.copy(alpha = 0.55f)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = scanProgress.phaseLabel,
                                    style = MaterialTheme.typography.titleSmall,
                                    color = CyanPrimary
                                )
                                Text(
                                    text = scanProgress.currentFile.ifBlank { "Analyse en cours…" },
                                    style = MonoSmallStyle,
                                    color = TextSecondary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            IconButton(
                                onClick = onCancelScan,
                                modifier = Modifier.testTag("cancel_scan_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Close,
                                    contentDescription = stringResource(R.string.action_cancel),
                                    tint = StatusError
                                )
                            }
                        }
                        Spacer(Modifier.height(10.dp))
                        LinearProgressIndicator(
                            progress = { scanProgress.progress.coerceIn(0f, 1f) },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(6.dp)
                                .clip(RoundedCornerShape(999.dp)),
                            color = CyanPrimary,
                            trackColor = SlateElevated
                        )
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = "${(scanProgress.progress * 100).toInt()}% • ${scanProgress.discoveredCount} dépendances indexées",
                            style = MonoSmallStyle,
                            color = TextSecondary
                        )
                    }
                }
            }

            // Bouton principal d'analyse
            item {
                Button(
                    onClick = onStartScan,
                    enabled = !scanProgress.running && rootEnv.isRooted,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(54.dp)
                        .testTag("start_scan_button"),
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = CyanPrimary)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.PlayArrow,
                        contentDescription = null,
                        modifier = Modifier.size(22.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = if (scanProgress.running) "Analyse en cours…" else stringResource(R.string.project_action_scan),
                        style = MaterialTheme.typography.labelLarge
                    )
                }
            }

            // Liste des APKs cibles
            item {
                SectionHeader(
                    title = stringResource(R.string.project_section_apks),
                    icon = Icons.Rounded.Android,
                    trailing = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            IconButton(
                                onClick = onResetDefaultApks,
                                modifier = Modifier.testTag("reset_apks_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.RestartAlt,
                                    contentDescription = "Restaurer les APKs MiuiCamera par défaut",
                                    tint = TextSecondary,
                                    modifier = Modifier.size(20.dp)
                                )
                            }
                            IconButton(
                                onClick = { showAddDialog = true },
                                modifier = Modifier.testTag("add_apk_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Add,
                                    contentDescription = stringResource(R.string.project_action_add_apk),
                                    tint = CyanPrimary,
                                    modifier = Modifier.size(22.dp)
                                )
                            }
                        }
                    }
                )
            }

            items(config.targetApks, key = { it.path }) { apk ->
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant,
                    border = BorderStroke(
                        1.dp,
                        if (apk.enabled) CyanPrimary.copy(alpha = 0.35f) else SlateBorder
                    ),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 4.dp, end = 4.dp, top = 8.dp, bottom = 8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Checkbox(
                            checked = apk.enabled,
                            onCheckedChange = { onToggleApk(apk.path) },
                            colors = CheckboxDefaults.colors(checkedColor = CyanPrimary),
                            modifier = Modifier.testTag("apk_checkbox_${apk.path.substringAfterLast('/')}")
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = apk.path.substringAfterLast('/'),
                                style = MaterialTheme.typography.titleSmall,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = apk.path,
                                style = MonoSmallStyle,
                                color = TextSecondary,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        IconButton(
                            onClick = { onRemoveApk(apk.path) },
                            modifier = Modifier.testTag("remove_apk_${apk.path.substringAfterLast('/')}")
                        ) {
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

            // Chemins de comparaison croisée System / Vendor
            item {
                Spacer(Modifier.height(4.dp))
                SectionHeader(
                    title = stringResource(R.string.project_section_paths),
                    icon = Icons.Rounded.CompareArrows
                )
            }

            item {
                TechCard {
                    PathInputField(
                        label = "Système source (déballé)",
                        value = srcSys,
                        tag = "source_system_input"
                    ) {
                        srcSys = it
                        pathsDirty = true
                    }
                    Spacer(Modifier.height(10.dp))
                    PathInputField(
                        label = "Vendor source (ROM avec MiuiCamera)",
                        value = srcVendor,
                        tag = "source_vendor_input"
                    ) {
                        srcVendor = it
                        pathsDirty = true
                    }
                    Spacer(Modifier.height(10.dp))
                    PathInputField(
                        label = "Vendor cible (appareil actuel)",
                        value = dstVendor,
                        tag = "target_vendor_input"
                    ) {
                        dstVendor = it
                        pathsDirty = true
                    }
                    Spacer(Modifier.height(10.dp))
                    PathInputField(
                        label = "Système cible",
                        value = dstSys,
                        tag = "target_system_input"
                    ) {
                        dstSys = it
                        pathsDirty = true
                    }
                    Spacer(Modifier.height(10.dp))
                    PathInputField(
                        label = "Dossier de sortie ZIP Magisk",
                        value = outDir,
                        tag = "output_dir_input"
                    ) {
                        outDir = it
                        pathsDirty = true
                    }

                    AnimatedVisibility(visible = pathsDirty) {
                        Column {
                            Spacer(Modifier.height(12.dp))
                            OutlinedButton(
                                onClick = {
                                    onUpdatePaths(srcSys, srcVendor, dstVendor, dstSys, outDir)
                                    pathsDirty = false
                                },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(48.dp)
                                    .testTag("save_paths_button"),
                                border = BorderStroke(1.dp, CyanPrimary),
                                shape = RoundedCornerShape(12.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.FolderOpen,
                                    contentDescription = null,
                                    tint = CyanPrimary,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    text = "Enregistrer les chemins",
                                    color = CyanPrimary
                                )
                            }
                        }
                    }
                }
            }

            // Sessions récentes
            if (sessions.isNotEmpty()) {
                item {
                    Spacer(Modifier.height(4.dp))
                    SectionHeader(
                        title = "Analyses récentes",
                        icon = Icons.Rounded.History
                    )
                }
                items(sessions.take(5), key = { it.id }) { session ->
                    TechCard {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = session.projectName,
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Text(
                                    text = formatDateTime(session.createdAt) + " • ${session.totalDeps} élem. • ${session.missingDeps} manquants",
                                    style = MonoSmallStyle,
                                    color = TextSecondary
                                )
                            }
                            StatusPill(
                                label = "${session.readinessScore}%",
                                foreground = when {
                                    session.readinessScore >= 80 -> StatusOk
                                    session.readinessScore >= 55 -> StatusWarn
                                    else -> StatusError
                                },
                                background = CyanContainer
                            )
                        }
                    }
                }
            }

            item { Spacer(Modifier.height(16.dp)) }
        }
    }

    if (showAddDialog) {
        var newPath by remember { mutableStateOf("/data/local/UnpackerSystem/erofs/system/system/") }
        AlertDialog(
            onDismissRequest = { showAddDialog = false },
            containerColor = MaterialTheme.colorScheme.surfaceContainer,
            title = { Text("Ajouter un APK cible") },
            text = {
                OutlinedTextField(
                    value = newPath,
                    onValueChange = { newPath = it },
                    label = { Text("Chemin complet de l'APK") },
                    textStyle = MonoSmallStyle,
                    singleLine = false,
                    maxLines = 3,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("new_apk_path_input")
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        onAddApk(newPath)
                        showAddDialog = false
                    },
                    modifier = Modifier.testTag("confirm_add_apk_button")
                ) {
                    Text(stringResource(R.string.action_add), color = CyanPrimary)
                }
            },
            dismissButton = {
                TextButton(onClick = { showAddDialog = false }) {
                    Text(stringResource(R.string.action_cancel), color = IndigoVendor)
                }
            }
        )
    }
}

@Composable
private fun PathInputField(
    label: String,
    value: String,
    tag: String,
    onValueChange: (String) -> Unit
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label, style = MaterialTheme.typography.bodySmall) },
        textStyle = MonoSmallStyle.copy(color = MaterialTheme.colorScheme.onSurface),
        singleLine = true,
        modifier = Modifier
            .fillMaxWidth()
            .testTag(tag),
        shape = RoundedCornerShape(10.dp)
    )
}
