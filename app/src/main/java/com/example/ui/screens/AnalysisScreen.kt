package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccountTree
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.ScrollableTabRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.domain.model.AnalysisLayer
import com.example.domain.model.AnalysisSummary
import com.example.domain.model.BootloopVerdict
import com.example.domain.model.DependencyItem
import com.example.domain.model.MatchStatus
import com.example.ui.components.MetricMiniTile
import com.example.ui.components.StatusPill
import com.example.ui.components.TechCard
import com.example.ui.components.formatBytes
import com.example.ui.components.matchStatusColors
import com.example.ui.components.riskLevelColor
import com.example.ui.theme.CyanContainer
import com.example.ui.theme.CyanPrimary
import com.example.ui.theme.IndigoVendor
import com.example.ui.theme.MonoSmallStyle
import com.example.ui.theme.SlateBorder
import com.example.ui.theme.StatusError
import com.example.ui.theme.StatusOk
import com.example.ui.theme.StatusWarn
import com.example.ui.theme.StatusWarnBg
import com.example.ui.theme.TextSecondary

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AnalysisScreen(
    summary: AnalysisSummary?,
    dependencies: List<DependencyItem>,
    selectedLayer: AnalysisLayer,
    searchQuery: String,
    statusFilter: MatchStatus?,
    onSelectLayer: (AnalysisLayer) -> Unit,
    onSearchChange: (String) -> Unit,
    onToggleStatusFilter: (MatchStatus?) -> Unit,
    onToggleIncluded: (String) -> Unit,
    onBulkSelect: (String) -> Unit,
    onGoToProject: () -> Unit,
    modifier: Modifier = Modifier
) {
    var inspectedItem by remember { mutableStateOf<DependencyItem?>(null) }

    if (summary == null && dependencies.isEmpty()) {
        Box(
            modifier = modifier
                .fillMaxSize()
                .padding(28.dp),
            contentAlignment = Alignment.Center
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                modifier = Modifier.widthIn(max = 420.dp)
            ) {
                Icon(
                    imageVector = Icons.Rounded.AccountTree,
                    contentDescription = null,
                    tint = CyanPrimary,
                    modifier = Modifier.size(56.dp)
                )
                Spacer(Modifier.height(16.dp))
                Text(
                    text = stringResource(R.string.analysis_empty_title),
                    style = MaterialTheme.typography.headlineSmall,
                    color = MaterialTheme.colorScheme.onBackground,
                    textAlign = TextAlign.Center
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    text = stringResource(R.string.analysis_empty_desc),
                    style = MaterialTheme.typography.bodyMedium,
                    color = TextSecondary,
                    textAlign = TextAlign.Center
                )
                Spacer(Modifier.height(20.dp))
                OutlinedButton(
                    onClick = onGoToProject,
                    modifier = Modifier
                        .height(48.dp)
                        .testTag("empty_go_project_button"),
                    border = BorderStroke(1.dp, CyanPrimary),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Text("Aller vers Projet", color = CyanPrimary)
                }
            }
        }
        return
    }

    val filteredItems by remember(dependencies, selectedLayer, searchQuery, statusFilter) {
        derivedStateOf {
            val q = searchQuery.trim().lowercase()
            dependencies.filter { item ->
                item.layer == selectedLayer &&
                    (statusFilter == null || item.status == statusFilter) &&
                    (q.isEmpty() ||
                        item.name.lowercase().contains(q) ||
                        item.sourcePath.lowercase().contains(q) ||
                        item.requiredBy.any { it.lowercase().contains(q) })
            }
        }
    }

    val selectedCount = remember(dependencies) { dependencies.count { it.included } }

    Box(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 820.dp),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            // Tableau de bord score + métriques
            summary?.let { s ->
                item {
                    TechCard(borderColor = CyanPrimary.copy(alpha = 0.35f)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Compatibilité estimée",
                                    style = MaterialTheme.typography.labelLarge,
                                    color = TextSecondary
                                )
                                Spacer(Modifier.height(2.dp))
                                Text(
                                    text = "${s.readinessScore}% • $selectedCount inclus",
                                    style = MaterialTheme.typography.headlineMedium,
                                    color = when {
                                        s.readinessScore >= 80 -> StatusOk
                                        s.readinessScore >= 55 -> StatusWarn
                                        else -> StatusError
                                    }
                                )
                            }
                            StatusPill(
                                label = "${s.totalCount} total",
                                foreground = CyanPrimary,
                                background = CyanContainer
                            )
                        }
                        Spacer(Modifier.height(12.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            MetricMiniTile(s.criticalCount.toString(), "Critiques", StatusError, Modifier.weight(1f))
                            MetricMiniTile(s.missingCount.toString(), "Manquants", StatusWarn, Modifier.weight(1f))
                            MetricMiniTile(s.mismatchCount.toString(), "Divergents", IndigoVendor, Modifier.weight(1f))
                            MetricMiniTile(s.matchCount.toString(), "Identiques", StatusOk, Modifier.weight(1f))
                        }

                        Spacer(Modifier.height(10.dp))
                        val (vFg, vBg) = when (s.bootloopVerdict) {
                            BootloopVerdict.SAFE -> StatusOk to StatusOk.copy(alpha = 0.14f)
                            BootloopVerdict.CAUTION -> StatusWarn to StatusWarnBg
                            BootloopVerdict.RISKY -> StatusError to StatusError.copy(alpha = 0.14f)
                        }
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = vBg,
                            border = BorderStroke(1.dp, vFg.copy(alpha = 0.45f)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(10.dp)) {
                                Text(
                                    text = s.bootloopVerdict.label,
                                    style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold),
                                    color = vFg
                                )
                                if (s.detectedSoc.isNotBlank() || s.filteredOutNoiseCount > 0) {
                                    Spacer(Modifier.height(2.dp))
                                    Text(
                                        text = "SoC : ${s.detectedSoc} • ${s.detectedOem}" +
                                            if (s.filteredOutNoiseCount > 0) " • ${s.filteredOutNoiseCount} bruit(s) filtré(s)" else "",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = TextSecondary
                                    )
                                }
                                if (s.bootloopReasons.isNotEmpty()) {
                                    Spacer(Modifier.height(4.dp))
                                    s.bootloopReasons.take(3).forEach { reason ->
                                        Text(
                                            text = "• $reason",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurface
                                        )
                                    }
                                }
                            }
                        }

                        if (s.platformComparison.isNotBlank()) {
                            Spacer(Modifier.height(8.dp))
                            Text(
                                text = s.platformComparison,
                                style = MonoSmallStyle,
                                color = TextSecondary
                            )
                        }

                        if (s.apkSummaries.isNotEmpty()) {
                            var showApkRoles by remember { mutableStateOf(false) }
                            Spacer(Modifier.height(10.dp))
                            OutlinedButton(
                                onClick = { showApkRoles = !showApkRoles },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(48.dp)
                                    .testTag("toggle_apk_roles"),
                                border = BorderStroke(1.dp, CyanPrimary.copy(alpha = 0.45f)),
                                shape = RoundedCornerShape(10.dp)
                            ) {
                                Text(
                                    text = if (showApkRoles) {
                                        "Masquer le rôle des APKs"
                                    } else {
                                        "Rôle des APKs analysées (${s.apkSummaries.size})"
                                    },
                                    color = CyanPrimary,
                                    style = MaterialTheme.typography.labelLarge
                                )
                            }
                            if (showApkRoles) {
                                Spacer(Modifier.height(8.dp))
                                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    s.apkSummaries.forEach { apk ->
                                        Surface(
                                            shape = RoundedCornerShape(10.dp),
                                            color = MaterialTheme.colorScheme.surfaceVariant,
                                            border = BorderStroke(
                                                1.dp,
                                                if (apk.collisionWarning.isNotBlank()) StatusWarn.copy(alpha = 0.55f) else SlateBorder
                                            ),
                                            modifier = Modifier.fillMaxWidth()
                                        ) {
                                            Column(modifier = Modifier.padding(10.dp)) {
                                                Row(
                                                    modifier = Modifier.fillMaxWidth(),
                                                    horizontalArrangement = Arrangement.SpaceBetween,
                                                    verticalAlignment = Alignment.CenterVertically
                                                ) {
                                                    Text(
                                                        text = apk.path.substringAfterLast('/'),
                                                        style = MonoSmallStyle.copy(fontWeight = FontWeight.SemiBold),
                                                        color = MaterialTheme.colorScheme.onSurface,
                                                        modifier = Modifier.weight(1f)
                                                    )
                                                    if (apk.roleCriticality.isNotBlank()) {
                                                        StatusPill(
                                                            label = apk.roleCriticality,
                                                            foreground = if (apk.roleCriticality == "INDISPENSABLE") StatusOk else CyanPrimary,
                                                            background = CyanContainer
                                                        )
                                                    }
                                                }
                                                if (apk.roleLabel.isNotBlank()) {
                                                    Spacer(Modifier.height(2.dp))
                                                    Text(
                                                        text = apk.roleLabel,
                                                        style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium),
                                                        color = CyanPrimary
                                                    )
                                                }
                                                if (apk.roleDescription.isNotBlank()) {
                                                    Spacer(Modifier.height(2.dp))
                                                    Text(
                                                        text = apk.roleDescription,
                                                        style = MaterialTheme.typography.labelSmall,
                                                        color = TextSecondary
                                                    )
                                                }
                                                if (apk.collisionWarning.isNotBlank()) {
                                                    Spacer(Modifier.height(4.dp))
                                                    Text(
                                                        text = "⚠ ${apk.collisionWarning}",
                                                        style = MaterialTheme.typography.labelSmall,
                                                        color = StatusWarn
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if (s.featureDiagnostics.isNotEmpty()) {
                            var showDiagnostics by remember { mutableStateOf(false) }
                            Spacer(Modifier.height(10.dp))
                            OutlinedButton(
                                onClick = { showDiagnostics = !showDiagnostics },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(48.dp)
                                    .testTag("toggle_lens_diagnostics"),
                                border = BorderStroke(1.dp, IndigoVendor.copy(alpha = 0.5f)),
                                shape = RoundedCornerShape(10.dp)
                            ) {
                                Text(
                                    text = if (showDiagnostics) {
                                        "Masquer le diagnostic objectifs & modes"
                                    } else {
                                        "Diagnostic objectifs (lens) & modes (${s.featureDiagnostics.size})"
                                    },
                                    color = IndigoVendor,
                                    style = MaterialTheme.typography.labelLarge
                                )
                            }
                            if (showDiagnostics) {
                                Spacer(Modifier.height(8.dp))
                                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    s.featureDiagnostics.forEach { diag ->
                                        val (dfg, dbg) = matchStatusColors(diag.status)
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(
                                                    text = diag.name,
                                                    style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.SemiBold),
                                                    color = MaterialTheme.colorScheme.onSurface
                                                )
                                                Text(
                                                    text = diag.detail,
                                                    style = MaterialTheme.typography.labelSmall,
                                                    color = TextSecondary
                                                )
                                            }
                                            Spacer(Modifier.width(8.dp))
                                            StatusPill(label = diag.status.label, foreground = dfg, background = dbg)
                                        }
                                    }
                                }
                            }
                        }

                        if (s.warnings.isNotEmpty()) {
                            Spacer(Modifier.height(12.dp))
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = StatusWarnBg,
                                border = BorderStroke(1.dp, StatusWarn.copy(alpha = 0.35f)),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(modifier = Modifier.padding(10.dp)) {
                                    s.warnings.forEach { warn ->
                                        Row(
                                            verticalAlignment = Alignment.Top,
                                            modifier = Modifier.padding(vertical = 2.dp)
                                        ) {
                                            Icon(
                                                imageVector = Icons.Rounded.Warning,
                                                contentDescription = null,
                                                tint = StatusWarn,
                                                modifier = Modifier
                                                    .padding(top = 2.dp)
                                                    .size(14.dp)
                                            )
                                            Spacer(Modifier.width(6.dp))
                                            Text(
                                                text = warn,
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurface
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Onglets des 4 couches
            item {
                val tabIndex = AnalysisLayer.entries.indexOf(selectedLayer)
                ScrollableTabRow(
                    selectedTabIndex = tabIndex,
                    containerColor = MaterialTheme.colorScheme.surface,
                    contentColor = CyanPrimary,
                    edgePadding = 0.dp,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    AnalysisLayer.entries.forEach { layer ->
                        val count = dependencies.count { it.layer == layer }
                        Tab(
                            selected = layer == selectedLayer,
                            onClick = { onSelectLayer(layer) },
                            modifier = Modifier.testTag("layer_tab_${layer.name.lowercase()}"),
                            text = {
                                Text(
                                    text = "${layer.shortLabel} ($count)",
                                    style = MaterialTheme.typography.labelLarge,
                                    maxLines = 1
                                )
                            }
                        )
                    }
                }
            }

            // Recherche + filtres rapides
            item {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = onSearchChange,
                    placeholder = { Text(stringResource(R.string.analysis_search_hint)) },
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                    trailingIcon = {
                        if (searchQuery.isNotEmpty()) {
                            IconButton(onClick = { onSearchChange("") }) {
                                Icon(Icons.Rounded.Close, contentDescription = "Effacer")
                            }
                        }
                    },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("analysis_search_input")
                )
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    val quickStatuses = listOf(
                        MatchStatus.CRITICAL_CONFLICT,
                        MatchStatus.MISSING,
                        MatchStatus.MISMATCH,
                        MatchStatus.MATCH
                    )
                    quickStatuses.forEach { st ->
                        val (fg, bg) = matchStatusColors(st)
                        FilterChip(
                            selected = statusFilter == st,
                            onClick = { onToggleStatusFilter(st) },
                            label = { Text(st.label) },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = bg,
                                selectedLabelColor = fg
                            ),
                            modifier = Modifier.testTag("filter_status_${st.name.lowercase()}")
                        )
                    }
                }
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(
                        onClick = { onBulkSelect("missing_only") },
                        modifier = Modifier
                            .height(48.dp)
                            .testTag("bulk_missing_only"),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Text("Manquants seuls", style = MaterialTheme.typography.bodySmall)
                    }
                    OutlinedButton(
                        onClick = { onBulkSelect("missing_and_mismatch") },
                        modifier = Modifier
                            .height(48.dp)
                            .testTag("bulk_missing_mismatch"),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Text("Manquants + divergents", style = MaterialTheme.typography.bodySmall)
                    }
                    OutlinedButton(
                        onClick = { onBulkSelect("none") },
                        modifier = Modifier
                            .height(48.dp)
                            .testTag("bulk_clear"),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Text("Tout décocher", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }

            if (filteredItems.isEmpty()) {
                item {
                    TechCard {
                        Text(
                            text = "Aucun élément ne correspond à ce filtre dans ${selectedLayer.shortLabel}.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = TextSecondary
                        )
                    }
                }
            } else {
                items(filteredItems, key = { it.id }) { item ->
                    val (fg, bg) = matchStatusColors(item.status)
                    val canToggle = item.magiskRelativePath.isNotBlank() &&
                        item.sourcePath.isNotBlank() &&
                        item.status != MatchStatus.CRITICAL_CONFLICT
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        border = BorderStroke(1.dp, if (item.included) CyanPrimary.copy(alpha = 0.35f) else SlateBorder),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { inspectedItem = item }
                            .testTag("dep_item_${item.name}")
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 4.dp, end = 12.dp, top = 10.dp, bottom = 10.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Checkbox(
                                checked = item.included,
                                enabled = canToggle,
                                onCheckedChange = { onToggleIncluded(item.id) },
                                colors = CheckboxDefaults.colors(checkedColor = CyanPrimary)
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    Text(
                                        text = item.name,
                                        style = MonoSmallStyle.copy(
                                            fontWeight = FontWeight.SemiBold,
                                            color = MaterialTheme.colorScheme.onSurface
                                        ),
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f, fill = false)
                                    )
                                    StatusPill(label = item.status.label, foreground = fg, background = bg)
                                }
                                Spacer(Modifier.height(3.dp))
                                Text(
                                    text = "${item.kind.label}" +
                                        (if (item.abi.isNotBlank()) " • ${item.abi}" else "") +
                                        (if (item.sourceSize > 0) " • ${formatBytes(item.sourceSize)}" else ""),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = TextSecondary
                                )
                                if (item.requiredBy.isNotEmpty()) {
                                    Text(
                                        text = "Requis par : ${item.requiredBy.take(3).joinToString(", ")}",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = CyanPrimary.copy(alpha = 0.85f),
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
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

    inspectedItem?.let { current ->
        val liveItem = dependencies.firstOrNull { it.id == current.id } ?: current
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { inspectedItem = null },
            sheetState = sheetState,
            containerColor = MaterialTheme.colorScheme.surfaceContainer
        ) {
            DependencyDetailSheet(
                item = liveItem,
                onToggleIncluded = { onToggleIncluded(liveItem.id) },
                onClose = { inspectedItem = null }
            )
        }
    }
}

@Composable
private fun DependencyDetailSheet(
    item: DependencyItem,
    onToggleIncluded: () -> Unit,
    onClose: () -> Unit
) {
    val (fg, bg) = matchStatusColors(item.status)
    val canToggle = item.magiskRelativePath.isNotBlank() &&
        item.sourcePath.isNotBlank() &&
        item.status != MatchStatus.CRITICAL_CONFLICT

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                Icon(Icons.Rounded.Memory, contentDescription = null, tint = CyanPrimary)
                Spacer(Modifier.width(8.dp))
                Text(
                    text = item.name,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
            }
            StatusPill(label = item.status.label, foreground = fg, background = bg)
        }
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            StatusPill(label = item.kind.label, foreground = CyanPrimary, background = CyanContainer)
            StatusPill(
                label = "Risque ${item.risk.label}",
                foreground = riskLevelColor(item.risk),
                background = riskLevelColor(item.risk).copy(alpha = 0.14f)
            )
        }
        if (item.decisionLabel.isNotBlank()) {
            Spacer(Modifier.height(8.dp))
            Text(
                text = "Décision auto : ${item.decisionLabel}" +
                    if (item.decisionReason.isNotBlank()) " — ${item.decisionReason}" else "",
                style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium),
                color = CyanPrimary
            )
        }
        if (item.isSymlink) {
            Spacer(Modifier.height(4.dp))
            Text(
                text = "Lien symbolique → ${item.symlinkTarget.ifBlank { "(cible non résolue)" }}",
                style = MonoSmallStyle,
                color = IndigoVendor
            )
        }
        if (item.note.isNotBlank()) {
            Spacer(Modifier.height(12.dp))
            Text(text = item.note, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface)
        }

        Spacer(Modifier.height(12.dp))
        HorizontalDivider(color = SlateBorder)
        Spacer(Modifier.height(12.dp))

        DetailKV("Source", item.sourcePath.ifBlank { "—" })
        DetailKV("Cible", item.targetPath.ifBlank { "—" })
        DetailKV("Destination Magisk", item.magiskRelativePath.ifBlank { "Non embarqué" })
        DetailKV("Mode / Contexte", "${item.fileMode}  •  ${item.seContext.ifBlank { "par défaut" }}")
        if (item.sourceSize > 0 || item.targetSize > 0) {
            DetailKV("Tailles (src / cible)", "${formatBytes(item.sourceSize)} / ${formatBytes(item.targetSize)}")
        }
        if (item.sourceSha256.isNotBlank()) {
            DetailKV("SHA-256 source", item.sourceSha256)
        }
        if (item.targetSha256.isNotBlank()) {
            DetailKV("SHA-256 cible", item.targetSha256)
        }
        if (item.requiredBy.isNotEmpty()) {
            DetailKV("Requis par", item.requiredBy.joinToString("\n"))
        }
        if (item.dtNeeded.isNotEmpty()) {
            DetailKV("DT_NEEDED / Réf. (${item.dtNeeded.size})", item.dtNeeded.joinToString("\n"))
        }
        if (!item.virtualContent.isNullOrBlank()) {
            DetailKV("Contenu généré", item.virtualContent)
        }

        Spacer(Modifier.height(16.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            OutlinedButton(
                onClick = onToggleIncluded,
                enabled = canToggle,
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp),
                shape = RoundedCornerShape(12.dp)
            ) {
                Text(if (item.included) "Exclure du ZIP" else "Inclure au ZIP")
            }
            OutlinedButton(
                onClick = onClose,
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp),
                border = BorderStroke(1.dp, CyanPrimary),
                shape = RoundedCornerShape(12.dp)
            ) {
                Text(stringResource(R.string.action_close), color = CyanPrimary)
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun DetailKV(label: String, value: String) {
    Column(modifier = Modifier.padding(vertical = 5.dp)) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = TextSecondary
        )
        Spacer(Modifier.height(2.dp))
        Text(
            text = value,
            style = MonoSmallStyle,
            color = MaterialTheme.colorScheme.onSurface
        )
    }
}
