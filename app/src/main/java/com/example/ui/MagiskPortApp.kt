package com.example.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AccountTree
import androidx.compose.material.icons.outlined.FolderCopy
import androidx.compose.material.icons.outlined.Inventory2
import androidx.compose.material.icons.outlined.Terminal
import androidx.compose.material.icons.rounded.AccountTree
import androidx.compose.material.icons.rounded.FolderCopy
import androidx.compose.material.icons.rounded.Inventory2
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.R
import com.example.domain.model.AppTab
import com.example.ui.screens.AnalysisScreen
import com.example.ui.screens.LogsScreen
import com.example.ui.screens.ModuleBuilderScreen
import com.example.ui.screens.ProjectScreen
import com.example.ui.screens.RootGateScreen
import com.example.ui.theme.CyanContainer
import com.example.ui.theme.CyanPrimary
import com.example.ui.theme.SlateBorder
import com.example.ui.theme.SlateSurface
import com.example.ui.theme.TextSecondary
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MagiskPortApp(viewModel: MainViewModel) {
    val rootEnv by viewModel.rootEnv.collectAsStateWithLifecycle()
    val selectedTab by viewModel.selectedTab.collectAsStateWithLifecycle()
    val projectConfig by viewModel.projectConfig.collectAsStateWithLifecycle()
    val scanProgress by viewModel.scanProgress.collectAsStateWithLifecycle()
    val buildProgress by viewModel.buildProgress.collectAsStateWithLifecycle()
    val summary by viewModel.analysisSummary.collectAsStateWithLifecycle()
    val dependencies by viewModel.dependencies.collectAsStateWithLifecycle()
    val selectedLayer by viewModel.selectedLayer.collectAsStateWithLifecycle()
    val searchQuery by viewModel.searchQuery.collectAsStateWithLifecycle()
    val statusFilter by viewModel.statusFilter.collectAsStateWithLifecycle()
    val moduleConfig by viewModel.moduleConfig.collectAsStateWithLifecycle()
    val logs by viewModel.logs.collectAsStateWithLifecycle()
    val sessions by viewModel.savedSessions.collectAsStateWithLifecycle()
    val generatedModules by viewModel.generatedModules.collectAsStateWithLifecycle()

    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()

    LaunchedEffect(Unit) {
        viewModel.messages.collect { msg ->
            snackbarHostState.showSnackbar(msg)
        }
    }

    // Accès root strict (su obligatoire)
    if (rootEnv.checking || !rootEnv.isRooted) {
        RootGateScreen(
            rootEnv = rootEnv,
            onRetry = { viewModel.checkRootEnvironment() }
        )
        return
    }

    if (selectedTab != AppTab.PROJECT) {
        BackHandler { viewModel.selectTab(AppTab.PROJECT) }
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val useRail = maxWidth >= 600.dp

        Scaffold(
            containerColor = MaterialTheme.colorScheme.background,
            snackbarHost = { SnackbarHost(snackbarHostState) },
            topBar = {
                Column {
                    TopAppBar(
                        colors = TopAppBarDefaults.topAppBarColors(
                            containerColor = SlateSurface,
                            titleContentColor = MaterialTheme.colorScheme.onSurface
                        ),
                        title = {
                            Column {
                                Text(
                                    text = stringResource(R.string.app_name),
                                    style = MaterialTheme.typography.headlineSmall
                                )
                                Text(
                                    text = stringResource(R.string.project_header_subtitle),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = TextSecondary
                                )
                            }
                        }
                    )
                    HorizontalDivider(color = SlateBorder)
                }
            },
            bottomBar = {
                if (!useRail) {
                    Column {
                        HorizontalDivider(color = SlateBorder)
                        NavigationBar(
                            containerColor = SlateSurface,
                            windowInsets = WindowInsets.navigationBars
                        ) {
                            AppTab.entries.forEach { tab ->
                                val selected = tab == selectedTab
                                NavigationBarItem(
                                    selected = selected,
                                    onClick = { viewModel.selectTab(tab) },
                                    modifier = Modifier.testTag("nav_${tab.name.lowercase()}"),
                                    icon = {
                                        Icon(
                                            imageVector = tabIcon(tab, selected),
                                            contentDescription = tab.label
                                        )
                                    },
                                    label = { Text(tab.label) },
                                    colors = NavigationBarItemDefaults.colors(
                                        selectedIconColor = CyanPrimary,
                                        selectedTextColor = CyanPrimary,
                                        indicatorColor = CyanContainer,
                                        unselectedIconColor = TextSecondary,
                                        unselectedTextColor = TextSecondary
                                    )
                                )
                            }
                        }
                    }
                }
            }
        ) { innerPadding ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                if (useRail) {
                    NavigationRail(
                        containerColor = SlateSurface,
                        modifier = Modifier.fillMaxHeight()
                    ) {
                        Spacer(Modifier.width(4.dp))
                        AppTab.entries.forEach { tab ->
                            val selected = tab == selectedTab
                            NavigationRailItem(
                                selected = selected,
                                onClick = { viewModel.selectTab(tab) },
                                modifier = Modifier.testTag("rail_${tab.name.lowercase()}"),
                                icon = {
                                    Icon(
                                        imageVector = tabIcon(tab, selected),
                                        contentDescription = tab.label
                                    )
                                },
                                label = { Text(tab.label) },
                                colors = NavigationRailItemDefaults.colors(
                                    selectedIconColor = CyanPrimary,
                                    selectedTextColor = CyanPrimary,
                                    indicatorColor = CyanContainer,
                                    unselectedIconColor = TextSecondary,
                                    unselectedTextColor = TextSecondary
                                )
                            )
                        }
                    }
                    VerticalDivider(color = SlateBorder)
                }

                Box(modifier = Modifier.weight(1f)) {
                    when (selectedTab) {
                        AppTab.PROJECT -> ProjectScreen(
                            rootEnv = rootEnv,
                            config = projectConfig,
                            scanProgress = scanProgress,
                            sessions = sessions,
                            onAddApk = { viewModel.addTargetApk(it) },
                            onToggleApk = { viewModel.toggleTargetApk(it) },
                            onRemoveApk = { viewModel.removeTargetApk(it) },
                            onResetDefaultApks = { viewModel.resetDefaultMiuiApks() },
                            onUpdatePaths = { ss, sv, tv, ts, out -> viewModel.updatePaths(ss, sv, tv, ts, out) },
                            onStartScan = { viewModel.startFullAnalysis() },
                            onCancelScan = { viewModel.cancelAnalysis() }
                        )
                        AppTab.ANALYSIS -> AnalysisScreen(
                            summary = summary,
                            dependencies = dependencies,
                            selectedLayer = selectedLayer,
                            searchQuery = searchQuery,
                            statusFilter = statusFilter,
                            onSelectLayer = { viewModel.selectLayer(it) },
                            onSearchChange = { viewModel.updateSearchQuery(it) },
                            onToggleStatusFilter = { viewModel.toggleStatusFilter(it) },
                            onToggleIncluded = { viewModel.toggleDependencyIncluded(it) },
                            onBulkSelect = { viewModel.applyBulkSelection(it) },
                            onGoToProject = { viewModel.selectTab(AppTab.PROJECT) }
                        )
                        AppTab.MODULE -> ModuleBuilderScreen(
                            moduleConfig = moduleConfig,
                            dependencies = dependencies,
                            buildProgress = buildProgress,
                            history = generatedModules,
                            onUpdateConfig = { viewModel.updateModuleConfig(it) },
                            onRegenerateScripts = { viewModel.regenerateDynamicScripts() },
                            onBuildZip = { viewModel.buildMagiskZip() },
                            onDeleteHistory = { viewModel.deleteModuleRecord(it) },
                            onShowMessage = { msg -> scope.launch { snackbarHostState.showSnackbar(msg) } }
                        )
                        AppTab.LOGS -> LogsScreen(
                            rootEnv = rootEnv,
                            logs = logs,
                            hasAnalysis = summary != null,
                            onClearLogs = { viewModel.clearLogs() },
                            onExportGuide = { viewModel.exportPortingGuideToFile() },
                            onShowMessage = { msg -> scope.launch { snackbarHostState.showSnackbar(msg) } }
                        )
                    }
                }
            }
        }
    }
}

private fun tabIcon(tab: AppTab, selected: Boolean) = when (tab) {
    AppTab.PROJECT -> if (selected) Icons.Rounded.FolderCopy else Icons.Outlined.FolderCopy
    AppTab.ANALYSIS -> if (selected) Icons.Rounded.AccountTree else Icons.Outlined.AccountTree
    AppTab.MODULE -> if (selected) Icons.Rounded.Inventory2 else Icons.Outlined.Inventory2
    AppTab.LOGS -> if (selected) Icons.Rounded.Terminal else Icons.Outlined.Terminal
}
