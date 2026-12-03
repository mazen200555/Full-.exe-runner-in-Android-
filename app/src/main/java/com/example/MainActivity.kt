package com.example

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.DesktopWindows
import androidx.compose.material.icons.filled.DeveloperBoard
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material.icons.outlined.Build
import androidx.compose.material.icons.outlined.DesktopWindows
import androidx.compose.material.icons.outlined.DeveloperBoard
import androidx.compose.material.icons.outlined.Memory
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.example.core.kernel.VirtualDisplayServer
import com.example.ui.components.VmControlHeader
import com.example.ui.screens.CpuDebuggerScreen
import com.example.ui.screens.DisplayScreen
import com.example.ui.screens.KernelVfsScreen
import com.example.ui.screens.MemoryPeScreen
import com.example.ui.screens.StudioScreen
import com.example.ui.theme.CyanPulse
import com.example.ui.theme.CyanPulseContainer
import com.example.ui.theme.ExeCoreTheme
import com.example.ui.theme.SiliconObsidian
import com.example.ui.theme.SiliconSurface
import com.example.ui.theme.TextMuted
import com.example.ui.theme.TextPrimary
import com.example.vm.ExeCoreViewModel
import com.example.vm.MainTab
import com.example.vm.VmStatus

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            ExeCoreTheme {
                ExeCoreRootApp()
            }
        }
    }
}

private data class NavTabItem(
    val tab: MainTab,
    val labelRes: Int,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector,
    val testTag: String
)

private val NAV_ITEMS = listOf(
    NavTabItem(MainTab.DISPLAY, R.string.nav_display, Icons.Filled.DesktopWindows, Icons.Outlined.DesktopWindows, "tab_display"),
    NavTabItem(MainTab.CPU, R.string.nav_cpu, Icons.Filled.DeveloperBoard, Icons.Outlined.DeveloperBoard, "tab_cpu"),
    NavTabItem(MainTab.MEMORY, R.string.nav_memory, Icons.Filled.Memory, Icons.Outlined.Memory, "tab_memory"),
    NavTabItem(MainTab.KERNEL, R.string.nav_kernel, Icons.Filled.Storage, Icons.Outlined.Storage, "tab_kernel"),
    NavTabItem(MainTab.STUDIO, R.string.nav_studio, Icons.Filled.Build, Icons.Outlined.Build, "tab_studio"),
)

@Composable
fun ExeCoreRootApp(vm: ExeCoreViewModel = viewModel()) {
    val state by vm.uiState.collectAsStateWithLifecycle()
    val context = LocalContext.current

    // Zero-permission Android Document Picker (SAF) for loading external .exe binaries
    val openExeLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            vm.loadExeFromUri(context, uri)
        }
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val useRail = maxWidth >= 680.dp

        Scaffold(
            modifier = Modifier.fillMaxSize(),
            containerColor = SiliconObsidian,
            contentWindowInsets = WindowInsets.safeDrawing,
            bottomBar = {
                if (!useRail) {
                    NavigationBar(
                        containerColor = SiliconSurface,
                        tonalElevation = 4.dp
                    ) {
                        NAV_ITEMS.forEach { item ->
                            val selected = state.activeTab == item.tab
                            NavigationBarItem(
                                selected = selected,
                                onClick = { vm.selectTab(item.tab) },
                                icon = {
                                    Icon(
                                        imageVector = if (selected) item.selectedIcon else item.unselectedIcon,
                                        contentDescription = stringResource(item.labelRes)
                                    )
                                },
                                label = { Text(stringResource(item.labelRes)) },
                                colors = NavigationBarItemDefaults.colors(
                                    selectedIconColor = CyanPulse,
                                    selectedTextColor = CyanPulse,
                                    indicatorColor = CyanPulseContainer,
                                    unselectedIconColor = TextMuted,
                                    unselectedTextColor = TextMuted
                                ),
                                modifier = Modifier.testTag(item.testTag)
                            )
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
                        containerColor = SiliconSurface,
                        modifier = Modifier.fillMaxHeight()
                    ) {
                        NAV_ITEMS.forEach { item ->
                            val selected = state.activeTab == item.tab
                            NavigationRailItem(
                                selected = selected,
                                onClick = { vm.selectTab(item.tab) },
                                icon = {
                                    Icon(
                                        imageVector = if (selected) item.selectedIcon else item.unselectedIcon,
                                        contentDescription = stringResource(item.labelRes)
                                    )
                                },
                                label = { Text(stringResource(item.labelRes)) },
                                colors = NavigationRailItemDefaults.colors(
                                    selectedIconColor = CyanPulse,
                                    selectedTextColor = CyanPulse,
                                    indicatorColor = CyanPulseContainer,
                                    unselectedIconColor = TextMuted,
                                    unselectedTextColor = TextMuted
                                ),
                                modifier = Modifier.testTag(item.testTag)
                            )
                        }
                    }
                }

                Column(modifier = Modifier.fillMaxSize()) {
                    VmControlHeader(
                        state = state,
                        onRunPause = {
                            if (state.vmStatus == VmStatus.RUNNING) vm.pauseExecution()
                            else vm.startExecution()
                        },
                        onStep = { vm.stepSingleInstruction() },
                        onReset = { vm.resetVm() },
                        onOpenExePicker = {
                            openExeLauncher.launch(
                                arrayOf(
                                    "application/x-msdownload",
                                    "application/vnd.microsoft.portable-executable",
                                    "application/octet-stream",
                                    "*/*"
                                )
                            )
                        }
                    )

                    Box(modifier = Modifier.weight(1f)) {
                        when (state.activeTab) {
                            MainTab.DISPLAY -> DisplayScreen(
                                state = state,
                                gpu = vm.gpuStream,
                                display = vm.displayServer,
                                onGpuReady = { vm.notifyGpuSurfaceReady() },
                                onLaunchBuiltIn = { prog -> vm.loadBuiltInProgram(prog, autoRun = true) },
                                onPointerEvent = { nx, ny, act -> vm.onDisplayPointer(nx, ny, act) },
                                onVirtualKeyDown = { vk, ch -> vm.sendVirtualKeyDown(vk, ch) },
                                onVirtualKeyUp = { vk -> vm.sendVirtualKeyUp(vk) },
                                onSendGuiText = { text -> vm.sendGuiText(text) },
                                onCloseWindow = {
                                    vm.closeMainWindow()
                                },
                                onSendConsoleInput = { line -> vm.sendConsoleInput(line) },
                                onRespondMessageBox = { btnId -> vm.respondMessageBox(btnId) }
                            )
                            MainTab.CPU -> CpuDebuggerScreen(
                                state = state,
                                onStepOne = { vm.stepSingleInstruction() },
                                onStepTen = { vm.stepBatch(10) },
                                onToggleBreakpoint = { addr -> vm.toggleBreakpoint(addr) }
                            )
                            MainTab.MEMORY -> MemoryPeScreen(
                                state = state,
                                onJumpHexAddress = { addr -> vm.setHexDumpAddress(addr) }
                            )
                            MainTab.KERNEL -> KernelVfsScreen(
                                state = state,
                                onCreateVfsFile = { name, body -> vm.createVfsFile(name, body) },
                                onDeleteVfsFile = { path -> vm.deleteVfsFile(path) },
                                onRunVfsExe = { path -> vm.loadExeFromVfs(path) }
                            )
                            MainTab.STUDIO -> StudioScreen(
                                state = state,
                                onSourceChanged = { src -> vm.updateStudioSource(src) },
                                onLoadPreset = { prog -> vm.loadPresetIntoStudio(prog) },
                                onAssembleAndRun = { outName -> vm.assembleAndRunStudio(outName) }
                            )
                        }
                    }
                }
            }
        }
    }
}
