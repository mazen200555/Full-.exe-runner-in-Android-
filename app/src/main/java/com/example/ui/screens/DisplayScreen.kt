package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.waitForUpOrCancellation
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.automirrored.filled.VolumeOff
import androidx.compose.material.icons.automirrored.filled.VolumeUp
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.DesktopWindows
import androidx.compose.material.icons.filled.Keyboard
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.Mouse
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.core.assembler.BuiltInExeCatalog
import com.example.core.gpu.GpuCommandStream
import com.example.core.kernel.VirtualDisplayServer
import com.example.ui.components.ExeCoreGlSurfaceView
import com.example.ui.theme.AmberRegister
import com.example.ui.theme.CyanPulse
import com.example.ui.theme.CyanPulseContainer
import com.example.ui.theme.EmeraldKernel
import com.example.ui.theme.JetBrainsMonoFamily
import com.example.ui.theme.RoseFault
import com.example.ui.theme.SiliconBorder
import com.example.ui.theme.SiliconObsidian
import com.example.ui.theme.SiliconSurface
import com.example.ui.theme.SiliconSurfaceElevated
import com.example.ui.theme.SiliconSurfaceHighest
import com.example.ui.theme.TextMuted
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary
import com.example.vm.ExeCoreUiState
import com.example.vm.VmStatus

@Composable
fun DisplayScreen(
    state: ExeCoreUiState,
    gpu: GpuCommandStream,
    display: VirtualDisplayServer,
    onGpuReady: () -> Unit,
    onLaunchBuiltIn: (BuiltInExeCatalog.BuiltInProgram) -> Unit,
    onPointerEvent: (Float, Float, Int) -> Unit,
    onVirtualKeyDown: (Int, Int?) -> Unit,
    onVirtualKeyUp: (Int) -> Unit,
    onSendGuiText: (String) -> Unit,
    onCloseWindow: () -> Unit,
    onSendConsoleInput: (String) -> Unit,
    onRespondMessageBox: (Int) -> Unit,
    modifier: Modifier = Modifier
) {
    var stdinDraft by remember { mutableStateOf("") }
    var guiTextDraft by remember { mutableStateOf("") }
    var showGuiKeyboardBar by remember { mutableStateOf(false) }
    var rightClickMode by remember { mutableStateOf(false) }
    val consoleScroll = rememberScrollState()

    LaunchedEffect(state.consoleOutput) {
        consoleScroll.animateScrollTo(consoleScroll.maxValue)
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // Error Banner if any
        state.errorBanner?.let { msg ->
            Surface(
                color = RoseFault.copy(alpha = 0.16f),
                border = BorderStroke(1.dp, RoseFault.copy(alpha = 0.6f)),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = msg,
                    style = MaterialTheme.typography.bodyMedium,
                    color = TextPrimary,
                    modifier = Modifier.padding(12.dp)
                )
            }
        }

        // Built-in .exe Programs Launcher Shelf
        Text(
            text = "Built-In Win32 .exe Programs",
            style = MaterialTheme.typography.titleSmall,
            color = TextSecondary
        )
        LazyRow(
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            contentPadding = PaddingValues(end = 6.dp)
        ) {
            items(BuiltInExeCatalog.programs, key = { it.id }) { prog ->
                val isSelected = state.loadedFileName == prog.fileName
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = if (isSelected) SiliconSurfaceHighest else SiliconSurfaceElevated
                    ),
                    border = BorderStroke(
                        1.dp,
                        if (isSelected) CyanPulse else SiliconBorder
                    ),
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier
                        .width(216.dp)
                        .clickable { onLaunchBuiltIn(prog) }
                        .testTag("builtin_exe_${prog.id}")
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Icon(
                                imageVector = if (prog.subsystemLabel.contains("GUI"))
                                    Icons.Filled.DesktopWindows else Icons.Filled.Terminal,
                                contentDescription = null,
                                tint = if (prog.subsystemLabel.contains("GUI")) CyanPulse else EmeraldKernel,
                                modifier = Modifier.size(16.dp)
                            )
                            Text(
                                text = prog.fileName,
                                style = MaterialTheme.typography.labelMedium,
                                color = CyanPulse,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Text(
                            text = prog.title,
                            style = MaterialTheme.typography.titleMedium,
                            color = TextPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = prog.description,
                            style = MaterialTheme.typography.bodyMedium,
                            color = TextSecondary,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }

        // Win32 / GPU Hardware Viewport (shown whenever a GUI HWND or GPU context is active)
        if (state.hasGuiDisplay || state.gpuDrawCalls > 0L || state.gpuFrameCount > 0L) {
            Surface(
                color = SiliconSurface,
                shape = RoundedCornerShape(14.dp),
                border = BorderStroke(1.dp, CyanPulse.copy(alpha = 0.55f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column {
                    // Win32 Window Title Bar
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(SiliconSurfaceHighest)
                            .padding(horizontal = 12.dp, vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(
                                imageVector = Icons.Filled.DesktopWindows,
                                contentDescription = null,
                                tint = CyanPulse,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = state.windowTitle,
                                style = MaterialTheme.typography.titleSmall,
                                color = TextPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        IconButton(
                            onClick = onCloseWindow,
                            modifier = Modifier
                                .size(48.dp)
                                .testTag("win32_close_button")
                        ) {
                            Icon(
                                imageVector = Icons.Filled.Close,
                                contentDescription = "Send WM_CLOSE",
                                tint = RoseFault
                            )
                        }
                    }

                    // GPU + Audio Hardware Pipeline Telemetry Strip
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(SiliconObsidian.copy(alpha = 0.85f))
                            .padding(horizontal = 12.dp, vertical = 6.dp)
                            .testTag("gpu_pipeline_bar"),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(
                                imageVector = Icons.Filled.Memory,
                                contentDescription = null,
                                tint = EmeraldKernel,
                                modifier = Modifier.size(14.dp)
                            )
                            Text(
                                text = "${state.gpuActiveApi} • ${state.gpuRenderer}",
                                style = MaterialTheme.typography.labelSmall,
                                color = EmeraldKernel,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                imageVector = if (state.audioActive) Icons.AutoMirrored.Filled.VolumeUp else Icons.AutoMirrored.Filled.VolumeOff,
                                contentDescription = stringResource(R.string.cd_audio_mixer),
                                tint = if (state.audioActive) CyanPulse else TextMuted,
                                modifier = Modifier
                                    .size(14.dp)
                                    .testTag("audio_mixer_indicator")
                            )
                            if (state.audioVoices > 0) {
                                Text(
                                    text = "${state.audioVoices}ch",
                                    fontFamily = JetBrainsMonoFamily,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = CyanPulse,
                                    maxLines = 1
                                )
                            }
                            Text(
                                text = "${state.gpuFrameCount}f • ${state.gpuDrawCalls} draws • ${state.gpuVertices}v",
                                fontFamily = JetBrainsMonoFamily,
                                style = MaterialTheme.typography.labelSmall,
                                color = CyanPulse,
                                maxLines = 1
                            )
                        }
                    }

                    // Hardware OpenGL ES 2.0 Accelerated Win32 / OpenGL32 / D3D9 Surface
                    val displayCd = stringResource(R.string.cd_win32_display)
                    ExeCoreGlSurfaceView(
                        gpu = gpu,
                        display = display,
                        onPointerEvent = { nx, ny, action ->
                            val mappedAction = if (rightClickMode) {
                                when (action) {
                                    VirtualDisplayServer.WM_LBUTTONDOWN -> VirtualDisplayServer.WM_RBUTTONDOWN
                                    VirtualDisplayServer.WM_LBUTTONUP -> VirtualDisplayServer.WM_RBUTTONUP
                                    else -> action
                                }
                            } else action
                            onPointerEvent(nx, ny, mappedAction)
                        },
                        onGpuInfoReady = onGpuReady,
                        renderRevision = state.displayRevision,
                        gpuFrameCount = state.gpuFrameCount,
                        modifier = Modifier
                            .fillMaxWidth()
                            .aspectRatio(640f / 440f)
                            .background(SiliconObsidian)
                            .semantics { contentDescription = displayCd }
                            .testTag("win32_gdi_canvas")
                    )

                    // Virtual Win32 Holdable Game & Desktop Key Injection Bar
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState())
                            .padding(horizontal = 10.dp, vertical = 6.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        FilterChip(
                            selected = rightClickMode,
                            onClick = { rightClickMode = !rightClickMode },
                            label = {
                                Text(
                                    stringResource(R.string.action_right_click),
                                    style = MaterialTheme.typography.labelSmall
                                )
                            },
                            leadingIcon = {
                                Icon(
                                    imageVector = Icons.Filled.Mouse,
                                    contentDescription = stringResource(R.string.cd_toggle_right_click),
                                    modifier = Modifier.size(16.dp)
                                )
                            },
                            colors = FilterChipDefaults.filterChipColors(
                                containerColor = SiliconSurfaceElevated,
                                labelColor = TextSecondary,
                                selectedContainerColor = CyanPulseContainer,
                                selectedLabelColor = CyanPulse,
                                selectedLeadingIconColor = CyanPulse
                            ),
                            border = BorderStroke(1.dp, if (rightClickMode) CyanPulse else SiliconBorder),
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("right_click_mode_toggle")
                        )

                        FilterChip(
                            selected = showGuiKeyboardBar,
                            onClick = { showGuiKeyboardBar = !showGuiKeyboardBar },
                            label = {
                                Text(
                                    stringResource(R.string.action_keyboard),
                                    style = MaterialTheme.typography.labelSmall
                                )
                            },
                            leadingIcon = {
                                Icon(
                                    imageVector = Icons.Filled.Keyboard,
                                    contentDescription = stringResource(R.string.cd_toggle_gui_keyboard),
                                    modifier = Modifier.size(16.dp)
                                )
                            },
                            colors = FilterChipDefaults.filterChipColors(
                                containerColor = SiliconSurfaceElevated,
                                labelColor = TextSecondary,
                                selectedContainerColor = CyanPulseContainer,
                                selectedLabelColor = CyanPulse,
                                selectedLeadingIconColor = CyanPulse
                            ),
                            border = BorderStroke(1.dp, if (showGuiKeyboardBar) CyanPulse else SiliconBorder),
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("gui_text_toggle")
                        )

                        val keys = listOf(
                            Triple("ESC", 0x1B, 27) to "esc",
                            Triple("~", 0xC0, '`'.code) to "tilde",
                            Triple("TAB", 0x09, 9) to "tab",
                            Triple("W", 0x57, 'w'.code) to "w",
                            Triple("A", 0x41, 'a'.code) to "a",
                            Triple("S", 0x53, 's'.code) to "s",
                            Triple("D", 0x44, 'd'.code) to "d",
                            Triple("CTRL", 0x11, null) to "ctrl",
                            Triple("SHIFT", 0x10, null) to "shift",
                            Triple("SPACE", 0x20, 32) to "space",
                            Triple("ENTER", 0x0D, 13) to "enter",
                            Triple("←", 0x25, null) to "left",
                            Triple("↑", 0x26, null) to "up",
                            Triple("→", 0x27, null) to "right",
                            Triple("↓", 0x28, null) to "down",
                        )
                        keys.forEach { (spec, tag) ->
                            val (label, vk, ch) = spec
                            HoldableWin32KeyButton(
                                label = label,
                                vkCode = vk,
                                charCode = ch,
                                onKeyDown = onVirtualKeyDown,
                                onKeyUp = onVirtualKeyUp,
                                modifier = Modifier.testTag("vk_key_$tag")
                            )
                        }
                    }

                    if (showGuiKeyboardBar) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 10.dp, end = 10.dp, bottom = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedTextField(
                                value = guiTextDraft,
                                onValueChange = { guiTextDraft = it },
                                placeholder = {
                                    Text(
                                        stringResource(R.string.placeholder_gui_text),
                                        style = MaterialTheme.typography.bodyMedium
                                    )
                                },
                                singleLine = true,
                                colors = OutlinedTextFieldDefaults.colors(
                                    focusedBorderColor = CyanPulse,
                                    unfocusedBorderColor = SiliconBorder,
                                    focusedTextColor = TextPrimary,
                                    unfocusedTextColor = TextPrimary
                                ),
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("gui_text_input")
                            )
                            IconButton(
                                onClick = {
                                    if (guiTextDraft.isNotEmpty()) {
                                        onSendGuiText(guiTextDraft)
                                        guiTextDraft = ""
                                    }
                                },
                                modifier = Modifier
                                    .size(48.dp)
                                    .clip(RoundedCornerShape(12.dp))
                                    .background(CyanPulseContainer)
                                    .testTag("gui_text_send")
                            ) {
                                Icon(
                                    imageVector = Icons.AutoMirrored.Filled.Send,
                                    contentDescription = stringResource(R.string.cd_send_gui_text),
                                    tint = CyanPulse
                                )
                            }
                        }
                    }
                }
            }
        }

        // Win32 Console Terminal (stdout + stdin)
        Surface(
            color = SiliconObsidian,
            shape = RoundedCornerShape(14.dp),
            border = BorderStroke(1.dp, SiliconBorder),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(12.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Filled.Terminal,
                            contentDescription = null,
                            tint = EmeraldKernel,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = "Win32 Console (CUI / Kernel Log)",
                            style = MaterialTheme.typography.titleSmall,
                            color = TextPrimary
                        )
                    }
                    if (state.vmStatus == VmStatus.WAITING_INPUT) {
                        Text(
                            text = "AWAITING STDIN",
                            style = MaterialTheme.typography.labelSmall,
                            color = AmberRegister
                        )
                    }
                }

                Spacer(modifier = Modifier.height(8.dp))

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 140.dp, max = 260.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(SiliconSurface)
                        .border(1.dp, SiliconBorder.copy(alpha = 0.6f), RoundedCornerShape(8.dp))
                        .verticalScroll(consoleScroll)
                        .padding(10.dp)
                        .testTag("console_output_box")
                ) {
                    Text(
                        text = state.consoleOutput.ifEmpty { "Ready. Tap any built-in .exe or open an external .exe to run." },
                        fontFamily = JetBrainsMonoFamily,
                        style = MaterialTheme.typography.labelMedium,
                        color = if (state.consoleOutput.isEmpty()) TextMuted else EmeraldKernel
                    )
                }

                Spacer(modifier = Modifier.height(10.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = stdinDraft,
                        onValueChange = { stdinDraft = it },
                        placeholder = {
                            Text("Send stdin line to console...", style = MaterialTheme.typography.bodyMedium)
                        },
                        singleLine = true,
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = CyanPulse,
                            unfocusedBorderColor = SiliconBorder,
                            focusedTextColor = TextPrimary,
                            unfocusedTextColor = TextPrimary
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .testTag("console_stdin_input")
                    )
                    IconButton(
                        onClick = {
                            if (stdinDraft.isNotEmpty()) {
                                onSendConsoleInput(stdinDraft)
                                stdinDraft = ""
                            }
                        },
                        modifier = Modifier
                            .size(48.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(CyanPulse.copy(alpha = 0.18f))
                            .testTag("console_stdin_send")
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.Send,
                            contentDescription = stringResource(R.string.cd_send_console_input),
                            tint = CyanPulse
                        )
                    }
                }
            }
        }
    }

    // Native Win32 MessageBox Modal
    state.pendingMessageBox?.let { box ->
        val type = box.flags and 0xF
        AlertDialog(
            onDismissRequest = { onRespondMessageBox(VirtualDisplayServer.IDOK) },
            containerColor = SiliconSurfaceElevated,
            titleContentColor = TextPrimary,
            textContentColor = TextSecondary,
            title = { Text(box.title.ifBlank { "Win32 MessageBox" }) },
            text = { Text(box.text) },
            confirmButton = {
                TextButton(
                    onClick = {
                        onRespondMessageBox(
                            if (type == 4 || type == 3) VirtualDisplayServer.IDYES else VirtualDisplayServer.IDOK
                        )
                    }
                ) {
                    Text(if (type == 4 || type == 3) "Yes" else "OK", color = CyanPulse)
                }
            },
            dismissButton = if (type == 1 || type == 4 || type == 3) {
                {
                    TextButton(
                        onClick = {
                            onRespondMessageBox(
                                if (type == 4 || type == 3) VirtualDisplayServer.IDNO else VirtualDisplayServer.IDCANCEL
                            )
                        }
                    ) {
                        Text(if (type == 4 || type == 3) "No" else "Cancel", color = TextSecondary)
                    }
                }
            } else null
        )
    }
}

@Composable
private fun HoldableWin32KeyButton(
    label: String,
    vkCode: Int,
    charCode: Int?,
    onKeyDown: (Int, Int?) -> Unit,
    onKeyUp: (Int) -> Unit,
    modifier: Modifier = Modifier
) {
    var pressed by remember { mutableStateOf(false) }
    Surface(
        color = if (pressed) CyanPulseContainer else SiliconSurfaceElevated,
        shape = RoundedCornerShape(10.dp),
        border = BorderStroke(1.dp, if (pressed) CyanPulse else SiliconBorder),
        modifier = modifier
            .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
            .pointerInput(vkCode, charCode) {
                awaitEachGesture {
                    awaitFirstDown(requireUnconsumed = false)
                    pressed = true
                    onKeyDown(vkCode, charCode)
                    waitForUpOrCancellation()
                    pressed = false
                    onKeyUp(vkCode)
                }
            }
    ) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp)
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = if (pressed) CyanPulse else TextPrimary,
                maxLines = 1
            )
        }
    }
}
