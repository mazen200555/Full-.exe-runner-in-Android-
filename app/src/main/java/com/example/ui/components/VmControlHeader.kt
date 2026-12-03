package com.example.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.SkipNext
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.ui.theme.AmberRegister
import com.example.ui.theme.CyanPulse
import com.example.ui.theme.EmeraldKernel
import com.example.ui.theme.RoseFault
import com.example.ui.theme.SiliconBorder
import com.example.ui.theme.SiliconSurface
import com.example.ui.theme.SiliconSurfaceElevated
import com.example.ui.theme.TextMuted
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary
import com.example.vm.ExeCoreUiState
import com.example.vm.VmStatus

@Composable
fun VmControlHeader(
    state: ExeCoreUiState,
    onRunPause: () -> Unit,
    onStep: () -> Unit,
    onReset: () -> Unit,
    onOpenExePicker: () -> Unit,
    modifier: Modifier = Modifier
) {
    val statusColor by animateColorAsState(
        targetValue = when (state.vmStatus) {
            VmStatus.RUNNING -> EmeraldKernel
            VmStatus.PAUSED, VmStatus.WAITING_INPUT, VmStatus.WAITING_DIALOG -> AmberRegister
            VmStatus.FAULTED -> RoseFault
            VmStatus.READY -> CyanPulse
            VmStatus.EXITED, VmStatus.IDLE -> TextMuted
        },
        label = "status_led"
    )

    val statusText = when (state.vmStatus) {
        VmStatus.IDLE -> "IDLE"
        VmStatus.READY -> "READY"
        VmStatus.RUNNING -> "RUNNING"
        VmStatus.PAUSED -> "PAUSED"
        VmStatus.WAITING_INPUT -> "STDIN"
        VmStatus.WAITING_DIALOG -> "MODAL"
        VmStatus.EXITED -> "EXIT ${state.cpu.exitCode ?: 0}"
        VmStatus.FAULTED -> "FAULT"
    }

    Surface(
        modifier = modifier.fillMaxWidth(),
        color = SiliconSurface,
        tonalElevation = 2.dp
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .border(width = 1.dp, color = SiliconBorder.copy(alpha = 0.5f))
                .padding(horizontal = 14.dp, vertical = 10.dp)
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
                    Box(
                        modifier = Modifier
                            .size(10.dp)
                            .clip(CircleShape)
                            .background(statusColor)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = state.loadedFileName,
                            style = MaterialTheme.typography.titleMedium,
                            color = TextPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                text = statusText,
                                style = MaterialTheme.typography.labelSmall,
                                color = statusColor
                            )
                            Text(
                                text = "• ${state.subsystemLabel}",
                                style = MaterialTheme.typography.labelSmall,
                                color = TextSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = "• ${state.cpu.instructionsExecuted} ops",
                                style = MaterialTheme.typography.labelSmall,
                                color = TextMuted
                            )
                        }
                    }
                }

                Spacer(modifier = Modifier.width(8.dp))

                OutlinedButton(
                    onClick = onOpenExePicker,
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, CyanPulse.copy(alpha = 0.5f)),
                    modifier = Modifier
                        .height(48.dp)
                        .testTag("open_exe_button")
                ) {
                    Icon(
                        imageVector = Icons.Filled.FolderOpen,
                        contentDescription = stringResource(R.string.cd_open_exe_file),
                        tint = CyanPulse,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = stringResource(R.string.action_load_exe),
                        style = MaterialTheme.typography.labelMedium,
                        color = CyanPulse
                    )
                }
            }

            Spacer(modifier = Modifier.height(8.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                val isRunning = state.vmStatus == VmStatus.RUNNING
                FilledTonalIconButton(
                    onClick = onRunPause,
                    colors = IconButtonDefaults.filledTonalIconButtonColors(
                        containerColor = if (isRunning) AmberRegister.copy(alpha = 0.22f) else EmeraldKernel.copy(alpha = 0.22f),
                        contentColor = if (isRunning) AmberRegister else EmeraldKernel
                    ),
                    modifier = Modifier
                        .size(48.dp)
                        .testTag("run_pause_button")
                ) {
                    Icon(
                        imageVector = if (isRunning) Icons.Filled.Pause else Icons.Filled.PlayArrow,
                        contentDescription = stringResource(if (isRunning) R.string.cd_pause_program else R.string.cd_run_program)
                    )
                }

                FilledTonalIconButton(
                    onClick = onStep,
                    colors = IconButtonDefaults.filledTonalIconButtonColors(
                        containerColor = SiliconSurfaceElevated,
                        contentColor = CyanPulse
                    ),
                    modifier = Modifier
                        .size(48.dp)
                        .testTag("step_button")
                ) {
                    Icon(
                        imageVector = Icons.Filled.SkipNext,
                        contentDescription = stringResource(R.string.cd_step_instruction)
                    )
                }

                FilledTonalIconButton(
                    onClick = onReset,
                    colors = IconButtonDefaults.filledTonalIconButtonColors(
                        containerColor = SiliconSurfaceElevated,
                        contentColor = TextSecondary
                    ),
                    modifier = Modifier
                        .size(48.dp)
                        .testTag("reset_button")
                ) {
                    Icon(
                        imageVector = Icons.Filled.Refresh,
                        contentDescription = stringResource(R.string.cd_reset_vm)
                    )
                }

                Spacer(modifier = Modifier.weight(1f))

                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = SiliconSurfaceElevated,
                    border = BorderStroke(1.dp, SiliconBorder)
                ) {
                    Text(
                        text = "EIP 0x%08X".format(state.cpu.eip),
                        style = MaterialTheme.typography.labelMedium,
                        color = CyanPulse,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp)
                    )
                }
            }
        }
    }
}
