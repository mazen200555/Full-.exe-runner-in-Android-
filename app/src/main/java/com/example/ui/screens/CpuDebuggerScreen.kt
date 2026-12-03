package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.core.cpu.CpuState
import com.example.ui.theme.AmberRegister
import com.example.ui.theme.CyanPulse
import com.example.ui.theme.EmeraldKernel
import com.example.ui.theme.RoseFault
import com.example.ui.theme.SiliconBorder
import com.example.ui.theme.SiliconObsidian
import com.example.ui.theme.SiliconSurface
import com.example.ui.theme.SiliconSurfaceElevated
import com.example.ui.theme.SiliconSurfaceHighest
import com.example.ui.theme.TextMuted
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary
import com.example.ui.theme.VioletOpcode
import com.example.vm.ExeCoreUiState

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun CpuDebuggerScreen(
    state: ExeCoreUiState,
    onStepOne: () -> Unit,
    onStepTen: () -> Unit,
    onToggleBreakpoint: (Long) -> Unit,
    modifier: Modifier = Modifier
) {
    val cpu = state.cpu

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Debugger Action Row
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Button(
                    onClick = onStepOne,
                    colors = ButtonDefaults.buttonColors(containerColor = CyanPulse, contentColor = SiliconObsidian),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier
                        .height(48.dp)
                        .testTag("debug_step_one")
                ) {
                    Text("Step 1", style = MaterialTheme.typography.titleSmall)
                }
                OutlinedButton(
                    onClick = onStepTen,
                    border = BorderStroke(1.dp, CyanPulse),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier
                        .height(48.dp)
                        .testTag("debug_step_ten")
                ) {
                    Text("Step 10", color = CyanPulse, style = MaterialTheme.typography.titleSmall)
                }
                Spacer(modifier = Modifier.weight(1f))
                Column(horizontalAlignment = Alignment.End) {
                    Text(
                        text = "${cpu.instructionsExecuted} insns",
                        style = MaterialTheme.typography.labelMedium,
                        color = TextPrimary
                    )
                    Text(
                        text = "${cpu.syscallsDispatched} Win32 calls",
                        style = MaterialTheme.typography.labelSmall,
                        color = EmeraldKernel
                    )
                }
            }
        }

        // IA-32 Register Bank
        item {
            Surface(
                color = SiliconSurface,
                shape = RoundedCornerShape(14.dp),
                border = BorderStroke(1.dp, SiliconBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("IA-32 Registers", style = MaterialTheme.typography.titleSmall, color = TextSecondary)
                    val entries = listOf(
                        "EAX" to cpu.regs[CpuState.EAX],
                        "EBX" to cpu.regs[CpuState.EBX],
                        "ECX" to cpu.regs[CpuState.ECX],
                        "EDX" to cpu.regs[CpuState.EDX],
                        "ESI" to cpu.regs[CpuState.ESI],
                        "EDI" to cpu.regs[CpuState.EDI],
                        "EBP" to cpu.regs[CpuState.EBP],
                        "ESP" to cpu.regs[CpuState.ESP]
                    )
                    entries.chunked(2).forEachIndexed { rowIdx, pair ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            pair.forEachIndexed { colIdx, (name, value) ->
                                val regIndex = when (name) {
                                    "EAX" -> 0; "ECX" -> 1; "EDX" -> 2; "EBX" -> 3
                                    "ESP" -> 4; "EBP" -> 5; "ESI" -> 6; else -> 7
                                }
                                val changed = (cpu.modifiedRegMask and (1 shl regIndex)) != 0
                                Surface(
                                    color = if (changed) AmberRegister.copy(alpha = 0.14f) else SiliconSurfaceElevated,
                                    shape = RoundedCornerShape(8.dp),
                                    border = BorderStroke(1.dp, if (changed) AmberRegister else SiliconBorder.copy(alpha = 0.6f)),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Row(
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp),
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Text(name, style = MaterialTheme.typography.labelMedium, color = AmberRegister)
                                        Text(
                                            text = "0x%08X".format(value),
                                            style = MaterialTheme.typography.labelMedium,
                                            color = TextPrimary
                                        )
                                    }
                                }
                            }
                        }
                    }

                    // EIP & FS Base + EFLAGS
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Surface(
                            color = CyanPulse.copy(alpha = 0.12f),
                            shape = RoundedCornerShape(8.dp),
                            border = BorderStroke(1.dp, CyanPulse.copy(alpha = 0.5f)),
                            modifier = Modifier.weight(1f)
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text("EIP", style = MaterialTheme.typography.labelMedium, color = CyanPulse)
                                Text("0x%08X".format(cpu.eip), style = MaterialTheme.typography.labelMedium, color = TextPrimary)
                            }
                        }
                        Surface(
                            color = SiliconSurfaceElevated,
                            shape = RoundedCornerShape(8.dp),
                            border = BorderStroke(1.dp, SiliconBorder.copy(alpha = 0.6f)),
                            modifier = Modifier.weight(1f)
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text("FS:TEB", style = MaterialTheme.typography.labelMedium, color = VioletOpcode)
                                Text("0x%08X".format(cpu.fsBase), style = MaterialTheme.typography.labelMedium, color = TextPrimary)
                            }
                        }
                    }

                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        val flags = listOf(
                            "CF" to CpuState.FLAG_CF,
                            "PF" to CpuState.FLAG_PF,
                            "AF" to CpuState.FLAG_AF,
                            "ZF" to CpuState.FLAG_ZF,
                            "SF" to CpuState.FLAG_SF,
                            "DF" to CpuState.FLAG_DF,
                            "OF" to CpuState.FLAG_OF
                        )
                        flags.forEach { (label, mask) ->
                            val active = cpu.flag(mask)
                            Surface(
                                color = if (active) EmeraldKernel.copy(alpha = 0.22f) else SiliconSurfaceElevated,
                                shape = RoundedCornerShape(6.dp),
                                border = BorderStroke(1.dp, if (active) EmeraldKernel else SiliconBorder)
                            ) {
                                Text(
                                    text = "$label:${if (active) 1 else 0}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = if (active) EmeraldKernel else TextMuted,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                                )
                            }
                        }
                    }
                }
            }
        }

        // Live Disassembly View
        item {
            Text(
                text = "Live Disassembly (Tap row to toggle breakpoint)",
                style = MaterialTheme.typography.titleSmall,
                color = TextSecondary
            )
        }

        items(state.disassembly, key = { it.address }) { ins ->
            val isCurrent = ins.address == cpu.eip
            val hasBp = state.breakpoints.contains(ins.address)
            Surface(
                color = when {
                    isCurrent -> CyanPulse.copy(alpha = 0.14f)
                    hasBp -> RoseFault.copy(alpha = 0.14f)
                    else -> SiliconSurface
                },
                shape = RoundedCornerShape(8.dp),
                border = BorderStroke(
                    1.dp,
                    if (isCurrent) CyanPulse else SiliconBorder.copy(alpha = 0.45f)
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onToggleBreakpoint(ins.address) }
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        modifier = Modifier
                            .size(10.dp)
                            .clip(CircleShape)
                            .background(
                                when {
                                    hasBp -> RoseFault
                                    isCurrent -> CyanPulse
                                    else -> SiliconSurfaceHighest
                                }
                            )
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "%08X".format(ins.address),
                        style = MaterialTheme.typography.labelSmall,
                        color = if (isCurrent) CyanPulse else TextMuted
                    )
                    Spacer(modifier = Modifier.width(10.dp))
                    Text(
                        text = ins.mnemonic.padEnd(7),
                        style = MaterialTheme.typography.labelMedium,
                        color = VioletOpcode
                    )
                    Text(
                        text = ins.operands,
                        style = MaterialTheme.typography.labelMedium,
                        color = TextPrimary,
                        modifier = Modifier.weight(1f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    ins.comment?.let { c ->
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = "; $c",
                            style = MaterialTheme.typography.labelSmall,
                            color = EmeraldKernel,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }

        // Stack Frame Inspector
        item {
            Surface(
                color = SiliconSurface,
                shape = RoundedCornerShape(14.dp),
                border = BorderStroke(1.dp, SiliconBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Stack [ESP]", style = MaterialTheme.typography.titleSmall, color = TextSecondary)
                    Spacer(modifier = Modifier.height(2.dp))
                    state.stackSlots.forEach { slot ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = "0x%08X (${slot.offsetLabel})".format(slot.address),
                                style = MaterialTheme.typography.labelSmall,
                                color = TextMuted
                            )
                            Text(
                                text = "0x%08X".format(slot.value),
                                style = MaterialTheme.typography.labelMedium,
                                color = AmberRegister
                            )
                        }
                    }
                }
            }
        }
    }
}
