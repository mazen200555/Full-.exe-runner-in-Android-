package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.core.memory.VirtualMemory
import com.example.ui.theme.AmberRegister
import com.example.ui.theme.CyanPulse
import com.example.ui.theme.EmeraldKernel
import com.example.ui.theme.JetBrainsMonoFamily
import com.example.ui.theme.SiliconBorder
import com.example.ui.theme.SiliconObsidian
import com.example.ui.theme.SiliconSurface
import com.example.ui.theme.SiliconSurfaceElevated
import com.example.ui.theme.TextMuted
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary
import com.example.ui.theme.VioletOpcode
import com.example.vm.ExeCoreUiState

@Composable
fun MemoryPeScreen(
    state: ExeCoreUiState,
    onJumpHexAddress: (Long) -> Unit,
    modifier: Modifier = Modifier
) {
    var mode by remember { mutableIntStateOf(0) } // 0=PE Headers, 1=Hex Dump, 2=Page Map
    var addrInput by remember(state.hexDumpAddress) {
        mutableStateOf("0x%08X".format(state.hexDumpAddress))
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
            listOf("PE32 Headers", "Hex Dump", "Page Map").forEachIndexed { index, label ->
                SegmentedButton(
                    selected = mode == index,
                    onClick = { mode = index },
                    shape = SegmentedButtonDefaults.itemShape(index = index, count = 3),
                    colors = SegmentedButtonDefaults.colors(
                        activeContainerColor = CyanPulse.copy(alpha = 0.2f),
                        activeContentColor = CyanPulse,
                        inactiveContainerColor = SiliconSurface,
                        inactiveContentColor = TextSecondary
                    )
                ) {
                    Text(label, style = MaterialTheme.typography.labelMedium)
                }
            }
        }

        when (mode) {
            0 -> {
                val pe = state.parsedPe
                if (pe == null) {
                    BoxEmpty("No PE binary parsed yet.")
                } else {
                    LazyColumn(
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                        modifier = Modifier.fillMaxSize()
                    ) {
                        item {
                            Surface(
                                color = SiliconSurface,
                                shape = RoundedCornerShape(14.dp),
                                border = BorderStroke(1.dp, SiliconBorder),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(
                                    modifier = Modifier.padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    Text("COFF & Optional Header", style = MaterialTheme.typography.titleSmall, color = CyanPulse)
                                    PeKv("File Size", "${pe.rawBytes.size} bytes")
                                    PeKv("Machine", pe.coffHeader.machineName)
                                    PeKv("Format", if (pe.is64Bit) "PE32+ (64-bit)" else "PE32 (32-bit)")
                                    PeKv("Subsystem", pe.optionalHeader.subsystemName)
                                    PeKv("ImageBase", "0x%08X".format(pe.optionalHeader.imageBase))
                                    PeKv("EntryPoint RVA", "0x%08X".format(pe.optionalHeader.addressOfEntryPoint))
                                    PeKv("SizeOfImage", "0x%08X (${pe.optionalHeader.sizeOfImage} B)".format(pe.optionalHeader.sizeOfImage))
                                    PeKv("Sections", "${pe.sections.size}")
                                }
                            }
                        }

                        item {
                            Text("Sections", style = MaterialTheme.typography.titleSmall, color = TextSecondary)
                        }
                        items(pe.sections) { sec ->
                            Surface(
                                color = SiliconSurfaceElevated,
                                shape = RoundedCornerShape(10.dp),
                                border = BorderStroke(1.dp, SiliconBorder),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Row(
                                    modifier = Modifier.padding(10.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column {
                                        Text(sec.name, style = MaterialTheme.typography.labelMedium, color = AmberRegister)
                                        Text(
                                            text = "VA 0x%08X  •  VSize %d B  •  Raw %d B".format(
                                                pe.optionalHeader.imageBase + sec.virtualAddress,
                                                sec.virtualSize,
                                                sec.sizeOfRawData
                                            ),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = TextSecondary
                                        )
                                    }
                                    Surface(
                                        color = CyanPulse.copy(alpha = 0.16f),
                                        shape = RoundedCornerShape(6.dp)
                                    ) {
                                        Text(
                                            text = sec.permissionString,
                                            style = MaterialTheme.typography.labelMedium,
                                            color = CyanPulse,
                                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                                        )
                                    }
                                }
                            }
                        }

                        item {
                            Text("Import Address Table (IAT)", style = MaterialTheme.typography.titleSmall, color = TextSecondary)
                        }
                        items(pe.imports) { dll ->
                            Surface(
                                color = SiliconSurface,
                                shape = RoundedCornerShape(12.dp),
                                border = BorderStroke(1.dp, SiliconBorder),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Text(dll.dllName, style = MaterialTheme.typography.labelMedium, color = EmeraldKernel)
                                    dll.functions.forEach { fn ->
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            horizontalArrangement = Arrangement.SpaceBetween
                                        ) {
                                            Text(
                                                text = "  ${fn.displayName}",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = TextPrimary
                                            )
                                            Text(
                                                text = "Stub 0x%08X".format(fn.boundStubAddress),
                                                style = MaterialTheme.typography.labelSmall,
                                                color = TextMuted
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            1 -> {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    OutlinedTextField(
                        value = addrInput,
                        onValueChange = { addrInput = it },
                        singleLine = true,
                        label = { Text("Virtual Address (Hex)") },
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = CyanPulse,
                            unfocusedBorderColor = SiliconBorder,
                            focusedTextColor = TextPrimary,
                            unfocusedTextColor = TextPrimary
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .testTag("hex_addr_input")
                    )
                    Button(
                        onClick = {
                            val parsed = addrInput.trim().removePrefix("0x").removePrefix("0X").toLongOrNull(16)
                            if (parsed != null) onJumpHexAddress(parsed)
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = CyanPulse, contentColor = SiliconObsidian),
                        modifier = Modifier.height(52.dp)
                    ) {
                        Text("Inspect")
                    }
                }

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    val quickTargets = listOf(
                        "EIP" to state.cpu.eip,
                        "ESP" to (state.cpu.regs[4].toLong() and 0xFFFFFFFFL),
                        ".text" to ((state.parsedPe?.optionalHeader?.imageBase ?: 0x00400000L) + 0x1000L),
                        ".data" to ((state.parsedPe?.optionalHeader?.imageBase ?: 0x00400000L) + 0x2000L),
                        "PEB" to 0x7FFDF000L,
                        "TEB" to 0x7FFDE000L
                    )
                    quickTargets.forEach { (label, addr) ->
                        AssistChip(
                            onClick = { onJumpHexAddress(addr) },
                            label = { Text(label, style = MaterialTheme.typography.labelSmall) },
                            colors = AssistChipDefaults.assistChipColors(
                                containerColor = SiliconSurfaceElevated,
                                labelColor = CyanPulse
                            ),
                            border = BorderStroke(1.dp, SiliconBorder)
                        )
                    }
                }

                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                    modifier = Modifier.fillMaxSize()
                ) {
                    val bytes = state.hexDumpBytes
                    val rows = bytes.size / 8
                    items(rows) { r ->
                        val rowAddr = state.hexDumpAddress + r * 8L
                        val slice = bytes.copyOfRange(r * 8, r * 8 + 8)
                        val hexStr = slice.joinToString(" ") { "%02X".format(it.toInt() and 0xFF) }
                        val asciiStr = slice.map { b ->
                            val c = b.toInt() and 0xFF
                            if (c in 32..126) c.toChar() else '.'
                        }.joinToString("")
                        Surface(
                            color = SiliconSurface,
                            shape = RoundedCornerShape(6.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = "%08X".format(rowAddr),
                                    fontFamily = JetBrainsMonoFamily,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = CyanPulse
                                )
                                Text(
                                    text = hexStr,
                                    fontFamily = JetBrainsMonoFamily,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = TextPrimary
                                )
                                Text(
                                    text = asciiStr,
                                    fontFamily = JetBrainsMonoFamily,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = AmberRegister
                                )
                            }
                        }
                    }
                }
            }

            else -> {
                val heapPair = state.heapStats
                Surface(
                    color = SiliconSurface,
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, SiliconBorder),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = "Committed Pages: ${state.mappedPagesCount} (${state.mappedPagesCount * 4} KB)",
                            style = MaterialTheme.typography.labelMedium,
                            color = CyanPulse
                        )
                        Text(
                            text = "Heap: ${heapPair.first} blks / ${heapPair.second} B",
                            style = MaterialTheme.typography.labelMedium,
                            color = AmberRegister
                        )
                    }
                }
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxSize()
                ) {
                    items(state.memoryRegions) { reg ->
                        val pStr = buildString {
                            append(if ((reg.protection and VirtualMemory.PROT_READ) != 0) 'R' else '-')
                            append(if ((reg.protection and VirtualMemory.PROT_WRITE) != 0) 'W' else '-')
                            append(if ((reg.protection and VirtualMemory.PROT_EXEC) != 0) 'X' else '-')
                        }
                        Surface(
                            color = SiliconSurfaceElevated,
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, SiliconBorder),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier.padding(10.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column {
                                    Text(reg.tag, style = MaterialTheme.typography.labelMedium, color = VioletOpcode)
                                    Text(
                                        text = "0x%08X - 0x%08X (%d KB)".format(
                                            reg.baseAddress,
                                            reg.baseAddress + reg.size,
                                            reg.size / 1024
                                        ),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = TextSecondary
                                    )
                                }
                                Text(pStr, style = MaterialTheme.typography.labelMedium, color = EmeraldKernel)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PeKv(key: String, value: String) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(key, style = MaterialTheme.typography.labelSmall, color = TextMuted)
        Text(value, style = MaterialTheme.typography.labelMedium, color = TextPrimary)
    }
}

@Composable
private fun BoxEmpty(msg: String) {
    Surface(
        color = SiliconSurface,
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, SiliconBorder),
        modifier = Modifier.fillMaxWidth()
    ) {
        Text(msg, style = MaterialTheme.typography.bodyMedium, color = TextMuted, modifier = Modifier.padding(16.dp))
    }
}
