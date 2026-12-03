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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.core.kernel.VirtualFileSystem
import com.example.ui.theme.AmberRegister
import com.example.ui.theme.CyanPulse
import com.example.ui.theme.EmeraldKernel
import com.example.ui.theme.RoseFault
import com.example.ui.theme.SiliconBorder
import com.example.ui.theme.SiliconObsidian
import com.example.ui.theme.SiliconSurface
import com.example.ui.theme.SiliconSurfaceElevated
import com.example.ui.theme.TextMuted
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary
import com.example.vm.ExeCoreUiState

@Composable
fun KernelVfsScreen(
    state: ExeCoreUiState,
    onCreateVfsFile: (String, String) -> Unit,
    onDeleteVfsFile: (String) -> Unit,
    onRunVfsExe: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    var mode by remember { mutableIntStateOf(0) } // 0=Syscalls, 1=Virtual C:\
    var dllFilter by remember { mutableStateOf("ALL") }
    var showCreateDialog by remember { mutableStateOf(false) }
    var previewFile by remember { mutableStateOf<VirtualFileSystem.VfsFile?>(null) }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
            listOf("Win32 Syscalls (${state.syscallTrace.size})", "Drive C:\\ (${state.vfsEntries.size})").forEachIndexed { i, lbl ->
                SegmentedButton(
                    selected = mode == i,
                    onClick = { mode = i },
                    shape = SegmentedButtonDefaults.itemShape(index = i, count = 2),
                    colors = SegmentedButtonDefaults.colors(
                        activeContainerColor = CyanPulse.copy(alpha = 0.2f),
                        activeContentColor = CyanPulse,
                        inactiveContainerColor = SiliconSurface,
                        inactiveContentColor = TextSecondary
                    )
                ) {
                    Text(lbl, style = MaterialTheme.typography.labelMedium)
                }
            }
        }

        if (mode == 0) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                listOf("ALL", "kernel32", "user32", "gdi32", "msvcrt").forEach { dll ->
                    FilterChip(
                        selected = dllFilter == dll,
                        onClick = { dllFilter = dll },
                        label = { Text(dll, style = MaterialTheme.typography.labelSmall) },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = CyanPulse.copy(alpha = 0.2f),
                            selectedLabelColor = CyanPulse
                        )
                    )
                }
            }

            val filtered = remember(state.syscallTrace, dllFilter) {
                if (dllFilter == "ALL") state.syscallTrace
                else state.syscallTrace.filter { it.dll.lowercase().startsWith(dllFilter) }
            }

            if (filtered.isEmpty()) {
                Surface(
                    color = SiliconSurface,
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, SiliconBorder),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "No Win32 API calls captured yet. Run a program from Display to trace kernel calls.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = TextMuted,
                        modifier = Modifier.padding(16.dp)
                    )
                }
            } else {
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.fillMaxSize()
                ) {
                    items(filtered, key = { it.seq }) { entry ->
                        Surface(
                            color = SiliconSurface,
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, SiliconBorder.copy(alpha = 0.7f)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(10.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(
                                        text = "#${entry.seq} ${entry.dll}!${entry.function}",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = CyanPulse,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f)
                                    )
                                    Text(
                                        text = "-> ${entry.returnHex}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = EmeraldKernel
                                    )
                                }
                                if (entry.argsSummary.isNotEmpty()) {
                                    Text(
                                        text = entry.argsSummary,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = TextSecondary,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                        }
                    }
                }
            }
        } else {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "CWD: ${state.currentVfsDir}",
                    style = MaterialTheme.typography.labelSmall,
                    color = TextSecondary,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Button(
                    onClick = { showCreateDialog = true },
                    colors = ButtonDefaults.buttonColors(containerColor = CyanPulse, contentColor = SiliconObsidian),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier
                        .height(44.dp)
                        .testTag("vfs_new_file_button")
                ) {
                    Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                    Text(" New File", style = MaterialTheme.typography.labelMedium)
                }
            }

            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxSize()
            ) {
                items(state.vfsEntries, key = { it.path }) { entry ->
                    val isExe = !entry.isDirectory && entry.displayName.lowercase().endsWith(".exe")
                    Surface(
                        color = SiliconSurfaceElevated,
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, SiliconBorder),
                        onClick = { if (!entry.isDirectory) previewFile = entry },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                imageVector = if (entry.isDirectory) Icons.Filled.Folder else Icons.Filled.Description,
                                contentDescription = null,
                                tint = if (entry.isDirectory) AmberRegister else CyanPulse,
                                modifier = Modifier.size(20.dp)
                            )
                            Column(
                                modifier = Modifier
                                    .weight(1f)
                                    .padding(horizontal = 10.dp)
                            ) {
                                Text(
                                    text = entry.path,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = TextPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = if (entry.isDirectory) "Directory" else "${entry.data.size} bytes",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = TextMuted
                                )
                            }
                            if (isExe) {
                                IconButton(
                                    onClick = { onRunVfsExe(entry.path) },
                                    modifier = Modifier.size(48.dp)
                                ) {
                                    Icon(Icons.Filled.PlayArrow, contentDescription = "Run ${entry.displayName}", tint = EmeraldKernel)
                                }
                            }
                            if (!entry.isDirectory && !entry.path.uppercase().startsWith("C:\\WINDOWS\\SYSTEM32")) {
                                IconButton(
                                    onClick = { onDeleteVfsFile(entry.path) },
                                    modifier = Modifier.size(48.dp)
                                ) {
                                    Icon(Icons.Filled.Delete, contentDescription = "Delete ${entry.displayName}", tint = RoseFault)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showCreateDialog) {
        var fName by remember { mutableStateOf("hello.txt") }
        var fBody by remember { mutableStateOf("Created inside ExeCore Virtual C:\\ Drive") }
        AlertDialog(
            onDismissRequest = { showCreateDialog = false },
            containerColor = SiliconSurfaceElevated,
            title = { Text("Create File in Documents", color = TextPrimary) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = fName,
                        onValueChange = { fName = it },
                        label = { Text("Filename") },
                        singleLine = true
                    )
                    OutlinedTextField(
                        value = fBody,
                        onValueChange = { fBody = it },
                        label = { Text("Content") },
                        minLines = 3
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    onCreateVfsFile(fName, fBody)
                    showCreateDialog = false
                }) {
                    Text("Save", color = CyanPulse)
                }
            },
            dismissButton = {
                TextButton(onClick = { showCreateDialog = false }) {
                    Text("Cancel", color = TextSecondary)
                }
            }
        )
    }

    previewFile?.let { file ->
        val isText = file.data.take(128).none { it == 0.toByte() }
        val previewText = if (isText) {
            file.data.decodeToString().take(2000)
        } else {
            file.data.take(128).joinToString(" ") { "%02X".format(it.toInt() and 0xFF) }
        }
        AlertDialog(
            onDismissRequest = { previewFile = null },
            containerColor = SiliconSurfaceElevated,
            title = { Text(file.displayName, color = TextPrimary) },
            text = {
                Text(
                    text = previewText.ifEmpty { "(empty file)" },
                    style = MaterialTheme.typography.labelSmall,
                    color = TextSecondary
                )
            },
            confirmButton = {
                TextButton(onClick = { previewFile = null }) {
                    Text("Close", color = CyanPulse)
                }
            }
        )
    }
}
