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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.R
import com.example.core.assembler.BuiltInExeCatalog
import com.example.ui.theme.CyanPulse
import com.example.ui.theme.EmeraldKernel
import com.example.ui.theme.JetBrainsMonoFamily
import com.example.ui.theme.RoseFault
import com.example.ui.theme.SiliconBorder
import com.example.ui.theme.SiliconObsidian
import com.example.ui.theme.SiliconSurface
import com.example.ui.theme.SiliconSurfaceElevated
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary
import com.example.vm.ExeCoreUiState

@Composable
fun StudioScreen(
    state: ExeCoreUiState,
    onSourceChanged: (String) -> Unit,
    onLoadPreset: (BuiltInExeCatalog.BuiltInProgram) -> Unit,
    onAssembleAndRun: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    var outputExeName by remember { mutableStateOf("my_app.exe") }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(
            text = "IA-32 x86 Assembler -> Real PE32 (.exe) Builder",
            style = MaterialTheme.typography.titleMedium,
            color = TextPrimary
        )

        // Preset loader chips
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            BuiltInExeCatalog.programs.forEach { prog ->
                AssistChip(
                    onClick = {
                        outputExeName = prog.fileName
                        onLoadPreset(prog)
                    },
                    label = { Text(prog.fileName, style = MaterialTheme.typography.labelSmall) },
                    colors = AssistChipDefaults.assistChipColors(
                        containerColor = SiliconSurfaceElevated,
                        labelColor = CyanPulse
                    ),
                    border = BorderStroke(1.dp, SiliconBorder)
                )
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            OutlinedTextField(
                value = outputExeName,
                onValueChange = { outputExeName = it },
                label = { Text("Output .exe") },
                singleLine = true,
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = CyanPulse,
                    unfocusedBorderColor = SiliconBorder,
                    focusedTextColor = TextPrimary,
                    unfocusedTextColor = TextPrimary
                ),
                modifier = Modifier.weight(1f)
            )

            Button(
                onClick = { onAssembleAndRun(outputExeName) },
                colors = ButtonDefaults.buttonColors(
                    containerColor = EmeraldKernel,
                    contentColor = SiliconObsidian
                ),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier
                    .height(52.dp)
                    .testTag("studio_assemble_run")
            ) {
                Icon(
                    imageVector = Icons.Filled.Build,
                    contentDescription = stringResource(R.string.cd_assemble_run)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text("Build & Run", style = MaterialTheme.typography.titleSmall)
            }
        }

        val isErr = state.studioStatus.startsWith("Assembly error")
        Surface(
            color = if (isErr) RoseFault.copy(alpha = 0.14f) else SiliconSurfaceElevated,
            shape = RoundedCornerShape(10.dp),
            border = BorderStroke(1.dp, if (isErr) RoseFault else SiliconBorder),
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(
                text = state.studioStatus,
                style = MaterialTheme.typography.labelMedium,
                color = if (isErr) RoseFault else CyanPulse,
                modifier = Modifier.padding(10.dp)
            )
        }

        OutlinedTextField(
            value = state.studioSource,
            onValueChange = onSourceChanged,
            textStyle = TextStyle(
                fontFamily = JetBrainsMonoFamily,
                fontSize = 12.sp,
                lineHeight = 17.sp,
                color = TextPrimary
            ),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = CyanPulse,
                unfocusedBorderColor = SiliconBorder,
                focusedContainerColor = SiliconSurface,
                unfocusedContainerColor = SiliconSurface
            ),
            minLines = 14,
            maxLines = 22,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("studio_asm_editor")
        )

        if (state.studioListing.isNotEmpty()) {
            Surface(
                color = SiliconSurface,
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, SiliconBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Generated Machine Code Listing", style = MaterialTheme.typography.titleSmall, color = TextSecondary)
                    state.studioListing.take(24).forEach { line ->
                        Text(
                            text = line,
                            fontFamily = JetBrainsMonoFamily,
                            style = MaterialTheme.typography.labelSmall,
                            color = TextPrimary
                        )
                    }
                }
            }
        }
    }
}
