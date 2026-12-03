package com.example.vm

import android.app.Application
import android.content.Context
import android.graphics.Bitmap
import android.net.Uri
import android.provider.OpenableColumns
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.core.assembler.BuiltInExeCatalog
import com.example.core.assembler.X86PeAssembler
import com.example.core.cpu.CpuSnapshot
import com.example.core.cpu.CpuState
import com.example.core.cpu.DisasmInstruction
import com.example.core.cpu.X86Cpu
import com.example.core.cpu.X86Disassembler
import com.example.core.gpu.GpuCommandStream
import com.example.core.kernel.VirtualAudioServer
import com.example.core.kernel.VirtualDisplayServer
import com.example.core.kernel.VirtualFileSystem
import com.example.core.kernel.VirtualHeap
import com.example.core.kernel.Win32Kernel
import com.example.core.memory.VirtualMemory
import com.example.core.pe.LoadedPeImage
import com.example.core.pe.PeLoader
import com.example.core.pe.ParsedPeFile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.File

enum class MainTab {
    DISPLAY,
    CPU,
    MEMORY,
    KERNEL,
    STUDIO
}

enum class VmStatus {
    IDLE,
    READY,
    RUNNING,
    PAUSED,
    WAITING_INPUT,
    WAITING_DIALOG,
    EXITED,
    FAULTED
}

data class StackSlot(
    val address: Long,
    val offsetLabel: String,
    val value: Int
)

data class ExeCoreUiState(
    val activeTab: MainTab = MainTab.DISPLAY,
    val vmStatus: VmStatus = VmStatus.IDLE,
    val loadedFileName: String = "No executable loaded",
    val subsystemLabel: String = "—",
    val isGuiApp: Boolean = false,
    val hasGuiDisplay: Boolean = false,
    val windowTitle: String = "ExeCore Win32 Display",
    val displayBitmap: Bitmap? = null,
    val displayRevision: Long = 0L,
    val pendingMessageBox: VirtualDisplayServer.ActiveMessageBox? = null,
    val consoleOutput: String = "",
    val cpu: CpuSnapshot = CpuSnapshot(),
    val disassembly: List<DisasmInstruction> = emptyList(),
    val stackSlots: List<StackSlot> = emptyList(),
    val breakpoints: Set<Long> = emptySet(),
    val parsedPe: ParsedPeFile? = null,
    val memoryRegions: List<VirtualMemory.MemoryRegion> = emptyList(),
    val hexDumpAddress: Long = 0x00401000L,
    val hexDumpBytes: ByteArray = ByteArray(256),
    val mappedPagesCount: Int = 0,
    val heapStats: Pair<Int, Int> = 0 to 0,
    val syscallTrace: List<Win32Kernel.SyscallTraceEntry> = emptyList(),
    val vfsEntries: List<VirtualFileSystem.VfsFile> = emptyList(),
    val currentVfsDir: String = "C:\\Users\\ExeCore\\Documents",
    val studioSource: String = BuiltInExeCatalog.programs.first().asmSource,
    val studioStatus: String = "Ready to assemble IA-32 source into PE32 (.exe)",
    val studioListing: List<String> = emptyList(),
    val gpuRenderer: String = "OpenGL ES 2.0 GPU",
    val gpuActiveApi: String = "GDI Compositor",
    val gpuFrameCount: Long = 0L,
    val gpuDrawCalls: Long = 0L,
    val gpuVertices: Long = 0L,
    val audioActive: Boolean = false,
    val audioVoices: Int = 0,
    val audioBackendLabel: String = "Audio Idle",
    val errorBanner: String? = null
)

class ExeCoreViewModel(application: Application) : AndroidViewModel(application) {

    private val memory = VirtualMemory(enforcePermissions = false)
    private val vfs = VirtualFileSystem(File(application.filesDir, "vfs"))
    private val heap = VirtualHeap(memory)
    private val display = VirtualDisplayServer(width = 640, height = 440)
    private val gpu = GpuCommandStream()
    private val audio = VirtualAudioServer()
    private val kernel = Win32Kernel(memory, vfs, heap, display, gpu, audio)
    private val cpuState = CpuState()
    private val cpu = X86Cpu(memory, cpuState, kernel)

    val gpuStream: GpuCommandStream get() = gpu
    val displayServer: VirtualDisplayServer get() = display

    private var currentPeBytes: ByteArray? = null
    private var currentFileName: String = ""
    private var loadedImage: LoadedPeImage? = null
    private var runnerJob: Job? = null

    private val renderBitmap: Bitmap = Bitmap.createBitmap(
        display.width,
        display.height,
        Bitmap.Config.ARGB_8888
    )

    private val _uiState = MutableStateFlow(ExeCoreUiState())
    val uiState: StateFlow<ExeCoreUiState> = _uiState.asStateFlow()

    init {
        kernel.cpuRunner = cpu
        kernel.traceEnabled = false
        // Load sysinfo.exe ready on startup so CPU/PE/Memory tabs are immediately populated
        loadBuiltInProgram(BuiltInExeCatalog.programs.first(), autoRun = false)
    }

    fun selectTab(tab: MainTab) {
        kernel.traceEnabled = (tab == MainTab.KERNEL)
        _uiState.update { it.copy(activeTab = tab) }
        refreshSnapshot(forceFull = true)
    }

    fun clearErrorBanner() {
        _uiState.update { it.copy(errorBanner = null) }
    }

    fun loadBuiltInProgram(program: BuiltInExeCatalog.BuiltInProgram, autoRun: Boolean = true) {
        try {
            val bytes = program.compile()
            // Also mirror built-in .exe into C:\Users\ExeCore\Documents for VFS visibility
            vfs.putFile("C:\\Users\\ExeCore\\Documents\\${program.fileName}", bytes)
            loadBinary(program.fileName, bytes, autoRun)
        } catch (e: Exception) {
            _uiState.update {
                it.copy(
                    vmStatus = VmStatus.FAULTED,
                    errorBanner = "Assembler error in ${program.fileName}: ${e.message}"
                )
            }
        }
    }

    fun loadExeFromUri(context: Context, uri: Uri) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val fileName = resolveFileName(context, uri) ?: "external.exe"
                val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    ?: throw IllegalStateException("Could not open selected file.")
                vfs.putFile("C:\\Temp\\$fileName", bytes)
                loadBinary(fileName, bytes, autoRun = false)
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(errorBanner = "Failed to open .exe: ${e.message}")
                }
            }
        }
    }

    fun loadExeFromVfs(vfsPath: String) {
        val bytes = vfs.getFileBytes(vfsPath)
        if (bytes == null) {
            _uiState.update { it.copy(errorBanner = "File not found in C:\\: $vfsPath") }
            return
        }
        val name = vfsPath.substringAfterLast('\\')
        loadBinary(name, bytes, autoRun = true)
        _uiState.update { it.copy(activeTab = MainTab.DISPLAY) }
    }

    private fun loadBinary(fileName: String, bytes: ByteArray, autoRun: Boolean) {
        stopRunnerSync()
        currentPeBytes = bytes
        currentFileName = fileName

        memory.reset()
        display.reset()
        gpu.reset()
        audio.reset()

        val parsed = try {
            PeLoader.parse(fileName, bytes)
        } catch (e: Exception) {
            _uiState.update {
                it.copy(
                    loadedFileName = fileName,
                    vmStatus = VmStatus.FAULTED,
                    parsedPe = null,
                    errorBanner = e.message ?: "Invalid PE format"
                )
            }
            return
        }

        if (parsed.is64Bit) {
            loadedImage = null
            _uiState.update {
                it.copy(
                    loadedFileName = fileName,
                    subsystemLabel = "${parsed.optionalHeader.subsystemName} (x64 Inspect Only)",
                    isGuiApp = parsed.optionalHeader.subsystem == 2,
                    vmStatus = VmStatus.FAULTED,
                    parsedPe = parsed,
                    errorBanner = "Loaded 64-bit PE32+ ($fileName) for PE inspection. Live CPU execution supports 32-bit x86 PE32 binaries."
                )
            }
            return
        }

        val image = PeLoader.loadIntoMemory(parsed, memory)
        loadedImage = image
        kernel.attachImage(image)
        cpuState.reset(image.entryPointVa, image.stackTop, image.tebAddress)
        kernel.appendConsoleText("[ExeCore] Loaded $fileName (ImageBase=0x${hex32(image.actualImageBase)}, Entry=0x${hex32(image.entryPointVa)})\n")

        _uiState.update {
            it.copy(
                loadedFileName = fileName,
                subsystemLabel = parsed.optionalHeader.subsystemName,
                isGuiApp = parsed.optionalHeader.subsystem == 2,
                vmStatus = VmStatus.READY,
                parsedPe = parsed,
                hexDumpAddress = image.entryPointVa,
                errorBanner = null
            )
        }
        refreshSnapshot()
        if (autoRun) startExecution()
    }

    fun startExecution() {
        val image = loadedImage ?: return
        if (cpuState.halted) {
            // Restart automatically if already exited/halted
            currentPeBytes?.let { loadBinary(currentFileName, it, autoRun = false) }
        }
        if (runnerJob?.isActive == true) return

        _uiState.update { it.copy(vmStatus = VmStatus.RUNNING, errorBanner = null) }
        runnerJob = viewModelScope.launch(Dispatchers.Default) {
            var lastUiPush = System.currentTimeMillis()
            val bps = _uiState.value.breakpoints

            while (isActive && !cpuState.halted) {
                val res = cpu.stepBatchFast(maxSteps = 40_000, breakpoints = bps) {
                    kernel.waitingForStdin || kernel.waitingForMessageBox || kernel.isMessagePumpIdle || !isActive
                }

                if (res == X86Cpu.BATCH_BREAKPOINT) {
                    _uiState.update { it.copy(vmStatus = VmStatus.PAUSED) }
                    kernel.appendConsoleText("\n[DEBUG] Hit breakpoint at 0x${hex32(cpuState.eip)}\n")
                    refreshSnapshot(forceFull = true)
                    return@launch
                }

                val now = System.currentTimeMillis()
                if (now - lastUiPush >= 33L || kernel.isMessagePumpIdle || kernel.waitingForStdin || kernel.waitingForMessageBox) {
                    lastUiPush = now
                    refreshSnapshot(forceFull = false)
                }

                if (kernel.waitingForMessageBox) {
                    _uiState.update {
                        it.copy(
                            vmStatus = VmStatus.WAITING_DIALOG,
                            pendingMessageBox = display.pendingMessageBox
                        )
                    }
                    refreshSnapshot(forceFull = true)
                    delay(40)
                } else if (kernel.waitingForStdin) {
                    _uiState.update { it.copy(vmStatus = VmStatus.WAITING_INPUT) }
                    refreshSnapshot(forceFull = true)
                    delay(40)
                } else if (cpuState.halted) {
                    break
                } else if (kernel.isMessagePumpIdle) {
                    delay(8)
                } else {
                    kotlinx.coroutines.yield()
                }
            }

            val finalStatus = when {
                cpuState.faultMessage != null -> VmStatus.FAULTED
                cpuState.halted -> VmStatus.EXITED
                else -> VmStatus.PAUSED
            }
            if (cpuState.exitCode != null) {
                kernel.appendConsoleText("\n[ExeCore] Process exited with code ${cpuState.exitCode} (${cpuState.instructionsExecuted} instructions)\n")
            } else if (cpuState.faultMessage != null) {
                kernel.appendConsoleText("\n[FAULT] ${cpuState.faultMessage}\n")
            }
            _uiState.update {
                it.copy(
                    vmStatus = finalStatus,
                    errorBanner = cpuState.faultMessage
                )
            }
            refreshSnapshot(forceFull = true)
        }
    }

    fun pauseExecution() {
        stopRunnerSync()
        if (!cpuState.halted) {
            _uiState.update { it.copy(vmStatus = VmStatus.PAUSED) }
        }
        refreshSnapshot(forceFull = true)
    }

    fun stepSingleInstruction() {
        stopRunnerSync()
        if (loadedImage == null || cpuState.halted) return
        viewModelScope.launch(Dispatchers.Default) {
            cpu.step()
            val status = when {
                cpuState.faultMessage != null -> VmStatus.FAULTED
                cpuState.halted -> VmStatus.EXITED
                kernel.waitingForMessageBox -> VmStatus.WAITING_DIALOG
                kernel.waitingForStdin -> VmStatus.WAITING_INPUT
                else -> VmStatus.PAUSED
            }
            _uiState.update { it.copy(vmStatus = status, errorBanner = cpuState.faultMessage) }
            refreshSnapshot(forceFull = true)
        }
    }

    fun stepBatch(count: Int = 10) {
        stopRunnerSync()
        if (loadedImage == null || cpuState.halted) return
        viewModelScope.launch(Dispatchers.Default) {
            repeat(count) {
                if (!cpuState.halted && !kernel.waitingForMessageBox && !kernel.waitingForStdin) {
                    cpu.step()
                }
            }
            val status = when {
                cpuState.faultMessage != null -> VmStatus.FAULTED
                cpuState.halted -> VmStatus.EXITED
                else -> VmStatus.PAUSED
            }
            _uiState.update { it.copy(vmStatus = status, errorBanner = cpuState.faultMessage) }
            refreshSnapshot(forceFull = true)
        }
    }

    fun resetVm() {
        val bytes = currentPeBytes ?: return
        loadBinary(currentFileName, bytes, autoRun = false)
    }

    fun toggleBreakpoint(address: Long) {
        _uiState.update { state ->
            val next = state.breakpoints.toMutableSet()
            if (!next.add(address)) next.remove(address)
            state.copy(breakpoints = next)
        }
    }

    fun sendConsoleInput(line: String) {
        kernel.appendConsoleText("> $line\n")
        kernel.pushConsoleInputLine(line)
        if (_uiState.value.vmStatus == VmStatus.WAITING_INPUT) {
            _uiState.update { it.copy(vmStatus = VmStatus.RUNNING) }
        }
        refreshSnapshot()
    }

    fun respondMessageBox(buttonId: Int) {
        display.messageBoxResult = buttonId
        display.pendingMessageBox = null
        _uiState.update {
            it.copy(
                pendingMessageBox = null,
                vmStatus = if (runnerJob?.isActive == true) VmStatus.RUNNING else VmStatus.PAUSED
            )
        }
    }

    fun onDisplayPointer(normX: Float, normY: Float, action: Int) {
        val px = (normX * display.width).toInt().coerceIn(0, display.width - 1)
        val py = (normY * display.height).toInt().coerceIn(0, display.height - 1)
        display.injectPointerEvent(px, py, action)
    }

    fun closeMainWindow() {
        if (display.mainHwnd != 0) {
            display.postMessage(display.mainHwnd, VirtualDisplayServer.WM_CLOSE, 0, 0)
        } else {
            pauseExecution()
        }
    }

    fun sendVirtualKey(vkCode: Int, charCode: Int? = null) {
        display.injectKeyEvent(vkCode, charCode)
    }

    fun sendVirtualKeyDown(vkCode: Int, charCode: Int? = null) {
        display.injectKeyDown(vkCode, charCode)
    }

    fun sendVirtualKeyUp(vkCode: Int) {
        display.injectKeyUp(vkCode)
    }

    fun sendGuiText(text: String) {
        if (text.isNotEmpty()) {
            display.injectTextString(text)
        }
    }

    fun notifyGpuSurfaceReady() {
        _uiState.update {
            it.copy(gpuRenderer = gpu.gpuRenderer)
        }
    }

    fun setHexDumpAddress(addr: Long) {
        val aligned = addr and 0xFFFFFFF0L
        _uiState.update {
            it.copy(
                hexDumpAddress = aligned,
                hexDumpBytes = memory.dumpBytesSafe(aligned, 256)
            )
        }
    }

    fun updateStudioSource(source: String) {
        _uiState.update { it.copy(studioSource = source) }
    }

    fun loadPresetIntoStudio(program: BuiltInExeCatalog.BuiltInProgram) {
        _uiState.update {
            it.copy(
                studioSource = program.asmSource,
                studioStatus = "Loaded preset ${program.fileName} into editor."
            )
        }
    }

    fun assembleAndRunStudio(saveToVfsName: String? = null) {
        val src = _uiState.value.studioSource
        try {
            val res = X86PeAssembler.assembleToPe(src)
            val outName = (saveToVfsName?.trim()?.takeIf { it.isNotEmpty() } ?: "custom_studio.exe")
                .let { if (it.lowercase().endsWith(".exe")) it else "$it.exe" }
            vfs.putFile("C:\\Users\\ExeCore\\Documents\\$outName", res.peBytes)
            _uiState.update {
                it.copy(
                    studioStatus = "Assembled ${res.peBytes.size} bytes (.text=${res.codeSize}B, .data=${res.dataSize}B, ${res.importCount} imports)",
                    studioListing = res.listing,
                    activeTab = MainTab.DISPLAY
                )
            }
            loadBinary(outName, res.peBytes, autoRun = true)
        } catch (e: Exception) {
            _uiState.update {
                it.copy(studioStatus = "Assembly error: ${e.message}")
            }
        }
    }

    fun createVfsFile(name: String, content: String) {
        val cleanName = name.trim().ifEmpty { "note.txt" }
        vfs.putFile("C:\\Users\\ExeCore\\Documents\\$cleanName", content.toByteArray())
        refreshSnapshot()
    }

    fun deleteVfsFile(path: String) {
        vfs.deleteFile(path)
        refreshSnapshot()
    }

    private fun stopRunnerSync() {
        runnerJob?.cancel()
        runnerJob = null
    }

    private var lastSyncedConsoleRev = -1L

    private fun refreshSnapshot(forceFull: Boolean = false) {
        val currentState = _uiState.value
        val tab = currentState.activeTab
        val needCpu = forceFull || tab == MainTab.CPU
        val needMem = forceFull || tab == MainTab.MEMORY
        val needKernel = forceFull || tab == MainTab.KERNEL

        val eip = cpuState.eip
        val disasm = if (needCpu) {
            val disasmStart = if (eip in X86Cpu.STUB_BASE..X86Cpu.STUB_END) {
                loadedImage?.entryPointVa ?: eip
            } else eip
            if (memory.isMapped(disasmStart)) {
                X86Disassembler.disassembleRange(memory, disasmStart, 24) { addr -> kernel.resolveLabel(addr) }
            } else emptyList()
        } else currentState.disassembly

        val stackList = if (needCpu) {
            val esp = cpuState.esp.toLong() and 0xFFFFFFFFL
            val list = ArrayList<StackSlot>(12)
            if (memory.isMapped(esp)) {
                for (i in 0 until 12) {
                    val addr = (esp + i * 4L) and 0xFFFFFFFFL
                    val v = if (memory.isMapped(addr)) memory.readU32(addr) else 0
                    list.add(StackSlot(addr, "+0x%02X".format(i * 4), v))
                }
            }
            list
        } else currentState.stackSlots

        val hexBytes = if (needMem) memory.dumpBytesSafe(currentState.hexDumpAddress, 256) else currentState.hexDumpBytes
        val regionsSnap = if (needMem) memory.getRegionsSnapshot() else currentState.memoryRegions
        val traceSnap = if (needKernel) kernel.getTraceSnapshot() else currentState.syscallTrace
        val vfsSnap = if (needKernel) vfs.getAllEntries() else currentState.vfsEntries

        val consoleRev = kernel.consoleRevision
        val consoleOut = if (forceFull || consoleRev != lastSyncedConsoleRev) {
            lastSyncedConsoleRev = consoleRev
            kernel.getConsoleText()
        } else currentState.consoleOutput

        val prevRev = currentState.displayRevision
        val newRev = display.frameRevision
        if (display.hasGuiWindow && newRev != prevRev) {
            renderBitmap.setPixels(
                display.framebuffer, 0, display.width,
                0, 0, display.width, display.height
            )
        }

        val gpuScene = gpu.getPublishedScene()
        val audioSnap = audio.getStatusSnapshot()

        _uiState.update {
            it.copy(
                hasGuiDisplay = display.hasGuiWindow,
                windowTitle = display.activeWindowTitle,
                displayBitmap = if (display.hasGuiWindow) renderBitmap else null,
                displayRevision = newRev,
                pendingMessageBox = display.pendingMessageBox,
                consoleOutput = consoleOut,
                cpu = cpuState.snapshot(
                    includeCallStack = needCpu,
                    labelResolver = if (needCpu) { addr -> kernel.resolveLabel(addr) } else null
                ),
                disassembly = disasm,
                stackSlots = stackList,
                memoryRegions = regionsSnap,
                hexDumpBytes = hexBytes,
                mappedPagesCount = memory.getMappedPageCount(),
                heapStats = heap.stats(),
                syscallTrace = traceSnap,
                vfsEntries = vfsSnap,
                currentVfsDir = vfs.currentDirectory,
                gpuRenderer = gpu.gpuRenderer,
                gpuActiveApi = gpu.activeApiName,
                gpuFrameCount = gpuScene.frameNumber,
                gpuDrawCalls = gpuScene.totalDrawCalls,
                gpuVertices = gpuScene.totalVertices,
                audioActive = audioSnap.isPlaying,
                audioVoices = audioSnap.activeVoices,
                audioBackendLabel = audioSnap.backendLabel
            )
        }
    }

    private fun resolveFileName(context: Context, uri: Uri): String? {
        context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
            val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (idx >= 0 && cursor.moveToFirst()) {
                return cursor.getString(idx)
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/')
    }

    private fun hex32(v: Long): String = (v and 0xFFFFFFFFL).toString(16).uppercase().padStart(8, '0')

    override fun onCleared() {
        super.onCleared()
        stopRunnerSync()
        audio.release()
    }
}
