package com.example.core.kernel

import com.example.core.cpu.CpuState
import com.example.core.cpu.SyscallDispatcher
import com.example.core.cpu.X86Cpu
import com.example.core.gpu.GpuCommandStream
import com.example.core.memory.VirtualMemory
import com.example.core.pe.ImportedFunction
import com.example.core.pe.LoadedPeImage
import com.example.core.pe.PeLoader
import com.example.core.pe.PeResourceReader
import java.util.Calendar
import java.util.concurrent.ConcurrentLinkedQueue
import kotlin.random.Random

/**
 * Win32 NT Kernel & Subsystem Emulation Layer.
 *
 * Implements syscall thunk resolution, stdcall/cdecl ABI marshalling,
 * kernel handle tables, PEB/TEB/TLS/FLS/CriticalSection state, printf formatting,
 * kernel32, ntdll, msvcrt, user32, gdi32, opengl32, and Direct3D 9 COM interfaces.
 */
class Win32Kernel(
    val memory: VirtualMemory,
    val vfs: VirtualFileSystem,
    val heap: VirtualHeap,
    val display: VirtualDisplayServer,
    val gpu: GpuCommandStream = GpuCommandStream(),
    val audio: VirtualAudioServer = VirtualAudioServer()
) : SyscallDispatcher {

    data class SyscallTraceEntry(
        val seq: Long,
        val dll: String,
        val function: String,
        val argsSummary: String,
        val returnHex: String
    )

    companion object {
        const val STD_INPUT_HANDLE = -10
        const val STD_OUTPUT_HANDLE = -11
        const val STD_ERROR_HANDLE = -12
        const val INVALID_HANDLE_VALUE = -1

        private val SUPPORTED_WGL_PROCS = setOf(
            "glActiveTexture", "glActiveTextureARB",
            "glClientActiveTexture", "glClientActiveTextureARB",
            "glMultiTexCoord2f", "glMultiTexCoord2fARB",
            "glMultiTexCoord2fv", "glMultiTexCoord2fvARB",
            "glMultiTexCoord2d", "glMultiTexCoord2dARB",
            "glLockArraysEXT", "glUnlockArraysEXT",
            "glDrawRangeElements", "glDrawRangeElementsEXT",
            "wglSwapIntervalEXT", "wglGetSwapIntervalEXT"
        )
    }

    var cpuRunner: X86Cpu? = null
    private var loadedImage: LoadedPeImage? = null
    private val stubMap = HashMap<Long, ImportedFunction>()
    private class ResolvedStubMeta(
        val imp: ImportedFunction,
        val dllLower: String,
        val family: String,
        val fn: String,
        val isCdecl: Boolean,
        val summary: String
    )
    private val resolvedStubCache = HashMap<Long, ResolvedStubMeta>()
    private val dynamicExports = HashMap<String, Long>()
    private var nextDynamicStub = 0x70008000L

    private val tlsSlots = HashMap<Int, Int>()
    private var nextTlsSlot = 0
    private var lastError = 0
    private var processErrorMode = 0
    private var currentThreadLocale = 0x0409
    private var prng = Random(0x5A172026)
    private val startTimeMs = System.currentTimeMillis()
    private val consoleBuffer = StringBuilder()
    @Volatile
    var consoleRevision: Long = 0L
        private set
    private val stdinQueue = ConcurrentLinkedQueue<Byte>()
    private val traceLog = ArrayDeque<SyscallTraceEntry>(300)
    private var traceSeq = 0L
    private var sehDispatchDepth = 0
    private var lastMessageBoxText: String? = null

    private val dllToHModule = HashMap<String, Int>()
    private val hModuleToDll = HashMap<Int, String>()
    private var nextHModule = 0x76010000
    private val moduleImages = HashMap<Int, LoadedPeImage>()
    private val muiFallbackImages = HashMap<Int, LoadedPeImage>()
    private val executableUserDlls = HashSet<String>()
    private val loadingDllStack = HashSet<String>()
    private val pendingUserDllInits = ArrayDeque<LoadedPeImage>()
    private val resourceHandles = HashMap<Int, PeResourceReader.ResourceData>()
    private var nextResourceHandle = 0x75000100
    private val unstubbedLogged = HashSet<String>()
    private var lastSyscallText: String? = null
    private var lastSyscallStubAddr: Long = 0L
    private var crtArgCount = 1
    private var crtArgvArrayAddr = 0L
    private var crtWargvArrayAddr = 0L
    private var crtEnvArrayAddr = 0L
    private var crtWenvArrayAddr = 0L

    @Volatile
    var waitingForStdin: Boolean = false
        private set

    @Volatile
    var waitingForMessageBox: Boolean = false
        private set

    @Volatile
    var isMessagePumpIdle: Boolean = false
        private set

    @Volatile
    var traceEnabled: Boolean = true

    var traceSink: ((dll: String, fn: String, args: String, ret: String) -> Unit)? = null
    var idleHook: (() -> Unit)? = null

    private data class ModalDialogState(
        val hwndDlg: Int,
        val dlgProc: Long,
        val stubAddress: Long,
        val espBase: Long,
        val retAddr: Long
    )

    private val modalDialogStack = ArrayDeque<ModalDialogState>()
    private var tlsCallbacksExecuted = false

    private val atoms = HashMap<String, Int>()
    private var nextAtomId = 0xC100
    private val windowProps = HashMap<Pair<Int, String>, Int>()
    private val registeredMessages = HashMap<String, Int>()
    private var nextRegisteredMsg = 0xC000
    private val dlgButtonChecked = HashMap<Pair<Int, Int>, Int>()
    private var nextMenuHandle = 0x41000001
    private var nextGdiPlusObj = 0x45000001
    private var nextFileMappingHandle = 0x56000001
    private val fileMappings = HashMap<Int, FileMappingState>()
    private val namedFileMappings = HashMap<String, Int>()
    private val mappedViews = HashMap<Long, MappedViewState>()
    private var wsaLastError = 0
    private var wsaAddrBuffer = 0L

    val threads = Win32ThreadScheduler(memory)
    val stdio = Win32MsvcrtStdio(memory, vfs, heap) { appendConsoleText(it) }

    private data class DibSectionInfo(
        val hBitmap: Int,
        val bitsVa: Long,
        val w: Int,
        val h: Int,
        val bpp: Int,
        val bottomUp: Boolean,
        val compression: Int,
        val rMask: Int,
        val gMask: Int,
        val bMask: Int,
        val palette: IntArray?
    )
    private val dibSections = HashMap<Int, DibSectionInfo>()
    private var tempFileCounter = 1
    private val vectoredHandlers = ArrayList<Pair<Int, Long>>()

    private data class RegValueEntry(
        val name: String,
        val type: Int,
        val bytes: ByteArray,
        val text: String? = null
    )

    private val registryKeys = HashMap<String, LinkedHashMap<String, RegValueEntry>>()
    private val openRegKeys = HashMap<Int, String>()
    private var nextRegHandle = 0x44000100

    private data class FileMappingState(
        val hFile: Int,
        val size: Int,
        val backingData: ByteArray?,
        val name: String? = null
    )

    private data class MappedViewState(
        val baseVa: Long,
        val hFile: Int,
        val size: Int,
        val fileOffset: Int = 0
    )

    private var commandLineAddr: Long = 0L
    private var commandLineWAddr: Long = 0L
    private var moduleNameAddr: Long = 0L
    private var moduleNameWAddr: Long = 0L
    private var envBlockAddr: Long = 0L
    private var envBlockWAddr: Long = 0L
    private var glVendorStrAddr: Long = 0L
    private var glRendererStrAddr: Long = 0L
    private var glVersionStrAddr: Long = 0L
    private var glExtensionsStrAddr: Long = 0L
    private var d3d9ObjAddr: Long = 0L
    private var d3d9DeviceAddr: Long = 0L
    private var currentD3d9Fvf: Int = 0x104 // D3DFVF_XYZRHW | D3DFVF_DIFFUSE
    private var dsoundObjAddr: Long = 0L
    private var dsoundBufVtblAddr: Long = 0L
    private var nextDsBufGuestVa: Long = 0x70200000L
    private val waveOutCallbacks = HashMap<Int, Pair<Int, Int>>() // hWave -> (hwnd, flags)
    private var nextWglCtx = 0x50000100
    private var currentWglCtx = 0
    private var currentWglDc = 0
    private var nextGlTextureId = 1
    private var glVertexArrayPtr = 0L
    private var glVertexArraySize = 3
    private var glVertexArrayStride = 0
    private var glVertexArrayEnabled = false
    private var glColorArrayPtr = 0L
    private var glColorArraySize = 4
    private var glColorArrayType = 0x1401 // GL_UNSIGNED_BYTE
    private var glColorArrayStride = 0
    private var glColorArrayEnabled = false
    private var glTexCoordArrayPtr = 0L
    private var glTexCoordArraySize = 2
    private var glTexCoordArrayStride = 0
    private var glTexCoordArrayEnabled = false
    private var glTexCoordArray1Ptr = 0L
    private var glTexCoordArray1Size = 2
    private var glTexCoordArray1Stride = 0
    private var glTexCoordArray1Enabled = false
    private var glPixelUnpackRowLength = 0
    private var wglSwapInterval = 1

    private var crtAcmdlnAddr: Long = 0L
    private var crtWcmdlnAddr: Long = 0L
    private var crtArgcAddr: Long = 0L
    private var crtArgvAddr: Long = 0L
    private var crtWargvAddr: Long = 0L
    private var crtEnvAddr: Long = 0L
    private var crtWenvAddr: Long = 0L
    private var crtCommodeAddr: Long = 0L
    private var crtFmodeAddr: Long = 0L
    private var crtAdjustFdivAddr: Long = 0L
    private var crtMbCurMaxAddr: Long = 0L
    private var crtPctypePtrAddr: Long = 0L
    private var crtPctypeTableAddr: Long = 0L
    private var crtErrnoAddr: Long = 0L
    private var crtIobAddr: Long = 0L
    private var crtHugeAddr: Long = 0L
    private var crtTypeInfoVtblAddr: Long = 0L
    private var crtLocaleConvAddr: Long = 0L
    private var crtLcHandleAddr: Long = 0L

    fun attachImage(image: LoadedPeImage, cmdLineArgs: String = "") {
        loadedImage = image
        stubMap.clear()
        resolvedStubCache.clear()
        stubMap.putAll(image.iatStubToImport)
        dynamicExports.clear()
        nextDynamicStub = 0x70008000L
        tlsSlots.clear()
        nextTlsSlot = 0
        lastError = 0
        processErrorMode = 0
        currentThreadLocale = 0x0409
        waitingForStdin = false
        waitingForMessageBox = false
        isMessagePumpIdle = false
        modalDialogStack.clear()
        tlsCallbacksExecuted = false
        consoleBuffer.clear()
        consoleRevision++
        stdinQueue.clear()
        traceLog.clear()
        traceSeq = 0L
        dllToHModule.clear()
        hModuleToDll.clear()
        nextHModule = 0x76010000
        moduleImages.clear()
        muiFallbackImages.clear()
        executableUserDlls.clear()
        loadingDllStack.clear()
        pendingUserDllInits.clear()
        resourceHandles.clear()
        nextResourceHandle = 0x75000100
        unstubbedLogged.clear()
        lastSyscallText = null
        lastSyscallStubAddr = 0L
        d3d9ObjAddr = 0L
        d3d9DeviceAddr = 0L
        currentD3d9Fvf = 0x104
        dsoundObjAddr = 0L
        dsoundBufVtblAddr = 0L
        nextDsBufGuestVa = 0x70200000L
        waveOutCallbacks.clear()
        audio.reset()
        currentWglCtx = 0
        currentWglDc = 0
        nextGlTextureId = 1
        glVertexArrayPtr = 0L
        glVertexArraySize = 3
        glVertexArrayStride = 0
        glVertexArrayEnabled = false
        glColorArrayPtr = 0L
        glColorArraySize = 4
        glColorArrayType = 0x1401
        glColorArrayStride = 0
        glColorArrayEnabled = false
        glTexCoordArrayPtr = 0L
        glTexCoordArraySize = 2
        glTexCoordArrayStride = 0
        glTexCoordArrayEnabled = false
        glTexCoordArray1Ptr = 0L
        glTexCoordArray1Size = 2
        glTexCoordArray1Stride = 0
        glTexCoordArray1Enabled = false
        glPixelUnpackRowLength = 0
        wglSwapInterval = 1
        atoms.clear()
        nextAtomId = 0xC100
        windowProps.clear()
        registeredMessages.clear()
        nextRegisteredMsg = 0xC000
        dlgButtonChecked.clear()
        nextMenuHandle = 0x41000001
        nextGdiPlusObj = 0x45000001
        nextFileMappingHandle = 0x56000001
        fileMappings.clear()
        namedFileMappings.clear()
        mappedViews.clear()
        dibSections.clear()
        tempFileCounter = 1
        vectoredHandlers.clear()
        threads.reset()
        stubMap[Win32ThreadScheduler.THREAD_EXIT_SENTINEL] = ImportedFunction(
            "kernel32.dll", "__ExeCoreThreadExit", null, 0, 0L, 0L, Win32ThreadScheduler.THREAD_EXIT_SENTINEL
        )
        shellMallocObjAddr = 0L
        resetRegistry()
        heap.initProcessHeap()

        // Pre-register main EXE HMODULE and probe VFS for companion .mui resources
        val primaryHMod = image.actualImageBase.toInt()
        hModuleToDll[primaryHMod] = image.parsed.fileName.lowercase()
        moduleImages[primaryHMod] = image
        probeAndAttachMuiFallback(primaryHMod, image.parsed.fileName)
        val selfVfsPath = "C:\\Users\\ExeCore\\${image.parsed.fileName}"
        if (vfs.getEntry(selfVfsPath) == null) {
            vfs.putFile(selfVfsPath, image.parsed.rawBytes, copy = false, persist = false)
        }

        // Allocate process environment, CRT data exports & OpenGL/COM strings in virtual memory
        val envMem = memory.allocateDynamic(0x7FF00000L, 16384L, VirtualMemory.PROT_RW, "EnvAndComBlock")
        commandLineAddr = envMem
        val cmdLine = buildString {
            append("\"C:\\Users\\ExeCore\\${image.parsed.fileName}\"")
            if (cmdLineArgs.isNotBlank()) {
                append(' ')
                append(cmdLineArgs.trim())
            }
        }
        memory.writeCString(commandLineAddr, cmdLine)
        commandLineWAddr = envMem + 256L
        memory.writeWString(commandLineWAddr, cmdLine)
        val modPath = "C:\\Users\\ExeCore\\${image.parsed.fileName}"
        moduleNameAddr = envMem + 768L
        memory.writeCString(moduleNameAddr, modPath)
        moduleNameWAddr = envMem + 1024L
        memory.writeWString(moduleNameWAddr, modPath)
        envBlockAddr = envMem + 1536L
        memory.writeCString(envBlockAddr, "OS=Windows_NT\u0000PROCESSOR_ARCHITECTURE=x86\u0000PATH=C:\\Windows\\System32\u0000\u0000")
        envBlockWAddr = envMem + 2048L
        val envWText = "OS=Windows_NT\u0000PROCESSOR_ARCHITECTURE=x86\u0000PATH=C:\\Windows\\System32\u0000\u0000"
        for (i in envWText.indices) {
            memory.writeU16(envBlockWAddr + i * 2L, envWText[i].code)
        }
        glVendorStrAddr = envMem + 3072L
        memory.writeCString(glVendorStrAddr, gpu.gpuVendor)
        glRendererStrAddr = envMem + 3200L
        memory.writeCString(glRendererStrAddr, gpu.gpuRenderer)
        glVersionStrAddr = envMem + 3328L
        memory.writeCString(glVersionStrAddr, "1.1.0 OpenGL ES 2.0")
        glExtensionsStrAddr = envMem + 3456L
        memory.writeCString(
            glExtensionsStrAddr,
            "GL_ARB_multitexture GL_EXT_compiled_vertex_array GL_EXT_draw_range_elements WGL_EXT_swap_control"
        )

        // CRT exported global variables block (offset 4096+)
        val crtBase = envMem + 4096L
        val argvTokens = buildList {
            add(modPath)
            if (cmdLineArgs.isNotBlank()) {
                val regex = Regex("\"([^\"]*)\"|(\\S+)")
                for (m in regex.findAll(cmdLineArgs.trim())) {
                    val tok = m.groups[1]?.value ?: m.groups[2]?.value ?: ""
                    if (tok.isNotEmpty()) add(tok)
                }
            }
        }
        crtArgCount = argvTokens.size
        val argvArrAddr = crtBase + 256L
        val wargvArrAddr = crtBase + 384L
        val argStrRegion = memory.allocateDynamic(0x7FF10000L, 8192L, VirtualMemory.PROT_RW, "ArgvStrings")
        var strCursor = argStrRegion
        for ((idx, tok) in argvTokens.withIndex()) {
            if (idx == 0) {
                memory.writeU32(argvArrAddr, moduleNameAddr.toInt())
                memory.writeU32(wargvArrAddr, moduleNameWAddr.toInt())
            } else {
                val aPtr = strCursor
                memory.writeCString(aPtr, tok)
                strCursor += tok.toByteArray(Charsets.UTF_8).size + 2L
                val wPtr = strCursor
                memory.writeWString(wPtr, tok)
                strCursor += (tok.length + 1) * 2L + 2L
                memory.writeU32(argvArrAddr + idx * 4L, aPtr.toInt())
                memory.writeU32(wargvArrAddr + idx * 4L, wPtr.toInt())
            }
        }
        memory.writeU32(argvArrAddr + argvTokens.size * 4L, 0)
        memory.writeU32(wargvArrAddr + argvTokens.size * 4L, 0)
        crtArgvArrayAddr = argvArrAddr
        crtWargvArrayAddr = wargvArrAddr

        val envItemAddr = crtBase + 512L
        memory.writeCString(envItemAddr, "OS=Windows_NT")
        val envArrAddr = crtBase + 464L
        memory.writeU32(envArrAddr, envItemAddr.toInt())
        memory.writeU32(envArrAddr + 4L, 0)
        crtEnvArrayAddr = envArrAddr
        val wenvItemAddr = crtBase + 560L
        memory.writeWString(wenvItemAddr, "OS=Windows_NT")
        val wenvArrAddr = crtBase + 480L
        memory.writeU32(wenvArrAddr, wenvItemAddr.toInt())
        memory.writeU32(wenvArrAddr + 4L, 0)
        crtWenvArrayAddr = wenvArrAddr

        crtAcmdlnAddr = crtBase + 0L; memory.writeU32(crtAcmdlnAddr, commandLineAddr.toInt())
        crtWcmdlnAddr = crtBase + 4L; memory.writeU32(crtWcmdlnAddr, commandLineWAddr.toInt())
        crtArgcAddr = crtBase + 8L; memory.writeU32(crtArgcAddr, crtArgCount)
        crtArgvAddr = crtBase + 12L; memory.writeU32(crtArgvAddr, argvArrAddr.toInt())
        crtWargvAddr = crtBase + 16L; memory.writeU32(crtWargvAddr, wargvArrAddr.toInt())
        crtEnvAddr = crtBase + 20L; memory.writeU32(crtEnvAddr, envArrAddr.toInt())
        crtWenvAddr = crtBase + 24L; memory.writeU32(crtWenvAddr, wenvArrAddr.toInt())
        crtCommodeAddr = crtBase + 28L; memory.writeU32(crtCommodeAddr, 0)
        crtFmodeAddr = crtBase + 32L; memory.writeU32(crtFmodeAddr, 0x4000)
        crtAdjustFdivAddr = crtBase + 36L; memory.writeU32(crtAdjustFdivAddr, 0)
        crtMbCurMaxAddr = crtBase + 40L; memory.writeU32(crtMbCurMaxAddr, 1)
        crtErrnoAddr = crtBase + 44L; memory.writeU32(crtErrnoAddr, 0)
        crtLcHandleAddr = crtBase + 48L; memory.writeU32(crtLcHandleAddr, 0)
        crtHugeAddr = crtBase + 56L; memory.writeU64(crtHugeAddr, Double.POSITIVE_INFINITY.toRawBits())

        // Standard Windows ctype table (256 WORDs starting at EOF=-1 offset -> table ptr at +2)
        crtPctypeTableAddr = crtBase + 768L
        for (c in 0..255) {
            var mask = 0
            val ch = c.toChar()
            if (ch.isUpperCase()) mask = mask or 0x0001 // _UPPER
            if (ch.isLowerCase()) mask = mask or 0x0002 // _LOWER
            if (ch in '0'..'9') mask = mask or 0x0004 // _DIGIT
            if (c == 0x20 || c in 0x09..0x0D) mask = mask or 0x0008 // _SPACE
            if (c in 0x21..0x2F || c in 0x3A..0x40 || c in 0x5B..0x60 || c in 0x7B..0x7E) mask = mask or 0x0010 // _PUNCT
            if (c < 0x20 || c == 0x7F) mask = mask or 0x0020 // _CONTROL
            if (c == 0x20 || c == 0x09) mask = mask or 0x0040 // _BLANK
            if (ch in '0'..'9' || ch in 'A'..'F' || ch in 'a'..'f') mask = mask or 0x0080 // _HEX
            if (ch in 'A'..'Z' || ch in 'a'..'z') mask = mask or 0x0100 // _ALPHA
            memory.writeU16(crtPctypeTableAddr + (c + 1) * 2L, mask)
        }
        crtPctypePtrAddr = crtBase + 64L
        memory.writeU32(crtPctypePtrAddr, (crtPctypeTableAddr + 2L).toInt())

        crtIobAddr = crtBase + 1408L // _iob[3]
        stdio.reset(crtIobAddr, crtErrnoAddr)
        crtTypeInfoVtblAddr = crtBase + 1920L
        val decDotAddr = crtBase + 1984L; memory.writeCString(decDotAddr, ".")
        val emptyCStrAddr = crtBase + 2000L; memory.writeCString(emptyCStrAddr, "")
        crtLocaleConvAddr = crtBase + 2020L
        memory.writeU32(crtLocaleConvAddr + 0, decDotAddr.toInt())    // decimal_point
        memory.writeU32(crtLocaleConvAddr + 4, emptyCStrAddr.toInt()) // thousands_sep
        memory.writeU32(crtLocaleConvAddr + 8, emptyCStrAddr.toInt()) // grouping

        // Bind real executable user DLLs (from VFS) and patch CRT data imports
        bindModuleImports(image, alreadyHasStubs = true)
    }

    fun getConsoleText(): String = synchronized(consoleBuffer) { consoleBuffer.toString() }

    fun appendConsoleText(text: String) {
        synchronized(consoleBuffer) {
            consoleBuffer.append(text)
            if (consoleBuffer.length > 32_000) {
                consoleBuffer.delete(0, consoleBuffer.length - 24_000)
            }
            consoleRevision++
        }
    }

    private fun appendRecentTrace(count: Int = 16) {
        val entries = synchronized(traceLog) { traceLog.toList().takeLast(count) }
        if (entries.isEmpty()) return
        appendConsoleText("[KERNEL] Recent API calls before fault:\n")
        for (e in entries) {
            appendConsoleText("[TRACE] ${e.dll}!${e.function} ${e.argsSummary} -> ${e.returnHex}\n")
        }
    }

    private fun recentTraceSummary(count: Int = 10): String {
        val entries = synchronized(traceLog) { traceLog.toList().takeLast(count) }
        return entries.joinToString(" <- ") { "${it.dll}!${it.function}" }
    }

    fun pushConsoleInputLine(line: String) {
        val bytes = (line + "\r\n").toByteArray(Charsets.UTF_8)
        for (b in bytes) stdinQueue.add(b)
        waitingForStdin = false
    }

    fun getTraceSnapshot(): List<SyscallTraceEntry> = synchronized(traceLog) {
        traceLog.toList().asReversed()
    }

    override fun resolveLabel(address: Long): String? {
        return loadedImage?.addressLabels?.get(address)
            ?: stubMap[address]?.let { "${it.dllName}!${it.displayName}" }
    }

    override fun lastSyscallSummary(): String? {
        val addr = lastSyscallStubAddr
        if (addr != 0L) {
            resolvedStubCache[addr]?.let { return it.summary }
            stubMap[addr]?.let { imp ->
                return "${imp.dllName}!${imp.functionName ?: "Ordinal_${imp.ordinal ?: 0}"}"
            }
        }
        return lastSyscallText
    }

    override fun onProcessEntry(cpu: CpuState, memory: VirtualMemory) {
        if (tlsCallbacksExecuted) return
        tlsCallbacksExecuted = true
        executePendingUserDllInits(cpu)
        val img = loadedImage ?: return
        for (cb in img.tlsCallbacks) {
            if (cb != 0L && !cpu.halted) {
                cpuRunner?.invokeStdcall3(cb, img.actualImageBase.toInt(), 1, 0)
            }
        }
    }

    override fun dispatchInterrupt(vector: Int, cpu: CpuState, memory: VirtualMemory): Boolean {
        return when (vector) {
            3 -> {
                appendConsoleText("\n[KERNEL] INT 3 Breakpoint at 0x${hex32(cpu.eip)}\n")
                false
            }
            0x2E, 0x80 -> {
                if (traceEnabled || traceSink != null) {
                    logTrace("ntdll.dll", "NtSyscall(0x${cpu.eax.toString(16)})", "", "0x00000000")
                }
                cpu.eax = 0
                true
            }
            else -> {
                appendConsoleText("\n[KERNEL] Unhandled Interrupt INT 0x${vector.toString(16)}\n")
                false
            }
        }
    }

    private class ApiCallContext(
        val stubAddress: Long,
        val imp: ImportedFunction,
        val dll: String,
        val family: String,
        val fn: String,
        val espBase: Long,
        val retAddr: Long,
        val cpu: CpuState,
        private val mem: VirtualMemory,
        var isCdecl: Boolean,
        var argCount: Int = 0,
        var retVal: Int = 0,
        var shouldContinue: Boolean = true,
        var argsDesc: String = "",
        var returnImmediately: Boolean = false
    ) {
        fun arg(index: Int): Int = mem.readU32(espBase + 4L + index * 4L)
        fun argU(index: Int): Long = arg(index).toLong() and 0xFFFFFFFFL
    }

    override fun dispatchApiStub(stubAddress: Long, cpu: CpuState, memory: VirtualMemory): Boolean {
        isMessagePumpIdle = false
        var meta = resolvedStubCache[stubAddress]
        if (meta == null) {
            val imp = stubMap[stubAddress]
            if (imp == null) {
                cpu.faultMessage = "Unbound Win32 IAT stub at 0x${hex32(stubAddress)}"
                return false
            }
            val dllLower = imp.dllName.lowercase()
            val family = Win32ApiRegistry.normalizeDllFamily(dllLower)
            val fn = imp.functionName ?: "Ordinal_${imp.ordinal ?: 0}"
            meta = ResolvedStubMeta(
                imp = imp,
                dllLower = dllLower,
                family = family,
                fn = fn,
                isCdecl = Win32ApiRegistry.isExplicitCdecl(family, fn),
                summary = "${imp.dllName}!$fn"
            )
            resolvedStubCache[stubAddress] = meta
        }

        lastSyscallStubAddr = stubAddress
        val imp = meta.imp
        val dll = meta.dllLower
        val family = meta.family
        val fn = meta.fn

        // Read return address and stack args without mutating ESP yet
        val espBase = cpu.esp.toLong() and 0xFFFFFFFFL
        val retAddr = memory.readU32(espBase).toLong() and 0xFFFFFFFFL
        val ctx = ApiCallContext(
            stubAddress = stubAddress,
            imp = imp,
            dll = dll,
            family = family,
            fn = fn,
            espBase = espBase,
            retAddr = retAddr,
            cpu = cpu,
            mem = memory,
            isCdecl = meta.isCdecl
        )

        when {
            family == "msvcrt" -> dispatchMsvcrt(ctx)
            family == "kernel32" || family == "ntdll" -> {
                if (!dispatchKernel32Part1(ctx)) {
                    dispatchKernel32Part2(ctx)
                }
            }
            family == "user32" -> dispatchUser32(ctx)
            family == "gdi32" || family == "opengl32" || family == "glu32" || family == "d3d9" -> dispatchGraphics(ctx)
            else -> dispatchRemainingFamilies(ctx)
        }

        if (ctx.returnImmediately) return true

        val retVal = ctx.retVal
        val argCount = ctx.argCount
        val isCdecl = ctx.isCdecl
        val shouldContinue = ctx.shouldContinue

        if (traceEnabled || traceSink != null) {
            logTrace(imp.dllName, fn, ctx.argsDesc, if (cpu.halted) "HALTED" else "0x${hex32(retVal.toLong())}")
        }

        if (cpu.halted) {
            return false
        }

        cpu.eax = retVal
        cpu.popCallFrame()

        // Pop return address + stdcall arguments
        cpu.esp = cpu.esp + 4 + (if (isCdecl) 0 else argCount * 4)
        cpu.eip = retAddr
        return shouldContinue
    }

    private fun dispatchMsvcrt(ctx: ApiCallContext) {
        with(ctx) {
                if (!isCdecl) {
                    // __stdcall / __thiscall C++ runtime methods (_CxxThrowException, exception, bad_cast, type_info)
                    argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0
                    retVal = when {
                        fn == "_CxxThrowException" -> {
                            appendConsoleText("[KERNEL] C++ Exception thrown (_CxxThrowException)\n")
                            0
                        }
                        fn.startsWith("??0") -> cpu.ecx // __thiscall constructor returns `this`
                        fn == "?what@exception@@UBEPBDXZ" -> moduleNameAddr.toInt()
                        else -> 0
                    }
                    argsDesc = if (argCount == 0) "(thiscall)" else "(stdcall/thiscall args=$argCount)"
                } else when (fn) {
                    "printf" -> {
                        val fmt = memory.readCString(argU(0))
                        val formatted = formatCPrintf(fmt, espBase + 8L)
                        appendConsoleText(formatted)
                        retVal = formatted.length
                        argsDesc = "\"${fmt.take(28).replace("\n", "\\n")}\""
                    }
                    "wprintf" -> {
                        val fmt = memory.readWString(argU(0))
                        val formatted = formatCPrintfW(fmt, espBase + 8L)
                        appendConsoleText(formatted)
                        retVal = formatted.length
                    }
                    "fprintf", "vfprintf" -> {
                        val streamPtr = argU(0)
                        val fmt = memory.readCString(argU(1))
                        val va = if (fn == "vfprintf") argU(2) else espBase + 12L
                        val formatted = formatCPrintf(fmt, va)
                        retVal = stdio.writeFormatted(streamPtr, formatted)
                        argsDesc = "stream=0x${hex32(streamPtr)}, \"${fmt.take(24)}\""
                    }
                    "fwprintf", "vfwprintf" -> {
                        val streamPtr = argU(0)
                        val fmt = memory.readWString(argU(1))
                        val va = if (fn == "vfwprintf") argU(2) else espBase + 12L
                        val formatted = formatCPrintfW(fmt, va)
                        retVal = stdio.writeFormatted(streamPtr, formatted)
                        argsDesc = "stream=0x${hex32(streamPtr)}, \"${fmt.take(24)}\""
                    }
                    "sprintf", "sprintf_s" -> {
                        val dst = argU(0)
                        val fmtIdx = if (fn == "sprintf_s") 2 else 1
                        val fmt = memory.readCString(argU(fmtIdx))
                        val formatted = formatCPrintf(fmt, espBase + 4L + (fmtIdx + 1) * 4L)
                        if (dst != 0L) memory.writeCString(dst, formatted)
                        retVal = formatted.length
                        argsDesc = "0x${hex32(dst)}, \"${fmt.take(20)}\""
                    }
                    "snprintf", "_snprintf", "_snprintf_s", "_vsnprintf" -> {
                        val dst = argU(0)
                        val maxN = arg(1).coerceAtLeast(1)
                        val fmt = memory.readCString(argU(2))
                        val formatted = formatCPrintf(fmt, espBase + 16L).take(maxN - 1)
                        if (dst != 0L) memory.writeCString(dst, formatted)
                        retVal = formatted.length
                        argsDesc = "n=$maxN"
                    }
                    "swprintf", "_swprintf", "swprintf_s" -> {
                        val dst = argU(0)
                        val hasLen = when (fn) {
                            "swprintf_s" -> true
                            "_swprintf" -> false
                            else -> !(argU(1) >= 0x10000L && memory.isMapped(argU(1))) && (argU(2) >= 0x10000L && memory.isMapped(argU(2)))
                        }
                        val maxN = if (hasLen) arg(1).coerceIn(1, 4096) else 4096
                        val fmtIdx = if (hasLen) 2 else 1
                        val fmtPtr = argU(fmtIdx)
                        val fmt = if (fmtPtr != 0L && memory.isMapped(fmtPtr)) memory.readWString(fmtPtr) else ""
                        val formatted = formatCPrintfW(fmt, espBase + 4L + (fmtIdx + 1) * 4L).take(maxN - 1)
                        if (dst != 0L && memory.isMapped(dst)) memory.writeWString(dst, formatted)
                        retVal = formatted.length
                    }
                    "_snwprintf", "_snwprintf_s" -> {
                        val dst = argU(0)
                        val maxN = arg(1).coerceIn(1, 4096)
                        val fmtIdx = if (fn == "_snwprintf_s") 3 else 2
                        val fmtPtr = argU(fmtIdx)
                        val fmt = if (fmtPtr != 0L && memory.isMapped(fmtPtr)) memory.readWString(fmtPtr) else ""
                        val formatted = formatCPrintfW(fmt, espBase + 4L + (fmtIdx + 1) * 4L).take(maxN - 1)
                        if (dst != 0L && memory.isMapped(dst)) memory.writeWString(dst, formatted)
                        retVal = formatted.length
                    }
                    "puts" -> {
                        val s = memory.readCString(argU(0))
                        appendConsoleText(s + "\n")
                        retVal = s.length + 1
                        argsDesc = "\"${s.take(30)}\""
                    }
                    "putchar" -> {
                        val c = arg(0) and 0xFF
                        appendConsoleText(c.toChar().toString())
                        retVal = c
                    }
                    "getchar" -> {
                        val b = stdinQueue.poll()
                        if (b == null) {
                            waitingForStdin = true
                            returnImmediately = true
                            return
                        }
                        retVal = b.toInt() and 0xFF
                    }
                    "malloc", "??2@YAPAXI@Z", "??_U@YAPAXI@Z" -> {
                        val sz = arg(0)
                        retVal = heap.alloc(heap.processHeapHandle, sz, zeroMemory = false).toInt()
                        argsDesc = "size=$sz"
                    }
                    "calloc" -> {
                        val total = arg(0) * arg(1)
                        retVal = heap.alloc(heap.processHeapHandle, total, zeroMemory = true).toInt()
                        argsDesc = "count=${arg(0)}, size=${arg(1)}"
                    }
                    "realloc" -> {
                        retVal = heap.realloc(heap.processHeapHandle, argU(0), arg(1), zeroMemory = false).toInt()
                        argsDesc = "0x${hex32(argU(0))}, ${arg(1)}"
                    }
                    "free", "??3@YAXPAX@Z", "??_V@YAXPAX@Z" -> {
                        heap.free(heap.processHeapHandle, argU(0))
                        retVal = 0
                        argsDesc = "0x${hex32(argU(0))}"
                    }
                    "memcpy", "memmove" -> {
                        val dst = argU(0); val src = argU(1); val n = arg(2).coerceIn(0, 1_048_576)
                        if (n > 0) memory.writeBytes(dst, memory.readBytes(src, n))
                        retVal = dst.toInt()
                        argsDesc = "n=$n"
                    }
                    "memcpy_s", "memmove_s" -> {
                        val dst = argU(0); val dstSz = arg(1).coerceAtLeast(0); val src = argU(2); val n = arg(3).coerceIn(0, dstSz)
                        if (n > 0 && dst != 0L && src != 0L) memory.writeBytes(dst, memory.readBytes(src, n))
                        retVal = 0
                    }
                    "memset" -> {
                        val dst = argU(0); val ch = arg(1) and 0xFF; val n = arg(2).coerceIn(0, 1_048_576)
                        for (i in 0 until n) memory.writeU8(dst + i, ch)
                        retVal = dst.toInt()
                        argsDesc = "val=$ch, n=$n"
                    }
                    "memcmp" -> {
                        val a = argU(0); val b = argU(1); val n = arg(2).coerceIn(0, 1_048_576)
                        retVal = 0
                        for (i in 0 until n) {
                            val d = memory.readU8(a + i) - memory.readU8(b + i)
                            if (d != 0) { retVal = if (d < 0) -1 else 1; break }
                        }
                    }
                    "strlen" -> retVal = memory.readCString(argU(0)).length
                    "strnlen" -> {
                        val maxN = arg(1).coerceIn(0, 65536)
                        retVal = minOf(memory.readCString(argU(0), maxN).length, maxN)
                    }
                    "wcslen" -> retVal = memory.readWString(argU(0)).length
                    "wcsnlen" -> {
                        val maxN = arg(1).coerceIn(0, 65536)
                        retVal = minOf(memory.readWString(argU(0), maxN).length, maxN)
                    }
                    "strcpy" -> {
                        val dst = argU(0); val src = memory.readCString(argU(1))
                        memory.writeCString(dst, src)
                        retVal = dst.toInt()
                    }
                    "strcpy_s" -> {
                        val dst = argU(0); val maxN = arg(1).coerceAtLeast(1); val src = memory.readCString(argU(2)).take(maxN - 1)
                        memory.writeCString(dst, src)
                        retVal = 0
                    }
                    "wcscpy" -> {
                        val dst = argU(0); val src = memory.readWString(argU(1))
                        memory.writeWString(dst, src)
                        retVal = dst.toInt()
                    }
                    "wcscpy_s" -> {
                        val dst = argU(0); val maxN = arg(1).coerceAtLeast(1); val src = memory.readWString(argU(2)).take(maxN - 1)
                        memory.writeWString(dst, src)
                        retVal = 0
                    }
                    "strncpy" -> {
                        val dst = argU(0); val src = memory.readCString(argU(1)); val n = arg(2).coerceAtLeast(0)
                        val cut = src.take(n)
                        memory.writeBytes(dst, cut.toByteArray())
                        for (i in cut.length until n) memory.writeU8(dst + i, 0)
                        retVal = dst.toInt()
                    }
                    "wcsncpy" -> {
                        val dst = argU(0); val src = memory.readWString(argU(1)); val n = arg(2).coerceAtLeast(0)
                        val cut = src.take(n)
                        for (i in cut.indices) memory.writeU16(dst + i * 2L, cut[i].code)
                        for (i in cut.length until n) memory.writeU16(dst + i * 2L, 0)
                        retVal = dst.toInt()
                    }
                    "strcat" -> {
                        val dst = argU(0); val existing = memory.readCString(dst)
                        val add = memory.readCString(argU(1))
                        memory.writeCString(dst, existing + add)
                        retVal = dst.toInt()
                    }
                    "wcscat" -> {
                        val dst = argU(0); val existing = memory.readWString(dst)
                        val add = memory.readWString(argU(1))
                        memory.writeWString(dst, existing + add)
                        retVal = dst.toInt()
                    }
                    "wcscat_s" -> {
                        val dst = argU(0); val maxN = arg(1).coerceAtLeast(1)
                        val combined = (memory.readWString(dst) + memory.readWString(argU(2))).take(maxN - 1)
                        memory.writeWString(dst, combined)
                        retVal = 0
                    }
                    "strcmp" -> {
                        val a = memory.readCString(argU(0)); val b = memory.readCString(argU(1))
                        retVal = a.compareTo(b).coerceIn(-1, 1)
                    }
                    "wcscmp" -> {
                        val a = memory.readWString(argU(0)); val b = memory.readWString(argU(1))
                        retVal = a.compareTo(b).coerceIn(-1, 1)
                    }
                    "_wcsicmp" -> {
                        val a = memory.readWString(argU(0)); val b = memory.readWString(argU(1))
                        retVal = a.compareTo(b, ignoreCase = true).coerceIn(-1, 1)
                    }
                    "strncmp" -> {
                        val n = arg(2).coerceAtLeast(0)
                        val a = memory.readCString(argU(0)).take(n)
                        val b = memory.readCString(argU(1)).take(n)
                        retVal = a.compareTo(b).coerceIn(-1, 1)
                    }
                    "wcsncmp" -> {
                        val n = arg(2).coerceAtLeast(0)
                        val a = memory.readWString(argU(0)).take(n)
                        val b = memory.readWString(argU(1)).take(n)
                        retVal = a.compareTo(b).coerceIn(-1, 1)
                    }
                    "wcschr" -> {
                        val base = argU(0); val ch = (arg(1) and 0xFFFF).toChar()
                        val idx = memory.readWString(base).indexOf(ch)
                        retVal = if (idx >= 0) (base + idx * 2L).toInt() else 0
                    }
                    "wcsrchr" -> {
                        val base = argU(0); val ch = (arg(1) and 0xFFFF).toChar()
                        val idx = memory.readWString(base).lastIndexOf(ch)
                        retVal = if (idx >= 0) (base + idx * 2L).toInt() else 0
                    }
                    "wcsstr" -> {
                        val base = argU(0); val hay = memory.readWString(base); val needle = memory.readWString(argU(1))
                        val idx = hay.indexOf(needle)
                        retVal = if (idx >= 0) (base + idx * 2L).toInt() else 0
                    }
                    "atoi", "atol" -> retVal = memory.readCString(argU(0)).trim().toIntOrNull() ?: 0
                    "_wtoi", "_wtol" -> retVal = memory.readWString(argU(0)).trim().toIntOrNull() ?: 0
                    "_itow_s" -> {
                        val value = arg(0); val dst = argU(1); val maxN = arg(2).coerceAtLeast(1); val radix = arg(3).coerceIn(2, 36)
                        val s = value.toString(radix).take(maxN - 1)
                        if (dst != 0L) memory.writeWString(dst, s)
                        retVal = 0
                    }
                    "rand" -> retVal = prng.nextInt(0, 32768)
                    "srand" -> { prng = Random(arg(0)); retVal = 0 }
                    "time", "_time32" -> {
                        val sec = (System.currentTimeMillis() / 1000L).toInt()
                        if (argU(0) != 0L) memory.writeU32(argU(0), sec)
                        retVal = sec
                    }
                    "clock" -> retVal = (System.currentTimeMillis() - startTimeMs).toInt()
                    "exit", "_exit", "_cexit", "_c_exit" -> {
                        if (fn == "exit" || fn == "_exit") {
                            cpu.exitCode = arg(0)
                            shouldContinue = false
                            argsDesc = "code=${arg(0)}"
                        } else retVal = 0
                    }
                    "sinf" -> { cpu.pushFpu(kotlin.math.sin(Float.fromBits(arg(0)).toDouble())); retVal = 0 }
                    "cosf" -> { cpu.pushFpu(kotlin.math.cos(Float.fromBits(arg(0)).toDouble())); retVal = 0 }
                    "sqrtf" -> { cpu.pushFpu(kotlin.math.sqrt(Float.fromBits(arg(0)).toDouble())); retVal = 0 }
                    "sin", "cos", "sqrt" -> {
                        val lo = arg(0).toLong() and 0xFFFFFFFFL
                        val hi = arg(1).toLong() and 0xFFFFFFFFL
                        val d = Double.fromBits(lo or (hi shl 32))
                        cpu.pushFpu(
                            when (fn) {
                                "sin" -> kotlin.math.sin(d)
                                "cos" -> kotlin.math.cos(d)
                                else -> kotlin.math.sqrt(d)
                            }
                        )
                        retVal = 0
                    }
                    "strchr" -> {
                        val base = argU(0); val ch = arg(1) and 0xFF
                        val idx = memory.readCString(base).indexOf(ch.toChar())
                        retVal = if (idx >= 0) (base + idx).toInt() else 0
                    }
                    "strrchr" -> {
                        val base = argU(0); val ch = arg(1) and 0xFF
                        val idx = memory.readCString(base).lastIndexOf(ch.toChar())
                        retVal = if (idx >= 0) (base + idx).toInt() else 0
                    }
                    "strstr" -> {
                        val base = argU(0); val hay = memory.readCString(base); val needle = memory.readCString(argU(1))
                        val idx = hay.indexOf(needle)
                        retVal = if (idx >= 0) (base + idx).toInt() else 0
                    }
                    "tolower" -> retVal = (arg(0) and 0xFF).toChar().lowercaseChar().code
                    "toupper" -> retVal = (arg(0) and 0xFF).toChar().uppercaseChar().code
                    "towlower" -> retVal = (arg(0) and 0xFFFF).toChar().lowercaseChar().code
                    "towupper" -> retVal = (arg(0) and 0xFFFF).toChar().uppercaseChar().code
                    "_initterm", "_initterm_e" -> {
                        val startPtr = argU(0)
                        val endPtr = argU(1)
                        var err = 0
                        if (startPtr != 0L && endPtr > startPtr && (endPtr - startPtr) <= 4096L) {
                            var cur = startPtr
                            while (cur < endPtr && !cpu.halted) {
                                val fnPtr = memory.readU32(cur).toLong() and 0xFFFFFFFFL
                                if (fnPtr != 0L && memory.isMapped(fnPtr)) {
                                    val rc = cpuRunner?.invokeCdecl0(fnPtr) ?: 0
                                    if (fn == "_initterm_e" && rc != 0) {
                                        err = rc
                                        break
                                    }
                                }
                                cur += 4L
                            }
                        }
                        retVal = err
                        argsDesc = "[0x${hex32(startPtr)}..0x${hex32(endPtr)})"
                    }
                    "_onexit" -> retVal = arg(0) // _onexit returns func ptr on success
                    "__set_app_type", "_controlfp", "_controlfp_s", "atexit", "_crt_atexit",
                    "_register_onexit_function", "_initialize_onexit_table",
                    "_lock", "_unlock", "__setusermatherr", "_configthreadlocale",
                    "_set_fmode", "_get_fmode", "_configure_wide_argv", "_initialize_wide_environment",
                    "_XcptFilter", "_except_handler4_common", "__CxxFrameHandler3", "_purecall" -> {
                        retVal = 0
                    }
                    "__p___argc" -> retVal = crtArgcAddr.toInt()
                    "__p___argv" -> retVal = crtArgvAddr.toInt()
                    "__p___wargv" -> retVal = crtWargvAddr.toInt()
                    "__p__environ" -> retVal = crtEnvAddr.toInt()
                    "__p__wenviron" -> retVal = crtWenvAddr.toInt()
                    "__p__acmdln" -> retVal = crtAcmdlnAddr.toInt()
                    "__p__wcmdln" -> retVal = crtWcmdlnAddr.toInt()
                    "__p__commode" -> retVal = crtCommodeAddr.toInt()
                    "__p__fmode" -> retVal = crtFmodeAddr.toInt()
                    "__iob_func", "__acrt_iob_func" -> retVal = crtIobAddr.toInt()
                    "__pctype_func" -> retVal = (crtPctypeTableAddr + 2L).toInt()
                    "___lc_handle_func" -> retVal = crtLcHandleAddr.toInt()
                    "___lc_codepage_func" -> retVal = 65001
                    "___mb_cur_max_func" -> retVal = 1
                    "_errno", "__doserrno" -> retVal = crtErrnoAddr.toInt()
                    "localeconv" -> retVal = crtLocaleConvAddr.toInt()
                    "setlocale" -> retVal = envBlockAddr.toInt()
                    "__getmainargs" -> {
                        val argcPtr = argU(0)
                        val argvPtr = argU(1)
                        val envPtr = argU(2)
                        if (argcPtr != 0L) memory.writeU32(argcPtr, crtArgCount)
                        if (argvPtr != 0L) memory.writeU32(argvPtr, crtArgvArrayAddr.toInt())
                        if (envPtr != 0L) memory.writeU32(envPtr, crtEnvArrayAddr.toInt())
                        retVal = 0
                    }
                    "__wgetmainargs" -> {
                        val argcPtr = argU(0)
                        val argvPtr = argU(1)
                        val envPtr = argU(2)
                        if (argcPtr != 0L) memory.writeU32(argcPtr, crtArgCount)
                        if (argvPtr != 0L) memory.writeU32(argvPtr, crtWargvArrayAddr.toInt())
                        if (envPtr != 0L) memory.writeU32(envPtr, crtWenvArrayAddr.toInt())
                        retVal = 0
                    }
                    "_ftol", "_ftol2", "_ftol2_sse" -> {
                        val v = cpu.popFpu().toLong()
                        cpu.edx = (v ushr 32).toInt()
                        retVal = v.toInt()
                    }
                    "tan", "asin", "acos", "atan", "sinh", "cosh", "tanh",
                    "exp", "log", "log10", "ceil", "floor", "fabs" -> {
                        val lo = arg(0).toLong() and 0xFFFFFFFFL
                        val hi = arg(1).toLong() and 0xFFFFFFFFL
                        val d = Double.fromBits(lo or (hi shl 32))
                        cpu.pushFpu(
                            when (fn) {
                                "tan" -> kotlin.math.tan(d)
                                "asin" -> kotlin.math.asin(d)
                                "acos" -> kotlin.math.acos(d)
                                "atan" -> kotlin.math.atan(d)
                                "sinh" -> kotlin.math.sinh(d)
                                "cosh" -> kotlin.math.cosh(d)
                                "tanh" -> kotlin.math.tanh(d)
                                "exp" -> kotlin.math.exp(d)
                                "log" -> kotlin.math.ln(d)
                                "log10" -> kotlin.math.log10(d)
                                "ceil" -> kotlin.math.ceil(d)
                                "floor" -> kotlin.math.floor(d)
                                else -> kotlin.math.abs(d)
                            }
                        )
                        retVal = 0
                    }
                    "pow", "atan2", "fmod" -> {
                        val x = Double.fromBits((arg(0).toLong() and 0xFFFFFFFFL) or ((arg(1).toLong() and 0xFFFFFFFFL) shl 32))
                        val y = Double.fromBits((arg(2).toLong() and 0xFFFFFFFFL) or ((arg(3).toLong() and 0xFFFFFFFFL) shl 32))
                        cpu.pushFpu(
                            when (fn) {
                                "pow" -> Math.pow(x, y)
                                "atan2" -> kotlin.math.atan2(x, y)
                                else -> x % y
                            }
                        )
                        retVal = 0
                    }
                    "ldexp" -> {
                        val x = Double.fromBits((arg(0).toLong() and 0xFFFFFFFFL) or ((arg(1).toLong() and 0xFFFFFFFFL) shl 32))
                        cpu.pushFpu(x * Math.scalb(1.0, arg(2)))
                        retVal = 0
                    }
                    "frexp" -> {
                        val x = Double.fromBits((arg(0).toLong() and 0xFFFFFFFFL) or ((arg(1).toLong() and 0xFFFFFFFFL) shl 32))
                        val expPtr = argU(2)
                        if (x == 0.0) {
                            if (expPtr != 0L) memory.writeU32(expPtr, 0)
                            cpu.pushFpu(0.0)
                        } else {
                            val exp = Math.getExponent(x) + 1
                            val mant = Math.scalb(x, -exp)
                            if (expPtr != 0L) memory.writeU32(expPtr, exp)
                            cpu.pushFpu(mant)
                        }
                        retVal = 0
                    }
                    "modf" -> {
                        val x = Double.fromBits((arg(0).toLong() and 0xFFFFFFFFL) or ((arg(1).toLong() and 0xFFFFFFFFL) shl 32))
                        val ipPtr = argU(2)
                        val ip = if (x >= 0) kotlin.math.floor(x) else kotlin.math.ceil(x)
                        if (ipPtr != 0L) memory.writeU64(ipPtr, ip.toRawBits())
                        cpu.pushFpu(x - ip)
                        retVal = 0
                    }
                    "_CIsin" -> { cpu.pushFpu(kotlin.math.sin(cpu.popFpu())); retVal = 0 }
                    "_CIcos" -> { cpu.pushFpu(kotlin.math.cos(cpu.popFpu())); retVal = 0 }
                    "_CItan" -> { cpu.pushFpu(kotlin.math.tan(cpu.popFpu())); retVal = 0 }
                    "_CIsqrt" -> { cpu.pushFpu(kotlin.math.sqrt(cpu.popFpu())); retVal = 0 }
                    "_CIpow" -> { val y = cpu.popFpu(); val x = cpu.popFpu(); cpu.pushFpu(Math.pow(x, y)); retVal = 0 }
                    "_finite" -> {
                        val d = Double.fromBits((arg(0).toLong() and 0xFFFFFFFFL) or ((arg(1).toLong() and 0xFFFFFFFFL) shl 32))
                        retVal = if (d.isFinite()) 1 else 0
                    }
                    "_isnan" -> {
                        val d = Double.fromBits((arg(0).toLong() and 0xFFFFFFFFL) or ((arg(1).toLong() and 0xFFFFFFFFL) shl 32))
                        retVal = if (d.isNaN()) 1 else 0
                    }
                    "difftime" -> {
                        val t1 = arg(0).toDouble()
                        val t0 = arg(1).toDouble()
                        cpu.pushFpu(t1 - t0)
                        retVal = 0
                    }
                    "_strdup" -> {
                        val s = memory.readCString(argU(0))
                        val dst = heap.alloc(heap.processHeapHandle, s.length + 1, false)
                        memory.writeCString(dst, s)
                        retVal = dst.toInt()
                    }
                    "_wcsdup" -> {
                        val s = memory.readWString(argU(0))
                        val dst = heap.alloc(heap.processHeapHandle, (s.length + 1) * 2, false)
                        memory.writeWString(dst, s)
                        retVal = dst.toInt()
                    }
                    "_strupr", "_strlwr" -> {
                        val ptr = argU(0)
                        if (ptr != 0L) {
                            val s = memory.readCString(ptr)
                            memory.writeCString(ptr, if (fn == "_strupr") s.uppercase() else s.lowercase())
                        }
                        retVal = ptr.toInt()
                    }
                    "_wcslwr", "_wcsupr" -> {
                        val ptr = argU(0)
                        if (ptr != 0L) {
                            val s = memory.readWString(ptr)
                            memory.writeWString(ptr, if (fn == "_wcsupr") s.uppercase() else s.lowercase())
                        }
                        retVal = ptr.toInt()
                    }
                    "_wcslwr_s", "_wcsupr_s" -> {
                        val ptr = argU(0); val sz = arg(1).coerceAtLeast(1)
                        if (ptr != 0L) {
                            val s = memory.readWString(ptr).take(sz - 1)
                            memory.writeWString(ptr, if (fn.contains("upr")) s.uppercase() else s.lowercase())
                        }
                        retVal = 0
                    }
                    "_wcsnicmp" -> {
                        val n = arg(2).coerceAtLeast(0)
                        val a = memory.readWString(argU(0)).take(n)
                        val b = memory.readWString(argU(1)).take(n)
                        retVal = a.compareTo(b, ignoreCase = true).coerceIn(-1, 1)
                    }
                    "_stricmp" -> {
                        val a = memory.readCString(argU(0)); val b = memory.readCString(argU(1))
                        retVal = a.compareTo(b, ignoreCase = true).coerceIn(-1, 1)
                    }
                    "_strnicmp" -> {
                        val n = arg(2).coerceAtLeast(0)
                        val a = memory.readCString(argU(0)).take(n)
                        val b = memory.readCString(argU(1)).take(n)
                        retVal = a.compareTo(b, ignoreCase = true).coerceIn(-1, 1)
                    }
                    "_wcsrev" -> {
                        val ptr = argU(0)
                        if (ptr != 0L) memory.writeWString(ptr, memory.readWString(ptr).reversed())
                        retVal = ptr.toInt()
                    }
                    "strtol", "strtoul" -> {
                        val (v, _) = parseCLong(argU(0), argU(1), arg(2), wide = false, signed = (fn == "strtol"), bits64 = false)
                        retVal = v.toInt()
                    }
                    "wcstol", "wcstoul" -> {
                        val (v, _) = parseCLong(argU(0), argU(1), arg(2), wide = true, signed = (fn == "wcstol"), bits64 = false)
                        retVal = v.toInt()
                    }
                    "_wtoi64" -> {
                        val (v, _) = parseCLong(argU(0), 0L, 10, wide = true, signed = true, bits64 = true)
                        cpu.edx = (v ushr 32).toInt()
                        retVal = v.toInt()
                    }
                    "_strtoi64", "_strtoui64", "_wcstoi64", "_wcstoui64" -> {
                        val isWide = fn.startsWith("_wc")
                        val isSigned = fn.endsWith("toi64")
                        val (v, _) = parseCLong(argU(0), argU(1), arg(2), wide = isWide, signed = isSigned, bits64 = true)
                        cpu.edx = (v ushr 32).toInt()
                        retVal = v.toInt()
                    }
                    "_itoa_s" -> {
                        val v = arg(0); val dst = argU(1); val maxN = arg(2).coerceAtLeast(1); val radix = arg(3).coerceIn(2, 36)
                        if (dst != 0L) memory.writeCString(dst, v.toString(radix).take(maxN - 1))
                        retVal = 0
                    }
                    "_i64tow_s", "_ui64tow_s" -> {
                        val lo = arg(0).toLong() and 0xFFFFFFFFL
                        val hi = arg(1).toLong() and 0xFFFFFFFFL
                        val v = lo or (hi shl 32)
                        val dst = argU(2); val maxN = arg(3).coerceAtLeast(1); val radix = arg(4).coerceIn(2, 36)
                        if (dst != 0L) memory.writeWString(dst, v.toString(radix).take(maxN - 1))
                        retVal = 0
                    }
                    "mbstowcs" -> {
                        val dst = argU(0); val src = memory.readCString(argU(1)); val maxN = arg(2).coerceAtLeast(0)
                        if (dst != 0L && maxN > 0) memory.writeWString(dst, src.take(maxN - 1))
                        retVal = src.length
                    }
                    "mbstowcs_s" -> {
                        val retConv = argU(0); val dst = argU(1); val dstSz = arg(2).coerceAtLeast(1)
                        val src = memory.readCString(argU(3)); val cnt = arg(4).let { if (it < 0) src.length else minOf(it, dstSz - 1) }
                        val clipped = src.take(cnt)
                        if (dst != 0L) memory.writeWString(dst, clipped)
                        if (retConv != 0L) memory.writeU32(retConv, clipped.length + 1)
                        retVal = 0
                    }
                    "memchr" -> {
                        val base = argU(0); val target = arg(1) and 0xFF; val n = arg(2).coerceIn(0, 65536)
                        retVal = 0
                        for (i in 0 until n) {
                            if (memory.readU8(base + i) == target) { retVal = (base + i).toInt(); break }
                        }
                    }
                    "strcspn", "wcscspn" -> {
                        val isW = fn == "wcscspn"
                        val s = if (isW) memory.readWString(argU(0)) else memory.readCString(argU(0))
                        val rej = if (isW) memory.readWString(argU(1)).toSet() else memory.readCString(argU(1)).toSet()
                        var idx = 0
                        while (idx < s.length && s[idx] !in rej) idx++
                        retVal = idx
                    }
                    "isspace" -> retVal = if ((arg(0) and 0xFF).toChar().isWhitespace()) 1 else 0
                    "isalnum" -> retVal = if ((arg(0) and 0xFF).toChar().isLetterOrDigit()) 1 else 0
                    "isalpha" -> retVal = if ((arg(0) and 0xFF).toChar().isLetter()) 1 else 0
                    "isdigit" -> retVal = if ((arg(0) and 0xFF).toChar() in '0'..'9') 1 else 0
                    "isxdigit" -> retVal = if ((arg(0) and 0xFF).toChar().let { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) 1 else 0
                    "isupper" -> retVal = if ((arg(0) and 0xFF).toChar().isUpperCase()) 1 else 0
                    "islower" -> retVal = if ((arg(0) and 0xFF).toChar().isLowerCase()) 1 else 0
                    "isprint" -> retVal = if ((arg(0) and 0xFF) in 0x20..0x7E) 1 else 0
                    "ispunct" -> retVal = if ((arg(0) and 0xFF).toChar().let { !it.isLetterOrDigit() && !it.isWhitespace() && !it.isISOControl() }) 1 else 0
                    "iscntrl" -> retVal = if ((arg(0) and 0xFF).toChar().isISOControl()) 1 else 0
                    "iswdigit" -> retVal = if ((arg(0) and 0xFFFF).toChar() in '0'..'9') 1 else 0
                    "iswalpha" -> retVal = if ((arg(0) and 0xFFFF).toChar().isLetter()) 1 else 0
                    "iswalnum" -> retVal = if ((arg(0) and 0xFFFF).toChar().isLetterOrDigit()) 1 else 0
                    "iswspace" -> retVal = if ((arg(0) and 0xFFFF).toChar().isWhitespace()) 1 else 0
                    "iswxdigit" -> retVal = if ((arg(0) and 0xFFFF).toChar().let { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) 1 else 0
                    "iswupper" -> retVal = if ((arg(0) and 0xFFFF).toChar().isUpperCase()) 1 else 0
                    "iswlower" -> retVal = if ((arg(0) and 0xFFFF).toChar().isLowerCase()) 1 else 0
                    "iswprint" -> retVal = if ((arg(0) and 0xFFFF) >= 0x20 && !(arg(0) and 0xFFFF).toChar().isISOControl()) 1 else 0
                    "iswpunct" -> retVal = if ((arg(0) and 0xFFFF).toChar().let { !it.isLetterOrDigit() && !it.isWhitespace() && !it.isISOControl() }) 1 else 0
                    "_ismbblead" -> retVal = 0
                    "atof", "_wtof" -> {
                        val s = if (fn == "_wtof") memory.readWString(argU(0)) else memory.readCString(argU(0))
                        cpu.pushFpu(s.trim().toDoubleOrNull() ?: 0.0)
                        retVal = 0
                    }
                    "strtod", "wcstod" -> {
                        val base = argU(0)
                        val endPtr = argU(1)
                        val isW = fn == "wcstod"
                        val raw = if (base != 0L) (if (isW) memory.readWString(base) else memory.readCString(base)) else ""
                        val trimmed = raw.trimStart()
                        val leadWs = raw.length - trimmed.length
                        val m = Regex("^[+-]?(?:\\d+\\.?\\d*|\\.\\d+)(?:[eE][+-]?\\d+)?").find(trimmed)
                        val d = m?.value?.toDoubleOrNull() ?: 0.0
                        val consumed = if (m != null) leadWs + m.value.length else 0
                        if (endPtr != 0L && memory.isMapped(endPtr)) {
                            memory.writeU32(endPtr, (base + consumed * (if (isW) 2L else 1L)).toInt())
                        }
                        cpu.pushFpu(d)
                        retVal = 0
                    }
                    "floorf", "ceilf", "fabsf", "tanf", "asinf", "acosf", "atanf", "expf", "logf" -> {
                        val f = Float.fromBits(arg(0)).toDouble()
                        cpu.pushFpu(
                            when (fn) {
                                "floorf" -> kotlin.math.floor(f)
                                "ceilf" -> kotlin.math.ceil(f)
                                "fabsf" -> kotlin.math.abs(f)
                                "tanf" -> kotlin.math.tan(f)
                                "asinf" -> kotlin.math.asin(f)
                                "acosf" -> kotlin.math.acos(f)
                                "atanf" -> kotlin.math.atan(f)
                                "expf" -> kotlin.math.exp(f)
                                else -> kotlin.math.ln(f)
                            }
                        )
                        retVal = 0
                    }
                    "powf", "fmodf", "atan2f" -> {
                        val x = Float.fromBits(arg(0)).toDouble()
                        val y = Float.fromBits(arg(1)).toDouble()
                        cpu.pushFpu(
                            when (fn) {
                                "powf" -> Math.pow(x, y)
                                "atan2f" -> kotlin.math.atan2(x, y)
                                else -> x % y
                            }
                        )
                        retVal = 0
                    }
                    "_itoa", "_ultoa" -> {
                        val v = arg(0); val dst = argU(1); val radix = arg(2).coerceIn(2, 36)
                        val s = if (fn == "_ultoa") java.lang.Integer.toUnsignedString(v, radix) else v.toString(radix)
                        if (dst != 0L) memory.writeCString(dst, s)
                        retVal = dst.toInt()
                    }
                    "_itow", "_ultow" -> {
                        val v = arg(0); val dst = argU(1); val radix = arg(2).coerceIn(2, 36)
                        val s = if (fn == "_ultow") java.lang.Integer.toUnsignedString(v, radix) else v.toString(radix)
                        if (dst != 0L) memory.writeWString(dst, s)
                        retVal = dst.toInt()
                    }
                    "_ultow_s" -> {
                        val v = arg(0); val dst = argU(1); val maxN = arg(2).coerceAtLeast(1); val radix = arg(3).coerceIn(2, 36)
                        val s = java.lang.Integer.toUnsignedString(v, radix).take(maxN - 1)
                        if (dst != 0L) memory.writeWString(dst, s)
                        retVal = 0
                    }
                    "strncpy_s" -> {
                        val dst = argU(0); val dstSz = arg(1).coerceAtLeast(1)
                        val src = memory.readCString(argU(2)); val cnt = arg(3).let { if (it < 0) src.length else minOf(it, src.length) }
                        val cut = src.take(minOf(cnt, dstSz - 1))
                        if (dst != 0L) memory.writeCString(dst, cut)
                        retVal = 0
                    }
                    "wcsncpy_s" -> {
                        val dst = argU(0); val dstSz = arg(1).coerceAtLeast(1)
                        val src = memory.readWString(argU(2)); val cnt = arg(3).let { if (it < 0) src.length else minOf(it, src.length) }
                        val cut = src.take(minOf(cnt, dstSz - 1))
                        if (dst != 0L) memory.writeWString(dst, cut)
                        retVal = 0
                    }
                    "strcat_s" -> {
                        val dst = argU(0); val maxN = arg(1).coerceAtLeast(1)
                        val combined = (memory.readCString(dst) + memory.readCString(argU(2))).take(maxN - 1)
                        if (dst != 0L) memory.writeCString(dst, combined)
                        retVal = 0
                    }
                    "strncat_s" -> {
                        val dst = argU(0); val maxN = arg(1).coerceAtLeast(1)
                        val existing = memory.readCString(dst)
                        val add = memory.readCString(argU(2)).let { s -> val c = arg(3); if (c < 0) s else s.take(c) }
                        if (dst != 0L) memory.writeCString(dst, (existing + add).take(maxN - 1))
                        retVal = 0
                    }
                    "wcsncat_s" -> {
                        val dst = argU(0); val maxN = arg(1).coerceAtLeast(1)
                        val existing = memory.readWString(dst)
                        val add = memory.readWString(argU(2)).let { s -> val c = arg(3); if (c < 0) s else s.take(c) }
                        if (dst != 0L) memory.writeWString(dst, (existing + add).take(maxN - 1))
                        retVal = 0
                    }
                    "strnlen_s" -> {
                        val p = argU(0); val maxN = arg(1).coerceIn(0, 65536)
                        retVal = if (p == 0L) 0 else minOf(memory.readCString(p, maxN).length, maxN)
                    }
                    "wcsnlen_s" -> {
                        val p = argU(0); val maxN = arg(1).coerceIn(0, 65536)
                        retVal = if (p == 0L) 0 else minOf(memory.readWString(p, maxN).length, maxN)
                    }
                    "wmemcpy_s", "wmemmove_s" -> {
                        val dst = argU(0); val dstCnt = arg(1).coerceAtLeast(0); val src = argU(2); val cnt = arg(3).coerceIn(0, dstCnt)
                        val bytes = (cnt * 2).coerceIn(0, 1_048_576)
                        if (bytes > 0 && dst != 0L && src != 0L) memory.writeBytes(dst, memory.readBytes(src, bytes))
                        retVal = 0
                    }
                    "wmemset" -> {
                        val dst = argU(0); val wch = arg(1) and 0xFFFF; val cnt = arg(2).coerceIn(0, 524288)
                        for (i in 0 until cnt) memory.writeU16(dst + i * 2L, wch)
                        retVal = dst.toInt()
                    }
                    "wmemcmp" -> {
                        val a = argU(0); val b = argU(1); val cnt = arg(2).coerceIn(0, 524288)
                        retVal = 0
                        for (i in 0 until cnt) {
                            val d = memory.readU16(a + i * 2L) - memory.readU16(b + i * 2L)
                            if (d != 0) { retVal = if (d < 0) -1 else 1; break }
                        }
                    }
                    "wmemchr" -> {
                        val base = argU(0); val wch = arg(1) and 0xFFFF; val cnt = arg(2).coerceIn(0, 65536)
                        retVal = 0
                        for (i in 0 until cnt) {
                            if (memory.readU16(base + i * 2L) == wch) { retVal = (base + i * 2L).toInt(); break }
                        }
                    }
                    "getenv", "_wgetenv" -> retVal = 0
                    "_recalloc" -> {
                        val total = (arg(1).toLong() * arg(2).toLong()).coerceIn(0L, 64L * 1024 * 1024).toInt()
                        retVal = heap.realloc(heap.processHeapHandle, argU(0), total, zeroMemory = true).toInt()
                    }
                    "_aligned_malloc" -> {
                        retVal = heap.alloc(heap.processHeapHandle, arg(0).coerceAtLeast(16), zeroMemory = false).toInt()
                    }
                    "_aligned_free" -> {
                        heap.free(heap.processHeapHandle, argU(0)); retVal = 0
                    }
                    "_msize" -> {
                        retVal = heap.sizeOf(heap.processHeapHandle, argU(0)).coerceAtLeast(0)
                    }
                    "qsort" -> {
                        val base = argU(0)
                        val num = arg(1).coerceIn(0, 4096)
                        val width = arg(2).coerceIn(1, 256)
                        val cmpFn = argU(3)
                        if (num > 1 && base != 0L && cmpFn != 0L) {
                            val elems = Array(num) { idx -> memory.readBytes(base + idx * width.toLong(), width) }
                            val tmpA = heap.alloc(heap.processHeapHandle, width, false)
                            val tmpB = heap.alloc(heap.processHeapHandle, width, false)
                            for (i in 1 until num) {
                                val cur = elems[i]
                                var j = i - 1
                                while (j >= 0 && !cpu.halted) {
                                    memory.writeBytes(tmpA, elems[j])
                                    memory.writeBytes(tmpB, cur)
                                    val c = cpuRunner?.invokeStdcall2(cmpFn, tmpA.toInt(), tmpB.toInt()) ?: 0
                                    if (c <= 0) break
                                    elems[j + 1] = elems[j]
                                    j--
                                }
                                elems[j + 1] = cur
                            }
                            heap.free(heap.processHeapHandle, tmpA)
                            heap.free(heap.processHeapHandle, tmpB)
                            for (i in 0 until num) memory.writeBytes(base + i * width.toLong(), elems[i])
                        }
                        retVal = 0
                    }
                    "_vsnwprintf", "vswprintf", "vswprintf_s" -> {
                        val dst = argU(0); val maxN = arg(1).coerceIn(1, 4096)
                        val fmt = memory.readWString(argU(2))
                        val va = argU(3)
                        val formatted = formatCPrintfW(fmt, va).take(maxN - 1)
                        if (dst != 0L) memory.writeWString(dst, formatted)
                        retVal = formatted.length
                    }
                    "_vscprintf" -> {
                        val fmt = memory.readCString(argU(0))
                        retVal = formatCPrintf(fmt, argU(1)).length
                    }
                    "_vscwprintf" -> {
                        val fmt = memory.readWString(argU(0))
                        retVal = formatCPrintfW(fmt, argU(1)).length
                    }
                    "__dllonexit" -> retVal = arg(0)
                    "__crtGetStringTypeW", "__crtLCMapStringW", "_callnewh",
                    "_setmode", "_amsg_exit", "signal", "_except_handler3", "__CxxFrameHandler",
                    "_set_invalid_parameter_handler", "_set_purecall_handler", "_set_new_handler",
                    "__security_init_cookie" -> retVal = 0
                    "sscanf", "sscanf_s", "swscanf", "swscanf_s" -> {
                        val isW = fn.startsWith("sw")
                        val isSecure = fn.endsWith("_s")
                        val srcPtr = argU(0)
                        val fmtPtr = argU(1)
                        val src = if (srcPtr != 0L && memory.isMapped(srcPtr)) {
                            if (isW) memory.readWString(srcPtr) else memory.readCString(srcPtr)
                        } else ""
                        val fmt = if (fmtPtr != 0L && memory.isMapped(fmtPtr)) {
                            if (isW) memory.readWString(fmtPtr) else memory.readCString(fmtPtr)
                        } else ""
                        retVal = scanCInput(src, fmt, espBase + 12L, wideDefault = isW, secure = isSecure)
                    }
                    "fopen", "_wfopen" -> {
                        val isW = fn.startsWith("_w")
                        val path = if (isW) memory.readWString(argU(0)) else memory.readCString(argU(0))
                        val mode = if (isW) memory.readWString(argU(1)) else memory.readCString(argU(1))
                        retVal = stdio.fopen(path, mode).toInt()
                        argsDesc = "\"$path\", \"$mode\""
                    }
                    "fopen_s", "_wfopen_s" -> {
                        val isW = fn.startsWith("_w")
                        val outPtr = argU(0)
                        val path = if (isW) memory.readWString(argU(1)) else memory.readCString(argU(1))
                        val mode = if (isW) memory.readWString(argU(2)) else memory.readCString(argU(2))
                        val fp = stdio.fopen(path, mode)
                        if (outPtr != 0L) memory.writeU32(outPtr, fp.toInt())
                        retVal = if (fp != 0L) 0 else 2
                        argsDesc = "\"$path\", \"$mode\""
                    }
                    "freopen", "_wfreopen" -> {
                        val isW = fn.startsWith("_w")
                        val path = if (isW) memory.readWString(argU(0)) else memory.readCString(argU(0))
                        val mode = if (isW) memory.readWString(argU(1)) else memory.readCString(argU(1))
                        retVal = stdio.freopen(path, mode, argU(2)).toInt()
                    }
                    "fclose" -> retVal = stdio.fclose(argU(0))
                    "fread" -> retVal = stdio.fread(argU(0), arg(1), arg(2), argU(3))
                    "fwrite" -> retVal = stdio.fwrite(argU(0), arg(1), arg(2), argU(3))
                    "fseek", "_fseeki64" -> {
                        val offset = if (fn == "_fseeki64") {
                            (arg(1).toLong() and 0xFFFFFFFFL) or ((arg(2).toLong() and 0xFFFFFFFFL) shl 32)
                        } else arg(1).toLong()
                        val origin = if (fn == "_fseeki64") arg(3) else arg(2)
                        retVal = stdio.fseek(argU(0), offset, origin)
                    }
                    "ftell", "_ftelli64" -> {
                        val pos = stdio.ftell(argU(0))
                        retVal = pos.toInt()
                        if (fn == "_ftelli64") cpu.edx = (pos ushr 32).toInt()
                    }
                    "feof" -> retVal = stdio.feof(argU(0))
                    "ferror" -> retVal = stdio.ferror(argU(0))
                    "clearerr" -> { stdio.clearerr(argU(0)); retVal = 0 }
                    "fflush" -> retVal = stdio.fflush(argU(0))
                    "rewind" -> { stdio.rewind(argU(0)); retVal = 0 }
                    "fgetc", "getc" -> retVal = stdio.fgetc(argU(0))
                    "ungetc" -> retVal = stdio.ungetc(arg(0), argU(1))
                    "fgets" -> retVal = stdio.fgets(argU(0), arg(1), argU(2)).toInt()
                    "fputc", "putc" -> retVal = stdio.fputc(arg(0), argU(1))
                    "fputs" -> retVal = stdio.fputs(argU(0), argU(1))
                    "_fileno", "fileno" -> retVal = stdio.fileno(argU(0))
                    "_fdopen" -> retVal = stdio.fdopen(arg(0)).toInt()
                    "_open", "_wopen", "_sopen" -> {
                        val path = if (fn == "_wopen") memory.readWString(argU(0)) else memory.readCString(argU(0))
                        retVal = stdio.open(path, arg(1))
                        argsDesc = "\"$path\""
                    }
                    "_sopen_s" -> {
                        val pfh = argU(0)
                        val path = memory.readCString(argU(1))
                        val fd = stdio.open(path, arg(2))
                        if (pfh != 0L) memory.writeU32(pfh, fd)
                        retVal = if (fd >= 0) 0 else 2
                    }
                    "_close" -> retVal = stdio.close(arg(0))
                    "_read" -> retVal = stdio.read(arg(0), argU(1), arg(2))
                    "_write" -> retVal = stdio.write(arg(0), argU(1), arg(2))
                    "_lseek", "_lseeki64" -> {
                        val off = if (fn == "_lseeki64") arg(1) else arg(1)
                        val orig = if (fn == "_lseeki64") arg(3) else arg(2)
                        val pos = stdio.lseek(arg(0), off, orig)
                        retVal = pos.toInt()
                        if (fn == "_lseeki64") cpu.edx = (pos ushr 32).toInt()
                    }
                    "_eof" -> retVal = stdio.eofFd(arg(0))
                    "_tell", "_telli64" -> {
                        val pos = stdio.tell(arg(0))
                        retVal = pos.toInt()
                        if (fn == "_telli64") cpu.edx = (pos ushr 32).toInt()
                    }
                    "_filelength", "_filelengthi64" -> {
                        val sz = stdio.fileLength(arg(0))
                        retVal = sz.toInt()
                        if (fn == "_filelengthi64") cpu.edx = (sz ushr 32).toInt()
                    }
                    "_commit" -> retVal = stdio.commit(arg(0))
                    "_stat", "_stat32", "_stat64", "_stat64i32",
                    "_wstat", "_wstat32", "_wstat64", "_wstat64i32" -> {
                        val isW = fn.startsWith("_w")
                        val p = if (isW) memory.readWString(argU(0)) else memory.readCString(argU(0))
                        retVal = stdio.writeStatStruct(argU(1), vfs.getEntry(p), is64BitTime = fn.contains("64"))
                    }
                    "_fstat", "_fstat32", "_fstat64", "_fstat64i32" -> {
                        retVal = stdio.fstat(arg(0), argU(1), is64BitTime = fn.contains("64"))
                    }
                    "_access", "_waccess", "_access_s" -> {
                        val p = if (fn == "_waccess") memory.readWString(argU(0)) else memory.readCString(argU(0))
                        retVal = if (vfs.fileExists(p)) 0 else -1
                    }
                    "_mkdir", "_wmkdir" -> {
                        val p = if (fn == "_wmkdir") memory.readWString(argU(0)) else memory.readCString(argU(0))
                        retVal = if (vfs.createDirectory(p)) 0 else -1
                    }
                    "_rmdir", "_wrmdir" -> {
                        val p = if (fn == "_wrmdir") memory.readWString(argU(0)) else memory.readCString(argU(0))
                        retVal = if (vfs.removeDirectory(p)) 0 else -1
                    }
                    "_unlink", "_wunlink", "remove" -> {
                        val p = if (fn == "_wunlink") memory.readWString(argU(0)) else memory.readCString(argU(0))
                        retVal = if (vfs.deleteFile(p)) 0 else -1
                    }
                    "rename" -> {
                        val oldP = memory.readCString(argU(0))
                        val newP = memory.readCString(argU(1))
                        retVal = if (vfs.moveFile(oldP, newP, replaceExisting = false)) 0 else -1
                    }
                    "_fullpath", "_wfullpath" -> {
                        val isW = fn.startsWith("_w")
                        val dst = argU(0)
                        val rel = if (isW) memory.readWString(argU(1)) else memory.readCString(argU(1))
                        val norm = vfs.normalizePath(rel)
                        val maxLen = arg(2).coerceAtLeast(1)
                        val out = if (dst != 0L) dst else heap.alloc(heap.processHeapHandle, (norm.length + 2) * if (isW) 2 else 1, true)
                        val clipped = norm.take(maxLen - 1)
                        if (isW) memory.writeWString(out, clipped) else memory.writeCString(out, clipped)
                        retVal = out.toInt()
                    }
                    "_splitpath", "_wsplitpath" -> {
                        val isW = fn.startsWith("_w")
                        val full = if (isW) memory.readWString(argU(0)) else memory.readCString(argU(0))
                        val parts = stdio.splitPath(full)
                        for (idx in 0..3) {
                            val ptr = argU(idx + 1)
                            if (ptr != 0L && memory.isMapped(ptr)) {
                                if (isW) memory.writeWString(ptr, parts[idx]) else memory.writeCString(ptr, parts[idx])
                            }
                        }
                        retVal = 0
                    }
                    "_splitpath_s", "_wsplitpath_s" -> {
                        val isW = fn.startsWith("_w")
                        val full = if (isW) memory.readWString(argU(0)) else memory.readCString(argU(0))
                        val parts = stdio.splitPath(full)
                        for (idx in 0..3) {
                            val ptr = argU(1 + idx * 2)
                            val cap = arg(2 + idx * 2).coerceAtLeast(1)
                            if (ptr != 0L && memory.isMapped(ptr)) {
                                val clipped = parts[idx].take(cap - 1)
                                if (isW) memory.writeWString(ptr, clipped) else memory.writeCString(ptr, clipped)
                            }
                        }
                        retVal = 0
                    }
                    "_makepath", "_wmakepath" -> {
                        val isW = fn.startsWith("_w")
                        val dst = argU(0)
                        val drv = if (argU(1) != 0L) (if (isW) memory.readWString(argU(1)) else memory.readCString(argU(1))) else ""
                        val dir = if (argU(2) != 0L) (if (isW) memory.readWString(argU(2)) else memory.readCString(argU(2))) else ""
                        val fname = if (argU(3) != 0L) (if (isW) memory.readWString(argU(3)) else memory.readCString(argU(3))) else ""
                        val ext = if (argU(4) != 0L) (if (isW) memory.readWString(argU(4)) else memory.readCString(argU(4))) else ""
                        val combined = buildString {
                            if (drv.isNotEmpty()) append(drv.trimEnd(':')).append(':')
                            if (dir.isNotEmpty()) {
                                append(dir)
                                if (!dir.endsWith('\\') && !dir.endsWith('/')) append('\\')
                            }
                            append(fname)
                            if (ext.isNotEmpty()) {
                                if (!ext.startsWith('.')) append('.')
                                append(ext)
                            }
                        }
                        if (dst != 0L && memory.isMapped(dst)) {
                            if (isW) memory.writeWString(dst, combined) else memory.writeCString(dst, combined)
                        }
                        retVal = 0
                    }
                    "_getcwd", "_wgetcwd" -> {
                        val isW = fn.startsWith("_w")
                        val cur = vfs.currentDirectory
                        val dst = argU(0)
                        val maxN = arg(1).coerceAtLeast(cur.length + 2)
                        val out = if (dst != 0L) dst else heap.alloc(heap.processHeapHandle, (cur.length + 2) * if (isW) 2 else 1, true)
                        val clipped = cur.take(maxN - 1)
                        if (isW) memory.writeWString(out, clipped) else memory.writeCString(out, clipped)
                        retVal = out.toInt()
                    }
                    "_chdir", "_wchdir" -> {
                        val p = if (fn == "_wchdir") memory.readWString(argU(0)) else memory.readCString(argU(0))
                        retVal = if (vfs.setCurrentDirectory(p)) 0 else -1
                    }
                    "_beginthread" -> {
                        val worker = threads.createThread(
                            startAddr = argU(0),
                            param = arg(2),
                            stackSizeReq = arg(1),
                            creationFlags = 0,
                            mainTebBase = loadedImage?.tebAddress ?: 0x7FFDE000L
                        )
                        retVal = worker?.handle ?: -1
                    }
                    "_beginthreadex" -> {
                        val worker = threads.createThread(
                            startAddr = argU(2),
                            param = arg(3),
                            stackSizeReq = arg(1),
                            creationFlags = arg(4),
                            mainTebBase = loadedImage?.tebAddress ?: 0x7FFDE000L
                        )
                        val tidPtr = argU(5)
                        if (tidPtr != 0L && worker != null && memory.isMapped(tidPtr)) {
                            memory.writeU32(tidPtr, worker.tid)
                        }
                        retVal = worker?.handle ?: 0
                    }
                    "_endthread", "_endthreadex" -> {
                        val code = if (fn == "_endthreadex") arg(0) else 0
                        if (threads.exitActiveWorkerThread(code)) {
                            returnImmediately = true
                            return
                        }
                        cpu.exitCode = code
                        shouldContinue = false
                    }
                    "abort" -> {
                        cpu.exitCode = 3
                        shouldContinue = false
                    }
                    else -> {
                        retVal = 0
                        argsDesc = "(stubbed)"
                    }
                }
        }
    }

    private fun dispatchKernel32Part1(ctx: ApiCallContext): Boolean {
        with(ctx) {
                if (isCdecl) return false
                when (fn) {
                        "ExitProcess", "RtlExitUserProcess", "TerminateProcess" -> {
                            val code = if (fn == "TerminateProcess") arg(1) else arg(0)
                            argCount = if (fn == "TerminateProcess") 2 else 1
                            cpu.exitCode = code
                            shouldContinue = false
                            argsDesc = "exitCode=$code"
                        }
                        "GetStdHandle" -> {
                            argCount = 1
                            val id = arg(0)
                            retVal = id
                            argsDesc = "nStdHandle=$id"
                        }
                        "WriteConsoleA", "WriteConsoleW" -> {
                            argCount = 5
                            val buf = argU(1)
                            val len = arg(2).coerceIn(0, 65536)
                            val writtenPtr = argU(3)
                            val text = if (fn.endsWith("W")) {
                                memory.readWString(buf, len)
                            } else {
                                String(memory.readBytes(buf, len), Charsets.UTF_8)
                            }
                            appendConsoleText(text)
                            if (writtenPtr != 0L) memory.writeU32(writtenPtr, len)
                            retVal = 1
                            argsDesc = "\"${text.take(30).replace("\n", "\\n")}\""
                        }
                        "WriteFile" -> {
                            argCount = 5
                            val hFile = arg(0)
                            val buf = argU(1)
                            val len = arg(2).coerceIn(0, 16_777_216)
                            val writtenPtr = argU(3)
                            val data = memory.readBytes(buf, len)
                            if (hFile == STD_OUTPUT_HANDLE || hFile == STD_ERROR_HANDLE) {
                                appendConsoleText(String(data, Charsets.UTF_8))
                                if (writtenPtr != 0L) memory.writeU32(writtenPtr, len)
                                retVal = 1
                            } else {
                                val written = vfs.writeFile(hFile, data)
                                if (written >= 0) {
                                    if (writtenPtr != 0L) memory.writeU32(writtenPtr, written)
                                    retVal = 1
                                } else {
                                    lastError = 6
                                    retVal = 0
                                }
                            }
                            argsDesc = "h=0x${hFile.toString(16)}, len=$len"
                        }
                        "ReadFile", "ReadConsoleA", "ReadConsoleW" -> {
                            argCount = 5
                            val hFile = arg(0)
                            val buf = argU(1)
                            val maxRead = arg(2).coerceIn(0, 16_777_216)
                            val readPtr = argU(3)
                            if (hFile == STD_INPUT_HANDLE || fn.startsWith("ReadConsole")) {
                                if (stdinQueue.isEmpty()) {
                                    waitingForStdin = true
                                    returnImmediately = true
                                    return true
                                }
                                var count = 0
                                while (count < maxRead && stdinQueue.isNotEmpty()) {
                                    val byteVal = stdinQueue.poll()?.toInt() ?: 0
                                    if (fn == "ReadConsoleW") memory.writeU16(buf + count * 2L, byteVal and 0xFF)
                                    else memory.writeU8(buf + count, byteVal)
                                    count++
                                }
                                if (readPtr != 0L) memory.writeU32(readPtr, count)
                                retVal = 1
                            } else {
                                val chunk = vfs.readFile(hFile, maxRead)
                                if (chunk != null) {
                                    memory.writeBytes(buf, chunk)
                                    if (readPtr != 0L) memory.writeU32(readPtr, chunk.size)
                                    retVal = 1
                                } else {
                                    lastError = 6
                                    retVal = 0
                                }
                            }
                            argsDesc = "h=0x${hFile.toString(16)}, max=$maxRead"
                        }
                        "CreateFileA", "CreateFileW" -> {
                            argCount = 7
                            val path = if (fn.endsWith("W")) memory.readWString(argU(0)) else memory.readCString(argU(0))
                            val access = arg(1)
                            val disp = arg(4)
                            val handle = vfs.openOrCreateFile(path, disp, access)
                            if (handle < 0) lastError = 2
                            retVal = handle
                            argsDesc = "\"$path\", disp=$disp"
                        }
                        "_lopen" -> {
                            argCount = 2
                            val path = memory.readCString(argU(0))
                            val mode = arg(1) and 0x03
                            val access = when (mode) {
                                1 -> 0x40000000 // OF_WRITE
                                2 -> 0xC0000000.toInt() // OF_READWRITE
                                else -> 0x80000000.toInt() // OF_READ
                            }
                            val h = vfs.openOrCreateFile(path, 3, access)
                            if (h < 0) lastError = 2
                            retVal = h
                            argsDesc = "\"$path\", mode=$mode"
                        }
                        "_lcreat" -> {
                            argCount = 2
                            val path = memory.readCString(argU(0))
                            val h = vfs.openOrCreateFile(path, 2, 0xC0000000.toInt())
                            if (h < 0) lastError = 2
                            retVal = h
                            argsDesc = "\"$path\""
                        }
                        "_lclose" -> {
                            argCount = 1
                            retVal = if (vfs.closeHandle(arg(0))) 0 else -1
                        }
                        "_lread", "_hread" -> {
                            argCount = 3
                            val hFile = arg(0)
                            val buf = argU(1)
                            val maxRead = arg(2).coerceIn(0, 16_777_216)
                            val chunk = vfs.readFile(hFile, maxRead)
                            if (chunk != null && buf != 0L) {
                                memory.writeBytes(buf, chunk)
                                retVal = chunk.size
                            } else {
                                lastError = 6
                                retVal = -1
                            }
                        }
                        "_lwrite", "_hwrite" -> {
                            argCount = 3
                            val hFile = arg(0)
                            val buf = argU(1)
                            val len = arg(2).coerceIn(0, 16_777_216)
                            val data = if (buf != 0L && len > 0) memory.readBytes(buf, len) else ByteArray(0)
                            val written = vfs.writeFile(hFile, data)
                            if (written >= 0) {
                                retVal = written
                            } else {
                                lastError = 6
                                retVal = -1
                            }
                        }
                        "_llseek" -> {
                            argCount = 3
                            retVal = vfs.setFilePointer(arg(0), arg(1), arg(2)) ?: -1
                        }
                        "CloseHandle", "NtClose" -> {
                            argCount = 1
                            vfs.closeHandle(arg(0))
                            retVal = 1
                        }
                        "GetFileSize" -> {
                            argCount = 2
                            val sz = vfs.getFileSize(arg(0))
                            if (sz != null) {
                                if (argU(1) != 0L) memory.writeU32(argU(1), 0)
                                retVal = sz
                            } else {
                                lastError = 6
                                retVal = -1
                            }
                        }
                        "SetFilePointer" -> {
                            argCount = 4
                            retVal = vfs.setFilePointer(arg(0), arg(1), arg(3)) ?: -1
                        }
                        "DeleteFileA", "DeleteFileW" -> {
                            argCount = 1
                            val p = if (fn.endsWith("W")) memory.readWString(argU(0)) else memory.readCString(argU(0))
                            retVal = if (vfs.deleteFile(p)) 1 else 0
                            argsDesc = "\"$p\""
                        }
                        "GetCurrentDirectoryA", "GetCurrentDirectoryW" -> {
                            argCount = 2
                            val cur = vfs.currentDirectory
                            if (fn.endsWith("W")) {
                                if (argU(1) != 0L && arg(0) > cur.length) memory.writeWString(argU(1), cur)
                            } else {
                                if (argU(1) != 0L && arg(0) > cur.length) memory.writeCString(argU(1), cur)
                            }
                            retVal = cur.length
                        }
                        "SetCurrentDirectoryA", "SetCurrentDirectoryW" -> {
                            argCount = 1
                            val p = if (fn.endsWith("W")) memory.readWString(argU(0)) else memory.readCString(argU(0))
                            retVal = if (vfs.setCurrentDirectory(p)) 1 else 0
                        }
                        "FindFirstFileA", "FindFirstFileW" -> {
                            argCount = 2
                            val isW = fn.endsWith("W")
                            val pat = if (isW) memory.readWString(argU(0)) else memory.readCString(argU(0))
                            val found = vfs.findFirst(pat)
                            if (found != null) {
                                if (isW) writeWin32FindDataW(argU(1), found.second) else writeWin32FindDataA(argU(1), found.second)
                                retVal = found.first
                            } else {
                                lastError = 2 // ERROR_FILE_NOT_FOUND
                                retVal = INVALID_HANDLE_VALUE
                            }
                            argsDesc = "\"$pat\""
                        }
                        "FindFirstFileExA", "FindFirstFileExW" -> {
                            argCount = 6
                            val isW = fn.endsWith("W")
                            val pat = if (isW) memory.readWString(argU(0)) else memory.readCString(argU(0))
                            val found = vfs.findFirst(pat)
                            if (found != null) {
                                if (isW) writeWin32FindDataW(argU(2), found.second) else writeWin32FindDataA(argU(2), found.second)
                                retVal = found.first
                            } else {
                                lastError = 2
                                retVal = INVALID_HANDLE_VALUE
                            }
                            argsDesc = "\"$pat\""
                        }
                        "FindNextFileA", "FindNextFileW" -> {
                            argCount = 2
                            val isW = fn.endsWith("W")
                            val next = vfs.findNext(arg(0))
                            if (next != null) {
                                if (isW) writeWin32FindDataW(argU(1), next) else writeWin32FindDataA(argU(1), next)
                                retVal = 1
                            } else {
                                lastError = 18 // ERROR_NO_MORE_FILES
                                retVal = 0
                            }
                        }
                        "FindClose" -> { argCount = 1; retVal = if (vfs.closeHandle(arg(0))) 1 else 0 }
                        "GetProcessHeap" -> { argCount = 0; retVal = heap.processHeapHandle.toInt() }
                        "HeapCreate" -> { argCount = 3; retVal = heap.createHeap(arg(1).coerceAtLeast(4096)).toInt() }
                        "HeapDestroy" -> { argCount = 1; retVal = if (heap.destroyHeap(argU(0))) 1 else 0 }
                        "HeapAlloc", "RtlAllocateHeap" -> {
                            argCount = 3
                            retVal = heap.alloc(argU(0), arg(2), (arg(1) and 0x08) != 0).toInt()
                            argsDesc = "size=${arg(2)}"
                        }
                        "HeapReAlloc", "RtlReAllocateHeap" -> {
                            argCount = 4
                            retVal = heap.realloc(argU(0), argU(2), arg(3), (arg(1) and 0x08) != 0).toInt()
                        }
                        "HeapFree", "RtlFreeHeap" -> {
                            argCount = 3
                            retVal = if (heap.free(argU(0), argU(2))) 1 else 0
                        }
                        "HeapSize", "RtlSizeHeap" -> { argCount = 3; retVal = heap.sizeOf(argU(0), argU(2)) }
                        "HeapLock", "HeapUnlock" -> { argCount = 1; retVal = 1 } // single-threaded: lock always succeeds
                        "HeapWalk" -> { argCount = 2; retVal = 0 } // no heap entries to enumerate
                        "HeapSummary" -> { argCount = 3; retVal = 0 }
                        "HeapSetInformation" -> { argCount = 4; retVal = 1 }
                        "HeapQueryInformation" -> { argCount = 5; retVal = 1 }
                        "LocalAlloc", "GlobalAlloc" -> {
                            argCount = 2
                            retVal = heap.alloc(heap.processHeapHandle, arg(1), (arg(0) and 0x40) != 0).toInt()
                        }
                        "LocalReAlloc", "GlobalReAlloc" -> {
                            argCount = 3
                            retVal = heap.realloc(heap.processHeapHandle, argU(0), arg(1), (arg(2) and 0x40) != 0).toInt()
                        }
                        "LocalFree", "GlobalFree" -> { argCount = 1; heap.free(heap.processHeapHandle, argU(0)); retVal = 0 }
                        "GlobalLock", "LocalLock" -> { argCount = 1; retVal = arg(0) }
                        "GlobalUnlock", "LocalUnlock" -> { argCount = 1; retVal = 1 }
                        "VirtualAlloc" -> {
                            argCount = 4
                            val lpAddr = argU(0)
                            val dwSize = argU(1)
                            val flAlloc = arg(2)
                            retVal = if (lpAddr != 0L && (flAlloc and 0x2000) == 0 && (flAlloc and 0x1000) != 0 && memory.isMapped(lpAddr and 0xFFFFF000L)) {
                                val aligned = lpAddr and 0xFFFFF000L
                                memory.protectRegion(aligned, dwSize, VirtualMemory.PROT_RWX)
                                aligned.toInt()
                            } else {
                                memory.allocateDynamic(lpAddr, dwSize, VirtualMemory.PROT_RWX, "VirtualAlloc").toInt()
                            }
                            argsDesc = "addr=0x${hex32(lpAddr)}, size=$dwSize, type=0x${flAlloc.toString(16)}"
                        }
                        "VirtualFree" -> {
                            argCount = 3
                            retVal = if ((arg(2) and 0x8000) != 0) { if (memory.freeRegion(argU(0))) 1 else 0 } else 1
                        }
                        "VirtualProtect" -> {
                            argCount = 4
                            val old = memory.protectRegion(argU(0), argU(1), VirtualMemory.PROT_RWX)
                            if (argU(3) != 0L) memory.writeU32(argU(3), old)
                            retVal = 1
                        }
                        "VirtualQuery", "VirtualQueryEx" -> {
                            val isEx = fn == "VirtualQueryEx"
                            argCount = if (isEx) 4 else 3
                            val queryAddr = argU(if (isEx) 1 else 0)
                            val buf = argU(if (isEx) 2 else 1)
                            val len = arg(if (isEx) 3 else 2)
                            if (buf == 0L || len < 28 || !memory.isMapped(buf)) {
                                retVal = 0
                            } else {
                                val region = memory.getRegionsSnapshot().firstOrNull { r ->
                                    queryAddr >= r.baseAddress && queryAddr < r.baseAddress + r.size
                                }
                                memory.zeroMemory(buf, 28)
                                memory.writeU32(buf + 0L, queryAddr.toInt()) // BaseAddress
                                if (region != null) {
                                    memory.writeU32(buf + 4L, region.baseAddress.toInt()) // AllocationBase
                                    memory.writeU32(buf + 8L, region.protection) // AllocationProtect
                                    memory.writeU32(buf + 12L, region.size.toInt()) // RegionSize
                                    memory.writeU32(buf + 16L, 0x1000) // MEM_COMMIT
                                    memory.writeU32(buf + 20L, region.protection) // Protect
                                    memory.writeU32(buf + 24L, 0x20000) // MEM_PRIVATE
                                } else {
                                    memory.writeU32(buf + 16L, 0x10000) // MEM_FREE
                                }
                                retVal = 28 // sizeof(MEMORY_BASIC_INFORMATION)
                            }
                            argsDesc = "addr=0x${hex32(queryAddr)}"
                        }
                        "GetModuleHandleA", "GetModuleHandleW" -> {
                            argCount = 1
                            val namePtr = argU(0)
                            retVal = if (namePtr == 0L) {
                                (loadedImage?.actualImageBase ?: 0x00400000L).toInt()
                            } else {
                                val modName = if (fn.endsWith("W")) memory.readWString(namePtr) else memory.readCString(namePtr)
                                argsDesc = "\"$modName\""
                                resolveOrCreateHModule(modName)
                            }
                        }
                        "GetModuleHandleExA", "GetModuleHandleExW" -> {
                            argCount = 3
                            val flags = arg(0)
                            val namePtr = argU(1)
                            val outPtr = argU(2)
                            val mod = if (namePtr == 0L || (flags and 0x04) != 0) {
                                (loadedImage?.actualImageBase ?: 0x00400000L).toInt()
                            } else {
                                val modName = if (fn.endsWith("W")) memory.readWString(namePtr) else memory.readCString(namePtr)
                                resolveOrCreateHModule(modName)
                            }
                            if (outPtr != 0L) memory.writeU32(outPtr, mod)
                            retVal = 1
                        }
                        "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW" -> {
                            argCount = if (fn.contains("Ex")) 3 else 1
                            val namePtr = argU(0)
                            val modName = if (fn.endsWith("W")) memory.readWString(namePtr) else memory.readCString(namePtr)
                            retVal = resolveOrCreateHModule(modName)
                            if (tlsCallbacksExecuted && pendingUserDllInits.isNotEmpty()) {
                                executePendingUserDllInits(cpu)
                            }
                            argsDesc = "\"$modName\""
                        }
                        "FreeLibrary" -> { argCount = 1; retVal = 1 }
                        "GetProcAddress" -> {
                            argCount = 2
                            val hMod = arg(0)
                            val targetDll = hModuleToDll[hMod] ?: "kernel32.dll"
                            val procParam = argU(1)
                            val isOrd = (procParam and 0xFFFF0000L) == 0L
                            val ordNum = (procParam and 0xFFFFL).toInt()
                            val name = if (isOrd) "Ordinal_$ordNum" else memory.readCString(procParam)
                            val modImg = moduleImages[hMod]
                            val isRealExecMod = modImg != null && (
                                hMod == (loadedImage?.actualImageBase?.toInt() ?: 0) ||
                                    executableUserDlls.contains(targetDll)
                                )
                            val expAddr = if (isRealExecMod) {
                                resolveExportAddress(modImg, if (isOrd) null else name, if (isOrd) ordNum else null)
                            } else {
                                null
                            }
                            retVal = expAddr?.toInt() ?: registerDynamicExport(targetDll, name).toInt()
                            argsDesc = "$targetDll!$name"
                        }
                        "GetModuleFileNameA", "GetModuleFileNameW" -> {
                            argCount = 3
                            val hMod = arg(0)
                            val fileName = if (hMod != 0) {
                                hModuleToDll[hMod] ?: (loadedImage?.parsed?.fileName ?: "app.exe")
                            } else {
                                loadedImage?.parsed?.fileName ?: "app.exe"
                            }
                            val path = "C:\\Users\\ExeCore\\$fileName"
                            val buf = argU(1)
                            val maxChars = arg(2).coerceAtLeast(1)
                            val clipped = path.take(maxChars - 1)
                            if (buf != 0L) {
                                if (fn.endsWith("W")) memory.writeWString(buf, clipped)
                                else memory.writeCString(buf, clipped)
                            }
                            retVal = clipped.length
                        }
                        "FindResourceA", "FindResourceW", "FindResourceExA", "FindResourceExW" -> {
                            argCount = if (fn.contains("Ex")) 4 else 3
                            val hMod = arg(0)
                            val isWide = fn.endsWith("W")
                            val typeKey = if (isWide) PeResourceReader.ResourceKey.fromWin32Param(memory, argU(2))
                            else PeResourceReader.ResourceKey.fromWin32ParamAnsi(memory, argU(2))
                            val nameKey = if (isWide) PeResourceReader.ResourceKey.fromWin32Param(memory, argU(1))
                            else PeResourceReader.ResourceKey.fromWin32ParamAnsi(memory, argU(1))
                            val lang = if (fn.contains("Ex")) arg(3) else 0
                            // Note: FindResourceEx has (hModule, lpType, lpName, wLanguage) whereas FindResource has (hModule, lpName, lpType)
                            val (actualType, actualName) = if (fn.contains("Ex")) {
                                val t = if (isWide) PeResourceReader.ResourceKey.fromWin32Param(memory, argU(1))
                                else PeResourceReader.ResourceKey.fromWin32ParamAnsi(memory, argU(1))
                                val n = if (isWide) PeResourceReader.ResourceKey.fromWin32Param(memory, argU(2))
                                else PeResourceReader.ResourceKey.fromWin32ParamAnsi(memory, argU(2))
                                t to n
                            } else {
                                typeKey to nameKey
                            }
                            var found: PeResourceReader.ResourceData? = null
                            for (img in resolveResourceTargetImages(hMod)) {
                                found = PeResourceReader.findResource(memory, img, actualType, actualName, lang)
                                if (found != null) break
                            }
                            retVal = if (found != null) {
                                val h = nextResourceHandle++
                                resourceHandles[h] = found
                                h
                            } else {
                                lastError = 1813 // ERROR_RESOURCE_TYPE_NOT_FOUND
                                0
                            }
                        }
                        "LoadResource" -> {
                            argCount = 2
                            val hResInfo = arg(1)
                            retVal = if (resourceHandles.containsKey(hResInfo)) hResInfo else 0
                        }
                        "LockResource" -> {
                            argCount = 1
                            retVal = resourceHandles[arg(0)]?.dataVa?.toInt() ?: 0
                        }
                        "FreeResource" -> {
                            argCount = 1
                            retVal = 1 // resources remain mapped for the process lifetime
                        }
                        "SizeofResource" -> {
                            argCount = 2
                            retVal = resourceHandles[arg(1)]?.size ?: 0
                        }
                        "GetCommandLineA" -> { argCount = 0; retVal = commandLineAddr.toInt() }
                        "GetCommandLineW" -> { argCount = 0; retVal = commandLineWAddr.toInt() }
                        "GetEnvironmentStrings" -> { argCount = 0; retVal = envBlockAddr.toInt() }
                        "GetEnvironmentStringsW" -> { argCount = 0; retVal = envBlockWAddr.toInt() }
                        "FreeEnvironmentStringsA", "FreeEnvironmentStringsW" -> { argCount = 1; retVal = 1 }
                        "GetLastError", "RtlGetLastWin32Error" -> { argCount = 0; retVal = lastError }
                        "SetLastError", "RtlSetLastWin32Error" -> { argCount = 1; lastError = arg(0); retVal = 0 }
                        "GetVersion" -> { argCount = 0; retVal = 0x4A65000A } // Win10 10.0.19045
                        "GetVersionExA", "GetVersionExW" -> {
                            argCount = 1
                            val ptr = argU(0)
                            if (ptr != 0L) {
                                memory.writeU32(ptr + 4, 10)
                                memory.writeU32(ptr + 8, 0)
                                memory.writeU32(ptr + 12, 19045)
                                memory.writeU32(ptr + 16, 2)
                            }
                            retVal = 1
                        }
                        "VerSetConditionMask" -> {
                            argCount = 4 // ULONGLONG(2) + DWORD(1) + BYTE(1)
                            val lo = arg(0)
                            val hi = arg(1)
                            val cond = arg(3) and 0xFF
                            retVal = lo or cond
                            cpu.edx = hi
                        }
                        "VerifyVersionInfoA", "VerifyVersionInfoW" -> { argCount = 4; retVal = 1 }
                        "GetSystemInfo", "GetNativeSystemInfo" -> {
                            argCount = 1
                            val ptr = argU(0)
                            if (ptr != 0L) {
                                memory.zeroMemory(ptr, 36)
                                memory.writeU16(ptr + 0, 0)
                                memory.writeU32(ptr + 4, 4096)
                                memory.writeU32(ptr + 8, 0x10000)
                                memory.writeU32(ptr + 12, 0x7FFEFFFF)
                                memory.writeU32(ptr + 20, 4)
                                memory.writeU32(ptr + 24, 586)
                            }
                        }
                        "GetTickCount" -> { argCount = 0; retVal = (System.currentTimeMillis() - startTimeMs).toInt() }
                        "GetTickCount64" -> {
                            argCount = 0
                            val ms = System.currentTimeMillis() - startTimeMs
                            retVal = (ms and 0xFFFFFFFFL).toInt()
                            cpu.edx = ((ms ushr 32) and 0xFFFFFFFFL).toInt()
                        }
                        "QueryPerformanceCounter" -> {
                            argCount = 1
                            if (argU(0) != 0L) memory.writeU64(argU(0), System.nanoTime() / 100L)
                            retVal = 1
                        }
                        "QueryPerformanceFrequency" -> {
                            argCount = 1
                            if (argU(0) != 0L) memory.writeU64(argU(0), 10_000_000L)
                            retVal = 1
                        }
                        "GetLocalTime", "GetSystemTime" -> {
                            argCount = 1
                            val ptr = argU(0)
                            if (ptr != 0L) {
                                val cal = Calendar.getInstance()
                                memory.writeU16(ptr + 0, cal.get(Calendar.YEAR))
                                memory.writeU16(ptr + 2, cal.get(Calendar.MONTH) + 1)
                                memory.writeU16(ptr + 4, cal.get(Calendar.DAY_OF_WEEK) - 1)
                                memory.writeU16(ptr + 6, cal.get(Calendar.DAY_OF_MONTH))
                                memory.writeU16(ptr + 8, cal.get(Calendar.HOUR_OF_DAY))
                                memory.writeU16(ptr + 10, cal.get(Calendar.MINUTE))
                                memory.writeU16(ptr + 12, cal.get(Calendar.SECOND))
                                memory.writeU16(ptr + 14, cal.get(Calendar.MILLISECOND))
                            }
                        }
                        "GetSystemTimeAsFileTime" -> {
                            argCount = 1
                            if (argU(0) != 0L) {
                                val ft = (System.currentTimeMillis() + 11644473600000L) * 10000L
                                memory.writeU64(argU(0), ft)
                            }
                        }
                        "Sleep" -> {
                            argCount = 1
                            val ms = arg(0).coerceIn(0, 50)
                            if (ms > 0) Thread.sleep(ms.toLong())
                        }
                        "GetCurrentProcess" -> { argCount = 0; retVal = -1 }
                        "GetCurrentProcessId" -> { argCount = 0; retVal = 1004 }
                        "GetCurrentThread" -> { argCount = 0; retVal = -2 }
                        "GetCurrentThreadId" -> { argCount = 0; retVal = 1008 }
                        "IsDebuggerPresent" -> { argCount = 0; retVal = 0 }
                        "IsProcessorFeaturePresent" -> { argCount = 1; retVal = 1 }
                        "TlsAlloc" -> { argCount = 0; val s = nextTlsSlot++; tlsSlots[s] = 0; retVal = s }
                        "TlsGetValue" -> { argCount = 1; retVal = tlsSlots[arg(0)] ?: 0 }
                        "TlsSetValue" -> { argCount = 2; tlsSlots[arg(0)] = arg(1); retVal = 1 }
                        "TlsFree" -> { argCount = 1; tlsSlots.remove(arg(0)); retVal = 1 }
                        "FlsAlloc" -> { argCount = 1; val s = nextTlsSlot++; tlsSlots[s] = 0; retVal = s }
                        "FlsGetValue" -> { argCount = 1; retVal = tlsSlots[arg(0)] ?: 0 }
                        "FlsSetValue" -> { argCount = 2; tlsSlots[arg(0)] = arg(1); retVal = 1 }
                        "FlsFree" -> { argCount = 1; tlsSlots.remove(arg(0)); retVal = 1 }
                        "InitializeCriticalSection", "RtlInitializeCriticalSection",
                        "EnterCriticalSection", "RtlEnterCriticalSection",
                        "LeaveCriticalSection", "RtlLeaveCriticalSection",
                        "DeleteCriticalSection", "RtlDeleteCriticalSection" -> { argCount = 1; retVal = 0 }
                        "InitializeCriticalSectionAndSpinCount", "SetCriticalSectionSpinCount" -> { argCount = 2; retVal = 1 }
                        "InitializeCriticalSectionEx" -> { argCount = 3; retVal = 1 }
                        "TryEnterCriticalSection" -> { argCount = 1; retVal = 1 }
                        "InterlockedIncrement" -> {
                            argCount = 1
                            val v = memory.readU32(argU(0)) + 1
                            memory.writeU32(argU(0), v)
                            retVal = v
                        }
                        "InterlockedDecrement" -> {
                            argCount = 1
                            val v = memory.readU32(argU(0)) - 1
                            memory.writeU32(argU(0), v)
                            retVal = v
                        }
                        "InterlockedExchange" -> {
                            argCount = 2
                            val old = memory.readU32(argU(0))
                            memory.writeU32(argU(0), arg(1))
                            retVal = old
                        }
                        "InterlockedExchangeAdd" -> {
                            argCount = 2
                            val old = memory.readU32(argU(0))
                            memory.writeU32(argU(0), old + arg(1))
                            retVal = old
                        }
                        "InterlockedCompareExchange" -> {
                            argCount = 3
                            val dst = argU(0)
                            val exch = arg(1)
                            val comp = arg(2)
                            val cur = memory.readU32(dst)
                            if (cur == comp) memory.writeU32(dst, exch)
                            retVal = cur
                        }
                        "EncodePointer", "DecodePointer" -> { argCount = 1; retVal = arg(0) }
                        "GetStartupInfoA", "GetStartupInfoW" -> {
                            argCount = 1
                            val ptr = argU(0)
                            if (ptr != 0L) {
                                memory.zeroMemory(ptr, 68)
                                memory.writeU32(ptr, 68)
                            }
                        }
                        "VirtualQuery" -> {
                            argCount = 3
                            val mbi = argU(1)
                            val reg = memory.queryRegion(argU(0))
                            if (mbi != 0L && reg != null) {
                                memory.writeU32(mbi + 0, reg.baseAddress.toInt())
                                memory.writeU32(mbi + 4, reg.baseAddress.toInt())
                                memory.writeU32(mbi + 8, 0x40)
                                memory.writeU32(mbi + 12, reg.size.toInt())
                                memory.writeU32(mbi + 16, 0x1000)
                                memory.writeU32(mbi + 20, 0x40)
                                memory.writeU32(mbi + 24, 0x20000)
                                retVal = 28
                            } else retVal = 0
                        }
                        "MultiByteToWideChar" -> {
                            argCount = 6
                            val srcPtr = argU(2)
                            val cbMultiByte = arg(3)
                            val dst = argU(4)
                            val cchWideChar = arg(5)
                            val src = when {
                                cbMultiByte < 0 -> memory.readCString(srcPtr)
                                cbMultiByte == 0 -> ""
                                else -> String(memory.readBytes(srcPtr, cbMultiByte.coerceIn(0, 65536)), Charsets.UTF_8)
                            }
                            val needed = src.length + if (cbMultiByte < 0) 1 else 0
                            if (cchWideChar == 0 || dst == 0L) {
                                retVal = needed
                            } else if (cbMultiByte < 0) {
                                memory.writeWString(dst, src.take((cchWideChar - 1).coerceAtLeast(0)))
                                retVal = minOf(needed, cchWideChar)
                            } else {
                                val cnt = minOf(src.length, cchWideChar)
                                for (i in 0 until cnt) memory.writeU16(dst + i * 2L, src[i].code)
                                retVal = cnt
                            }
                        }
                        "WideCharToMultiByte" -> {
                            argCount = 8
                            val srcPtr = argU(2)
                            val cchWideChar = arg(3)
                            val dst = argU(4)
                            val cbMultiByte = arg(5)
                            val src = when {
                                cchWideChar < 0 -> memory.readWString(srcPtr)
                                cchWideChar == 0 -> ""
                                else -> memory.readWString(srcPtr, cchWideChar.coerceIn(0, 32768))
                            }
                            val srcBytes = src.toByteArray(Charsets.UTF_8)
                            val needed = srcBytes.size + if (cchWideChar < 0) 1 else 0
                            if (cbMultiByte == 0 || dst == 0L) {
                                retVal = needed
                            } else if (cchWideChar < 0) {
                                val clipped = srcBytes.take((cbMultiByte - 1).coerceAtLeast(0)).toByteArray()
                                memory.writeBytes(dst, clipped)
                                memory.writeU8(dst + clipped.size, 0)
                                retVal = clipped.size + 1
                            } else {
                                val cnt = minOf(srcBytes.size, cbMultiByte)
                                if (cnt > 0) memory.writeBytes(dst, srcBytes, 0, cnt)
                                retVal = cnt
                            }
                        }
                        "SetUnhandledExceptionFilter", "UnhandledExceptionFilter" -> { argCount = 1; retVal = 0 }
                        "RaiseException" -> {
                            argCount = 4
                            val handled = dispatchSehException(ctx)
                            if (!handled) {
                                appendConsoleText(
                                    "[KERNEL] Unhandled exception 0x${Integer.toHexString(arg(0))}\n"
                                )
                                cpu.halted = true
                                val dialog = lastMessageBoxText
                                val trace = recentTraceSummary(10)
                                cpu.faultMessage = buildString {
                                    append("Unhandled exception 0x${Integer.toHexString(arg(0))}")
                                    append(" at EIP=0x${hex32(retAddr)}")
                                    if (!dialog.isNullOrBlank()) append("\nDialog: $dialog")
                                    if (trace.isNotBlank()) append("\nLast APIs: $trace")
                                }
                            }
                            returnImmediately = true
                            retVal = 0
                        }
                        "RtlUnwind" -> {
                            argCount = 4
                            appendConsoleText(
                                "[KERNEL] RtlUnwind targetFrame=0x${hex32(argU(0))} " +
                                    "targetIp=0x${hex32(argU(1))} record=0x${hex32(argU(2))} " +
                                    "value=0x${hex32(argU(3))}\n"
                            )
                            retVal = 0
                        }
                        "OutputDebugStringA", "OutputDebugStringW" -> {
                            argCount = 1
                            val s = if (fn.endsWith("W")) memory.readWString(argU(0)) else memory.readCString(argU(0))
                            appendConsoleText("[DBG] $s\n")
                            argsDesc = "\"${s.take(24)}\""
                        }
                        "GetConsoleMode" -> { argCount = 2; if (argU(1) != 0L) memory.writeU32(argU(1), 7); retVal = 1 }
                        "SetConsoleMode" -> { argCount = 2; retVal = 1 }
                        "GetACP", "GetOEMCP", "GetConsoleCP", "GetConsoleOutputCP" -> { argCount = 0; retVal = 65001 }
                        "GetCPInfo" -> {
                            argCount = 2
                            if (argU(1) != 0L) {
                                memory.zeroMemory(argU(1), 20)
                                memory.writeU32(argU(1), 1)
                            }
                            retVal = 1
                        }
                        "SetHandleCount" -> { argCount = 1; retVal = arg(0) }
                        "GetTimeZoneInformation" -> {
                            argCount = 1
                            val p = argU(0)
                            if (p != 0L && memory.isMapped(p)) {
                                memory.zeroMemory(p, 172)
                            }
                            retVal = 0 // TIME_ZONE_ID_UNKNOWN
                        }
                        "GetStringTypeA" -> { argCount = 5; retVal = 1 }
                        "GetStringTypeW" -> { argCount = 4; retVal = 1 }
                        "LCMapStringA" -> {
                            argCount = 6
                            val srcPtr = argU(2); val cchSrc = arg(3); val dst = argU(4); val cchDst = arg(5)
                            val s = if (cchSrc < 0) memory.readCString(srcPtr) else String(memory.readBytes(srcPtr, cchSrc.coerceIn(0, 4096)), Charsets.ISO_8859_1)
                            val len = s.length + if (cchSrc < 0) 1 else 0
                            if (dst != 0L && cchDst > 0) {
                                if (cchSrc < 0) memory.writeCString(dst, s.take(cchDst - 1))
                                else memory.writeBytes(dst, s.toByteArray(Charsets.ISO_8859_1), 0, minOf(s.length, cchDst))
                            }
                            retVal = len
                        }
                        "LCMapStringW" -> {
                            argCount = 6
                            val srcPtr = argU(2); val cchSrc = arg(3); val dst = argU(4); val cchDst = arg(5)
                            val s = if (cchSrc < 0) memory.readWString(srcPtr) else memory.readWString(srcPtr, cchSrc.coerceIn(0, 4096))
                            val len = s.length + if (cchSrc < 0) 1 else 0
                            if (dst != 0L && cchDst > 0) {
                                if (cchSrc < 0) memory.writeWString(dst, s.take(cchDst - 1))
                                else for (i in 0 until minOf(s.length, cchDst)) memory.writeU16(dst + i * 2L, s[i].code)
                            }
                            retVal = len
                        }
                        "GetLocaleInfoA", "GetLocaleInfoW", "GetLocaleInfoEx" -> {
                            argCount = 4
                            val rawType = arg(1)
                            val dst = argU(2)
                            val cch = arg(3)
                            val isAnsi = fn == "GetLocaleInfoA"
                            val returnNumber = (rawType and 0x20000000) != 0
                            val ltype = rawType and 0x0FFFFFFF
                            val valueStr = resolveLocaleInfoString(ltype)
                            if (returnNumber) {
                                val numVal = valueStr.toIntOrNull() ?: when (ltype) {
                                    0x0001 -> 0x0409
                                    0x000B -> 437
                                    0x1004 -> 1252
                                    0x000D -> 1
                                    0x0011 -> 2
                                    0x0012 -> 1
                                    0x1009 -> 1
                                    0x1010 -> 1
                                    0x1014 -> 1
                                    else -> 0
                                }
                                if (dst != 0L && (if (isAnsi) cch >= 4 else cch >= 2)) {
                                    memory.writeU32(dst, numVal)
                                }
                                retVal = if (isAnsi) 4 else 2
                            } else {
                                if (dst != 0L && cch > 0) {
                                    val clipped = valueStr.take(cch - 1)
                                    if (isAnsi) memory.writeCString(dst, clipped)
                                    else memory.writeWString(dst, clipped)
                                }
                                retVal = valueStr.length + 1
                            }
                        }
                        "GetUserDefaultLCID", "GetSystemDefaultLCID" -> { argCount = 0; retVal = 0x0409 }
                        "GetThreadLocale" -> { argCount = 0; retVal = currentThreadLocale }
                        "SetThreadLocale" -> { argCount = 1; currentThreadLocale = arg(0); retVal = 1 }
                        "GetUserDefaultUILanguage", "GetSystemDefaultUILanguage" -> { argCount = 0; retVal = 0x0409 }
                        "GetUserDefaultLocaleName" -> {
                            argCount = 2
                            if (argU(0) != 0L && arg(1) >= 6) memory.writeWString(argU(0), "en-US")
                            retVal = 6
                        }
                        "GetFileType" -> { argCount = 1; retVal = if (arg(0) < 0) 2 else 1 }
                        "SetConsoleTitleA", "SetConsoleTitleW" -> { argCount = 1; retVal = 1 }
                        "CreateEventA", "CreateEventW" -> { argCount = 4; retVal = 0x55000001 }
                        "CreateMutexA", "CreateMutexW" -> { argCount = 3; retVal = 0x55000002 }
                        "SetEvent", "ResetEvent", "ReleaseMutex" -> { argCount = 1; retVal = 1 }
                        "WaitForSingleObject" -> { argCount = 2; retVal = 0 }
                        "GetProcessAffinityMask" -> {
                            argCount = 3
                            if (argU(1) != 0L) memory.writeU32(argU(1), 1)
                            if (argU(2) != 0L) memory.writeU32(argU(2), 1)
                            retVal = 1
                        }
                        "SetSearchPathMode" -> { argCount = 1; retVal = 1 }
                        "SetProcessDEPPolicy" -> { argCount = 1; retVal = 1 }
                        "SetDefaultDllDirectories" -> { argCount = 1; retVal = 1 }
                        "SetDllDirectoryA", "SetDllDirectoryW" -> { argCount = 1; retVal = 1 }
                        "GetDllDirectoryA", "GetDllDirectoryW" -> {
                            argCount = 2
                            if (argU(1) != 0L && arg(0) > 0) memory.writeU16(argU(1), 0)
                            retVal = 0
                        }
                        "AddDllDirectory" -> { argCount = 1; retVal = 0x55000020 }
                        "RemoveDllDirectory" -> { argCount = 1; retVal = 1 }
                        "SetProcessMitigationPolicy" -> { argCount = 3; retVal = 1 }
                        "GetProcessMitigationPolicy" -> {
                            argCount = 4
                            val buf = argU(2); val len = arg(3).coerceIn(0, 256)
                            if (buf != 0L && len > 0 && memory.isMapped(buf)) memory.zeroMemory(buf, len)
                            retVal = 1
                        }
                        "SetErrorMode" -> {
                            argCount = 1
                            val prev = processErrorMode
                            processErrorMode = arg(0)
                            retVal = prev
                        }
                        "GetErrorMode", "GetThreadErrorMode" -> { argCount = 0; retVal = processErrorMode }
                        "SetThreadErrorMode" -> {
                            argCount = 2
                            val oldPtr = argU(1)
                            if (oldPtr != 0L && memory.isMapped(oldPtr)) memory.writeU32(oldPtr, processErrorMode)
                            processErrorMode = arg(0)
                            retVal = 1
                        }
                        "CheckRemoteDebuggerPresent" -> {
                            argCount = 2
                            if (argU(1) != 0L && memory.isMapped(argU(1))) memory.writeU32(argU(1), 0)
                            retVal = 1
                        }
                        "CreateActCtxA", "CreateActCtxW" -> { argCount = 1; retVal = 0x55000030 }
                        "ActivateActCtx" -> {
                            argCount = 2
                            if (argU(1) != 0L && memory.isMapped(argU(1))) memory.writeU32(argU(1), 1)
                            retVal = 1
                        }
                        "DeactivateActCtx" -> { argCount = 2; retVal = 1 }
                        "ReleaseActCtx" -> { argCount = 1; retVal = 0 }
                        "FindActCtxSectionStringA", "FindActCtxSectionStringW" -> { argCount = 5; retVal = 0 }
                        "GetSystemWindowsDirectoryA", "GetSystemWindowsDirectoryW",
                        "GetSystemWow64DirectoryA", "GetSystemWow64DirectoryW" -> {
                            argCount = 2
                            val dir = if (fn.contains("Wow64")) "C:\\Windows\\SysWOW64" else "C:\\Windows"
                            val buf = argU(0)
                            val maxChars = arg(1).coerceAtLeast(0)
                            if (maxChars <= dir.length) {
                                retVal = dir.length + 1
                            } else {
                                if (buf != 0L && memory.isMapped(buf)) {
                                    if (fn.endsWith("W")) memory.writeWString(buf, dir) else memory.writeCString(buf, dir)
                                }
                                retVal = dir.length
                            }
                        }
                        "Wow64DisableWow64FsRedirection", "Wow64RevertWow64FsRedirection" -> { argCount = 1; retVal = 1 }
                        "CompareStringOrdinal" -> {
                            argCount = 5
                            val s1Ptr = argU(0); val cch1 = arg(1)
                            val s2Ptr = argU(2); val cch2 = arg(3)
                            val ignoreCase = arg(4) != 0
                            val a = if (s1Ptr == 0L) "" else if (cch1 < 0) memory.readWString(s1Ptr) else memory.readWString(s1Ptr, cch1.coerceIn(0, 4096))
                            val b = if (s2Ptr == 0L) "" else if (cch2 < 0) memory.readWString(s2Ptr) else memory.readWString(s2Ptr, cch2.coerceIn(0, 4096))
                            val cmp = a.compareTo(b, ignoreCase = ignoreCase)
                            retVal = when {
                                cmp < 0 -> 1 // CSTR_LESS_THAN
                                cmp > 0 -> 3 // CSTR_GREATER_THAN
                                else -> 2    // CSTR_EQUAL
                            }
                        }
                        "LCMapStringEx" -> {
                            argCount = 9
                            val srcPtr = argU(2); val cchSrc = arg(3); val dst = argU(4); val cchDst = arg(5)
                            val s = if (srcPtr == 0L) "" else if (cchSrc < 0) memory.readWString(srcPtr) else memory.readWString(srcPtr, cchSrc.coerceIn(0, 4096))
                            val len = s.length + if (cchSrc < 0) 1 else 0
                            if (dst != 0L && cchDst > 0 && memory.isMapped(dst)) {
                                if (cchSrc < 0) memory.writeWString(dst, s.take(cchDst - 1))
                                else for (i in 0 until minOf(s.length, cchDst)) memory.writeU16(dst + i * 2L, s[i].code)
                            }
                            retVal = len
                        }
                        "GlobalMemoryStatus" -> {
                            argCount = 1
                            val p = argU(0)
                            if (p != 0L && memory.isMapped(p)) {
                                memory.zeroMemory(p, 32)
                                memory.writeU32(p + 0, 32)
                                memory.writeU32(p + 4, 25) // dwMemoryLoad
                                memory.writeU32(p + 8, 0x7FFF0000)
                                memory.writeU32(p + 12, 0x5FFF0000)
                                memory.writeU32(p + 16, 0x7FFF0000)
                                memory.writeU32(p + 20, 0x5FFF0000)
                                memory.writeU32(p + 24, 0x7FFF0000)
                                memory.writeU32(p + 28, 0x5FFF0000)
                            }
                            retVal = 0
                        }
                        "GlobalMemoryStatusEx" -> {
                            argCount = 1
                            val p = argU(0)
                            if (p != 0L && memory.isMapped(p)) {
                                memory.zeroMemory(p, 64)
                                memory.writeU32(p + 0, 64)
                                memory.writeU32(p + 4, 25)
                                memory.writeU64(p + 8, 2L * 1024L * 1024L * 1024L)
                                memory.writeU64(p + 16, 1536L * 1024L * 1024L)
                                memory.writeU64(p + 24, 2L * 1024L * 1024L * 1024L)
                                memory.writeU64(p + 32, 1536L * 1024L * 1024L)
                                memory.writeU64(p + 40, 2L * 1024L * 1024L * 1024L)
                                memory.writeU64(p + 48, 1536L * 1024L * 1024L)
                            }
                            retVal = 1
                        }
                        "InitializeSRWLock", "AcquireSRWLockExclusive", "ReleaseSRWLockExclusive",
                        "AcquireSRWLockShared", "ReleaseSRWLockShared",
                        "InitializeConditionVariable", "WakeConditionVariable", "WakeAllConditionVariable" -> {
                            argCount = 1; retVal = 0
                        }
                        "WinSqmIsOptedIn" -> { argCount = 0; retVal = 0 }
                        "WinSqmIsOptedInEx" -> { argCount = 1; retVal = 0 }
                        "WinSqmStartSession" -> { argCount = 3; retVal = 0 }
                        "WinSqmEndSession" -> { argCount = 1; retVal = 0 }
                        "WinSqmSetDWORD", "WinSqmIncrementDWORD", "WinSqmSetIfMaxDWORD", "WinSqmSetIfMinDWORD" -> { argCount = 3; retVal = 0 }
                        "EtwEventRegister" -> {
                            argCount = 4
                            if (argU(3) != 0L && memory.isMapped(argU(3))) memory.writeU64(argU(3), 1L)
                            retVal = 0
                        }
                        "EtwEventUnregister" -> { argCount = 2; retVal = 0 }
                        "EtwEventWrite", "EventWriteTransfer", "EventWriteString" -> { argCount = 5; retVal = 0 }
                        "EtwEventEnabled" -> { argCount = 3; retVal = 0 }
                        "EtwEventSetInformation", "EventSetInformation", "EventProviderEnabled" -> { argCount = 4; retVal = 0 }
                        "RegisterApplicationRestart" -> { argCount = 2; retVal = 0 }
                        "RegisterApplicationRecoveryCallback" -> { argCount = 4; retVal = 0 }
                        "ApplicationRecoveryFinished" -> { argCount = 1; retVal = 0 }
                        "ApplicationRecoveryInProgress" -> {
                            argCount = 1
                            if (argU(0) != 0L) memory.writeU32(argU(0), 0)
                            retVal = 0
                        }
                        "DelayLoadFailureHook" -> { argCount = 2; retVal = 0 }
                        "ResolveDelayLoadedAPI" -> {
                            argCount = 6
                            val parentBase = argU(0)
                            val descPtr = argU(1)
                            val thunkAddr = argU(4)
                            var resolved = 0
                            if (descPtr != 0L && thunkAddr != 0L && memory.isMapped(descPtr)) {
                                val attrs = memory.readU32(descPtr + 0)
                                val isRva = (attrs and 1) != 0
                                fun ptrOrRva(raw: Long): Long = if (isRva) parentBase + (raw and 0xFFFFFFFFL) else (raw and 0xFFFFFFFFL)
                                val dllNamePtr = ptrOrRva(memory.readU32(descPtr + 4).toLong())
                                val modHandlePtr = ptrOrRva(memory.readU32(descPtr + 8).toLong())
                                val iatBase = ptrOrRva(memory.readU32(descPtr + 12).toLong())
                                val intBase = ptrOrRva(memory.readU32(descPtr + 16).toLong())
                                val targetDll = if (memory.isMapped(dllNamePtr)) memory.readCString(dllNamePtr) else "kernel32.dll"
                                val slotIdx = ((thunkAddr - iatBase) / 4L).coerceIn(0L, 4096L)
                                val nameEntry = if (memory.isMapped(intBase + slotIdx * 4L)) {
                                    memory.readU32(intBase + slotIdx * 4L).toLong() and 0xFFFFFFFFL
                                } else 0L
                                val procName = if ((nameEntry and 0x80000000L) != 0L) {
                                    "Ordinal_${nameEntry and 0xFFFFL}"
                                } else if (nameEntry != 0L) {
                                    val hintNamePtr = ptrOrRva(nameEntry)
                                    if (memory.isMapped(hintNamePtr + 2L)) memory.readCString(hintNamePtr + 2L) else "UnknownDelayFn"
                                } else "UnknownDelayFn"
                                if (memory.isMapped(modHandlePtr) && memory.readU32(modHandlePtr) == 0) {
                                    memory.writeU32(modHandlePtr, resolveOrCreateHModule(targetDll))
                                }
                                val stub = registerDynamicExport(targetDll, procName)
                                if (memory.isMapped(thunkAddr)) memory.writeU32(thunkAddr, stub.toInt())
                                resolved = stub.toInt()
                                argsDesc = "$targetDll!$procName"
                            }
                            retVal = resolved
                        }
                        "GetSystemDirectoryA", "GetSystemDirectoryW", "GetWindowsDirectoryA", "GetWindowsDirectoryW" -> {
                            argCount = 2
                            val dir = if (fn.contains("System")) "C:\\Windows\\System32" else "C:\\Windows"
                            val buf = argU(0)
                            val maxChars = arg(1).coerceAtLeast(0)
                            if (maxChars <= dir.length) {
                                retVal = dir.length + 1
                            } else {
                                if (buf != 0L) {
                                    if (fn.endsWith("W")) memory.writeWString(buf, dir) else memory.writeCString(buf, dir)
                                }
                                retVal = dir.length
                            }
                        }
                        "lstrlen", "lstrlenA", "lstrlenW" -> {
                            argCount = 1
                            val p = argU(0)
                            retVal = if (p == 0L) 0 else if (fn.endsWith("W")) memory.readWString(p).length else memory.readCString(p).length
                        }
                        "lstrcpy", "lstrcpyA", "lstrcpyW" -> {
                            argCount = 2
                            val dst = argU(0); val src = argU(1)
                            if (dst != 0L && src != 0L) {
                                if (fn.endsWith("W")) memory.writeWString(dst, memory.readWString(src))
                                else memory.writeCString(dst, memory.readCString(src))
                            }
                            retVal = dst.toInt()
                        }
                        "lstrcpyn", "lstrcpynA", "lstrcpynW" -> {
                            argCount = 3
                            val dst = argU(0); val src = argU(1); val maxN = arg(2).coerceAtLeast(0)
                            if (dst != 0L && src != 0L && maxN > 0) {
                                if (fn.endsWith("W")) memory.writeWString(dst, memory.readWString(src).take(maxN - 1))
                                else memory.writeCString(dst, memory.readCString(src).take(maxN - 1))
                            }
                            retVal = dst.toInt()
                        }
                        "lstrcat", "lstrcatA", "lstrcatW" -> {
                            argCount = 2
                            val dst = argU(0); val src = argU(1)
                            if (dst != 0L && src != 0L) {
                                if (fn.endsWith("W")) memory.writeWString(dst, memory.readWString(dst) + memory.readWString(src))
                                else memory.writeCString(dst, memory.readCString(dst) + memory.readCString(src))
                            }
                            retVal = dst.toInt()
                        }
                        "lstrcmp", "lstrcmpA", "lstrcmpW", "lstrcmpi", "lstrcmpiA", "lstrcmpiW" -> {
                            argCount = 2
                            val isW = fn.endsWith("W"); val ic = fn.contains("i", ignoreCase = false) && fn.startsWith("lstrcmpi")
                            val a = if (isW) memory.readWString(argU(0)) else memory.readCString(argU(0))
                            val b = if (isW) memory.readWString(argU(1)) else memory.readCString(argU(1))
                            retVal = a.compareTo(b, ignoreCase = ic).coerceIn(-1, 1)
                        }
                        else -> return false
                    }
                return true
        }
    }

    private fun dispatchKernel32Part2(ctx: ApiCallContext) {
        with(ctx) {
                if (!isCdecl) {
                    when (fn) {
                        "MulDiv" -> {
                            argCount = 3
                            val a = arg(0).toLong(); val b = arg(1).toLong(); val c = arg(2).toLong()
                            retVal = if (c == 0L) -1 else Math.round((a * b).toDouble() / c.toDouble()).toInt()
                        }
                        "CompareFileTime" -> {
                            argCount = 2
                            val a = memory.readU64(argU(0)); val b = memory.readU64(argU(1))
                            retVal = a.compareTo(b).coerceIn(-1, 1)
                        }
                        "GlobalCompact" -> { argCount = 1; retVal = 0x1000000 }
                        "GlobalAddAtomA", "GlobalAddAtomW", "GlobalFindAtomA", "GlobalFindAtomW" -> {
                            argCount = 1
                            val name = if (fn.endsWith("W")) memory.readWString(argU(0)) else memory.readCString(argU(0))
                            retVal = if (fn.contains("Add")) {
                                atoms.getOrPut(name.lowercase()) { nextAtomId++ }
                            } else {
                                atoms[name.lowercase()] ?: 0
                            }
                        }
                        "GetProfileIntA", "GetProfileIntW" -> {
                            argCount = 3
                            val isW = fn.endsWith("W")
                            val app = readNullableRegStr(argU(0), isW)
                            val key = readNullableRegStr(argU(1), isW)
                            retVal = readIniInt("C:\\Windows\\win.ini", app, key, arg(2))
                        }
                        "GetPrivateProfileIntA", "GetPrivateProfileIntW" -> {
                            argCount = 4
                            val isW = fn.endsWith("W")
                            val app = readNullableRegStr(argU(0), isW)
                            val key = readNullableRegStr(argU(1), isW)
                            val file = readNullableRegStr(argU(3), isW).ifBlank { "C:\\Windows\\win.ini" }
                            retVal = readIniInt(file, app, key, arg(2))
                        }
                        "GetProfileStringA", "GetProfileStringW", "GetPrivateProfileStringA", "GetPrivateProfileStringW" -> {
                            val isPriv = fn.contains("Private")
                            argCount = if (isPriv) 6 else 5
                            val isW = fn.endsWith("W")
                            val app = if (argU(0) != 0L) readNullableRegStr(argU(0), isW) else null
                            val key = if (argU(1) != 0L) readNullableRegStr(argU(1), isW) else null
                            val defStr = if (argU(2) != 0L) readNullableRegStr(argU(2), isW) else ""
                            val retBuf = argU(3)
                            val sz = arg(4).coerceAtLeast(1)
                            val file = if (isPriv && argU(5) != 0L) readNullableRegStr(argU(5), isW) else "C:\\Windows\\win.ini"
                            if (app == null || key == null) {
                                val items = if (app == null) listIniSections(file) else listIniKeys(file, app)
                                retVal = writeMultiSzBuffer(retBuf, sz, items, isW)
                            } else {
                                val resolved = readIniString(file, app, key) ?: defStr
                                val clipped = resolved.take(sz - 1)
                                if (retBuf != 0L && memory.isMapped(retBuf)) {
                                    if (isW) memory.writeWString(retBuf, clipped) else memory.writeCString(retBuf, clipped)
                                }
                                retVal = clipped.length
                                argsDesc = "[$app] $key -> \"$clipped\""
                            }
                        }
                        "WriteProfileStringA", "WriteProfileStringW" -> {
                            argCount = 3
                            val isW = fn.endsWith("W")
                            val app = readNullableRegStr(argU(0), isW)
                            val key = if (argU(1) != 0L) readNullableRegStr(argU(1), isW) else null
                            val value = if (argU(2) != 0L) readNullableRegStr(argU(2), isW) else null
                            retVal = if (writeIniString("C:\\Windows\\win.ini", app, key, value)) 1 else 0
                        }
                        "WritePrivateProfileStringA", "WritePrivateProfileStringW" -> {
                            argCount = 4
                            val isW = fn.endsWith("W")
                            val app = readNullableRegStr(argU(0), isW)
                            val key = if (argU(1) != 0L) readNullableRegStr(argU(1), isW) else null
                            val value = if (argU(2) != 0L) readNullableRegStr(argU(2), isW) else null
                            val file = readNullableRegStr(argU(3), isW).ifBlank { "C:\\Windows\\win.ini" }
                            retVal = if (writeIniString(file, app, key, value)) 1 else 0
                        }
                        "GetThreadUILanguage" -> { argCount = 0; retVal = 0x0409 }
                        "SetThreadUILanguage" -> { argCount = 1; retVal = arg(0) }
                        "SetThreadPreferredUILanguages" -> { argCount = 3; retVal = 1 }
                        "GetThreadPreferredUILanguages", "GetSystemPreferredUILanguages", "GetUserPreferredUILanguages" -> {
                            argCount = 4
                            if (argU(1) != 0L) memory.writeU32(argU(1), 1)
                            val buf = argU(2)
                            if (buf != 0L) {
                                memory.writeWString(buf, "en-US")
                                memory.writeU16(buf + 12L, 0)
                            }
                            if (argU(3) != 0L) memory.writeU32(argU(3), 7)
                            retVal = 1
                        }
                        "WinSqmAddToStream" -> { argCount = 4; retVal = 0 }
                        "WinSqmAddToStreamEx" -> { argCount = 5; retVal = 0 }
                        "AppPolicyGetProcessTerminationMethod",
                        "AppPolicyGetThreadInitializationType",
                        "AppPolicyGetShowDeveloperDiagnostic",
                        "AppPolicyGetWindowingModel" -> {
                            argCount = 2
                            if (argU(1) != 0L && memory.isMapped(argU(1))) {
                                memory.writeU32(argU(1), if (fn == "AppPolicyGetWindowingModel") 1 else 0)
                            }
                            retVal = 0 // ERROR_SUCCESS
                        }
                        "InitOnceExecuteOnce" -> {
                            argCount = 4
                            val initOncePtr = argU(0)
                            val initFn = argU(1)
                            val param = arg(2)
                            val ctxPtr = argU(3)
                            val cur = if (initOncePtr != 0L && memory.isMapped(initOncePtr)) memory.readU32(initOncePtr) else 0
                            if ((cur and 1) != 0) {
                                if (ctxPtr != 0L && memory.isMapped(ctxPtr)) memory.writeU32(ctxPtr, cur and 3.inv())
                                retVal = 1
                            } else if (initFn != 0L) {
                                val res = cpuRunner?.invokeStdcall3(initFn, initOncePtr.toInt(), param, ctxPtr.toInt()) ?: 0
                                if (res != 0) {
                                    val ctxVal = if (ctxPtr != 0L && memory.isMapped(ctxPtr)) memory.readU32(ctxPtr) else 0
                                    if (initOncePtr != 0L && memory.isMapped(initOncePtr)) {
                                        memory.writeU32(initOncePtr, (ctxVal and 3.inv()) or 1)
                                    }
                                    retVal = 1
                                } else {
                                    retVal = 0
                                }
                            } else {
                                retVal = 0
                            }
                        }
                        "InitOnceBeginInitialize" -> {
                            argCount = 4
                            val initOncePtr = argU(0)
                            val flags = arg(1)
                            val pendingPtr = argU(2)
                            val ctxPtr = argU(3)
                            val cur = if (initOncePtr != 0L && memory.isMapped(initOncePtr)) memory.readU32(initOncePtr) else 0
                            val done = (cur and 1) != 0
                            if (done) {
                                if (pendingPtr != 0L) memory.writeU32(pendingPtr, 0)
                                if (ctxPtr != 0L) memory.writeU32(ctxPtr, cur and 3.inv())
                                retVal = 1
                            } else if ((flags and 1) != 0) { // INIT_ONCE_CHECK_ONLY
                                if (pendingPtr != 0L) memory.writeU32(pendingPtr, 1)
                                retVal = 0
                            } else {
                                if (pendingPtr != 0L) memory.writeU32(pendingPtr, 1)
                                retVal = 1
                            }
                        }
                        "InitOnceComplete" -> {
                            argCount = 3
                            val initOncePtr = argU(0)
                            val ctxVal = arg(2)
                            if (initOncePtr != 0L && memory.isMapped(initOncePtr)) {
                                memory.writeU32(initOncePtr, (ctxVal and 3.inv()) or 1)
                            }
                            retVal = 1
                        }
                        "CreateDirectoryA", "CreateDirectoryW" -> {
                            argCount = 2
                            val p = if (fn.endsWith("W")) memory.readWString(argU(0)) else memory.readCString(argU(0))
                            retVal = if (vfs.createDirectory(p)) 1 else {
                                if (vfs.getEntry(p)?.isDirectory == true) 1 else 0
                            }
                        }
                        "GetFileAttributesA", "GetFileAttributesW" -> {
                            argCount = 1
                            val p = if (fn.endsWith("W")) memory.readWString(argU(0)) else memory.readCString(argU(0))
                            val entry = vfs.getEntry(p)
                            retVal = when {
                                entry == null -> { lastError = 2; -1 }
                                entry.isDirectory -> 0x10
                                else -> 0x80
                            }
                        }
                        "CompareStringA", "CompareStringW", "CompareStringEx" -> {
                            val isEx = fn == "CompareStringEx"
                            argCount = if (isEx) 9 else 6
                            val isW = isEx || fn.endsWith("W")
                            val flags = arg(1)
                            val s1Ptr = argU(2); val cch1 = arg(3)
                            val s2Ptr = argU(4); val cch2 = arg(5)
                            val a = if (s1Ptr == 0L) "" else if (isW) {
                                if (cch1 < 0) memory.readWString(s1Ptr) else memory.readWString(s1Ptr, cch1.coerceIn(0, 4096))
                            } else {
                                if (cch1 < 0) memory.readCString(s1Ptr) else String(memory.readBytes(s1Ptr, cch1.coerceIn(0, 4096)), Charsets.UTF_8)
                            }
                            val b = if (s2Ptr == 0L) "" else if (isW) {
                                if (cch2 < 0) memory.readWString(s2Ptr) else memory.readWString(s2Ptr, cch2.coerceIn(0, 4096))
                            } else {
                                if (cch2 < 0) memory.readCString(s2Ptr) else String(memory.readBytes(s2Ptr, cch2.coerceIn(0, 4096)), Charsets.UTF_8)
                            }
                            val cmp = a.compareTo(b, ignoreCase = (flags and 1) != 0)
                            retVal = when {
                                cmp < 0 -> 1 // CSTR_LESS_THAN
                                cmp > 0 -> 3 // CSTR_GREATER_THAN
                                else -> 2    // CSTR_EQUAL
                            }
                        }
                        "LocaleNameToLCID" -> { argCount = 2; retVal = 0x0409 }
                        "LCIDToLocaleName" -> {
                            argCount = 4
                            val dst = argU(1); val cch = arg(2)
                            if (dst != 0L && cch >= 6) memory.writeWString(dst, "en-US")
                            retVal = 6
                        }
                        "FormatMessageA", "FormatMessageW" -> {
                            argCount = 7
                            val flags = arg(0)
                            val dstPtr = argU(4)
                            val nSize = arg(5)
                            val msg = "Win32 Message 0x${hex32(argU(2))}"
                            if ((flags and 0x100) == 0 && dstPtr != 0L && nSize > msg.length) {
                                if (fn.endsWith("W")) memory.writeWString(dstPtr, msg) else memory.writeCString(dstPtr, msg)
                                retVal = msg.length
                            } else {
                                retVal = 0
                            }
                        }
                        "SetThreadStackGuarantee" -> {
                            argCount = 1
                            val p = argU(0)
                            if (p != 0L && memory.readU32(p) == 0) memory.writeU32(p, 4096)
                            retVal = 1
                        }
                        "IsDBCSLeadByte" -> { argCount = 1; retVal = 0 }
                        "IsDBCSLeadByteEx" -> { argCount = 2; retVal = 0 }
                        "IsValidCodePage" -> { argCount = 1; retVal = 1 }
                        "IsValidLocale" -> { argCount = 2; retVal = 1 }
                        "GetDateFormatA", "GetDateFormatW", "GetDateFormatEx",
                        "GetTimeFormatA", "GetTimeFormatW", "GetTimeFormatEx",
                        "GetNumberFormatA", "GetNumberFormatW", "GetNumberFormatEx",
                        "GetCurrencyFormatA", "GetCurrencyFormatW", "GetCurrencyFormatEx" -> {
                            argCount = if (fn == "GetDateFormatEx") 7 else 6
                            val isW = fn.endsWith("W") || fn.endsWith("Ex")
                            val outStr = when {
                                fn.startsWith("GetDateFormat") -> "2026-11-27"
                                fn.startsWith("GetTimeFormat") -> "12:00:00"
                                fn.startsWith("GetCurrencyFormat") -> "$0.00"
                                else -> {
                                    val srcPtr = argU(2)
                                    if (srcPtr == 0L) "0" else (if (isW) memory.readWString(srcPtr) else memory.readCString(srcPtr)).ifEmpty { "0" }
                                }
                            }
                            val buf = argU(4); val cch = arg(5)
                            if (buf != 0L && cch > 0) {
                                if (isW) memory.writeWString(buf, outStr.take(cch - 1)) else memory.writeCString(buf, outStr.take(cch - 1))
                            }
                            retVal = outStr.length + 1
                        }
                        "GetFileAttributesExA", "GetFileAttributesExW" -> {
                            argCount = 3
                            val isW = fn.endsWith("W")
                            val p = if (isW) memory.readWString(argU(0)) else memory.readCString(argU(0))
                            val entry = vfs.getEntry(p)
                            val out = argU(2)
                            if (entry != null && out != 0L && memory.isMapped(out)) {
                                memory.zeroMemory(out, 36)
                                memory.writeU32(out + 0, if (entry.isDirectory) 0x10 else 0x80)
                                val ft = (entry.modifiedTimeMs + 11644473600000L) * 10000L
                                memory.writeU64(out + 4, ft)
                                memory.writeU64(out + 12, ft)
                                memory.writeU64(out + 20, ft)
                                memory.writeU32(out + 28, 0)
                                memory.writeU32(out + 32, entry.data.size)
                                retVal = 1
                            } else {
                                lastError = 2
                                retVal = 0
                            }
                        }
                        "SetFileAttributesA", "SetFileAttributesW" -> { argCount = 2; retVal = 1 }
                        "RemoveDirectoryA", "RemoveDirectoryW" -> {
                            argCount = 1
                            val p = if (fn.endsWith("W")) memory.readWString(argU(0)) else memory.readCString(argU(0))
                            retVal = if (vfs.deleteFile(p)) 1 else 0
                        }
                        "CopyFileA", "CopyFileW", "CopyFileExW" -> {
                            argCount = if (fn == "CopyFileExW") 6 else 3
                            val isW = fn.endsWith("W")
                            val src = if (isW) memory.readWString(argU(0)) else memory.readCString(argU(0))
                            val dst = if (isW) memory.readWString(argU(1)) else memory.readCString(argU(1))
                            val bytes = vfs.getFileBytes(src)
                            if (bytes != null) { vfs.putFile(dst, bytes); retVal = 1 } else { lastError = 2; retVal = 0 }
                        }
                        "MoveFileA", "MoveFileW", "MoveFileExA", "MoveFileExW" -> {
                            argCount = if (fn.contains("Ex")) 3 else 2
                            val isW = fn.endsWith("W")
                            val src = if (isW) memory.readWString(argU(0)) else memory.readCString(argU(0))
                            val dst = if (isW) memory.readWString(argU(1)) else memory.readCString(argU(1))
                            val bytes = vfs.getFileBytes(src)
                            if (bytes != null) { vfs.putFile(dst, bytes); vfs.deleteFile(src); retVal = 1 } else { lastError = 2; retVal = 0 }
                        }
                        "GetFullPathNameA", "GetFullPathNameW" -> {
                            argCount = 4
                            val isW = fn.endsWith("W")
                            val raw = if (isW) memory.readWString(argU(0)) else memory.readCString(argU(0))
                            val norm = vfs.normalizePath(raw)
                            val nLen = arg(1).coerceAtLeast(0)
                            val buf = argU(2)
                            val filePartPtr = argU(3)
                            if (nLen <= norm.length) {
                                retVal = norm.length + 1
                            } else {
                                if (buf != 0L) {
                                    if (isW) memory.writeWString(buf, norm) else memory.writeCString(buf, norm)
                                    if (filePartPtr != 0L) {
                                        val slash = norm.lastIndexOf('\\')
                                        val offset = if (slash >= 0 && slash + 1 < norm.length) (slash + 1) * (if (isW) 2L else 1L) else 0L
                                        memory.writeU32(filePartPtr, if (offset > 0L) (buf + offset).toInt() else 0)
                                    }
                                }
                                retVal = norm.length
                            }
                        }
                        "GetShortPathNameA", "GetShortPathNameW", "GetLongPathNameA", "GetLongPathNameW" -> {
                            argCount = 3
                            val isW = fn.endsWith("W")
                            val raw = if (isW) memory.readWString(argU(0)) else memory.readCString(argU(0))
                            val norm = vfs.normalizePath(raw)
                            val buf = argU(1)
                            val maxChars = arg(2).coerceAtLeast(0)
                            if (norm.isEmpty()) {
                                retVal = 0
                            } else if (buf == 0L || maxChars <= norm.length) {
                                retVal = norm.length + 1
                            } else {
                                if (isW) memory.writeWString(buf, norm) else memory.writeCString(buf, norm)
                                retVal = norm.length
                            }
                            argsDesc = "\"$raw\"->\"$norm\""
                        }
                        "GetTempPathA", "GetTempPathW" -> {
                            argCount = 2
                            val dir = "C:\\Temp\\"
                            val maxN = arg(0).coerceAtLeast(0); val buf = argU(1)
                            if (maxN > dir.length && buf != 0L) {
                                if (fn.endsWith("W")) memory.writeWString(buf, dir) else memory.writeCString(buf, dir)
                            }
                            retVal = dir.length
                        }
                        "GetTempFileNameA", "GetTempFileNameW" -> {
                            argCount = 4
                            val isW = fn.endsWith("W")
                            val dir = if (isW) memory.readWString(argU(0)) else memory.readCString(argU(0))
                            val pre = if (isW) memory.readWString(argU(1)) else memory.readCString(argU(1))
                            val unique = if (arg(2) != 0) arg(2) else 1001
                            val tmpPath = "${dir.trimEnd('\\')}\\${pre.take(3)}${unique.toString(16)}.tmp"
                            vfs.putFile(tmpPath, ByteArray(0))
                            if (argU(3) != 0L) {
                                if (isW) memory.writeWString(argU(3), tmpPath) else memory.writeCString(argU(3), tmpPath)
                            }
                            retVal = unique
                        }
                        "GetLogicalDrives" -> { argCount = 0; retVal = 0x04 } // C:
                        "GetLogicalDriveStringsA", "GetLogicalDriveStringsW" -> {
                            argCount = 2
                            val buf = argU(1); val maxN = arg(0)
                            if (buf != 0L && maxN >= 5) {
                                if (fn.endsWith("W")) {
                                    memory.writeWString(buf, "C:\\")
                                    memory.writeU16(buf + 8L, 0)
                                } else {
                                    memory.writeCString(buf, "C:\\")
                                    memory.writeU8(buf + 4L, 0)
                                }
                            }
                            retVal = 4
                        }
                        "GetDriveTypeA", "GetDriveTypeW" -> { argCount = 1; retVal = 3 } // DRIVE_FIXED
                        "GetDiskFreeSpaceA", "GetDiskFreeSpaceW" -> {
                            argCount = 5
                            if (argU(1) != 0L) memory.writeU32(argU(1), 8)
                            if (argU(2) != 0L) memory.writeU32(argU(2), 512)
                            if (argU(3) != 0L) memory.writeU32(argU(3), 262144)
                            if (argU(4) != 0L) memory.writeU32(argU(4), 524288)
                            retVal = 1
                        }
                        "GetDiskFreeSpaceExA", "GetDiskFreeSpaceExW" -> {
                            argCount = 4
                            val oneGb = 1024L * 1024L * 1024L
                            if (argU(1) != 0L) memory.writeU64(argU(1), oneGb)
                            if (argU(2) != 0L) memory.writeU64(argU(2), oneGb * 2L)
                            if (argU(3) != 0L) memory.writeU64(argU(3), oneGb)
                            retVal = 1
                        }
                        "GetVolumeInformationA", "GetVolumeInformationW" -> {
                            argCount = 8
                            val isW = fn.endsWith("W")
                            if (argU(1) != 0L && arg(2) > 7) {
                                if (isW) memory.writeWString(argU(1), "ExeCore") else memory.writeCString(argU(1), "ExeCore")
                            }
                            if (argU(3) != 0L) memory.writeU32(argU(3), 0x20261127)
                            if (argU(4) != 0L) memory.writeU32(argU(4), 255)
                            if (argU(5) != 0L) memory.writeU32(argU(5), 0x3E)
                            if (argU(6) != 0L && arg(7) > 4) {
                                if (isW) memory.writeWString(argU(6), "NTFS") else memory.writeCString(argU(6), "NTFS")
                            }
                            retVal = 1
                        }
                        "GetFileSizeEx" -> {
                            argCount = 2
                            val sz = vfs.getFileSize(arg(0))
                            if (sz != null && argU(1) != 0L) {
                                memory.writeU64(argU(1), sz.toLong() and 0xFFFFFFFFL)
                                retVal = 1
                            } else retVal = 0
                        }
                        "SetFilePointerEx" -> {
                            argCount = 5
                            val newPos = vfs.setFilePointer(arg(0), arg(1), arg(4))
                            if (newPos != null) {
                                if (argU(3) != 0L) memory.writeU64(argU(3), newPos.toLong() and 0xFFFFFFFFL)
                                retVal = 1
                            } else retVal = 0
                        }
                        "SetEndOfFile" -> {
                            argCount = 1
                            retVal = if (vfs.setEndOfFile(arg(0))) 1 else 0
                        }
                        "FlushFileBuffers" -> {
                            argCount = 1
                            retVal = if (vfs.flushFile(arg(0))) 1 else 0
                        }
                        "GetFileTime" -> {
                            argCount = 4
                            val ft = (System.currentTimeMillis() + 11644473600000L) * 10000L
                            for (idx in 1..3) if (argU(idx) != 0L) memory.writeU64(argU(idx), ft)
                            retVal = 1
                        }
                        "SetFileTime" -> { argCount = 4; retVal = 1 }
                        "CreateFileMappingA", "CreateFileMappingW" -> {
                            argCount = 6
                            val hFile = arg(0)
                            val maxLo = arg(4).coerceIn(4096, 16 * 1024 * 1024)
                            val fSize = if (hFile != INVALID_HANDLE_VALUE) (vfs.getFileSize(hFile) ?: maxLo) else maxLo
                            val id = nextFileMappingHandle++
                            val bytes = if (hFile != INVALID_HANDLE_VALUE && vfs.isOpenFileHandle(hFile)) {
                                vfs.setFilePointer(hFile, 0, 0)
                                vfs.readFile(hFile, fSize.coerceAtLeast(1))
                            } else null
                            fileMappings[id] = FileMappingState(hFile, maxOf(fSize, 4096), bytes)
                            retVal = id
                        }
                        "OpenFileMappingA", "OpenFileMappingW" -> { argCount = 3; retVal = 0 }
                        "MapViewOfFile", "MapViewOfFileEx" -> {
                            argCount = if (fn.endsWith("Ex")) 6 else 5
                            val m = fileMappings[arg(0)]
                            if (m != null) {
                                val bytesToMap = arg(4).let { if (it <= 0) m.size else minOf(it, m.size) }.coerceAtLeast(4096)
                                val base = memory.allocateDynamic(0L, bytesToMap.toLong(), VirtualMemory.PROT_RW, "FileMapView")
                                m.backingData?.let { data ->
                                    if (data.isNotEmpty()) memory.writeBytes(base, data, 0, minOf(data.size, bytesToMap))
                                }
                                mappedViews[base] = MappedViewState(base, m.hFile, bytesToMap)
                                retVal = base.toInt()
                            } else retVal = 0
                        }
                        "UnmapViewOfFile" -> {
                            argCount = 1
                            val view = mappedViews.remove(argU(0))
                            if (view != null) memory.freeRegion(view.baseVa)
                            retVal = 1
                        }
                        "FlushViewOfFile" -> { argCount = 2; retVal = 1 }
                        "GetEnvironmentVariableA", "GetEnvironmentVariableW" -> {
                            argCount = 3
                            val isW = fn.endsWith("W")
                            val name = (if (isW) memory.readWString(argU(0)) else memory.readCString(argU(0))).uppercase()
                            val value = when (name) {
                                "OS" -> "Windows_NT"
                                "PROCESSOR_ARCHITECTURE" -> "x86"
                                "PATH" -> "C:\\Windows\\System32;C:\\Windows"
                                "SYSTEMROOT", "WINDIR" -> "C:\\Windows"
                                "TEMP", "TMP" -> "C:\\Temp"
                                "USERPROFILE" -> "C:\\Users\\ExeCore"
                                "APPDATA", "LOCALAPPDATA" -> "C:\\Users\\ExeCore\\AppData"
                                "PROGRAMDATA", "ALLUSERSPROFILE" -> "C:\\ProgramData"
                                "COMPUTERNAME" -> "EXECORE-PC"
                                "USERNAME" -> "ExeCore"
                                else -> null
                            }
                            if (value == null) {
                                lastError = 203 // ERROR_ENVVAR_NOT_FOUND
                                retVal = 0
                            } else {
                                val dst = argU(1); val maxN = arg(2).coerceAtLeast(0)
                                if (maxN <= value.length) {
                                    retVal = value.length + 1
                                } else {
                                    if (dst != 0L) {
                                        if (isW) memory.writeWString(dst, value) else memory.writeCString(dst, value)
                                    }
                                    retVal = value.length
                                }
                            }
                        }
                        "SetEnvironmentVariableA", "SetEnvironmentVariableW" -> { argCount = 2; retVal = 1 }
                        "ExpandEnvironmentStringsA", "ExpandEnvironmentStringsW" -> {
                            argCount = 3
                            val isW = fn.endsWith("W")
                            val src = if (isW) memory.readWString(argU(0)) else memory.readCString(argU(0))
                            val expanded = src
                                .replace("%SystemRoot%", "C:\\Windows", ignoreCase = true)
                                .replace("%WinDir%", "C:\\Windows", ignoreCase = true)
                                .replace("%Temp%", "C:\\Temp", ignoreCase = true)
                                .replace("%Tmp%", "C:\\Temp", ignoreCase = true)
                                .replace("%UserProfile%", "C:\\Users\\ExeCore", ignoreCase = true)
                                .replace("%LocalAppData%", "C:\\Users\\ExeCore\\AppData", ignoreCase = true)
                                .replace("%AppData%", "C:\\Users\\ExeCore\\AppData", ignoreCase = true)
                                .replace("%ProgramFiles%", "C:\\Program Files", ignoreCase = true)
                            val dst = argU(1); val maxN = arg(2).coerceAtLeast(0)
                            if (dst != 0L && maxN > expanded.length) {
                                if (isW) memory.writeWString(dst, expanded) else memory.writeCString(dst, expanded)
                            }
                            retVal = expanded.length + 1
                        }
                        "GetComputerNameA", "GetComputerNameW", "GetUserNameA", "GetUserNameW" -> {
                            argCount = 2
                            val text = if (fn.startsWith("GetComputerName")) "EXECORE-PC" else "ExeCore"
                            val isW = fn.endsWith("W")
                            val buf = argU(0); val lenPtr = argU(1)
                            val cap = if (lenPtr != 0L) memory.readU32(lenPtr) else 0
                            if (cap <= text.length) {
                                if (lenPtr != 0L) memory.writeU32(lenPtr, text.length + 1)
                                lastError = 122
                                retVal = 0
                            } else {
                                if (buf != 0L) {
                                    if (isW) memory.writeWString(buf, text) else memory.writeCString(buf, text)
                                }
                                if (lenPtr != 0L) memory.writeU32(lenPtr, if (fn.startsWith("GetUserName")) text.length + 1 else text.length)
                                retVal = 1
                            }
                        }
                        "GetComputerNameExA", "GetComputerNameExW" -> {
                            argCount = 3
                            val text = "EXECORE-PC"
                            val buf = argU(1); val lenPtr = argU(2)
                            if (buf != 0L) {
                                if (fn.endsWith("W")) memory.writeWString(buf, text) else memory.writeCString(buf, text)
                            }
                            if (lenPtr != 0L) memory.writeU32(lenPtr, text.length)
                            retVal = 1
                        }
                        "GetCalendarInfoA", "GetCalendarInfoW", "GetCalendarInfoEx" -> {
                            argCount = if (fn == "GetCalendarInfoEx") 7 else 6
                            val isAnsi = fn == "GetCalendarInfoA"
                            val rawCalType = arg(2)
                            val lpCalData = argU(3)
                            val cchData = arg(4)
                            val lpValue = argU(5)
                            val calType = rawCalType and 0x0FFFFFFF
                            val returnNum = (rawCalType and 0x20000000) != 0
                            val strVal = resolveCalendarInfoStrings(calType).firstOrNull() ?: "1"
                            if (returnNum) {
                                val num = strVal.toIntOrNull() ?: 1
                                if (lpValue != 0L) memory.writeU32(lpValue, num)
                                if (lpCalData != 0L && (if (isAnsi) cchData >= 4 else cchData >= 2)) {
                                    memory.writeU32(lpCalData, num)
                                }
                                retVal = if (isAnsi) 4 else 2
                            } else {
                                if (lpCalData != 0L && cchData > 0) {
                                    val clipped = strVal.take(cchData - 1)
                                    if (isAnsi) memory.writeCString(lpCalData, clipped)
                                    else memory.writeWString(lpCalData, clipped)
                                }
                                retVal = strVal.length + 1
                            }
                        }
                        "EnumCalendarInfoA", "EnumCalendarInfoW",
                        "EnumCalendarInfoExA", "EnumCalendarInfoExW",
                        "EnumCalendarInfoExEx" -> {
                            val isExEx = fn == "EnumCalendarInfoExEx"
                            val isEx = isExEx || fn.contains("Ex")
                            val isAnsi = fn.endsWith("A")
                            argCount = if (isExEx) 5 else 4
                            val proc = argU(0)
                            val rawCalType = if (isExEx) arg(4) else arg(3)
                            val calType = rawCalType and 0x0FFFFFFF
                            val items = resolveCalendarInfoStrings(calType)
                            if (proc != 0L) {
                                val scratch = heap.alloc(heap.processHeapHandle, 256, true)
                                for (item in items) {
                                    if (isAnsi) memory.writeCString(scratch, item)
                                    else memory.writeWString(scratch, item)
                                    val keepGoing = if (isExEx) {
                                        cpuRunner?.invokeStdcall3(proc, scratch.toInt(), 1, 0) ?: 0
                                    } else if (isEx) {
                                        cpuRunner?.invokeStdcall2(proc, scratch.toInt(), 1) ?: 0
                                    } else {
                                        cpuRunner?.invokeStdcall1(proc, scratch.toInt()) ?: 0
                                    }
                                    if (keepGoing == 0) break
                                }
                                heap.free(heap.processHeapHandle, scratch)
                                retVal = 1
                            } else {
                                lastError = 87
                                retVal = 0
                            }
                        }
                        "EnumDateFormatsA", "EnumDateFormatsW",
                        "EnumDateFormatsExA", "EnumDateFormatsExW", "EnumDateFormatsExEx",
                        "EnumTimeFormatsA", "EnumTimeFormatsW", "EnumTimeFormatsEx" -> {
                            val isExEx = fn.endsWith("ExEx")
                            argCount = when {
                                isExEx -> 4
                                fn == "EnumTimeFormatsEx" -> 4
                                else -> 3
                            }
                            val proc = argU(0)
                            val isAnsi = fn.endsWith("A")
                            val samples = if (fn.startsWith("EnumTime")) {
                                listOf("h:mm:ss tt", "HH:mm:ss")
                            } else {
                                listOf("M/d/yyyy", "yyyy-MM-dd")
                            }
                            if (proc != 0L) {
                                val scratch = heap.alloc(heap.processHeapHandle, 128, true)
                                for (item in samples) {
                                    if (isAnsi) memory.writeCString(scratch, item)
                                    else memory.writeWString(scratch, item)
                                    val keepGoing = if (fn.contains("Ex")) {
                                        cpuRunner?.invokeStdcall2(proc, scratch.toInt(), 1) ?: 0
                                    } else {
                                        cpuRunner?.invokeStdcall1(proc, scratch.toInt()) ?: 0
                                    }
                                    if (keepGoing == 0) break
                                }
                                heap.free(heap.processHeapHandle, scratch)
                                retVal = 1
                            } else {
                                retVal = 0
                            }
                        }
                        "GetLogicalProcessorInformation" -> {
                            argCount = 2
                            val buf = argU(0)
                            val lenPtr = argU(1)
                            val bufLen = if (lenPtr != 0L) memory.readU32(lenPtr) else 0
                            if (lenPtr != 0L) memory.writeU32(lenPtr, 24)
                            if (buf == 0L || bufLen < 24) {
                                lastError = 122 // ERROR_INSUFFICIENT_BUFFER
                                retVal = 0
                            } else {
                                memory.zeroMemory(buf, 24)
                                memory.writeU32(buf + 0L, 1) // ProcessorMask = CPU0
                                memory.writeU32(buf + 4L, 0) // RelationProcessorCore
                                memory.writeU8(buf + 8L, 1)  // Flags
                                retVal = 1
                            }
                        }
                        "GetLogicalProcessorInformationEx" -> {
                            argCount = 3
                            val buf = argU(1)
                            val lenPtr = argU(2)
                            if (lenPtr != 0L) memory.writeU32(lenPtr, 0)
                            if (buf == 0L) lastError = 122
                            retVal = 0
                        }
                        "GetUserGeoID" -> { argCount = 1; retVal = 244 } // United States
                        "GetGeoInfoA", "GetGeoInfoW" -> {
                            argCount = 5
                            val geoType = arg(1)
                            val dst = argU(2)
                            val cch = arg(3)
                            val s = when (geoType) {
                                4 -> "US"
                                7 -> "United States"
                                6 -> "Washington, D.C."
                                else -> "US"
                            }
                            if (dst != 0L && cch > 0) {
                                val clipped = s.take(cch - 1)
                                if (fn == "GetGeoInfoA") memory.writeCString(dst, clipped)
                                else memory.writeWString(dst, clipped)
                            }
                            retVal = s.length + 1
                        }
                        "IsValidLocaleName" -> { argCount = 1; retVal = 1 }
                        "ResolveLocaleName" -> {
                            argCount = 3
                            if (argU(1) != 0L && arg(2) >= 6) memory.writeWString(argU(1), "en-US")
                            retVal = 6
                        }
                        "FindStringOrdinal" -> { argCount = 6; retVal = -1 }
                        "GetProductInfo" -> {
                            argCount = 5
                            if (argU(4) != 0L) memory.writeU32(argU(4), 48) // PRODUCT_PROFESSIONAL
                            retVal = 1
                        }
                        "GetCurrentProcessorNumber" -> { argCount = 0; retVal = 0 }
                        "GetCurrentProcessorNumberEx" -> {
                            argCount = 1
                            if (argU(0) != 0L) memory.writeU32(argU(0), 0)
                            retVal = 0
                        }
                        "IsWow64Process" -> {
                            argCount = 2
                            if (argU(1) != 0L) memory.writeU32(argU(1), 0)
                            retVal = 1
                        }
                        "CreateSemaphoreA", "CreateSemaphoreW" -> { argCount = 4; retVal = 0x55000003 }
                        "ReleaseSemaphore" -> { argCount = 3; retVal = 1 }
                        "GetExitCodeProcess", "GetExitCodeThread" -> {
                            argCount = 2
                            if (argU(1) != 0L) memory.writeU32(argU(1), 0)
                            retVal = 1
                        }
                        "GetProcessTimes", "GetThreadTimes" -> {
                            argCount = 5
                            for (i in 1..4) if (argU(i) != 0L) memory.writeU64(argU(i), 0L)
                            retVal = 1
                        }
                        "FileTimeToLocalFileTime", "LocalFileTimeToFileTime" -> {
                            argCount = 2
                            if (argU(0) != 0L && argU(1) != 0L) memory.writeU64(argU(1), memory.readU64(argU(0)))
                            retVal = 1
                        }
                        "DosDateTimeToFileTime" -> {
                            argCount = 3
                            val fatDate = arg(0) and 0xFFFF
                            val fatTime = arg(1) and 0xFFFF
                            val ftPtr = argU(2)
                            if (ftPtr != 0L) {
                                val year = 1980 + ((fatDate ushr 9) and 0x7F)
                                val month = ((fatDate ushr 5) and 0x0F).coerceIn(1, 12)
                                val day = (fatDate and 0x1F).coerceIn(1, 31)
                                val hour = ((fatTime ushr 11) and 0x1F).coerceIn(0, 23)
                                val min = ((fatTime ushr 5) and 0x3F).coerceIn(0, 59)
                                val sec = ((fatTime and 0x1F) * 2).coerceIn(0, 59)
                                val cal = java.util.GregorianCalendar(java.util.TimeZone.getTimeZone("UTC")).apply {
                                    set(year, month - 1, day, hour, min, sec)
                                    set(java.util.Calendar.MILLISECOND, 0)
                                }
                                memory.writeU64(ftPtr, (cal.timeInMillis + 11644473600000L) * 10000L)
                            }
                            retVal = 1
                        }
                        "FileTimeToSystemTime" -> {
                            argCount = 2
                            val st = argU(1)
                            if (st != 0L) {
                                memory.zeroMemory(st, 16)
                                memory.writeU16(st + 0, 2026); memory.writeU16(st + 2, 11); memory.writeU16(st + 6, 27)
                            }
                            retVal = 1
                        }
                        "SystemTimeToFileTime" -> {
                            argCount = 2
                            if (argU(1) != 0L) memory.writeU64(argU(1), (System.currentTimeMillis() + 11644473600000L) * 10000L)
                            retVal = 1
                        }
                        "SleepEx" -> { argCount = 2; val ms = arg(0).coerceIn(0, 50); if (ms > 0) Thread.sleep(ms.toLong()); retVal = 0 }
                        "SwitchToThread" -> { argCount = 0; retVal = 1 }
                        "ResumeThread", "SuspendThread" -> { argCount = 1; retVal = if (fn == "ResumeThread") 1 else 0 }
                        "RtlEncodePointer", "RtlDecodePointer" -> { argCount = 1; retVal = arg(0) }
                        "RtlGetVersion" -> {
                            argCount = 1
                            val p = argU(0)
                            if (p != 0L) {
                                memory.writeU32(p + 4, 10)
                                memory.writeU32(p + 8, 0)
                                memory.writeU32(p + 12, 19045)
                                memory.writeU32(p + 16, 2)
                            }
                            retVal = 0
                        }
                        "RtlVerifyVersionInfo" -> { argCount = 4; retVal = 0 }
                        "RtlGetNtVersionNumbers" -> {
                            argCount = 3
                            if (argU(0) != 0L) memory.writeU32(argU(0), 10)
                            if (argU(1) != 0L) memory.writeU32(argU(1), 0)
                            if (argU(2) != 0L) memory.writeU32(argU(2), 0xF0004A65.toInt())
                            retVal = 0
                        }
                        "RtlCaptureContext" -> {
                            argCount = 1
                            val p = argU(0)
                            if (p != 0L && memory.isMapped(p)) {
                                memory.zeroMemory(p, 716)
                                memory.writeU32(p + 0, 0x1003F)
                                memory.writeU32(p + 156, cpu.edi); memory.writeU32(p + 160, cpu.esi)
                                memory.writeU32(p + 164, cpu.ebx); memory.writeU32(p + 168, cpu.edx)
                                memory.writeU32(p + 172, cpu.ecx); memory.writeU32(p + 176, cpu.eax)
                                memory.writeU32(p + 180, cpu.ebp); memory.writeU32(p + 184, retAddr.toInt())
                                memory.writeU32(p + 192, cpu.eflags); memory.writeU32(p + 196, (espBase + 8L).toInt())
                            }
                            retVal = 0
                        }
                        "RtlCaptureStackBackTrace" -> { argCount = 4; retVal = 0 }
                        "RtlZeroMemory" -> {
                            argCount = 2
                            val dst = argU(0); val len = arg(1).coerceIn(0, 1_048_576)
                            if (dst != 0L && len > 0) memory.zeroMemory(dst, len)
                            retVal = 0
                        }
                        "RtlFillMemory" -> {
                            argCount = 3
                            val dst = argU(0); val len = arg(1).coerceIn(0, 1_048_576); val fill = arg(2) and 0xFF
                            for (i in 0 until len) memory.writeU8(dst + i, fill)
                            retVal = 0
                        }
                        "RtlMoveMemory", "RtlCopyMemory" -> {
                            argCount = 3
                            val dst = argU(0); val src = argU(1); val len = arg(2).coerceIn(0, 1_048_576)
                            if (len > 0 && dst != 0L && src != 0L) memory.writeBytes(dst, memory.readBytes(src, len))
                            retVal = 0
                        }
                        "RtlCompareMemory" -> {
                            argCount = 3
                            val a = argU(0); val b = argU(1); val len = arg(2).coerceIn(0, 1_048_576)
                            var eq = 0
                            while (eq < len && memory.readU8(a + eq) == memory.readU8(b + eq)) eq++
                            retVal = eq
                        }
                        "RtlInitUnicodeString" -> {
                            argCount = 2
                            val dst = argU(0); val src = argU(1)
                            if (dst != 0L) {
                                val sLen = if (src != 0L) memory.readWString(src).length * 2 else 0
                                memory.writeU16(dst + 0, sLen)
                                memory.writeU16(dst + 2, if (src != 0L) sLen + 2 else 0)
                                memory.writeU32(dst + 4, src.toInt())
                            }
                            retVal = 0
                        }
                        "RtlInitAnsiString" -> {
                            argCount = 2
                            val dst = argU(0); val src = argU(1)
                            if (dst != 0L) {
                                val sLen = if (src != 0L) memory.readCString(src).length else 0
                                memory.writeU16(dst + 0, sLen)
                                memory.writeU16(dst + 2, if (src != 0L) sLen + 1 else 0)
                                memory.writeU32(dst + 4, src.toInt())
                            }
                            retVal = 0
                        }
                        "RtlFreeUnicodeString", "RtlFreeAnsiString" -> { argCount = 1; retVal = 0 }
                        "RtlNtStatusToDosError" -> { argCount = 1; retVal = if (arg(0) == 0) 0 else 1 }
                        "NtAllocateVirtualMemory" -> {
                            argCount = 6
                            val basePtr = argU(1); val sizePtr = argU(3)
                            val reqBase = if (basePtr != 0L) (memory.readU32(basePtr).toLong() and 0xFFFFFFFFL) else 0L
                            val reqSize = if (sizePtr != 0L) (memory.readU32(sizePtr).toLong() and 0xFFFFFFFFL).coerceAtLeast(4096L) else 4096L
                            val allocBase = memory.allocateDynamic(reqBase, reqSize, VirtualMemory.PROT_RWX, "NtAlloc")
                            if (basePtr != 0L) memory.writeU32(basePtr, allocBase.toInt())
                            if (sizePtr != 0L) memory.writeU32(sizePtr, reqSize.toInt())
                            retVal = 0
                        }
                        "NtFreeVirtualMemory" -> {
                            argCount = 4
                            val basePtr = argU(1)
                            if (basePtr != 0L && (arg(3) and 0x8000) != 0) {
                                memory.freeRegion(memory.readU32(basePtr).toLong() and 0xFFFFFFFFL)
                            }
                            retVal = 0
                        }
                        "NtQueryVirtualMemory" -> {
                            argCount = 6
                            val mbi = argU(3); val len = arg(4)
                            val reg = memory.queryRegion(argU(1))
                            if (mbi != 0L && reg != null && len >= 28) {
                                memory.writeU32(mbi + 0, reg.baseAddress.toInt())
                                memory.writeU32(mbi + 4, reg.baseAddress.toInt())
                                memory.writeU32(mbi + 8, 0x40)
                                memory.writeU32(mbi + 12, reg.size.toInt())
                                memory.writeU32(mbi + 16, 0x1000)
                                memory.writeU32(mbi + 20, 0x40)
                                memory.writeU32(mbi + 24, 0x20000)
                                if (argU(5) != 0L) memory.writeU32(argU(5), 28)
                                retVal = 0
                            } else retVal = 0xC000000D.toInt()
                        }
                        "NtProtectVirtualMemory" -> { argCount = 5; retVal = 0 }
                        "NtQueryInformationProcess", "NtQueryInformationThread" -> {
                            argCount = 5
                            val buf = argU(2); val len = arg(3).coerceIn(0, 4096)
                            if (buf != 0L && len > 0 && memory.isMapped(buf)) memory.zeroMemory(buf, len)
                            if (argU(4) != 0L) memory.writeU32(argU(4), len)
                            retVal = 0
                        }
                        "NtQuerySystemInformation" -> {
                            argCount = 4
                            val buf = argU(1)
                            val bufLen = arg(2).coerceIn(0, 65536)
                            val retLenPtr = argU(3)
                            if (buf != 0L && bufLen > 0 && memory.isMapped(buf)) {
                                memory.zeroMemory(buf, minOf(bufLen, 256))
                            }
                            if (retLenPtr != 0L && memory.isMapped(retLenPtr)) {
                                memory.writeU32(retLenPtr, bufLen)
                            }
                            retVal = 0 // STATUS_SUCCESS
                        }
                        "NtQueryLicenseValue" -> {
                            argCount = 5
                            // Return STATUS_OBJECT_NAME_NOT_FOUND so callers fall back to default un-licensed path cleanly
                            val resLenPtr = argU(4)
                            if (resLenPtr != 0L && memory.isMapped(resLenPtr)) memory.writeU32(resLenPtr, 0)
                            retVal = 0xC0000034.toInt()
                        }
                        "AreFileApisANSI" -> { argCount = 0; retVal = 1 }
                        "SetFileApisToANSI", "SetFileApisToOEM" -> { argCount = 0; retVal = 0 }
                        "InitializeSListHead", "InterlockedFlushSList", "InterlockedPopEntrySList", "QueryDepthSList" -> {
                            argCount = 1
                            val head = argU(0)
                            if (fn == "InitializeSListHead" && head != 0L && memory.isMapped(head)) {
                                memory.writeU64(head, 0L)
                            }
                            retVal = 0
                        }
                        "InterlockedPushEntrySList" -> { argCount = 2; retVal = 0 }
                        "LdrLoadDll", "LdrGetDllHandle" -> {
                            argCount = 4
                            val usPtr = argU(2)
                            val dllStrPtr = if (usPtr != 0L && memory.isMapped(usPtr + 4L)) memory.readU32(usPtr + 4L).toLong() and 0xFFFFFFFFL else 0L
                            val modName = if (dllStrPtr != 0L) memory.readWString(dllStrPtr) else "kernel32.dll"
                            val hMod = resolveOrCreateHModule(modName)
                            if (argU(3) != 0L) memory.writeU32(argU(3), hMod)
                            retVal = 0
                        }
                        "LdrGetProcedureAddress" -> {
                            argCount = 4
                            val targetDll = hModuleToDll[arg(0)] ?: "kernel32.dll"
                            val asPtr = argU(1)
                            val procName = if (asPtr != 0L && memory.isMapped(asPtr + 4L)) {
                                val p = memory.readU32(asPtr + 4L).toLong() and 0xFFFFFFFFL
                                if (p != 0L) memory.readCString(p) else "Ordinal_${arg(2)}"
                            } else "Ordinal_${arg(2)}"
                            val stub = registerDynamicExport(targetDll, procName).toInt()
                            if (argU(3) != 0L) memory.writeU32(argU(3), stub)
                            retVal = 0
                        }
                        "LdrUnloadDll" -> { argCount = 1; retVal = 0 }
                        "WakeConditionVariable" -> { argCount = 1; retVal = 0 }
                        "SleepConditionVariableCS" -> { argCount = 3; retVal = 1 }
                        "SleepConditionVariableSRW" -> { argCount = 4; retVal = 1 }
                        else -> {
                            argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0
                            retVal = 0
                            argsDesc = recordUnstubbed(imp.dllName, fn, argCount)
                        }
                    }
                } else {
                    // Explicit ntdll cdecl utilities
                    when (fn) {
                        "sprintf", "_snprintf" -> {
                            val dst = argU(0)
                            val fmt = memory.readCString(argU(1))
                            val formatted = formatCPrintf(fmt, espBase + 12L)
                            if (dst != 0L) memory.writeCString(dst, formatted)
                            retVal = formatted.length
                        }
                        "swprintf", "_snwprintf" -> {
                            val dst = argU(0)
                            val maxN = if (fn == "_snwprintf") arg(1).coerceIn(1, 4096) else 4096
                            val fmt = memory.readWString(argU(if (fn == "_snwprintf") 2 else 1))
                            val formatted = formatCPrintfW(fmt, espBase + if (fn == "_snwprintf") 16L else 12L).take(maxN - 1)
                            if (dst != 0L) memory.writeWString(dst, formatted)
                            retVal = formatted.length
                        }
                        "memcpy", "memmove" -> {
                            val dst = argU(0); val src = argU(1); val n = arg(2).coerceIn(0, 1_048_576)
                            if (n > 0) memory.writeBytes(dst, memory.readBytes(src, n))
                            retVal = dst.toInt()
                        }
                        "memset" -> {
                            val dst = argU(0); val ch = arg(1) and 0xFF; val n = arg(2).coerceIn(0, 1_048_576)
                            for (i in 0 until n) memory.writeU8(dst + i, ch)
                            retVal = dst.toInt()
                        }
                        "memcmp" -> {
                            val a = argU(0); val b = argU(1); val n = arg(2).coerceIn(0, 1_048_576)
                            retVal = 0
                            for (i in 0 until n) {
                                val d = memory.readU8(a + i) - memory.readU8(b + i)
                                if (d != 0) { retVal = if (d < 0) -1 else 1; break }
                            }
                        }
                        "strlen" -> retVal = memory.readCString(argU(0)).length
                        "wcslen" -> retVal = memory.readWString(argU(0)).length
                        "strcpy" -> { val dst = argU(0); memory.writeCString(dst, memory.readCString(argU(1))); retVal = dst.toInt() }
                        "wcscpy" -> { val dst = argU(0); memory.writeWString(dst, memory.readWString(argU(1))); retVal = dst.toInt() }
                        "strcmp" -> retVal = memory.readCString(argU(0)).compareTo(memory.readCString(argU(1))).coerceIn(-1, 1)
                        "wcscmp" -> retVal = memory.readWString(argU(0)).compareTo(memory.readWString(argU(1))).coerceIn(-1, 1)
                        "_stricmp" -> retVal = memory.readCString(argU(0)).compareTo(memory.readCString(argU(1)), ignoreCase = true).coerceIn(-1, 1)
                        "_wcsicmp" -> retVal = memory.readWString(argU(0)).compareTo(memory.readWString(argU(1)), ignoreCase = true).coerceIn(-1, 1)
                        "atoi", "atol" -> retVal = memory.readCString(argU(0)).trim().toIntOrNull() ?: 0
                        "_wtol" -> retVal = memory.readWString(argU(0)).trim().toIntOrNull() ?: 0
                        else -> { retVal = 0; argsDesc = "(cdecl stub)" }
                    }
                }
        }
    }

    private fun dispatchUser32(ctx: ApiCallContext) {
        with(ctx) {
                if (isCdecl) {
                    // wsprintfA / wsprintfW
                    val dst = argU(0)
                    val formatted = if (fn.endsWith("W")) {
                        val fmt = memory.readWString(argU(1))
                        formatCPrintfW(fmt, espBase + 12L).also { if (dst != 0L) memory.writeWString(dst, it) }
                    } else {
                        val fmt = memory.readCString(argU(1))
                        formatCPrintf(fmt, espBase + 12L).also { if (dst != 0L) memory.writeCString(dst, it) }
                    }
                    retVal = formatted.length
                } else when (fn) {
                    "ExitWindowsEx" -> {
                        argCount = 2
                        retVal = 1
                    }
                    "MessageBoxA", "MessageBoxW" -> {
                        argCount = 4
                        val text = if (fn.endsWith("W")) memory.readWString(argU(1)) else memory.readCString(argU(1))
                        val title = if (fn.endsWith("W")) memory.readWString(argU(2)) else memory.readCString(argU(2))
                        val flags = arg(3)
                        if (sehDispatchDepth > 0) {
                            // A handler invoked synchronously cannot wait for UI input.
                            // Record the message and auto-dismiss so dispatch can finish.
                            lastMessageBoxText = "$title: $text"
                            appendConsoleText("[KERNEL] Nested MessageBox: $title: $text\n")
                            retVal = 1 // IDOK
                            argsDesc = "\"${title.take(20)}\" auto-OK"
                        } else {
                            val existingRes = display.messageBoxResult
                            if (existingRes != null) {
                                display.messageBoxResult = null
                                display.pendingMessageBox = null
                                waitingForMessageBox = false
                                retVal = existingRes
                                argsDesc = "\"${title.take(20)}\" -> $existingRes"
                            } else {
                                display.pendingMessageBox = VirtualDisplayServer.ActiveMessageBox(title, text, flags)
                                waitingForMessageBox = true
                                returnImmediately = true
                                return
                            }
                        }
                    }
                    "LoadStringA", "LoadStringW", "LoadStringBaseExW" -> {
                        argCount = if (fn == "LoadStringBaseExW") 5 else 4
                        val hMod = arg(0)
                        val uId = arg(1)
                        val buf = argU(2)
                        val maxCch = arg(3)
                        var str = ""
                        for (img in resolveResourceTargetImages(hMod)) {
                            val candidate = PeResourceReader.readStringResource(memory, img, uId)
                            if (candidate != null) {
                                str = candidate
                                break
                            }
                        }
                        if (buf != 0L && maxCch > 0) {
                            val clipped = str.take(maxCch - 1)
                            if (fn.endsWith("W")) memory.writeWString(buf, clipped) else memory.writeCString(buf, clipped)
                            retVal = clipped.length
                        } else {
                            retVal = str.length
                        }
                        argsDesc = "id=$uId -> \"${str.take(20)}\""
                    }
                    "DialogBoxParamA", "DialogBoxParamW",
                    "DialogBoxIndirectParamA", "DialogBoxIndirectParamW",
                    "CreateDialogParamA", "CreateDialogParamW",
                    "CreateDialogIndirectParamA", "CreateDialogIndirectParamW" -> {
                        argCount = 5
                        val isModal = fn.startsWith("DialogBox")
                        val isIndirect = fn.contains("Indirect")
                        val topModal = modalDialogStack.lastOrNull()
                        if (isModal && topModal != null &&
                            topModal.stubAddress == stubAddress && topModal.espBase == espBase
                        ) {
                            val guestCpu = cpuRunner?.cpu
                            if (display.isDialogEnded(topModal.hwndDlg) || display.quitPosted || guestCpu?.halted == true) {
                                modalDialogStack.removeLast()
                                retVal = display.consumeDialogResult(topModal.hwndDlg) ?: 0
                                argsDesc = "dlg=0x${topModal.hwndDlg.toString(16)} -> $retVal"
                            } else {
                                val msg = display.pollMessage(remove = true)
                                if (msg == null) {
                                    isMessagePumpIdle = true
                                    idleHook?.invoke()
                                    Thread.sleep(2)
                                    returnImmediately = true
                                    return
                                }
                                if (msg.msg == VirtualDisplayServer.WM_QUIT) {
                                    modalDialogStack.removeLast()
                                    retVal = display.consumeDialogResult(topModal.hwndDlg) ?: msg.wParam
                                    argsDesc = "dlgQuit -> $retVal"
                                } else {
                                    val targetProc = display.getWindowProc(msg.hwnd).let {
                                        if (it != 0L) it else topModal.dlgProc
                                    }
                                    if (targetProc != 0L) {
                                        cpuRunner?.invokeWndProc(targetProc, msg.hwnd, msg.msg, msg.wParam, msg.lParam)
                                    }
                                    if (display.isDialogEnded(topModal.hwndDlg) || display.quitPosted || guestCpu?.halted == true) {
                                        modalDialogStack.removeLast()
                                        retVal = display.consumeDialogResult(topModal.hwndDlg) ?: 0
                                        argsDesc = "dlg=0x${topModal.hwndDlg.toString(16)} -> $retVal"
                                    } else {
                                        returnImmediately = true
                                        return
                                    }
                                }
                            }
                        } else {
                            val hMod = arg(0)
                            val tplParam = argU(1)
                            val dlgProc = argU(3)
                            val initParam = arg(4)
                            val parsedDlg = if (isIndirect) {
                                if (tplParam != 0L && memory.isMapped(tplParam)) {
                                    PeResourceReader.parseDialogTemplate(memory, tplParam)
                                } else null
                            } else {
                                val nameKey = if (fn.endsWith("W")) PeResourceReader.ResourceKey.fromWin32Param(memory, tplParam)
                                else PeResourceReader.ResourceKey.fromWin32ParamAnsi(memory, tplParam)
                                var res: PeResourceReader.ResourceData? = null
                                for (img in resolveResourceTargetImages(hMod)) {
                                    res = PeResourceReader.findResource(
                                        memory,
                                        img,
                                        PeResourceReader.ResourceKey.Id(PeResourceReader.RT_DIALOG),
                                        nameKey
                                    )
                                    if (res != null) break
                                }
                                if (res != null) PeResourceReader.parseDialogTemplate(memory, res.dataVa) else null
                            }
                            val hwndDlg = openDialog(parsedDlg, dlgProc, initParam, arg(2))
                            if (!isModal) {
                                retVal = hwndDlg
                                argsDesc = "hwnd=0x${hwndDlg.toString(16)}, modeless"
                            } else if (display.isDialogEnded(hwndDlg) || display.quitPosted || cpuRunner?.cpu?.halted == true) {
                                retVal = display.consumeDialogResult(hwndDlg) ?: 0
                                argsDesc = "hwnd=0x${hwndDlg.toString(16)} -> $retVal"
                            } else {
                                display.showWindow(hwndDlg, 5)
                                modalDialogStack.addLast(
                                    ModalDialogState(hwndDlg, dlgProc, stubAddress, espBase, retAddr)
                                )
                                returnImmediately = true
                                return
                            }
                        }
                    }
                    "EndDialog" -> {
                        argCount = 2
                        display.endDialog(arg(0), arg(1))
                        retVal = 1
                    }
                    "GetDlgItem" -> {
                        argCount = 2
                        retVal = display.getDlgItem(arg(0), arg(1))
                        argsDesc = "dlg=0x${arg(0).toString(16)}, id=${arg(1)}"
                    }
                    "SetDlgItemTextA", "SetDlgItemTextW" -> {
                        argCount = 3
                        val hItem = display.getDlgItem(arg(0), arg(1))
                        val text = if (fn.endsWith("W")) memory.readWString(argU(2)) else memory.readCString(argU(2))
                        if (hItem != 0) display.setWindowText(hItem, text)
                        retVal = if (hItem != 0) 1 else 0
                        argsDesc = "dlg=0x${arg(0).toString(16)}, id=${arg(1)}, h=0x${hItem.toString(16)} \"${text.take(40)}\""
                    }
                    "GetDlgItemTextA", "GetDlgItemTextW" -> {
                        argCount = 4
                        val hItem = display.getDlgItem(arg(0), arg(1))
                        val text = if (hItem != 0) display.getWindowText(hItem) else ""
                        val buf = argU(2); val maxN = arg(3).coerceAtLeast(1)
                        val clipped = text.take(maxN - 1)
                        if (buf != 0L) {
                            if (fn.endsWith("W")) memory.writeWString(buf, clipped) else memory.writeCString(buf, clipped)
                        }
                        retVal = clipped.length
                        argsDesc = "dlg=0x${arg(0).toString(16)}, id=${arg(1)}, h=0x${hItem.toString(16)} -> \"${clipped.take(40)}\""
                    }
                    "SetDlgItemInt" -> {
                        argCount = 4
                        val hItem = display.getDlgItem(arg(0), arg(1))
                        val text = if (arg(3) != 0) arg(2).toString() else (arg(2).toLong() and 0xFFFFFFFFL).toString()
                        if (hItem != 0) display.setWindowText(hItem, text)
                        retVal = if (hItem != 0) 1 else 0
                    }
                    "GetDlgItemInt" -> {
                        argCount = 4
                        val hItem = display.getDlgItem(arg(0), arg(1))
                        val parsed = if (hItem != 0) display.getWindowText(hItem).trim().toIntOrNull() else null
                        if (argU(2) != 0L) memory.writeU32(argU(2), if (parsed != null) 1 else 0)
                        retVal = parsed ?: 0
                    }
                    "SendDlgItemMessageA", "SendDlgItemMessageW" -> {
                        argCount = 5
                        val hItem = display.getDlgItem(arg(0), arg(1))
                        retVal = handleWin32SendMessage(hItem, arg(2), arg(3), argU(4), fn.endsWith("W"))
                    }
                    "IsDialogMessageA", "IsDialogMessageW" -> { argCount = 2; retVal = 0 }
                    "DefDlgProcA", "DefDlgProcW" -> { argCount = 4; retVal = 0 }
                    "RegisterClassA", "RegisterClassW" -> {
                        argCount = 1
                        val ptr = argU(0)
                        val wndProc = memory.readU32(ptr + 4).toLong() and 0xFFFFFFFFL
                        val hBrush = memory.readU32(ptr + 28)
                        val namePtr = memory.readU32(ptr + 36).toLong() and 0xFFFFFFFFL
                        val clsName = if (fn.endsWith("W")) memory.readWString(namePtr) else memory.readCString(namePtr)
                        retVal = display.registerClass(clsName, wndProc, hBrush)
                        argsDesc = "\"$clsName\" atom=0x${retVal.toString(16)}"
                    }
                    "RegisterClassExA", "RegisterClassExW" -> {
                        argCount = 1
                        val ptr = argU(0)
                        val wndProc = memory.readU32(ptr + 8).toLong() and 0xFFFFFFFFL
                        val hBrush = memory.readU32(ptr + 32)
                        val namePtr = memory.readU32(ptr + 40).toLong() and 0xFFFFFFFFL
                        val clsName = if (fn.endsWith("W")) memory.readWString(namePtr) else memory.readCString(namePtr)
                        retVal = display.registerClass(clsName, wndProc, hBrush)
                        argsDesc = "\"$clsName\" atom=0x${retVal.toString(16)}"
                    }
                    "CreateWindowExA", "CreateWindowExW" -> {
                        argCount = 12
                        val rawCls = argU(1)
                        val clsName = if (rawCls in 1L..0xFFFFL) {
                            display.resolveClassAtom(rawCls.toInt()) ?: "WINDOW"
                        } else if (fn.endsWith("W")) {
                            memory.readWString(rawCls)
                        } else {
                            memory.readCString(rawCls)
                        }
                        val titlePtr = argU(2)
                        val title = if (titlePtr == 0L) "" else if (fn.endsWith("W")) memory.readWString(titlePtr) else memory.readCString(titlePtr)
                        val hwnd = display.createWindow(clsName, title, arg(3), arg(4), arg(5), arg(6), arg(7), arg(8), arg(9))
                        retVal = hwnd
                        argsDesc = "\"$clsName\" \"$title\" parent=0x${arg(8).toString(16)} id=${arg(9)} (${arg(4)},${arg(5)} ${arg(6)}x${arg(7)}) style=0x${arg(3).toString(16)}"
                        val wndProc = display.getWindowProc(hwnd)
                        if (wndProc != 0L && arg(8) == 0) {
                            val csAddr = heap.alloc(heap.processHeapHandle, 48, true)
                            memory.writeU32(csAddr + 0L, arg(11))  // lpCreateParams
                            memory.writeU32(csAddr + 4L, arg(10))  // hInstance
                            memory.writeU32(csAddr + 8L, arg(9))   // hMenu
                            memory.writeU32(csAddr + 12L, arg(8))  // hwndParent
                            memory.writeU32(csAddr + 16L, arg(7))  // cy
                            memory.writeU32(csAddr + 20L, arg(6))  // cx
                            memory.writeU32(csAddr + 24L, arg(5))  // y
                            memory.writeU32(csAddr + 28L, arg(4))  // x
                            memory.writeU32(csAddr + 32L, arg(3))  // style
                            memory.writeU32(csAddr + 36L, titlePtr.toInt()) // lpszName
                            memory.writeU32(csAddr + 40L, rawCls.toInt())   // lpszClass
                            memory.writeU32(csAddr + 44L, arg(0))  // dwExStyle
                            cpuRunner?.invokeWndProc(wndProc, hwnd, VirtualDisplayServer.WM_CREATE, 0, csAddr.toInt())
                            heap.free(heap.processHeapHandle, csAddr)
                        }
                    }
                    "DestroyWindow" -> { argCount = 1; retVal = if (display.destroyWindow(arg(0))) 1 else 0 }
                    "FindWindowA", "FindWindowW" -> {
                        argCount = 2
                        val isW = fn.endsWith("W")
                        val clsPtr = argU(0)
                        val titPtr = argU(1)
                        val clsName = when {
                            clsPtr == 0L -> null
                            clsPtr < 0x10000L -> display.resolveClassAtom(clsPtr.toInt())
                            else -> if (isW) memory.readWString(clsPtr) else memory.readCString(clsPtr)
                        }
                        val titleStr = if (titPtr != 0L) {
                            if (isW) memory.readWString(titPtr) else memory.readCString(titPtr)
                        } else null
                        retVal = display.findWindow(clsName, titleStr)
                        argsDesc = "cls=${clsName ?: "null"}, title=${titleStr ?: "null"}"
                    }
                    "ShowWindow" -> { argCount = 2; retVal = display.showWindow(arg(0), arg(1)); argsDesc = "hwnd=0x${arg(0).toString(16)} cmd=${arg(1)}" }
                    "UpdateWindow" -> { argCount = 1; display.invalidateRect(arg(0)); retVal = 1 }
                    "InvalidateRect" -> { argCount = 3; display.invalidateRect(arg(0)); retVal = 1 }
                    "SetWindowTextA", "SetWindowTextW" -> {
                        argCount = 2
                        val txt = if (fn.endsWith("W")) memory.readWString(argU(1)) else memory.readCString(argU(1))
                        display.setWindowText(arg(0), txt)
                        retVal = 1
                        argsDesc = "hwnd=0x${arg(0).toString(16)} \"$txt\""
                    }
                    "GetWindowTextA", "GetWindowTextW" -> {
                        argCount = 3
                        val txt = display.getWindowText(arg(0)).take((arg(2) - 1).coerceAtLeast(0))
                        if (argU(1) != 0L && arg(2) > 0) {
                            if (fn.endsWith("W")) memory.writeWString(argU(1), txt) else memory.writeCString(argU(1), txt)
                        }
                        retVal = txt.length
                        argsDesc = "hwnd=0x${arg(0).toString(16)} \"$txt\""
                    }
                    "GetWindowTextLengthA", "GetWindowTextLengthW" -> {
                        argCount = 1; retVal = display.getWindowText(arg(0)).length
                    }
                    "SetWindowPos" -> {
                        argCount = 7
                        val hwnd = arg(0); val nx = arg(2); val ny = arg(3); val nw = arg(4); val nh = arg(5); val flags = arg(6)
                        val cur = display.getWindow(hwnd)
                        val fx = if ((flags and 0x0002) != 0 && cur != null) cur.x else nx
                        val fy = if ((flags and 0x0002) != 0 && cur != null) cur.y else ny
                        val fw = if ((flags and 0x0001) != 0 && cur != null) cur.w else nw
                        val fh = if ((flags and 0x0001) != 0 && cur != null) cur.h else nh
                        if ((flags and 0x0040) != 0) display.showWindow(hwnd, 5)
                        else if ((flags and 0x0080) != 0) display.showWindow(hwnd, 0)
                        display.setWindowRect(hwnd, fx, fy, fw, fh)
                        retVal = 1
                        argsDesc = "hwnd=0x${hwnd.toString(16)} ($nx,$ny ${nw}x$nh) flags=0x${flags.toString(16)}"
                    }
                    "MoveWindow" -> {
                        argCount = 6
                        display.setWindowRect(arg(0), arg(1), arg(2), arg(3), arg(4))
                        retVal = 1
                        argsDesc = "hwnd=0x${arg(0).toString(16)} (${arg(1)},${arg(2)} ${arg(3)}x${arg(4)})"
                    }
                    "EnableWindow" -> { argCount = 2; retVal = display.enableWindow(arg(0), arg(1) != 0) }
                    "IsWindow" -> { argCount = 1; retVal = if (display.getWindow(arg(0)) != null) 1 else 0 }
                    "IsWindowVisible" -> { argCount = 1; retVal = if (display.getWindow(arg(0))?.visible == true) 1 else 0 }
                    "IsWindowEnabled" -> { argCount = 1; retVal = if (display.getWindow(arg(0))?.enabled == true) 1 else 0 }
                    "GetParent" -> { argCount = 1; retVal = display.getWindow(arg(0))?.parentHwnd ?: 0 }
                    "GetWindowLongA", "GetWindowLongW" -> {
                        argCount = 2
                        val win = display.getWindow(arg(0))
                        retVal = when (val idx = arg(1)) {
                            -4 -> { // GWL_WNDPROC (or DWL_DLGPROC handled cleanly)
                                val p = win?.wndProc ?: 0L
                                if (p != 0L) p.toInt() else registerDynamicExport("user32.dll", "DefWindowProcW").toInt()
                            }
                            -6 -> (loadedImage?.actualImageBase ?: 0x00400000L).toInt() // GWL_HINSTANCE
                            -8 -> win?.parentHwnd ?: 0      // GWL_HWNDPARENT
                            -12 -> win?.controlId ?: 0      // GWL_ID
                            -16 -> win?.style ?: 0          // GWL_STYLE
                            -20 -> win?.exStyle ?: 0        // GWL_EXSTYLE
                            -21 -> win?.userData ?: 0       // GWL_USERDATA
                            4 -> if (win?.isDialog == true) win.wndProc.toInt() else (win?.windowLongs?.get(idx) ?: 0)
                            else -> win?.windowLongs?.get(idx) ?: 0 // includes DWL_MSGRESULT(0), DWL_USER(8), cbWndExtra
                        }
                    }
                    "SetWindowLongA", "SetWindowLongW" -> {
                        argCount = 3
                        val hwnd = arg(0); val idx = arg(1); val v = arg(2)
                        val win = display.getWindow(hwnd)
                        retVal = when (idx) {
                            -4 -> {
                                val prev = display.setWindowProc(hwnd, v.toLong() and 0xFFFFFFFFL)
                                if (prev != 0L) prev.toInt() else registerDynamicExport("user32.dll", "DefWindowProcW").toInt()
                            }
                            -20 -> { val old = win?.exStyle ?: 0; win?.exStyle = v; old }
                            -21 -> { val old = win?.userData ?: 0; win?.userData = v; old }
                            4 -> if (win?.isDialog == true) {
                                display.setWindowProc(hwnd, v.toLong() and 0xFFFFFFFFL).toInt()
                            } else {
                                val old = win?.windowLongs?.get(idx) ?: 0
                                if (win != null) win.windowLongs[idx] = v
                                old
                            }
                            else -> {
                                val old = win?.windowLongs?.get(idx) ?: 0
                                if (win != null) win.windowLongs[idx] = v
                                old
                            }
                        }
                        argsDesc = "hwnd=0x${hwnd.toString(16)} idx=$idx val=0x${v.toString(16)}"
                    }
                    "CallWindowProcA", "CallWindowProcW" -> {
                        argCount = 5
                        val prevProc = argU(0)
                        retVal = if (prevProc != 0L && prevProc !in X86Cpu.STUB_BASE..X86Cpu.STUB_END) {
                            cpuRunner?.invokeWndProc(prevProc, arg(1), arg(2), arg(3), arg(4)) ?: 0
                        } else 0
                    }
                    "GetClientRect", "GetWindowRect" -> {
                        argCount = 2
                        val win = display.getWindow(arg(0))
                        val r = argU(1)
                        if (r != 0L) {
                            memory.writeU32(r + 0, if (fn == "GetWindowRect") (win?.x ?: 0) else 0)
                            memory.writeU32(r + 4, if (fn == "GetWindowRect") (win?.y ?: 0) else 0)
                            memory.writeU32(r + 8, (if (fn == "GetWindowRect") (win?.x ?: 0) else 0) + (win?.w ?: display.width))
                            memory.writeU32(r + 12, (if (fn == "GetWindowRect") (win?.y ?: 0) else 0) + (win?.h ?: display.height))
                        }
                        retVal = 1
                    }
                    "AdjustWindowRect", "AdjustWindowRectEx" -> {
                        argCount = if (fn.endsWith("Ex")) 4 else 3
                        retVal = 1
                    }
                    "GetMessageA", "GetMessageW" -> {
                        argCount = 4
                        val msgPtr = argU(0)
                        val msg = display.pollMessage(remove = true)
                        if (msg == null) {
                            isMessagePumpIdle = true
                            idleHook?.invoke()
                            Thread.sleep(2)
                            returnImmediately = true
                            return
                        }
                        writeMsgStruct(msgPtr, msg)
                        retVal = if (msg.msg == VirtualDisplayServer.WM_QUIT) 0 else 1
                    }
                    "PeekMessageA", "PeekMessageW" -> {
                        argCount = 5
                        val msgPtr = argU(0)
                        val remove = (arg(4) and 1) != 0
                        val msg = display.pollMessage(remove = remove)
                        if (msg != null) {
                            writeMsgStruct(msgPtr, msg)
                            retVal = 1
                        } else {
                            retVal = 0
                        }
                    }
                    "TranslateMessage", "TranslateAcceleratorA", "TranslateAcceleratorW" -> {
                        argCount = if (fn == "TranslateMessage") 1 else 3
                        retVal = 0
                    }
                    "DispatchMessageA", "DispatchMessageW" -> {
                        argCount = 1
                        val msgPtr = argU(0)
                        val hwnd = memory.readU32(msgPtr + 0)
                        val msg = memory.readU32(msgPtr + 4)
                        val wParam = memory.readU32(msgPtr + 8)
                        val lParam = memory.readU32(msgPtr + 12)
                        val wndProc = display.getWindowProc(hwnd)
                        retVal = if (wndProc != 0L) {
                            cpuRunner?.invokeWndProc(wndProc, hwnd, msg, wParam, lParam) ?: 0
                        } else 0
                        argsDesc = "hwnd=0x${hwnd.toString(16)}, msg=0x${msg.toString(16)}"
                    }
                    "DefWindowProcA", "DefWindowProcW" -> {
                        argCount = 4
                        if (arg(1) == VirtualDisplayServer.WM_CLOSE) display.postQuitMessage(0)
                        retVal = 0
                    }
                    "PostQuitMessage" -> { argCount = 1; display.postQuitMessage(arg(0)); retVal = 0 }
                    "PostMessageA", "PostMessageW", "SendMessageA", "SendMessageW" -> {
                        argCount = 4
                        argsDesc = "hwnd=0x${arg(0).toString(16)}, msg=0x${arg(1).toString(16)}, w=0x${arg(2).toString(16)}, l=0x${arg(3).toString(16)}"
                        if (fn.startsWith("SendMessage")) {
                            retVal = handleWin32SendMessage(arg(0), arg(1), arg(2), argU(3), fn.endsWith("W"))
                        } else {
                            display.postMessage(arg(0), arg(1), arg(2), arg(3))
                            retVal = 1
                        }
                    }
                    "SetTimer" -> { argCount = 4; retVal = display.setTimer(arg(0), arg(1), arg(2)) }
                    "KillTimer" -> { argCount = 2; retVal = if (display.killTimer(arg(0), arg(1))) 1 else 0 }
                    "BeginPaint" -> {
                        argCount = 2
                        val hdc = display.beginPaint(arg(0))
                        val ps = argU(1)
                        if (ps != 0L) {
                            memory.zeroMemory(ps, 64)
                            memory.writeU32(ps, hdc)
                            memory.writeU32(ps + 8, 0)
                            memory.writeU32(ps + 12, 0)
                            memory.writeU32(ps + 16, display.width)
                            memory.writeU32(ps + 20, display.height)
                        }
                        retVal = hdc
                    }
                    "EndPaint" -> {
                        argCount = 2
                        display.releaseDC(memory.readU32(argU(1)))
                        retVal = 1
                    }
                    "GetDC" -> { argCount = 1; retVal = display.getDC(arg(0)) }
                    "ReleaseDC" -> { argCount = 2; retVal = display.releaseDC(arg(1)) }
                    "FillRect" -> {
                        argCount = 3
                        val r = argU(1)
                        display.fillRect(arg(0), memory.readU32(r + 0), memory.readU32(r + 4), memory.readU32(r + 8), memory.readU32(r + 12), arg(2))
                        retVal = 1
                    }
                    "DrawTextA", "DrawTextW" -> {
                        argCount = 5
                        val text = if (fn.endsWith("W")) memory.readWString(argU(1)) else memory.readCString(argU(1))
                        val r = argU(3)
                        display.textOut(arg(0), memory.readU32(r + 0), memory.readU32(r + 4), text)
                        retVal = 16
                    }
                    "GetSystemMetrics" -> {
                        argCount = 1
                        retVal = when (arg(0)) {
                            0, 16, 78 -> display.width  // CXSCREEN, CXFULLSCREEN, CXVIRTUALSCREEN
                            1, 79 -> display.height     // CYSCREEN, CYVIRTUALSCREEN
                            17 -> (display.height - 40).coerceAtLeast(1) // CYFULLSCREEN
                            2, 3, 20, 21 -> 17          // scrollbars
                            4 -> 23                     // CYCAPTION
                            5, 6 -> 1                   // CXBORDER / CYBORDER
                            7, 8 -> 3                   // CXFIXEDFRAME / CYFIXEDFRAME
                            11, 12, 13, 14 -> 32        // CXICON / CYICON / CXCURSOR / CYCURSOR
                            15 -> 20                    // CYMENU
                            28 -> 136                   // CXMIN
                            29 -> 39                    // CYMIN
                            30, 31 -> 22                // CXSIZE / CYSIZE
                            32, 33 -> 4                 // CXSIZEFRAME / CYSIZEFRAME
                            45, 46 -> 2                 // CXEDGE / CYEDGE
                            49, 50 -> 16                // CXSMICON / CYSMICON
                            80, 81 -> 1                 // CMONITORS / SAMEDISPLAYFORMAT
                            92 -> 4                     // CXPADDEDBORDER
                            else -> 0
                        }
                    }
                    "GetSysColor" -> { argCount = 1; retVal = 0x00241610 }
                    "GetSysColorBrush" -> { argCount = 1; retVal = display.getStockObject(VirtualDisplayServer.DKGRAY_BRUSH) }
                    "SetProcessDPIAware", "IsProcessDPIAware" -> { argCount = 0; retVal = 1 }
                    "SystemParametersInfoA", "SystemParametersInfoW" -> {
                        argCount = 4
                        val action = arg(0); val pvParam = argU(2)
                        if (pvParam != 0L && memory.isMapped(pvParam)) {
                            when (action) {
                                0x0030 -> { // SPI_GETWORKAREA -> RECT
                                    memory.writeU32(pvParam + 0, 0)
                                    memory.writeU32(pvParam + 4, 0)
                                    memory.writeU32(pvParam + 8, display.width)
                                    memory.writeU32(pvParam + 12, display.height)
                                }
                                0x0042 -> { // SPI_GETHIGHCONTRAST
                                    memory.zeroMemory(pvParam, 12)
                                    memory.writeU32(pvParam + 0, 12)
                                }
                                0x0046, 0x1040 -> memory.writeU32(pvParam, 0) // SPI_GETSCREENREADER / BOOL queries
                            }
                        }
                        retVal = 1
                    }
                    "LoadIconA", "LoadIconW", "LoadCursorA", "LoadCursorW", "LoadMenuA", "LoadMenuW", "LoadAcceleratorsA", "LoadAcceleratorsW" -> {
                        argCount = 2; retVal = 1
                    }
                    "LoadImageA", "LoadImageW" -> { argCount = 6; retVal = 1 }
                    "SetCursor", "DestroyIcon", "DestroyMenu", "SetFocus" -> { argCount = 1; retVal = 1 }
                    "GetFocus", "GetActiveWindow", "GetForegroundWindow", "GetDesktopWindow" -> { argCount = 0; retVal = display.mainHwnd }
                    "GetProcessDefaultLayout" -> { argCount = 1; if (argU(0) != 0L) memory.writeU32(argU(0), 0); retVal = 1 }
                    "SetProcessDefaultLayout" -> { argCount = 1; retVal = 1 }
                    "CreateMenu", "CreatePopupMenu" -> { argCount = 0; retVal = nextMenuHandle++ }
                    "InsertMenuA", "InsertMenuW", "ModifyMenuA", "ModifyMenuW" -> { argCount = 5; retVal = 1 }
                    "InsertMenuItemA", "InsertMenuItemW", "AppendMenuA", "AppendMenuW", "SetMenuItemInfoW" -> { argCount = 4; retVal = 1 }
                    "RemoveMenu", "DeleteMenu", "SetMenuDefaultItem", "EnableMenuItem" -> { argCount = 3; retVal = 1 }
                    "GetMenuItemCount", "DrawMenuBar" -> { argCount = 1; retVal = 1 }
                    "GetMenuState" -> { argCount = 3; retVal = 0 }
                    "SetPropA", "SetPropW" -> {
                        argCount = 3
                        val prop = if (fn.endsWith("W")) memory.readWString(argU(1)) else memory.readCString(argU(1))
                        windowProps[arg(0) to prop] = arg(2)
                        retVal = 1
                    }
                    "GetPropA", "GetPropW" -> {
                        argCount = 2
                        val prop = if (fn.endsWith("W")) memory.readWString(argU(1)) else memory.readCString(argU(1))
                        retVal = windowProps[arg(0) to prop] ?: 0
                    }
                    "RemovePropA", "RemovePropW" -> {
                        argCount = 2
                        val prop = if (fn.endsWith("W")) memory.readWString(argU(1)) else memory.readCString(argU(1))
                        retVal = windowProps.remove(arg(0) to prop) ?: 0
                    }
                    "GetWindowPlacement" -> {
                        argCount = 2
                        val wp = argU(1)
                        if (wp != 0L) {
                            memory.zeroMemory(wp, 44)
                            memory.writeU32(wp + 0, 44)
                            memory.writeU32(wp + 8, 1) // SW_SHOWNORMAL
                            memory.writeU32(wp + 36, display.width)
                            memory.writeU32(wp + 40, display.height)
                        }
                        retVal = 1
                    }
                    "SetWindowPlacement" -> { argCount = 2; retVal = 1 }
                    "MonitorFromWindow", "MonitorFromRect" -> { argCount = 2; retVal = 0x00050001 }
                    "MonitorFromPoint" -> { argCount = 3; retVal = 0x00050001 }
                    "GetMonitorInfoA", "GetMonitorInfoW" -> {
                        argCount = 2
                        val mi = argU(1)
                        if (mi != 0L) {
                            memory.writeU32(mi + 4, 0); memory.writeU32(mi + 8, 0)
                            memory.writeU32(mi + 12, display.width); memory.writeU32(mi + 16, display.height)
                            memory.writeU32(mi + 20, 0); memory.writeU32(mi + 24, 0)
                            memory.writeU32(mi + 28, display.width); memory.writeU32(mi + 32, display.height)
                            memory.writeU32(mi + 36, 1) // MONITORINFOF_PRIMARY
                        }
                        retVal = 1
                    }
                    "GetDlgCtrlID" -> { argCount = 1; retVal = display.getWindow(arg(0))?.controlId ?: 0 }
                    "IsChild" -> { argCount = 2; retVal = if (display.getWindow(arg(1))?.parentHwnd == arg(0)) 1 else 0 }
                    "CheckDlgButton" -> { argCount = 3; dlgButtonChecked[arg(0) to arg(1)] = arg(2); retVal = 1 }
                    "IsDlgButtonChecked" -> { argCount = 2; retVal = dlgButtonChecked[arg(0) to arg(1)] ?: 0 }
                    "CheckRadioButton" -> {
                        argCount = 4
                        val hDlg = arg(0); val first = arg(1); val last = arg(2); val check = arg(3)
                        for (id in first..last) dlgButtonChecked[hDlg to id] = if (id == check) 1 else 0
                        retVal = 1
                    }
                    "RegisterWindowMessageA", "RegisterWindowMessageW" -> {
                        argCount = 1
                        val name = if (fn.endsWith("W")) memory.readWString(argU(0)) else memory.readCString(argU(0))
                        retVal = registeredMessages.getOrPut(name) { nextRegisteredMsg++ }
                    }
                    "wvsprintfA", "wvsprintfW" -> {
                        argCount = 3
                        val dst = argU(0); val fmtPtr = argU(1); val va = argU(2)
                        val formatted = if (fn.endsWith("W")) {
                            formatCPrintfW(memory.readWString(fmtPtr), va).also { if (dst != 0L) memory.writeWString(dst, it) }
                        } else {
                            formatCPrintf(memory.readCString(fmtPtr), va).also { if (dst != 0L) memory.writeCString(dst, it) }
                        }
                        retVal = formatted.length
                    }
                    "GetMessageExtraInfo" -> { argCount = 0; retVal = 0 }
                    "SetRect" -> {
                        argCount = 5
                        val r = argU(0)
                        if (r != 0L) {
                            memory.writeU32(r + 0, arg(1)); memory.writeU32(r + 4, arg(2))
                            memory.writeU32(r + 8, arg(3)); memory.writeU32(r + 12, arg(4))
                        }
                        retVal = 1
                    }
                    "CopyRect" -> {
                        argCount = 2
                        if (argU(0) != 0L && argU(1) != 0L) memory.writeBytes(argU(0), memory.readBytes(argU(1), 16))
                        retVal = 1
                    }
                    "EqualRect" -> {
                        argCount = 2
                        val a = argU(0); val b = argU(1)
                        retVal = if (a != 0L && b != 0L &&
                            memory.readU32(a) == memory.readU32(b) &&
                            memory.readU32(a + 4) == memory.readU32(b + 4) &&
                            memory.readU32(a + 8) == memory.readU32(b + 8) &&
                            memory.readU32(a + 12) == memory.readU32(b + 12)
                        ) 1 else 0
                    }
                    "OffsetRect" -> {
                        argCount = 3
                        val r = argU(0); val dx = arg(1); val dy = arg(2)
                        if (r != 0L) {
                            memory.writeU32(r + 0, memory.readU32(r + 0) + dx)
                            memory.writeU32(r + 4, memory.readU32(r + 4) + dy)
                            memory.writeU32(r + 8, memory.readU32(r + 8) + dx)
                            memory.writeU32(r + 12, memory.readU32(r + 12) + dy)
                        }
                        retVal = 1
                    }
                    "InflateRect" -> {
                        argCount = 3
                        val r = argU(0); val dx = arg(1); val dy = arg(2)
                        if (r != 0L) {
                            memory.writeU32(r + 0, memory.readU32(r + 0) - dx)
                            memory.writeU32(r + 4, memory.readU32(r + 4) - dy)
                            memory.writeU32(r + 8, memory.readU32(r + 8) + dx)
                            memory.writeU32(r + 12, memory.readU32(r + 12) + dy)
                        }
                        retVal = 1
                    }
                    "CharUpperA", "CharUpperW", "CharLowerA", "CharLowerW" -> {
                        argCount = 1
                        val p = argU(0)
                        val isUp = fn.startsWith("CharUpper")
                        val isW = fn.endsWith("W")
                        if (p < 0x10000L) {
                            retVal = if (isW) {
                                val ch = (p.toInt() and 0xFFFF).toChar()
                                (if (isUp) ch.uppercaseChar() else ch.lowercaseChar()).code
                            } else {
                                val ch = (p.toInt() and 0xFF).toChar()
                                (if (isUp) ch.uppercaseChar() else ch.lowercaseChar()).code and 0xFF
                            }
                        } else {
                            if (isW) {
                                val s = memory.readWString(p)
                                memory.writeWString(p, if (isUp) s.uppercase() else s.lowercase())
                            } else {
                                val s = memory.readCString(p)
                                memory.writeCString(p, if (isUp) s.uppercase() else s.lowercase())
                            }
                            retVal = p.toInt()
                        }
                    }
                    "CharNextA", "CharNextW" -> {
                        argCount = 1
                        val p = argU(0)
                        val isW = fn.endsWith("W")
                        retVal = if (p == 0L || !memory.isMapped(p)) {
                            0
                        } else if (isW) {
                            if (memory.readU16(p) == 0) p.toInt() else (p + 2L).toInt()
                        } else {
                            if (memory.readU8(p) == 0) p.toInt() else (p + 1L).toInt()
                        }
                    }
                    "CharNextExA" -> {
                        argCount = 3
                        val p = argU(1)
                        retVal = if (p == 0L || !memory.isMapped(p)) 0
                        else if (memory.readU8(p) == 0) p.toInt()
                        else (p + 1L).toInt()
                    }
                    "CharPrevA", "CharPrevW" -> {
                        argCount = 2
                        val start = argU(0); val cur = argU(1)
                        val step = if (fn.endsWith("W")) 2L else 1L
                        retVal = if (cur > start + step - 1L) (cur - step).toInt() else start.toInt()
                    }
                    "CharUpperBuffA", "CharUpperBuffW", "CharLowerBuffA", "CharLowerBuffW" -> {
                        argCount = 2
                        val p = argU(0); val len = arg(1).coerceIn(0, 65536)
                        val isW = fn.endsWith("W"); val isUp = fn.startsWith("CharUpper")
                        if (p != 0L && memory.isMapped(p) && len > 0) {
                            if (isW) {
                                val s = memory.readWString(p, len)
                                memory.writeWString(p, if (isUp) s.uppercase() else s.lowercase())
                            } else {
                                val s = String(memory.readBytes(p, len), Charsets.ISO_8859_1)
                                memory.writeBytes(p, (if (isUp) s.uppercase() else s.lowercase()).toByteArray(Charsets.ISO_8859_1))
                            }
                        }
                        retVal = len
                    }
                    "GetClassNameA", "GetClassNameW" -> {
                        argCount = 3
                        val cls = display.getWindow(arg(0))?.className ?: "#32770"
                        val buf = argU(1); val maxN = arg(2).coerceAtLeast(1)
                        val clipped = cls.take(maxN - 1)
                        if (buf != 0L) {
                            if (fn.endsWith("W")) memory.writeWString(buf, clipped) else memory.writeCString(buf, clipped)
                        }
                        retVal = clipped.length
                    }
                    "LoadBitmapA", "LoadBitmapW" -> { argCount = 2; retVal = 0x62000001 }
                    "GetClassWord" -> { argCount = 2; retVal = 0 }
                    "GetClassLongA", "GetClassLongW" -> { argCount = 2; retVal = 0 }
                    "SetClassLongA", "SetClassLongW" -> { argCount = 3; retVal = 0 }
                    "EnumDesktopWindows" -> { argCount = 3; retVal = 1 }
                    "EnumDisplayMonitors" -> {
                        argCount = 4
                        val cb = argU(2)
                        val dwData = arg(3)
                        if (cb != 0L && cb !in X86Cpu.STUB_BASE..X86Cpu.STUB_END) {
                            val rectAddr = heap.alloc(heap.processHeapHandle, 16, true)
                            memory.writeU32(rectAddr + 8, display.width)
                            memory.writeU32(rectAddr + 12, display.height)
                            cpuRunner?.invokeWndProc(cb, 0x10001, arg(0), rectAddr.toInt(), dwData)
                            heap.free(heap.processHeapHandle, rectAddr)
                        }
                        retVal = 1
                    }
                    "DrawFrameControl" -> { argCount = 4; retVal = 1 }
                    "SendMessageTimeoutA", "SendMessageTimeoutW" -> {
                        argCount = 7
                        val res = handleWin32SendMessage(arg(0), arg(1), arg(2), argU(3), fn.endsWith("W"))
                        if (argU(6) != 0L) memory.writeU32(argU(6), res)
                        retVal = 1
                    }
                    "SetScrollInfo" -> { argCount = 4; retVal = 0 }
                    "GetScrollInfo" -> { argCount = 3; retVal = 1 }
                    "SetMenu" -> { argCount = 2; retVal = 1 }
                    "GetMenu" -> { argCount = 1; retVal = nextMenuHandle++ }
                    "GetSystemMenu" -> { argCount = 2; retVal = nextMenuHandle++ }
                    "GetSubMenu" -> { argCount = 2; retVal = nextMenuHandle++ }
                    "CheckMenuItem" -> { argCount = 3; retVal = 0 }
                    "CheckMenuRadioItem" -> { argCount = 5; retVal = 1 }
                    "PtInRect" -> {
                        argCount = 3
                        val r = argU(0); val x = arg(1); val y = arg(2)
                        retVal = if (r != 0L && x in memory.readU32(r + 0) until memory.readU32(r + 8) &&
                            y in memory.readU32(r + 4) until memory.readU32(r + 12)
                        ) 1 else 0
                    }
                    "IntersectRect" -> {
                        argCount = 3
                        val dst = argU(0); val a = argU(1); val b = argU(2)
                        if (dst != 0L && a != 0L && b != 0L) {
                            val l = maxOf(memory.readU32(a + 0), memory.readU32(b + 0))
                            val t = maxOf(memory.readU32(a + 4), memory.readU32(b + 4))
                            val r = minOf(memory.readU32(a + 8), memory.readU32(b + 8))
                            val bot = minOf(memory.readU32(a + 12), memory.readU32(b + 12))
                            if (l < r && t < bot) {
                                memory.writeU32(dst + 0, l); memory.writeU32(dst + 4, t)
                                memory.writeU32(dst + 8, r); memory.writeU32(dst + 12, bot)
                                retVal = 1
                            } else {
                                memory.zeroMemory(dst, 16)
                                retVal = 0
                            }
                        } else retVal = 0
                    }
                    "UnionRect" -> {
                        argCount = 3
                        val dst = argU(0); val a = argU(1); val b = argU(2)
                        if (dst != 0L && a != 0L && b != 0L) {
                            val l = minOf(memory.readU32(a + 0), memory.readU32(b + 0))
                            val t = minOf(memory.readU32(a + 4), memory.readU32(b + 4))
                            val r = maxOf(memory.readU32(a + 8), memory.readU32(b + 8))
                            val bot = maxOf(memory.readU32(a + 12), memory.readU32(b + 12))
                            memory.writeU32(dst + 0, l); memory.writeU32(dst + 4, t)
                            memory.writeU32(dst + 8, r); memory.writeU32(dst + 12, bot)
                            retVal = if (l < r && t < bot) 1 else 0
                        } else retVal = 0
                    }
                    "IsRectEmpty" -> {
                        argCount = 1
                        val r = argU(0)
                        retVal = if (r == 0L || memory.readU32(r + 0) >= memory.readU32(r + 8) ||
                            memory.readU32(r + 4) >= memory.readU32(r + 12)
                        ) 1 else 0
                    }
                    "ScreenToClient", "ClientToScreen" -> {
                        argCount = 2
                        val win = display.getWindow(arg(0))
                        val pt = argU(1)
                        if (win != null && win.parentHwnd != 0 && pt != 0L) {
                            val sign = if (fn == "ScreenToClient") -1 else 1
                            memory.writeU32(pt + 0, memory.readU32(pt + 0) + sign * win.x)
                            memory.writeU32(pt + 4, memory.readU32(pt + 4) + sign * win.y)
                        }
                        retVal = 1
                    }
                    "MapDialogRect" -> {
                        argCount = 2
                        val r = argU(1)
                        if (r != 0L && memory.isMapped(r)) {
                            val left = memory.readU32(r + 0)
                            val top = memory.readU32(r + 4)
                            val right = memory.readU32(r + 8)
                            val bottom = memory.readU32(r + 12)
                            memory.writeU32(r + 0, Math.round(left * 6.0 / 4.0).toInt())
                            memory.writeU32(r + 4, Math.round(top * 13.0 / 8.0).toInt())
                            memory.writeU32(r + 8, Math.round(right * 6.0 / 4.0).toInt())
                            memory.writeU32(r + 12, Math.round(bottom * 13.0 / 8.0).toInt())
                        }
                        retVal = 1
                    }
                    "GetDialogBaseUnits" -> { argCount = 0; retVal = (16 shl 16) or 8 }
                    "MapWindowPoints" -> { argCount = 4; retVal = 0 }
                    "EnumChildWindows" -> {
                        argCount = 3
                        val parent = arg(0)
                        val cb = argU(1)
                        val lParam = arg(2)
                        if (cb != 0L) {
                            val children = display.getAllChildControls().filter {
                                parent == 0 || it.parentHwnd == parent
                            }
                            for (child in children) {
                                val cont = cpuRunner?.invokeStdcall2(cb, child.hwnd, lParam) ?: 0
                                if (cont == 0) break
                            }
                        }
                        retVal = 1
                    }
                    "OpenClipboard", "IsClipboardFormatAvailable" -> { argCount = 1; retVal = if (fn == "OpenClipboard") 1 else 0 }
                    "CloseClipboard", "EmptyClipboard" -> { argCount = 0; retVal = 1 }
                    "SetClipboardData" -> { argCount = 2; retVal = arg(1) }
                    "GetClipboardData" -> { argCount = 1; retVal = 0 }
                    "SetForegroundWindow" -> { argCount = 1; retVal = 1 }
                    "GetProcessWindowStation" -> { argCount = 0; retVal = 0x00070001 }
                    "GetThreadDesktop" -> { argCount = 1; retVal = 0x00070002 }
                    "GetUserObjectInformationA", "GetUserObjectInformationW" -> {
                        argCount = 5
                        val nIndex = arg(1); val pvInfo = argU(2); val nLen = arg(3).coerceAtLeast(0); val needPtr = argU(4)
                        val isW = fn.endsWith("W")
                        when (nIndex) {
                            1 -> { // UOI_FLAGS -> USEROBJECTFLAGS (12 bytes; dwFlags bit 0 = WSF_VISIBLE)
                                if (needPtr != 0L) memory.writeU32(needPtr, 12)
                                if (pvInfo != 0L && nLen >= 12) {
                                    memory.writeU32(pvInfo + 0, 1) // fInherit
                                    memory.writeU32(pvInfo + 4, 0) // fReserved
                                    memory.writeU32(pvInfo + 8, 1) // WSF_VISIBLE
                                }
                            }
                            2, 4 -> { // UOI_NAME / UOI_TYPE
                                val label = if (nIndex == 2) "WinSta0" else "WindowStation"
                                val reqBytes = (label.length + 1) * (if (isW) 2 else 1)
                                if (needPtr != 0L) memory.writeU32(needPtr, reqBytes)
                                if (pvInfo != 0L && nLen >= reqBytes) {
                                    if (isW) memory.writeWString(pvInfo, label) else memory.writeCString(pvInfo, label)
                                }
                            }
                            else -> if (needPtr != 0L) memory.writeU32(needPtr, 0)
                        }
                        retVal = 1
                    }
                    "GetDoubleClickTime" -> { argCount = 0; retVal = 500 }
                    "GetCaretBlinkTime" -> { argCount = 0; retVal = 530 }
                    "GetKeyState" -> {
                        argCount = 1
                        retVal = display.getKeyState(arg(0)).toInt()
                    }
                    "GetAsyncKeyState" -> {
                        argCount = 1
                        retVal = display.getAsyncKeyState(arg(0)).toInt()
                    }
                    "GetKeyboardState" -> {
                        argCount = 1
                        val outPtr = argU(0)
                        if (outPtr != 0L && memory.isMapped(outPtr)) {
                            val buf = ByteArray(256)
                            display.copyKeyboardState(buf)
                            for (i in 0 until 256) {
                                memory.writeU8(outPtr + i, buf[i].toInt() and 0xFF)
                            }
                            retVal = 1
                        } else {
                            retVal = 0
                        }
                    }
                    "SetKeyboardState" -> {
                        argCount = 1
                        val inPtr = argU(0)
                        if (inPtr != 0L && memory.isMapped(inPtr)) {
                            val buf = ByteArray(256) { i -> memory.readU8(inPtr + i).toByte() }
                            display.setKeyboardState(buf)
                            retVal = 1
                        } else {
                            retVal = 0
                        }
                    }
                    "GetKeyboardType" -> {
                        argCount = 1
                        retVal = when (arg(0)) {
                            0 -> 4   // Enhanced 101/102-key keyboard
                            1 -> 0
                            2 -> 12  // 12 function keys
                            else -> 0
                        }
                    }
                    "GetMessagePos" -> {
                        argCount = 0
                        val (cx, cy) = display.getCursorPos()
                        retVal = ((cy and 0xFFFF) shl 16) or (cx and 0xFFFF)
                    }
                    "GetMessageTime" -> { argCount = 0; retVal = (System.currentTimeMillis() - startTimeMs).toInt() }
                    "GetCursorPos" -> {
                        argCount = 1
                        val ptPtr = argU(0)
                        val (cx, cy) = display.getCursorPos()
                        if (ptPtr != 0L && memory.isMapped(ptPtr)) {
                            memory.writeU32(ptPtr + 0L, cx)
                            memory.writeU32(ptPtr + 4L, cy)
                            retVal = 1
                        } else {
                            retVal = 0
                        }
                    }
                    "SetCursorPos" -> {
                        argCount = 2
                        retVal = if (display.setCursorPos(arg(0), arg(1))) 1 else 0
                    }
                    "ShowCursor" -> {
                        argCount = 1
                        retVal = display.showCursor(arg(0) != 0)
                    }
                    "ClipCursor" -> {
                        argCount = 1
                        val r = argU(0)
                        if (r != 0L && memory.isMapped(r)) {
                            display.setClipCursor(
                                memory.readU32(r + 0L),
                                memory.readU32(r + 4L),
                                memory.readU32(r + 8L),
                                memory.readU32(r + 12L)
                            )
                        } else {
                            display.setClipCursor(null, null, null, null)
                        }
                        retVal = 1
                    }
                    "GetClipCursor" -> {
                        argCount = 1
                        val r = argU(0)
                        if (r != 0L && memory.isMapped(r)) {
                            val clip = display.getClipCursor()
                            memory.writeU32(r + 0L, clip[0])
                            memory.writeU32(r + 4L, clip[1])
                            memory.writeU32(r + 8L, clip[2])
                            memory.writeU32(r + 12L, clip[3])
                            retVal = 1
                        } else {
                            retVal = 0
                        }
                    }
                    "SetCapture" -> { argCount = 1; retVal = 0 }
                    "ReleaseCapture" -> { argCount = 0; retVal = 1 }
                    "ChangeDisplaySettingsA", "ChangeDisplaySettingsW",
                    "ChangeDisplaySettingsExA", "ChangeDisplaySettingsExW" -> {
                        argCount = if (fn.contains("Ex")) 5 else 2
                        val dmPtr = if (fn.contains("Ex")) argU(1) else argU(0)
                        if (dmPtr != 0L && memory.isMapped(dmPtr)) {
                            val fields = memory.readU32(dmPtr + 40L)
                            val w = if ((fields and 0x080000) != 0) memory.readU32(dmPtr + 108L) else display.width
                            val h = if ((fields and 0x100000) != 0) memory.readU32(dmPtr + 112L) else display.height
                            argsDesc = "mode=${w}x${h} -> DISP_CHANGE_SUCCESSFUL"
                        }
                        retVal = 0 // DISP_CHANGE_SUCCESSFUL
                    }
                    "EnumDisplaySettingsA", "EnumDisplaySettingsW",
                    "EnumDisplaySettingsExA", "EnumDisplaySettingsExW" -> {
                        argCount = if (fn.contains("Ex")) 4 else 3
                        val modeNum = arg(1)
                        val dmPtr = argU(2)
                        val isW = fn.endsWith("W")
                        if (modeNum == -1 || modeNum == -2 || modeNum == 0) {
                            if (dmPtr != 0L && memory.isMapped(dmPtr)) {
                                // DEVMODEA (156 bytes) or DEVMODEW (220 bytes): fields differ at dmSize=36 (A) vs 68 (W)
                                if (isW) {
                                    memory.writeU16(dmPtr + 68L, 220)
                                    memory.writeU32(dmPtr + 72L, 0x001C0000) // DM_BITSPERPEL | DM_PELSWIDTH | DM_PELSHEIGHT
                                    memory.writeU32(dmPtr + 168L, 32)
                                    memory.writeU32(dmPtr + 172L, display.width)
                                    memory.writeU32(dmPtr + 176L, display.height)
                                    memory.writeU32(dmPtr + 184L, 60)
                                } else {
                                    memory.writeU16(dmPtr + 36L, 156)
                                    memory.writeU32(dmPtr + 40L, 0x001C0000)
                                    memory.writeU32(dmPtr + 104L, 32)
                                    memory.writeU32(dmPtr + 108L, display.width)
                                    memory.writeU32(dmPtr + 112L, display.height)
                                    memory.writeU32(dmPtr + 120L, 60)
                                }
                            }
                            retVal = 1
                        } else {
                            retVal = 0
                        }
                    }
                    "TrackMouseEvent", "AllowSetForegroundWindow", "MessageBeep",
                    "GetTopWindow", "BringWindowToTop", "ValidateRect", "RedrawWindow" -> {
                        argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 1
                        retVal = if (fn == "GetTopWindow") 0 else 1
                    }
                    "NotifyWinEvent" -> { argCount = 4; retVal = 0 }
                    "ChangeWindowMessageFilter" -> { argCount = 2; retVal = 1 }
                    "ChangeWindowMessageFilterEx" -> { argCount = 4; retVal = 1 }
                    "GetWindowThreadProcessId" -> {
                        argCount = 2
                        if (argU(1) != 0L) memory.writeU32(argU(1), 1004)
                        retVal = 1008
                    }
                    "GetKeyboardLayout" -> { argCount = 1; retVal = 0x04090409 }
                    "RegisterHotKey" -> { argCount = 4; retVal = 1 }
                    "UnregisterHotKey" -> { argCount = 2; retVal = 1 }
                    "MapVirtualKeyA", "MapVirtualKeyW" -> {
                        argCount = 2
                        retVal = display.mapVirtualKey(arg(0), arg(1))
                    }
                    "ToAscii", "ToAsciiEx" -> {
                        argCount = if (fn == "ToAsciiEx") 6 else 5
                        val vk = arg(0)
                        val keyStatePtr = argU(2)
                        val outPtr = argU(3)
                        val ks = if (keyStatePtr != 0L && memory.isMapped(keyStatePtr)) {
                            ByteArray(256) { i -> memory.readU8(keyStatePtr + i).toByte() }
                        } else null
                        val ch = display.toAsciiChar(vk, ks)
                        if (ch != null && outPtr != 0L && memory.isMapped(outPtr)) {
                            memory.writeU16(outPtr, ch and 0xFF)
                            retVal = 1
                        } else {
                            retVal = 0
                        }
                    }
                    "ToUnicode", "ToUnicodeEx" -> {
                        argCount = if (fn == "ToUnicodeEx") 7 else 6
                        val vk = arg(0)
                        val keyStatePtr = argU(2)
                        val outPtr = argU(3)
                        val cchBuff = arg(4)
                        val ks = if (keyStatePtr != 0L && memory.isMapped(keyStatePtr)) {
                            ByteArray(256) { i -> memory.readU8(keyStatePtr + i).toByte() }
                        } else null
                        val ch = display.toAsciiChar(vk, ks)
                        if (ch != null && outPtr != 0L && cchBuff > 0 && memory.isMapped(outPtr)) {
                            memory.writeU16(outPtr, ch and 0xFFFF)
                            retVal = 1
                        } else {
                            retVal = 0
                        }
                    }
                    "GetWindowInfo" -> {
                        argCount = 2
                        val wi = argU(1)
                        val win = display.getWindow(arg(0))
                        if (wi != 0L) {
                            memory.zeroMemory(wi, 60)
                            memory.writeU32(wi + 0, 60)
                            memory.writeU32(wi + 12, win?.w ?: display.width)
                            memory.writeU32(wi + 16, win?.h ?: display.height)
                            memory.writeU32(wi + 28, win?.w ?: display.width)
                            memory.writeU32(wi + 32, win?.h ?: display.height)
                            memory.writeU32(wi + 36, win?.style ?: 0)
                        }
                        retVal = 1
                    }
                    "GetTitleBarInfo", "GetIconInfo" -> { argCount = 2; retVal = 1 }
                    "DrawIcon" -> { argCount = 4; retVal = 1 }
                    "DrawIconEx" -> { argCount = 9; retVal = 1 }
                    "CopyIcon", "SetActiveWindow", "GetLastActivePopup" -> { argCount = 1; retVal = arg(0) }
                    "GetWindow" -> { argCount = 2; retVal = 0 }
                    "GetMenuItemID" -> { argCount = 2; retVal = arg(1) }
                    "IsIconic", "IsZoomed" -> { argCount = 1; retVal = 0 }
                    "SetWindowRgn", "FrameRect" -> { argCount = 3; retVal = 1 }
                    "DrawFocusRect" -> { argCount = 2; retVal = 1 }
                    "CreateCaret" -> { argCount = 4; retVal = 1 }
                    "DestroyCaret" -> { argCount = 0; retVal = 1 }
                    "ShowCaret", "HideCaret" -> { argCount = 1; retVal = 1 }
                    "DrawStateA", "DrawStateW" -> { argCount = 10; retVal = 1 }
                    else -> {
                        argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0
                        retVal = 0
                        argsDesc = recordUnstubbed(imp.dllName, fn, argCount)
                    }
                }
        }
    }

    private fun dispatchGraphics(ctx: ApiCallContext) {
        with(ctx) {
            when {
            family == "gdi32" -> {
                when (fn) {
                    "GetStockObject" -> { argCount = 1; retVal = display.getStockObject(arg(0)) }
                    "CreateSolidBrush" -> { argCount = 1; retVal = display.createSolidBrush(arg(0)) }
                    "CreatePen" -> { argCount = 3; retVal = display.createPen(arg(0), arg(1), arg(2)) }
                    "CreateFontA", "CreateFontW" -> { argCount = 14; retVal = display.getStockObject(13) }
                    "CreateFontIndirectA", "CreateFontIndirectW" -> { argCount = 1; retVal = display.getStockObject(13) }
                    "SelectObject" -> { argCount = 2; retVal = display.selectObject(arg(0), arg(1)) }
                    "DeleteObject" -> { argCount = 1; retVal = display.deleteObject(arg(0)) }
                    "SetTextColor" -> { argCount = 2; retVal = display.setTextColor(arg(0), arg(1)) }
                    "SetBkColor" -> { argCount = 2; retVal = display.setBkColor(arg(0), arg(1)) }
                    "SetBkMode" -> { argCount = 2; retVal = display.setBkMode(arg(0), arg(1)) }
                    "SetTextAlign" -> { argCount = 2; retVal = display.setTextAlign(arg(0), arg(1)) }
                    "GetTextAlign" -> { argCount = 1; retVal = display.getTextAlign(arg(0)) }
                    "GetTextColor" -> { argCount = 1; retVal = display.getTextColorRef(arg(0)) }
                    "GetBkColor" -> { argCount = 1; retVal = display.getBkColorRef(arg(0)) }
                    "GetBkMode" -> { argCount = 1; retVal = display.getBkMode(arg(0)) }
                    "Rectangle", "RoundRect" -> {
                        argCount = if (fn == "RoundRect") 7 else 5
                        display.rectangle(arg(0), arg(1), arg(2), arg(3), arg(4))
                        retVal = 1
                    }
                    "Ellipse" -> { argCount = 5; display.ellipse(arg(0), arg(1), arg(2), arg(3), arg(4)); retVal = 1 }
                    "MoveToEx" -> { argCount = 4; display.moveTo(arg(0), arg(1), arg(2)); retVal = 1 }
                    "LineTo" -> { argCount = 3; display.lineTo(arg(0), arg(1), arg(2)); retVal = 1 }
                    "SetPixel" -> { argCount = 4; retVal = display.setPixel(arg(0), arg(1), arg(2), arg(3)) }
                    "GetPixel" -> { argCount = 3; retVal = display.getPixel(arg(1), arg(2)) }
                    "TextOutA", "TextOutW" -> {
                        argCount = 5
                        val len = arg(4).coerceIn(0, 512)
                        val strPtr = argU(3)
                        val txt = if (strPtr == 0L || len == 0) ""
                        else if (fn.endsWith("W")) memory.readWString(strPtr, len)
                        else String(memory.readBytes(strPtr, len), Charsets.ISO_8859_1)
                        display.textOut(arg(0), arg(1), arg(2), txt)
                        retVal = 1
                        argsDesc = "\"$txt\""
                    }
                    "ExtTextOutA", "ExtTextOutW" -> {
                        // ExtTextOut(hdc, x, y, options, lprc, lpString, c, lpDx)
                        argCount = 8
                        val hdc = arg(0)
                        val x = arg(1)
                        val y = arg(2)
                        val options = arg(3)
                        val lprc = argU(4)
                        val strPtr = argU(5)
                        val len = arg(6).coerceIn(0, 512)
                        if ((options and 0x2) != 0 && lprc != 0L && memory.isMapped(lprc)) { // ETO_OPAQUE
                            val left = memory.readU32(lprc + 0)
                            val top = memory.readU32(lprc + 4)
                            val right = memory.readU32(lprc + 8)
                            val bottom = memory.readU32(lprc + 12)
                            display.fillOpaqueRect(hdc, left, top, right, bottom)
                        }
                        if (strPtr != 0L && len > 0 && (options and 0x10) == 0 && memory.isMapped(strPtr)) {
                            val txt = if (fn.endsWith("W")) memory.readWString(strPtr, len)
                            else String(memory.readBytes(strPtr, len), Charsets.ISO_8859_1)
                            display.textOut(hdc, x, y, txt)
                            argsDesc = "\"$txt\""
                        }
                        retVal = 1
                    }
                    "GetDeviceCaps" -> {
                        argCount = 2
                        retVal = when (arg(1)) {
                            88, 90 -> 96  // LOGPIXELSX / Y
                            12 -> 32      // BITSPIXEL
                            8 -> display.width
                            10 -> display.height
                            else -> 1
                        }
                    }
                    "GetTextMetricsA", "GetTextMetricsW" -> {
                        argCount = 2
                        val tm = argU(1)
                        val isW = fn.endsWith("W")
                        if (tm != 0L) {
                            memory.zeroMemory(tm, if (isW) 60 else 56)
                            memory.writeU32(tm + 0, 16) // tmHeight
                            memory.writeU32(tm + 4, 13) // tmAscent
                            memory.writeU32(tm + 8, 3)  // tmDescent
                            memory.writeU32(tm + 20, 8) // tmAveCharWidth
                            memory.writeU32(tm + 24, 12) // tmMaxCharWidth
                            memory.writeU32(tm + 28, 400) // tmWeight
                            if (isW) {
                                memory.writeU16(tm + 44, 0x20) // tmFirstChar
                                memory.writeU16(tm + 46, 0xFF) // tmLastChar
                                memory.writeU16(tm + 48, 0x3F) // tmDefaultChar
                                memory.writeU16(tm + 50, 0x20) // tmBreakChar
                            } else {
                                memory.writeU8(tm + 44, 0x20)
                                memory.writeU8(tm + 45, 0xFF)
                                memory.writeU8(tm + 46, 0x3F)
                                memory.writeU8(tm + 47, 0x20)
                            }
                        }
                        retVal = 1
                    }
                    "GetOutlineTextMetricsA", "GetOutlineTextMetricsW" -> {
                        argCount = 3
                        val cbData = arg(1).coerceAtLeast(0)
                        val otm = argU(2)
                        val isW = fn.endsWith("W")
                        val baseSize = if (isW) 216 else 212
                        val name = "Segoe UI"
                        val strBytes = if (isW) (name.length + 1) * 2 else (name.length + 1)
                        val fullSize = baseSize + strBytes
                        if (otm == 0L || cbData == 0) {
                            retVal = fullSize
                        } else {
                            val clearLen = minOf(cbData, fullSize)
                            memory.zeroMemory(otm, clearLen)
                            if (cbData >= 4) memory.writeU32(otm + 0, baseSize)
                            if (cbData >= 60) {
                                memory.writeU32(otm + 4, 16)   // tmHeight
                                memory.writeU32(otm + 8, 13)   // tmAscent
                                memory.writeU32(otm + 12, 3)   // tmDescent
                                memory.writeU32(otm + 24, 8)   // tmAveCharWidth
                                memory.writeU32(otm + 28, 12)  // tmMaxCharWidth
                                memory.writeU32(otm + 32, 400) // tmWeight
                            }
                            val offShift = if (isW) 4L else 0L
                            if (cbData >= baseSize) {
                                memory.writeU32(otm + 72 + offShift, 0x40) // otmfsSelection
                                memory.writeU32(otm + 92 + offShift, 2048) // otmEMSquare
                                memory.writeU32(otm + 96 + offShift, 13)   // otmAscent
                                memory.writeU32(otm + 100 + offShift, -3)  // otmDescent
                                memory.writeU32(otm + 104 + offShift, 2)   // otmLineGap
                                memory.writeU32(otm + 108 + offShift, 11)  // otmsCapEmHeight
                                memory.writeU32(otm + 112 + offShift, 8)   // otmsXHeight
                                memory.writeU32(otm + 180 + offShift, 1)   // otmsStrikeoutSize
                                memory.writeU32(otm + 184 + offShift, 4)   // otmsStrikeoutPosition
                                memory.writeU32(otm + 188 + offShift, 1)   // otmsUnderscoreSize
                                memory.writeU32(otm + 192 + offShift, -2)  // otmsUnderscorePosition
                            }
                            if (cbData >= fullSize) {
                                val strOff = baseSize.toLong()
                                if (isW) memory.writeWString(otm + strOff, name)
                                else memory.writeCString(otm + strOff, name)
                                memory.writeU32(otm + 196 + offShift, baseSize)
                                memory.writeU32(otm + 200 + offShift, baseSize)
                                memory.writeU32(otm + 204 + offShift, 0)
                                memory.writeU32(otm + 208 + offShift, baseSize)
                            }
                            retVal = clearLen
                        }
                    }
                    "TranslateCharsetInfo" -> {
                        argCount = 3
                        val src = arg(0)
                        val srcPtr = argU(0)
                        val csPtr = argU(1)
                        val flags = arg(2)
                        var charset = 0
                        var acp = 1252
                        when (flags) {
                            1 -> { // TCI_SRCCHARSET
                                charset = src and 0xFF
                                acp = when (charset) {
                                    204 -> 1251
                                    238 -> 1250
                                    161 -> 1253
                                    162 -> 1254
                                    177 -> 1255
                                    178 -> 1256
                                    128 -> 932
                                    129 -> 949
                                    134 -> 936
                                    136 -> 950
                                    255 -> 437
                                    else -> 1252
                                }
                            }
                            2 -> { // TCI_SRCCODEPAGE
                                acp = src
                                charset = when (acp) {
                                    1251 -> 204
                                    1250 -> 238
                                    1253 -> 161
                                    1254 -> 162
                                    1255 -> 177
                                    1256 -> 178
                                    932 -> 128
                                    949 -> 129
                                    936 -> 134
                                    950 -> 136
                                    437 -> 255
                                    else -> 0
                                }
                            }
                            else -> {
                                if (srcPtr != 0L && memory.isMapped(srcPtr)) {
                                    val sig = memory.readU32(srcPtr)
                                    if (sig == 0) charset = 0
                                }
                            }
                        }
                        if (csPtr != 0L && memory.isMapped(csPtr)) {
                            memory.zeroMemory(csPtr, 32)
                            memory.writeU32(csPtr + 0, charset)
                            memory.writeU32(csPtr + 4, acp)
                            memory.writeU32(csPtr + 8, 1)  // fsUsb[0] Basic Latin
                            memory.writeU32(csPtr + 24, 1) // fsCsb[0] Latin 1
                        }
                        retVal = 1
                    }
                    "GetTextExtentPoint32A", "GetTextExtentPoint32W" -> {
                        argCount = 4
                        val len = arg(2).coerceAtLeast(0)
                        val szPtr = argU(3)
                        if (szPtr != 0L) {
                            memory.writeU32(szPtr + 0, len * 8)
                            memory.writeU32(szPtr + 4, 16)
                        }
                        retVal = 1
                    }
                    "ChoosePixelFormat" -> { argCount = 2; retVal = 1 }
                    "SetPixelFormat" -> { argCount = 3; retVal = 1 }
                    "GetPixelFormat" -> { argCount = 1; retVal = 1 }
                    "DescribePixelFormat" -> {
                        argCount = 4
                        val cb = arg(2)
                        val pfd = argU(3)
                        if (pfd != 0L && memory.isMapped(pfd) && cb >= 40) {
                            memory.zeroMemory(pfd, 40)
                            memory.writeU16(pfd + 0L, 40) // nSize
                            memory.writeU16(pfd + 2L, 1)  // nVersion
                            // PFD_DRAW_TO_WINDOW (4) | PFD_SUPPORT_OPENGL (32) | PFD_DOUBLEBUFFER (1)
                            memory.writeU32(pfd + 4L, 0x00000025)
                            memory.writeU8(pfd + 8L, 0)   // PFD_TYPE_RGBA
                            memory.writeU8(pfd + 9L, 32)  // cColorBits
                            memory.writeU8(pfd + 10L, 8)  // cRedBits
                            memory.writeU8(pfd + 12L, 8)  // cGreenBits
                            memory.writeU8(pfd + 14L, 8)  // cBlueBits
                            memory.writeU8(pfd + 16L, 8)  // cAlphaBits
                            memory.writeU8(pfd + 23L, 24) // cDepthBits
                            memory.writeU8(pfd + 24L, 8)  // cStencilBits
                        }
                        retVal = 1
                    }
                    "GetDeviceGammaRamp", "SetDeviceGammaRamp" -> { argCount = 2; retVal = 1 }
                    "SwapBuffers" -> {
                        argCount = 1
                        gpu.swapBuffers()
                        retVal = 1
                        argsDesc = "frame=${gpu.getPublishedScene().frameNumber}"
                    }
                    "CreateCompatibleDC" -> { argCount = 1; retVal = display.getDC(display.mainHwnd) }
                    "DeleteDC" -> { argCount = 1; retVal = display.releaseDC(arg(0)) }
                    "CreateCompatibleBitmap" -> { argCount = 3; retVal = 0x60000001 }
                    "BitBlt", "StretchBlt" -> { argCount = if (fn == "BitBlt") 9 else 11; retVal = 1 }
                    "SetStretchBltMode" -> { argCount = 2; retVal = 4 }
                    "SetDIBitsToDevice" -> {
                        argCount = 12
                        retVal = blitDibToDisplay(
                            hdc = arg(0),
                            xDest = arg(1),
                            yDest = arg(2),
                            dstW = arg(3),
                            dstH = arg(4),
                            xSrc = arg(5),
                            ySrc = arg(6),
                            startScan = arg(7),
                            cLines = arg(8),
                            bitsPtr = argU(9),
                            bmiPtr = argU(10),
                            colorUse = arg(11)
                        )
                    }
                    "StretchDIBits" -> {
                        argCount = 13
                        val srcH = arg(8)
                        retVal = blitDibToDisplay(
                            hdc = arg(0),
                            xDest = arg(1),
                            yDest = arg(2),
                            dstW = arg(3),
                            dstH = arg(4),
                            xSrc = arg(5),
                            ySrc = arg(6),
                            startScan = 0,
                            cLines = kotlin.math.abs(srcH),
                            bitsPtr = argU(9),
                            bmiPtr = argU(10),
                            colorUse = arg(11),
                            explicitSrcW = arg(7),
                            explicitSrcH = srcH
                        )
                    }
                    "GetTextExtentPointA", "GetTextExtentPointW" -> {
                        argCount = 4
                        val len = arg(2).coerceAtLeast(0)
                        val szPtr = argU(3)
                        if (szPtr != 0L) {
                            memory.writeU32(szPtr + 0, len * 8)
                            memory.writeU32(szPtr + 4, 16)
                        }
                        retVal = 1
                    }
                    "CreateRectRgn" -> { argCount = 4; retVal = 0x61000001 }
                    "CreateRectRgnIndirect", "EqualRgn", "SelectClipRgn", "GetRgnBox", "GetLayout" -> { argCount = if (fn == "CreateRectRgnIndirect" || fn == "GetLayout") 1 else 2; retVal = 1 }
                    "CombineRgn" -> { argCount = 4; retVal = 2 }
                    "SetRectRgn" -> { argCount = 5; retVal = 1 }
                    "ExtCreatePen" -> { argCount = 5; retVal = display.createPen(arg(0), arg(1), 0xFFFFFF) }
                    "CreatePatternBrush" -> { argCount = 1; retVal = display.getStockObject(VirtualDisplayServer.DKGRAY_BRUSH) }
                    "GetObjectA", "GetObjectW" -> {
                        argCount = 3
                        val cbSize = arg(1).coerceAtLeast(0)
                        val buf = argU(2)
                        val isW = fn.endsWith("W")
                        if (cbSize >= 60) {
                            // LOGFONT (60 bytes ANSI, 92 bytes Unicode)
                            val maxStruct = if (isW) 92 else 60
                            val writeLen = minOf(cbSize, maxStruct)
                            if (buf != 0L) {
                                memory.zeroMemory(buf, writeLen)
                                memory.writeU32(buf + 0, -14) // lfHeight
                                memory.writeU32(buf + 16, 400) // lfWeight = FW_NORMAL
                                if (isW) memory.writeWString(buf + 28, "Segoe UI")
                                else memory.writeCString(buf + 28, "Segoe UI")
                            }
                            retVal = writeLen
                        } else {
                            // BITMAP (24 bytes)
                            if (buf != 0L && cbSize > 0) {
                                memory.zeroMemory(buf, minOf(cbSize, 24))
                                if (cbSize >= 20) {
                                    memory.writeU32(buf + 4, 24)  // bmWidth
                                    memory.writeU32(buf + 8, 24)  // bmHeight
                                    memory.writeU32(buf + 12, 96) // bmWidthBytes
                                    memory.writeU16(buf + 16, 1)  // bmPlanes
                                    memory.writeU16(buf + 18, 32) // bmBitsPixel
                                }
                            }
                            retVal = if (buf == 0L) 24 else minOf(cbSize, 24)
                        }
                    }
                    "GetObjectType" -> { argCount = 1; retVal = 7 } // OBJ_BITMAP
                    else -> {
                        argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0
                        retVal = 0
                        argsDesc = recordUnstubbed(imp.dllName, fn, argCount)
                    }
                }
            }

            family == "opengl32" || family == "glu32" -> {
                fun argF(idx: Int): Float = Float.fromBits(arg(idx))
                fun argD(idx: Int): Double {
                    val lo = arg(idx).toLong() and 0xFFFFFFFFL
                    val hi = arg(idx + 1).toLong() and 0xFFFFFFFFL
                    return Double.fromBits(lo or (hi shl 32))
                }
                when (fn) {
                    "wglCreateContext" -> {
                        argCount = 1
                        gpu.setContextActive("OpenGL 32 (GLES2)")
                        retVal = nextWglCtx++
                        argsDesc = "hdc=0x${arg(0).toString(16)}"
                    }
                    "wglMakeCurrent" -> {
                        argCount = 2
                        currentWglDc = arg(0)
                        currentWglCtx = arg(1)
                        gpu.setContextActive("OpenGL 32 (GLES2)")
                        retVal = 1
                    }
                    "wglDeleteContext" -> {
                        argCount = 1
                        if (arg(0) == currentWglCtx) currentWglCtx = 0
                        retVal = 1
                    }
                    "wglGetCurrentContext" -> { argCount = 0; retVal = currentWglCtx }
                    "wglGetCurrentDC" -> { argCount = 0; retVal = currentWglDc }
                    "wglShareLists" -> { argCount = 2; retVal = 1 }
                    "wglCopyContext" -> { argCount = 3; retVal = 1 }
                    "wglSwapBuffers" -> { argCount = 1; gpu.swapBuffers(); retVal = 1 }
                    "wglChoosePixelFormat", "wglGetPixelFormat", "wglSetPixelFormat", "wglDescribePixelFormat" -> {
                        argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 1
                        if (fn == "wglDescribePixelFormat" && argU(3) != 0L && arg(2) >= 40) {
                            val pfd = argU(3)
                            memory.zeroMemory(pfd, 40)
                            memory.writeU16(pfd + 0L, 40)
                            memory.writeU16(pfd + 2L, 1)
                            memory.writeU32(pfd + 4L, 0x00000025)
                            memory.writeU8(pfd + 9L, 32)
                            memory.writeU8(pfd + 10L, 8)
                            memory.writeU8(pfd + 12L, 8)
                            memory.writeU8(pfd + 14L, 8)
                            memory.writeU8(pfd + 16L, 8)
                            memory.writeU8(pfd + 23L, 24)
                            memory.writeU8(pfd + 24L, 8)
                        }
                        retVal = 1
                    }
                    "wglGetProcAddress" -> {
                        argCount = 1
                        val procName = memory.readCString(argU(0)).trim()
                        val supported = procName in SUPPORTED_WGL_PROCS ||
                            Win32ApiRegistry.lookupStdcallArgCount("opengl32", procName) != null ||
                            Win32ApiRegistry.lookupStdcallArgCount("glu32", procName) != null
                        retVal = if (supported && procName.isNotEmpty()) {
                            registerDynamicExport("opengl32.dll", procName).toInt()
                        } else {
                            0
                        }
                        argsDesc = "\"$procName\" -> 0x${hex32(retVal.toLong())}"
                    }
                    "wglSwapIntervalEXT" -> {
                        argCount = 1
                        wglSwapInterval = arg(0)
                        retVal = 1
                    }
                    "wglGetSwapIntervalEXT" -> {
                        argCount = 0
                        retVal = wglSwapInterval
                    }
                    "glClearColor" -> {
                        argCount = 4
                        gpu.glClearColor(argF(0), argF(1), argF(2), argF(3))
                    }
                    "glClearDepth" -> {
                        argCount = 2
                        argD(0)
                    }
                    "glClear" -> { argCount = 1; gpu.glClear(arg(0)) }
                    "glViewport" -> { argCount = 4; gpu.glViewport(arg(0), arg(1), arg(2), arg(3)) }
                    "glScissor" -> { argCount = 4; gpu.glScissor(arg(0), arg(1), arg(2), arg(3)) }
                    "glMatrixMode" -> { argCount = 1; gpu.glMatrixMode(arg(0)) }
                    "glLoadIdentity" -> { argCount = 0; gpu.glLoadIdentity() }
                    "glPushMatrix" -> { argCount = 0; gpu.glPushMatrix() }
                    "glPopMatrix" -> { argCount = 0; gpu.glPopMatrix() }
                    "glLoadMatrixf", "glMultMatrixf" -> {
                        argCount = 1
                        val p = argU(0)
                        if (p != 0L && memory.isMapped(p)) {
                            val mat = FloatArray(16) { Float.fromBits(memory.readU32(p + it * 4L)) }
                            if (fn == "glLoadMatrixf") gpu.glLoadMatrixf(mat) else gpu.glMultMatrixf(mat)
                        }
                    }
                    "glLoadMatrixd", "glMultMatrixd" -> {
                        argCount = 1
                        val p = argU(0)
                        if (p != 0L && memory.isMapped(p)) {
                            val mat = FloatArray(16) { idx ->
                                val lo = memory.readU32(p + idx * 8L).toLong() and 0xFFFFFFFFL
                                val hi = memory.readU32(p + idx * 8L + 4L).toLong() and 0xFFFFFFFFL
                                Double.fromBits(lo or (hi shl 32)).toFloat()
                            }
                            if (fn == "glLoadMatrixd") gpu.glLoadMatrixf(mat) else gpu.glMultMatrixf(mat)
                        }
                    }
                    "glOrtho" -> {
                        argCount = 12
                        gpu.glOrtho(argD(0).toFloat(), argD(2).toFloat(), argD(4).toFloat(), argD(6).toFloat(), argD(8).toFloat(), argD(10).toFloat())
                    }
                    "glFrustum" -> {
                        argCount = 12
                        gpu.glFrustum(argD(0).toFloat(), argD(2).toFloat(), argD(4).toFloat(), argD(6).toFloat(), argD(8).toFloat(), argD(10).toFloat())
                    }
                    "gluPerspective" -> {
                        argCount = 8
                        gpu.gluPerspective(argD(0).toFloat(), argD(2).toFloat(), argD(4).toFloat(), argD(6).toFloat())
                    }
                    "gluOrtho2D" -> {
                        argCount = 8
                        gpu.gluOrtho2D(argD(0).toFloat(), argD(2).toFloat(), argD(4).toFloat(), argD(6).toFloat())
                    }
                    "gluLookAt" -> {
                        argCount = 18
                        gpu.gluLookAt(
                            argD(0).toFloat(), argD(2).toFloat(), argD(4).toFloat(),
                            argD(6).toFloat(), argD(8).toFloat(), argD(10).toFloat(),
                            argD(12).toFloat(), argD(14).toFloat(), argD(16).toFloat()
                        )
                    }
                    "glTranslatef" -> { argCount = 3; gpu.glTranslatef(argF(0), argF(1), argF(2)) }
                    "glTranslated" -> { argCount = 6; gpu.glTranslatef(argD(0).toFloat(), argD(2).toFloat(), argD(4).toFloat()) }
                    "glRotatef" -> { argCount = 4; gpu.glRotatef(argF(0), argF(1), argF(2), argF(3)) }
                    "glRotated" -> { argCount = 8; gpu.glRotatef(argD(0).toFloat(), argD(2).toFloat(), argD(4).toFloat(), argD(6).toFloat()) }
                    "glScalef" -> { argCount = 3; gpu.glScalef(argF(0), argF(1), argF(2)) }
                    "glScaled" -> { argCount = 6; gpu.glScalef(argD(0).toFloat(), argD(2).toFloat(), argD(4).toFloat()) }
                    "glBegin" -> { argCount = 1; gpu.glBegin(arg(0)) }
                    "glEnd" -> { argCount = 0; gpu.glEnd() }
                    "glVertex2f" -> { argCount = 2; gpu.glVertex3f(argF(0), argF(1), 0f) }
                    "glVertex2d" -> { argCount = 4; gpu.glVertex3f(argD(0).toFloat(), argD(2).toFloat(), 0f) }
                    "glVertex2i" -> { argCount = 2; gpu.glVertex3f(arg(0).toFloat(), arg(1).toFloat(), 0f) }
                    "glVertex3f" -> { argCount = 3; gpu.glVertex3f(argF(0), argF(1), argF(2)) }
                    "glVertex3d" -> { argCount = 6; gpu.glVertex3f(argD(0).toFloat(), argD(2).toFloat(), argD(4).toFloat()) }
                    "glVertex4f" -> {
                        argCount = 4
                        val w = argF(3)
                        if (w != 0f && w != 1f) {
                            gpu.glVertex3f(argF(0) / w, argF(1) / w, argF(2) / w)
                        } else {
                            gpu.glVertex3f(argF(0), argF(1), argF(2))
                        }
                    }
                    "glVertex3fv" -> {
                        argCount = 1
                        val p = argU(0)
                        if (p != 0L && memory.isMapped(p)) {
                            gpu.glVertex3f(
                                Float.fromBits(memory.readU32(p)),
                                Float.fromBits(memory.readU32(p + 4L)),
                                Float.fromBits(memory.readU32(p + 8L))
                            )
                        }
                    }
                    "glColor3f" -> { argCount = 3; gpu.glColor4f(argF(0), argF(1), argF(2), 1f) }
                    "glColor3d" -> { argCount = 6; gpu.glColor4f(argD(0).toFloat(), argD(2).toFloat(), argD(4).toFloat(), 1f) }
                    "glColor3ub" -> {
                        argCount = 3
                        gpu.glColor4f((arg(0) and 0xFF) / 255f, (arg(1) and 0xFF) / 255f, (arg(2) and 0xFF) / 255f, 1f)
                    }
                    "glColor3fv" -> {
                        argCount = 1
                        val p = argU(0)
                        if (p != 0L && memory.isMapped(p)) {
                            gpu.glColor4f(
                                Float.fromBits(memory.readU32(p)),
                                Float.fromBits(memory.readU32(p + 4L)),
                                Float.fromBits(memory.readU32(p + 8L)),
                                1f
                            )
                        }
                    }
                    "glColor4f" -> { argCount = 4; gpu.glColor4f(argF(0), argF(1), argF(2), argF(3)) }
                    "glColor4d" -> { argCount = 8; gpu.glColor4f(argD(0).toFloat(), argD(2).toFloat(), argD(4).toFloat(), argD(6).toFloat()) }
                    "glColor4ub" -> {
                        argCount = 4
                        gpu.glColor4f(
                            (arg(0) and 0xFF) / 255f,
                            (arg(1) and 0xFF) / 255f,
                            (arg(2) and 0xFF) / 255f,
                            (arg(3) and 0xFF) / 255f
                        )
                    }
                    "glColor4fv" -> {
                        argCount = 1
                        val p = argU(0)
                        if (p != 0L && memory.isMapped(p)) {
                            gpu.glColor4f(
                                Float.fromBits(memory.readU32(p)),
                                Float.fromBits(memory.readU32(p + 4L)),
                                Float.fromBits(memory.readU32(p + 8L)),
                                Float.fromBits(memory.readU32(p + 12L))
                            )
                        }
                    }
                    "glColor3ubv" -> {
                        argCount = 1
                        val p = argU(0)
                        if (p != 0L && memory.isMapped(p)) {
                            gpu.glColor4f(
                                memory.readU8(p) / 255f,
                                memory.readU8(p + 1L) / 255f,
                                memory.readU8(p + 2L) / 255f,
                                1f
                            )
                        }
                    }
                    "glColor4ubv" -> {
                        argCount = 1
                        val p = argU(0)
                        if (p != 0L && memory.isMapped(p)) {
                            gpu.glColor4f(
                                memory.readU8(p) / 255f,
                                memory.readU8(p + 1L) / 255f,
                                memory.readU8(p + 2L) / 255f,
                                memory.readU8(p + 3L) / 255f
                            )
                        }
                    }
                    "glTexCoord2f" -> { argCount = 2; gpu.glTexCoord2f(argF(0), argF(1)) }
                    "glTexCoord2d" -> { argCount = 4; gpu.glTexCoord2f(argD(0).toFloat(), argD(2).toFloat()) }
                    "glTexCoord2i", "glTexCoord2s" -> { argCount = 2; gpu.glTexCoord2f(arg(0).toFloat(), arg(1).toFloat()) }
                    "glTexCoord2fv" -> {
                        argCount = 1
                        val p = argU(0)
                        if (p != 0L && memory.isMapped(p)) {
                            gpu.glTexCoord2f(
                                Float.fromBits(memory.readU32(p)),
                                Float.fromBits(memory.readU32(p + 4L))
                            )
                        }
                    }
                    "glActiveTexture", "glActiveTextureARB" -> {
                        argCount = 1
                        gpu.glActiveTexture(arg(0))
                    }
                    "glClientActiveTexture", "glClientActiveTextureARB" -> {
                        argCount = 1
                        gpu.glClientActiveTexture(arg(0))
                    }
                    "glMultiTexCoord2f", "glMultiTexCoord2fARB" -> {
                        argCount = 3
                        gpu.glMultiTexCoord2f(arg(0), argF(1), argF(2))
                    }
                    "glMultiTexCoord2fv", "glMultiTexCoord2fvARB" -> {
                        argCount = 2
                        val p = argU(1)
                        if (p != 0L && memory.isMapped(p)) {
                            gpu.glMultiTexCoord2f(
                                arg(0),
                                Float.fromBits(memory.readU32(p)),
                                Float.fromBits(memory.readU32(p + 4L))
                            )
                        }
                    }
                    "glMultiTexCoord2d", "glMultiTexCoord2dARB" -> {
                        argCount = 5
                        gpu.glMultiTexCoord2f(arg(0), argD(1).toFloat(), argD(3).toFloat())
                    }
                    "glEnable" -> { argCount = 1; gpu.glEnable(arg(0), true) }
                    "glDisable" -> { argCount = 1; gpu.glEnable(arg(0), false) }
                    "glBlendFunc" -> { argCount = 2; gpu.glBlendFunc(arg(0), arg(1)) }
                    "glAlphaFunc" -> { argCount = 2; gpu.glAlphaFunc(arg(0), argF(1)) }
                    "glCullFace" -> { argCount = 1; gpu.glCullFace(arg(0)) }
                    "glFrontFace" -> { argCount = 1; gpu.glFrontFace(arg(0)) }
                    "glDepthMask" -> { argCount = 1; gpu.glDepthMask((arg(0) and 0xFF) != 0) }
                    "glDepthFunc" -> { argCount = 1; gpu.glDepthFunc(arg(0)) }
                    "glDepthRange" -> { argCount = 4 }
                    "glPolygonOffset" -> { argCount = 2 }
                    "glTexParameteri" -> {
                        argCount = 3
                        if (arg(0) == 0x0DE1) gpu.glTexParameteri(arg(1), arg(2))
                    }
                    "glTexParameterf" -> {
                        argCount = 3
                        if (arg(0) == 0x0DE1) gpu.glTexParameteri(arg(1), argF(2).toInt())
                    }
                    "glTexEnvi" -> {
                        argCount = 3
                        if (arg(0) == 0x2300 && arg(1) == 0x2200) gpu.glTexEnvMode(arg(2))
                    }
                    "glTexEnvf" -> {
                        argCount = 3
                        if (arg(0) == 0x2300 && arg(1) == 0x2200) gpu.glTexEnvMode(argF(2).toInt())
                    }
                    "glEnableClientState" -> {
                        argCount = 1
                        when (arg(0)) {
                            0x8074 -> glVertexArrayEnabled = true
                            0x8076 -> glColorArrayEnabled = true
                            0x8078 -> if (gpu.getClientActiveTextureUnit() == 1) glTexCoordArray1Enabled = true else glTexCoordArrayEnabled = true
                        }
                    }
                    "glDisableClientState" -> {
                        argCount = 1
                        when (arg(0)) {
                            0x8074 -> glVertexArrayEnabled = false
                            0x8076 -> glColorArrayEnabled = false
                            0x8078 -> if (gpu.getClientActiveTextureUnit() == 1) glTexCoordArray1Enabled = false else glTexCoordArrayEnabled = false
                        }
                    }
                    "glVertexPointer" -> {
                        argCount = 4
                        glVertexArraySize = arg(0).coerceIn(2, 4)
                        glVertexArrayStride = arg(2)
                        glVertexArrayPtr = argU(3)
                    }
                    "glColorPointer" -> {
                        argCount = 4
                        glColorArraySize = arg(0).coerceIn(3, 4)
                        glColorArrayType = arg(1)
                        glColorArrayStride = arg(2)
                        glColorArrayPtr = argU(3)
                    }
                    "glTexCoordPointer" -> {
                        argCount = 4
                        if (gpu.getClientActiveTextureUnit() == 1) {
                            glTexCoordArray1Size = arg(0).coerceIn(2, 4)
                            glTexCoordArray1Stride = arg(2)
                            glTexCoordArray1Ptr = argU(3)
                        } else {
                            glTexCoordArraySize = arg(0).coerceIn(2, 4)
                            glTexCoordArrayStride = arg(2)
                            glTexCoordArrayPtr = argU(3)
                        }
                    }
                    "glLockArraysEXT" -> { argCount = 2 }
                    "glUnlockArraysEXT" -> { argCount = 0 }
                    "glArrayElement" -> {
                        argCount = 1
                        val vIdx = arg(0).toLong()
                        if (glTexCoordArrayEnabled && glTexCoordArrayPtr != 0L) {
                            val tStep = if (glTexCoordArrayStride > 0) glTexCoordArrayStride.toLong() else (glTexCoordArraySize * 4L)
                            val ta = glTexCoordArrayPtr + vIdx * tStep
                            if (memory.isMapped(ta)) {
                                gpu.glMultiTexCoord2f(
                                    GpuCommandStream.GL_TEXTURE0,
                                    Float.fromBits(memory.readU32(ta)),
                                    Float.fromBits(memory.readU32(ta + 4L))
                                )
                            }
                        }
                        if (glTexCoordArray1Enabled && glTexCoordArray1Ptr != 0L) {
                            val tStep1 = if (glTexCoordArray1Stride > 0) glTexCoordArray1Stride.toLong() else (glTexCoordArray1Size * 4L)
                            val ta1 = glTexCoordArray1Ptr + vIdx * tStep1
                            if (memory.isMapped(ta1)) {
                                gpu.glMultiTexCoord2f(
                                    GpuCommandStream.GL_TEXTURE1,
                                    Float.fromBits(memory.readU32(ta1)),
                                    Float.fromBits(memory.readU32(ta1 + 4L))
                                )
                            }
                        }
                        if (glColorArrayEnabled && glColorArrayPtr != 0L) {
                            val cStep = if (glColorArrayStride > 0) glColorArrayStride.toLong() else {
                                if (glColorArrayType == 0x1406) glColorArraySize * 4L else glColorArraySize.toLong()
                            }
                            val ca = glColorArrayPtr + vIdx * cStep
                            if (memory.isMapped(ca)) {
                                if (glColorArrayType == 0x1406) {
                                    gpu.glColor4f(
                                        Float.fromBits(memory.readU32(ca)),
                                        Float.fromBits(memory.readU32(ca + 4L)),
                                        Float.fromBits(memory.readU32(ca + 8L)),
                                        if (glColorArraySize >= 4) Float.fromBits(memory.readU32(ca + 12L)) else 1f
                                    )
                                } else {
                                    gpu.glColor4f(
                                        memory.readU8(ca) / 255f,
                                        memory.readU8(ca + 1L) / 255f,
                                        memory.readU8(ca + 2L) / 255f,
                                        if (glColorArraySize >= 4) memory.readU8(ca + 3L) / 255f else 1f
                                    )
                                }
                            }
                        }
                        if (glVertexArrayEnabled && glVertexArrayPtr != 0L) {
                            val vStep = if (glVertexArrayStride > 0) glVertexArrayStride.toLong() else (glVertexArraySize * 4L)
                            val va = glVertexArrayPtr + vIdx * vStep
                            if (memory.isMapped(va)) {
                                gpu.glVertex3f(
                                    Float.fromBits(memory.readU32(va)),
                                    Float.fromBits(memory.readU32(va + 4L)),
                                    if (glVertexArraySize >= 3) Float.fromBits(memory.readU32(va + 8L)) else 0f
                                )
                            }
                        }
                    }
                    "glDrawElements", "glDrawArrays", "glDrawRangeElements", "glDrawRangeElementsEXT" -> {
                        val isRange = fn == "glDrawRangeElements" || fn == "glDrawRangeElementsEXT"
                        val isIndexed = isRange || fn == "glDrawElements"
                        argCount = when {
                            isRange -> 6
                            isIndexed -> 4
                            else -> 3
                        }
                        val mode = arg(0)
                        val firstOrCount = if (isRange) arg(3) else arg(1)
                        val count = when {
                            isRange -> arg(3).coerceIn(0, 65536)
                            isIndexed -> firstOrCount.coerceIn(0, 65536)
                            else -> arg(2).coerceIn(0, 65536)
                        }
                        val idxType = if (isRange) arg(4) else if (isIndexed) arg(2) else 0
                        val idxPtr = if (isRange) argU(5) else if (isIndexed) argU(3) else 0L
                        if (glVertexArrayEnabled && glVertexArrayPtr != 0L && (!isIndexed || idxPtr != 0L) && count > 0) {
                            val vStep = if (glVertexArrayStride > 0) glVertexArrayStride.toLong() else (glVertexArraySize * 4L)
                            val cStep = if (glColorArrayStride > 0) glColorArrayStride.toLong() else {
                                if (glColorArrayType == 0x1406) glColorArraySize * 4L else glColorArraySize.toLong()
                            }
                            val tStep = if (glTexCoordArrayStride > 0) glTexCoordArrayStride.toLong() else (glTexCoordArraySize * 4L)
                            val tStep1 = if (glTexCoordArray1Stride > 0) glTexCoordArray1Stride.toLong() else (glTexCoordArray1Size * 4L)
                            val curCol = gpu.getCurrentColor()
                            val out = FloatArray(count * 7)
                            val outUvs = if (glTexCoordArrayEnabled && glTexCoordArrayPtr != 0L) FloatArray(count * 2) else null
                            val outUvs1 = if (glTexCoordArray1Enabled && glTexCoordArray1Ptr != 0L) FloatArray(count * 2) else null
                            for (i in 0 until count) {
                                val vIdx = if (isIndexed) {
                                    when (idxType) {
                                        0x1401 -> memory.readU8(idxPtr + i)
                                        0x1403 -> memory.readU16(idxPtr + i * 2L)
                                        else -> memory.readU32(idxPtr + i * 4L)
                                    }
                                } else {
                                    firstOrCount + i
                                }
                                val va = glVertexArrayPtr + vIdx.toLong() * vStep
                                val o = i * 7
                                out[o + 0] = Float.fromBits(memory.readU32(va))
                                out[o + 1] = Float.fromBits(memory.readU32(va + 4L))
                                out[o + 2] = if (glVertexArraySize >= 3) Float.fromBits(memory.readU32(va + 8L)) else 0f
                                if (glColorArrayEnabled && glColorArrayPtr != 0L) {
                                    val ca = glColorArrayPtr + vIdx.toLong() * cStep
                                    if (glColorArrayType == 0x1406) {
                                        out[o + 3] = Float.fromBits(memory.readU32(ca))
                                        out[o + 4] = Float.fromBits(memory.readU32(ca + 4L))
                                        out[o + 5] = Float.fromBits(memory.readU32(ca + 8L))
                                        out[o + 6] = if (glColorArraySize >= 4) Float.fromBits(memory.readU32(ca + 12L)) else 1f
                                    } else {
                                        out[o + 3] = memory.readU8(ca) / 255f
                                        out[o + 4] = memory.readU8(ca + 1L) / 255f
                                        out[o + 5] = memory.readU8(ca + 2L) / 255f
                                        out[o + 6] = if (glColorArraySize >= 4) memory.readU8(ca + 3L) / 255f else 1f
                                    }
                                } else {
                                    out[o + 3] = curCol[0]; out[o + 4] = curCol[1]; out[o + 5] = curCol[2]; out[o + 6] = curCol[3]
                                }
                                if (outUvs != null) {
                                    val ta = glTexCoordArrayPtr + vIdx.toLong() * tStep
                                    outUvs[i * 2 + 0] = Float.fromBits(memory.readU32(ta))
                                    outUvs[i * 2 + 1] = Float.fromBits(memory.readU32(ta + 4L))
                                }
                                if (outUvs1 != null) {
                                    val ta1 = glTexCoordArray1Ptr + vIdx.toLong() * tStep1
                                    outUvs1[i * 2 + 0] = Float.fromBits(memory.readU32(ta1))
                                    outUvs1[i * 2 + 1] = Float.fromBits(memory.readU32(ta1 + 4L))
                                }
                            }
                            val prim = when (mode) {
                                0 -> GpuCommandStream.PRIM_POINTS
                                1 -> GpuCommandStream.PRIM_LINES
                                3 -> GpuCommandStream.PRIM_LINE_STRIP
                                5 -> GpuCommandStream.PRIM_TRIANGLE_STRIP
                                6 -> GpuCommandStream.PRIM_TRIANGLE_FAN
                                else -> GpuCommandStream.PRIM_TRIANGLES
                            }
                            gpu.submitArrayBatch(prim, out, count, outUvs, outUvs1)
                        }
                    }
                    "glGenTextures" -> {
                        argCount = 2
                        val n = arg(0).coerceIn(0, 1024)
                        val arrPtr = argU(1)
                        if (arrPtr != 0L && memory.isMapped(arrPtr)) {
                            for (i in 0 until n) memory.writeU32(arrPtr + i * 4L, nextGlTextureId++)
                        }
                    }
                    "glDeleteTextures" -> {
                        argCount = 2
                        val n = arg(0).coerceIn(0, 1024)
                        val arrPtr = argU(1)
                        if (arrPtr != 0L && memory.isMapped(arrPtr) && n > 0) {
                            val ids = IntArray(n) { memory.readU32(arrPtr + it * 4L) }
                            gpu.glDeleteTextures(ids)
                        }
                    }
                    "glBindTexture" -> {
                        argCount = 2
                        if (arg(0) == 0x0DE1) gpu.glBindTexture(arg(1))
                    }
                    "glPixelStorei" -> {
                        argCount = 2
                        if (arg(0) == 0x0CF2) glPixelUnpackRowLength = arg(1).coerceAtLeast(0)
                    }
                    "glTexImage2D" -> {
                        argCount = 9
                        val target = arg(0)
                        val level = arg(1)
                        val w = arg(3)
                        val h = arg(4)
                        val format = arg(6)
                        val type = arg(7)
                        val pixelsPtr = argU(8)
                        if (target == 0x0DE1 && level == 0 && w in 1..1024 && h in 1..1024 && pixelsPtr != 0L && memory.isMapped(pixelsPtr)) {
                            decodeGlPixelsToArgb(w, h, format, type, pixelsPtr)?.let { argb ->
                                gpu.glTexImage2D(w, h, argb)
                            }
                        }
                    }
                    "glTexSubImage2D" -> {
                        argCount = 9
                        val target = arg(0)
                        val level = arg(1)
                        val xOff = arg(2)
                        val yOff = arg(3)
                        val w = arg(4)
                        val h = arg(5)
                        val format = arg(6)
                        val type = arg(7)
                        val pixelsPtr = argU(8)
                        if (target == 0x0DE1 && level == 0 && w in 1..1024 && h in 1..1024 && pixelsPtr != 0L && memory.isMapped(pixelsPtr)) {
                            decodeGlPixelsToArgb(w, h, format, type, pixelsPtr)?.let { argb ->
                                gpu.glTexSubImage2D(xOff, yOff, w, h, argb)
                            }
                        }
                    }
                    "glGetError" -> { argCount = 0; retVal = 0 }
                    "glIsEnabled" -> { argCount = 1; retVal = if (gpu.isCapEnabled(arg(0))) 1 else 0 }
                    "glIsTexture" -> { argCount = 1; retVal = if (gpu.getTexture(arg(0)) != null) 1 else 0 }
                    "glGetIntegerv" -> {
                        argCount = 2
                        val pname = arg(0)
                        val paramsPtr = argU(1)
                        if (paramsPtr != 0L && memory.isMapped(paramsPtr)) {
                            when (pname) {
                                0x0BA2 -> { // GL_VIEWPORT
                                    val vp = gpu.getViewportSnapshot()
                                    memory.writeU32(paramsPtr + 0L, vp[0])
                                    memory.writeU32(paramsPtr + 4L, vp[1])
                                    memory.writeU32(paramsPtr + 8L, vp[2])
                                    memory.writeU32(paramsPtr + 12L, vp[3])
                                }
                                0x0D33 -> memory.writeU32(paramsPtr, 2048) // GL_MAX_TEXTURE_SIZE
                                0x0D31 -> memory.writeU32(paramsPtr, 8)    // GL_MAX_LIGHTS
                                0x0D36 -> memory.writeU32(paramsPtr, 32)   // GL_MAX_MODELVIEW_STACK_DEPTH
                                0x0D52, 0x0D53, 0x0D54, 0x0D55 -> memory.writeU32(paramsPtr, 8) // R/G/B/A_BITS
                                0x0D56 -> memory.writeU32(paramsPtr, 24)   // GL_DEPTH_BITS
                                0x0D57 -> memory.writeU32(paramsPtr, 8)    // GL_STENCIL_BITS
                                0x84E2, 0x8872 -> memory.writeU32(paramsPtr, 2) // GL_MAX_ACTIVE_TEXTURES_ARB / GL_MAX_TEXTURE_COORDS
                                0x80E8, 0x80E9 -> memory.writeU32(paramsPtr, 65536) // MAX_ELEMENTS_VERTICES / INDICES
                                else -> memory.writeU32(paramsPtr, 1)
                            }
                        }
                    }
                    "glFlush", "glFinish" -> { argCount = 0; gpu.swapBuffers() }
                    "glGetString" -> {
                        argCount = 1
                        retVal = when (arg(0)) {
                            0x1F00 -> glVendorStrAddr.toInt()
                            0x1F01 -> glRendererStrAddr.toInt()
                            0x1F02 -> glVersionStrAddr.toInt()
                            0x1F03 -> glExtensionsStrAddr.toInt()
                            else -> glVersionStrAddr.toInt()
                        }
                    }
                    else -> {
                        argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn)
                            ?: Win32ApiRegistry.lookupStdcallArgCount("opengl32", fn)
                            ?: 0
                        retVal = 0
                    }
                }
            }

            dll.startsWith("d3d9") -> {
                when (fn) {
                    "Direct3DCreate9" -> {
                        argCount = 1
                        retVal = ensureD3d9ComObject().toInt()
                        gpu.setContextActive("Direct3D 9 (GLES2)")
                        argsDesc = "sdk=${arg(0)}"
                    }
                    "IDirect3D9::QueryInterface" -> { argCount = 3; retVal = 0 }
                    "IDirect3D9::AddRef" -> { argCount = 1; retVal = 1 }
                    "IDirect3D9::Release" -> { argCount = 1; retVal = 0 }
                    "IDirect3D9::GetAdapterCount" -> { argCount = 1; retVal = 1 }
                    "IDirect3D9::CreateDevice" -> {
                        argCount = 7 // this + 6 args
                        val dev = ensureD3d9DeviceComObject()
                        val ppOut = argU(6)
                        if (ppOut != 0L) memory.writeU32(ppOut, dev.toInt())
                        retVal = 0 // D3D_OK
                        argsDesc = "dev=0x${hex32(dev)}"
                    }
                    "IDirect3DDevice9::Release" -> { argCount = 1; retVal = 0 }
                    "IDirect3DDevice9::Present" -> {
                        argCount = 5
                        gpu.swapBuffers()
                        retVal = 0
                    }
                    "IDirect3DDevice9::BeginScene" -> { argCount = 1; retVal = 0 }
                    "IDirect3DDevice9::EndScene" -> { argCount = 1; retVal = 0 }
                    "IDirect3DDevice9::Clear" -> {
                        argCount = 7 // this, count, pRects, flags, color, z, stencil
                        gpu.d3d9Clear(arg(4))
                        retVal = 0
                    }
                    "IDirect3DDevice9::SetRenderState" -> { argCount = 3; retVal = 0 }
                    "IDirect3DDevice9::SetFVF" -> { argCount = 2; currentD3d9Fvf = arg(1); retVal = 0 }
                    "IDirect3DDevice9::DrawPrimitiveUP" -> {
                        argCount = 5 // this, primType, primCount, pVertexStreamZeroData, stride
                        val primType = arg(1)
                        val primCount = arg(2).coerceIn(0, 4096)
                        val vPtr = argU(3)
                        val stride = arg(4).coerceIn(12, 64)
                        val vertCount = when (primType) {
                            1 -> primCount // D3DPT_POINTLIST
                            2 -> primCount * 2 // D3DPT_LINELIST
                            3 -> primCount + 1 // D3DPT_LINESTRIP
                            4 -> primCount * 3 // D3DPT_TRIANGLELIST
                            5 -> primCount + 2 // D3DPT_TRIANGLESTRIP
                            6 -> primCount + 2 // D3DPT_TRIANGLEFAN
                            else -> primCount * 3
                        }
                        val isRhw = (currentD3d9Fvf and 0x04) != 0
                        val out = FloatArray(vertCount * 7)
                        for (vi in 0 until vertCount) {
                            val base = vPtr + vi * stride.toLong()
                            val x = Float.fromBits(memory.readU32(base + 0))
                            val y = Float.fromBits(memory.readU32(base + 4))
                            val z = Float.fromBits(memory.readU32(base + 8))
                            val colOff = if (isRhw) 16L else 12L
                            val argb = if (stride >= colOff + 4) memory.readU32(base + colOff) else 0xFFFFFFFF.toInt()
                            val o = vi * 7
                            out[o + 0] = x
                            out[o + 1] = y
                            out[o + 2] = if (isRhw) 0f else z
                            out[o + 3] = ((argb ushr 16) and 0xFF) / 255f
                            out[o + 4] = ((argb ushr 8) and 0xFF) / 255f
                            out[o + 5] = (argb and 0xFF) / 255f
                            out[o + 6] = ((argb ushr 24) and 0xFF) / 255f
                        }
                        val mappedPrim = when (primType) {
                            1 -> GpuCommandStream.PRIM_POINTS
                            2 -> GpuCommandStream.PRIM_LINES
                            3 -> GpuCommandStream.PRIM_LINE_STRIP
                            5 -> GpuCommandStream.PRIM_TRIANGLE_STRIP
                            6 -> GpuCommandStream.PRIM_TRIANGLE_FAN
                            else -> GpuCommandStream.PRIM_TRIANGLES
                        }
                        gpu.d3d9SubmitBatch(mappedPrim, out, vertCount, isRhw)
                        retVal = 0
                        argsDesc = "prim=$primType, count=$primCount"
                    }
                    else -> { argCount = 1; retVal = 0 }
                }
            }
            }
        }
    }

    private fun dispatchRemainingFamilies(ctx: ApiCallContext) {
        with(ctx) {
            when {
            family == "advapi32" -> {
                when (fn) {
                    "RegisterTraceGuidsA", "RegisterTraceGuidsW" -> {
                        argCount = 8
                        val hOut = argU(7)
                        if (hOut != 0L) memory.writeU64(hOut, 1L)
                        retVal = 0
                    }
                    "UnregisterTraceGuids" -> { argCount = 2; retVal = 0 }
                    "GetTraceLoggerHandle" -> { argCount = 1; retVal = 1 }
                    "GetTraceEnableLevel", "GetTraceEnableFlags" -> { argCount = 2; retVal = 0 }
                    "TraceEvent" -> { argCount = 3; retVal = 0 }
                    "EventRegister" -> { argCount = 4; if (argU(3) != 0L) memory.writeU64(argU(3), 1L); retVal = 0 }
                    "EventUnregister" -> { argCount = 2; retVal = 0 }
                    "EventWrite" -> { argCount = 5; retVal = 0 }
                    "RegOpenKeyA", "RegOpenKeyW" -> {
                        argCount = 3
                        val isW = fn.endsWith("W")
                        val sub = readNullableRegStr(argU(1), isW)
                        val outPtr = argU(2)
                        val res = regOpenOrCreateKey(arg(0), sub, create = false, outPtr = outPtr)
                        argsDesc = "\"$sub\""
                        retVal = res
                    }
                    "RegOpenKeyExA", "RegOpenKeyExW" -> {
                        argCount = 5
                        val isW = fn.endsWith("W")
                        val sub = readNullableRegStr(argU(1), isW)
                        val outPtr = argU(4)
                        val res = regOpenOrCreateKey(arg(0), sub, create = false, outPtr = outPtr)
                        argsDesc = "\"$sub\""
                        retVal = res
                    }
                    "RegCreateKeyA", "RegCreateKeyW" -> {
                        argCount = 3
                        val isW = fn.endsWith("W")
                        val sub = readNullableRegStr(argU(1), isW)
                        val outPtr = argU(2)
                        val res = regOpenOrCreateKey(arg(0), sub, create = true, outPtr = outPtr)
                        argsDesc = "\"$sub\""
                        retVal = res
                    }
                    "RegCreateKeyExA", "RegCreateKeyExW" -> {
                        argCount = 9
                        val isW = fn.endsWith("W")
                        val sub = readNullableRegStr(argU(1), isW)
                        val outPtr = argU(7)
                        val dispPtr = argU(8)
                        val res = regOpenOrCreateKey(arg(0), sub, create = true, outPtr = outPtr, dispPtr = dispPtr)
                        argsDesc = "\"$sub\""
                        retVal = res
                    }
                    "RegQueryValueA", "RegQueryValueW" -> {
                        argCount = 4
                        val isW = fn.endsWith("W")
                        val sub = readNullableRegStr(argU(1), isW)
                        val fullPath = resolveRegPath(arg(0), sub)
                        retVal = regQueryValueInternal(fullPath, "", isW, 0L, argU(2), argU(3))
                        argsDesc = "\"$sub\""
                    }
                    "RegQueryValueExA", "RegQueryValueExW" -> {
                        argCount = 6
                        val isW = fn.endsWith("W")
                        val valName = readNullableRegStr(argU(1), isW)
                        val fullPath = resolveRegPath(arg(0), "")
                        retVal = regQueryValueInternal(fullPath, valName, isW, argU(3), argU(4), argU(5))
                        argsDesc = "\"$valName\""
                    }
                    "RegSetValueA", "RegSetValueW" -> {
                        argCount = 5
                        val isW = fn.endsWith("W")
                        val sub = readNullableRegStr(argU(1), isW)
                        val fullPath = resolveRegPath(arg(0), sub)
                        if (fullPath != null) {
                            ensureRegKey(fullPath)
                            retVal = regSetValueInternal(fullPath, "", isW, arg(2), argU(3), arg(4))
                        } else {
                            retVal = 6
                        }
                        argsDesc = "\"$sub\""
                    }
                    "RegSetValueExA", "RegSetValueExW" -> {
                        argCount = 6
                        val isW = fn.endsWith("W")
                        val valName = readNullableRegStr(argU(1), isW)
                        val fullPath = resolveRegPath(arg(0), "")
                        retVal = if (fullPath != null) {
                            ensureRegKey(fullPath)
                            regSetValueInternal(fullPath, valName, isW, arg(3), argU(4), arg(5))
                        } else 6
                        argsDesc = "\"$valName\""
                    }
                    "RegCloseKey" -> {
                        argCount = 1
                        val h = arg(0)
                        if (!isPredefinedRegRoot(h)) openRegKeys.remove(h)
                        retVal = 0
                    }
                    "RegFlushKey" -> { argCount = 1; retVal = 0 }
                    "CryptAcquireContextA", "CryptAcquireContextW" -> { argCount = 5; if (argU(0) != 0L) memory.writeU32(argU(0), 0x44000010); retVal = 1 }
                    "CryptGenRandom" -> {
                        argCount = 3
                        val len = arg(1).coerceIn(0, 4096)
                        val buf = argU(2)
                        if (buf != 0L) for (i in 0 until len) memory.writeU8(buf + i, prng.nextInt(256))
                        retVal = 1
                    }
                    "RegQueryInfoKeyA", "RegQueryInfoKeyW" -> {
                        argCount = 12
                        val fullPath = resolveRegPath(arg(0), "")
                        if (fullPath == null) {
                            retVal = 6
                        } else {
                            val prefix = "$fullPath\\"
                            val subkeys = registryKeys.keys.count { it.startsWith(prefix) && !it.substring(prefix.length).contains('\\') }
                            val vals = registryKeys[fullPath]?.size ?: 0
                            if (argU(4) != 0L) memory.writeU32(argU(4), subkeys)
                            if (argU(5) != 0L) memory.writeU32(argU(5), 64)
                            if (argU(6) != 0L) memory.writeU32(argU(6), 0)
                            if (argU(7) != 0L) memory.writeU32(argU(7), vals)
                            if (argU(8) != 0L) memory.writeU32(argU(8), 64)
                            if (argU(9) != 0L) memory.writeU32(argU(9), 256)
                            if (argU(10) != 0L) memory.writeU32(argU(10), 0)
                            if (argU(11) != 0L) memory.writeU64(argU(11), 0L)
                            retVal = 0
                        }
                    }
                    "RegEnumKeyA", "RegEnumKeyW" -> {
                        argCount = 4
                        val isW = fn.endsWith("W")
                        val fullPath = resolveRegPath(arg(0), "")
                        val idx = arg(1)
                        val nameBuf = argU(2)
                        val cch = arg(3)
                        if (fullPath == null) {
                            retVal = 6
                        } else {
                            val children = listRegSubkeys(fullPath)
                            if (idx < 0 || idx >= children.size) {
                                retVal = 259 // ERROR_NO_MORE_ITEMS
                            } else {
                                val name = children[idx]
                                if (cch <= name.length) retVal = 234
                                else {
                                    if (nameBuf != 0L) {
                                        if (isW) memory.writeWString(nameBuf, name) else memory.writeCString(nameBuf, name)
                                    }
                                    retVal = 0
                                }
                            }
                        }
                    }
                    "RegEnumKeyExA", "RegEnumKeyExW" -> {
                        argCount = 8
                        val isW = fn.endsWith("W")
                        val fullPath = resolveRegPath(arg(0), "")
                        val idx = arg(1)
                        val nameBuf = argU(2)
                        val cchPtr = argU(3)
                        if (fullPath == null) {
                            retVal = 6
                        } else {
                            val children = listRegSubkeys(fullPath)
                            if (idx < 0 || idx >= children.size) {
                                retVal = 259
                            } else {
                                val name = children[idx]
                                val cap = if (cchPtr != 0L) memory.readU32(cchPtr) else 0
                                if (cap <= name.length) {
                                    if (cchPtr != 0L) memory.writeU32(cchPtr, name.length + 1)
                                    retVal = 234
                                } else {
                                    if (nameBuf != 0L) {
                                        if (isW) memory.writeWString(nameBuf, name) else memory.writeCString(nameBuf, name)
                                    }
                                    if (cchPtr != 0L) memory.writeU32(cchPtr, name.length)
                                    retVal = 0
                                }
                            }
                        }
                    }
                    "RegEnumValueA", "RegEnumValueW" -> {
                        argCount = 8
                        val isW = fn.endsWith("W")
                        val fullPath = resolveRegPath(arg(0), "")
                        val idx = arg(1)
                        val entries = fullPath?.let { registryKeys[it]?.values?.toList() }
                        if (entries == null) {
                            retVal = 6
                        } else if (idx < 0 || idx >= entries.size) {
                            retVal = 259
                        } else {
                            val entry = entries[idx]
                            val nameBuf = argU(2)
                            val cchPtr = argU(3)
                            val cap = if (cchPtr != 0L) memory.readU32(cchPtr) else 0
                            if (cap <= entry.name.length) {
                                if (cchPtr != 0L) memory.writeU32(cchPtr, entry.name.length + 1)
                                retVal = 234
                            } else {
                                if (nameBuf != 0L) {
                                    if (isW) memory.writeWString(nameBuf, entry.name) else memory.writeCString(nameBuf, entry.name)
                                }
                                if (cchPtr != 0L) memory.writeU32(cchPtr, entry.name.length)
                                retVal = regQueryValueInternal(fullPath, entry.name, isW, argU(5), argU(6), argU(7))
                            }
                        }
                    }
                    "RegDeleteKeyA", "RegDeleteKeyW" -> {
                        argCount = 2
                        val isW = fn.endsWith("W")
                        val sub = readNullableRegStr(argU(1), isW)
                        val fullPath = resolveRegPath(arg(0), sub)
                        retVal = if (fullPath != null && registryKeys.remove(fullPath) != null) 0 else 2
                    }
                    "RegDeleteValueA", "RegDeleteValueW" -> {
                        argCount = 2
                        val isW = fn.endsWith("W")
                        val name = readNullableRegStr(argU(1), isW)
                        val fullPath = resolveRegPath(arg(0), "")
                        retVal = if (fullPath != null && registryKeys[fullPath]?.remove(name.lowercase()) != null) 0 else 2
                    }
                    "RegGetValueA", "RegGetValueW" -> {
                        argCount = 7
                        val isW = fn.endsWith("W")
                        val sub = readNullableRegStr(argU(1), isW)
                        val valName = readNullableRegStr(argU(2), isW)
                        val fullPath = resolveRegPath(arg(0), sub)
                        retVal = regQueryValueInternal(fullPath, valName, isW, argU(4), argU(5), argU(6))
                    }
                    "CryptReleaseContext" -> { argCount = 2; retVal = 1 }
                    "OpenProcessToken" -> { argCount = 3; if (argU(2) != 0L) memory.writeU32(argU(2), 0x44000030); retVal = 1 }
                    "OpenThreadToken" -> { argCount = 4; if (argU(3) != 0L) memory.writeU32(argU(3), 0x44000031); retVal = 1 }
                    "GetTokenInformation" -> {
                        argCount = 5
                        val infoBuf = argU(2); val len = arg(3).coerceIn(0, 512); val retLenPtr = argU(4)
                        if (infoBuf != 0L && len > 0) memory.zeroMemory(infoBuf, len)
                        if (retLenPtr != 0L) memory.writeU32(retLenPtr, maxOf(4, len))
                        retVal = 1
                    }
                    "LookupPrivilegeValueA", "LookupPrivilegeValueW" -> {
                        argCount = 3
                        if (argU(2) != 0L) memory.writeU64(argU(2), 20L)
                        retVal = 1
                    }
                    "AdjustTokenPrivileges" -> { argCount = 6; retVal = 1 }
                    "AllocateAndInitializeSid" -> {
                        argCount = 11
                        val sid = heap.alloc(heap.processHeapHandle, 16, true)
                        memory.writeU8(sid + 0, 1); memory.writeU8(sid + 1, 1); memory.writeU8(sid + 7, 5)
                        if (argU(10) != 0L) memory.writeU32(argU(10), sid.toInt())
                        retVal = 1
                    }
                    "FreeSid" -> { argCount = 1; heap.free(heap.processHeapHandle, argU(0)); retVal = 0 }
                    "CheckTokenMembership" -> { argCount = 3; if (argU(2) != 0L) memory.writeU32(argU(2), 0); retVal = 1 }
                    "GetUserNameA", "GetUserNameW" -> {
                        argCount = 2
                        val u = "ExeCore"; val buf = argU(0); val lenPtr = argU(1)
                        val cap = if (lenPtr != 0L) memory.readU32(lenPtr) else 0
                        if (cap <= u.length) {
                            if (lenPtr != 0L) memory.writeU32(lenPtr, u.length + 1); retVal = 0
                        } else {
                            if (buf != 0L) if (fn.endsWith("W")) memory.writeWString(buf, u) else memory.writeCString(buf, u)
                            if (lenPtr != 0L) memory.writeU32(lenPtr, u.length + 1)
                            retVal = 1
                        }
                    }
                    "OpenSCManagerA", "OpenSCManagerW" -> {
                        argCount = 3
                        retVal = 0x44000040
                    }
                    "OpenServiceA", "OpenServiceW" -> {
                        argCount = 3
                        lastError = 1060 // ERROR_SERVICE_DOES_NOT_EXIST
                        retVal = 0
                    }
                    "CloseServiceHandle" -> { argCount = 1; retVal = 1 }
                    "QueryServiceStatus" -> {
                        argCount = 2
                        if (argU(1) != 0L && memory.isMapped(argU(1))) memory.zeroMemory(argU(1), 28)
                        retVal = 1
                    }
                    "QueryServiceStatusEx" -> {
                        argCount = 5
                        if (argU(2) != 0L && memory.isMapped(argU(2))) memory.zeroMemory(argU(2), arg(3).coerceIn(0, 64))
                        retVal = 1
                    }
                    else -> {
                        argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0
                        retVal = 0
                        argsDesc = recordUnstubbed(imp.dllName, fn, argCount)
                    }
                }
            }

            family == "comctl32" -> {
                when (fn) {
                    "InitCommonControls", "Ordinal_17" -> { argCount = 0; retVal = 0 }
                    "InitCommonControlsEx" -> { argCount = 1; retVal = 1 }
                    "Ordinal_380" -> { argCount = 1; retVal = nextGdiPlusObj++ }
                    "Ordinal_392" -> { argCount = 2; retVal = 0 }
                    "SetWindowSubclass", "Ordinal_410" -> { argCount = 4; retVal = 1 }
                    "RemoveWindowSubclass", "Ordinal_412" -> { argCount = 3; retVal = 1 }
                    "DefSubclassProc", "Ordinal_413" -> { argCount = 4; retVal = 0 }
                    "ImageList_Create" -> { argCount = 5; retVal = nextGdiPlusObj++ }
                    "ImageList_Destroy" -> { argCount = 1; retVal = 1 }
                    "ImageList_Add", "ImageList_AddMasked", "ImageList_ReplaceIcon" -> { argCount = 3; retVal = 0 }
                    else -> {
                        argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0
                        retVal = 1
                        argsDesc = recordUnstubbed(imp.dllName, fn, argCount)
                    }
                }
            }

            family == "ole32" -> {
                when (fn) {
                    "CoInitialize", "OleInitialize" -> { argCount = 1; retVal = 0 }
                    "CoInitializeEx" -> { argCount = 2; retVal = 0 }
                    "CoUninitialize", "OleUninitialize" -> { argCount = 0; retVal = 0 }
                    "CoTaskMemAlloc" -> { argCount = 1; retVal = heap.alloc(heap.processHeapHandle, arg(0), true).toInt() }
                    "CoTaskMemFree" -> { argCount = 1; heap.free(heap.processHeapHandle, argU(0)); retVal = 0 }
                    "CoCreateInstance" -> { argCount = 5; retVal = 0x80040154.toInt() } // REGDB_E_CLASSNOTREG
                    "COM_QueryInterface" -> { argCount = 3; if (argU(2) != 0L) memory.writeU32(argU(2), 0); retVal = 0x80004002.toInt() }
                    "COM_AddRef", "COM_Release" -> { argCount = 1; retVal = 1 }
                    "IMalloc_Alloc" -> { argCount = 2; retVal = heap.alloc(heap.processHeapHandle, arg(1), true).toInt() }
                    "IMalloc_Realloc" -> { argCount = 3; retVal = heap.realloc(heap.processHeapHandle, argU(1), arg(2), false).toInt() }
                    "IMalloc_Free" -> { argCount = 2; if (argU(1) != 0L) heap.free(heap.processHeapHandle, argU(1)); retVal = 0 }
                    "IMalloc_GetSize", "IMalloc_DidAlloc" -> { argCount = 2; retVal = -1 }
                    "IMalloc_HeapMinimize" -> { argCount = 1; retVal = 0 }
                    else -> {
                        argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0
                        retVal = 0
                        argsDesc = recordUnstubbed(imp.dllName, fn, argCount)
                    }
                }
            }

            family == "oleaut32" -> {
                fun emitBstr(text: String, outIndex: Int) {
                    val bstr = allocBstr(text)
                    if (argU(outIndex) != 0L) memory.writeU32(argU(outIndex), bstr)
                }
                when (fn) {
                    "SysAllocString", "Ordinal_2" -> {
                        argCount = 1
                        val s = if (argU(0) != 0L) memory.readWString(argU(0)) else ""
                        val blk = heap.alloc(heap.processHeapHandle, 4 + (s.length + 1) * 2, true)
                        memory.writeU32(blk, s.length * 2)
                        memory.writeWString(blk + 4L, s)
                        retVal = (blk + 4L).toInt()
                    }
                    "SysAllocStringLen", "Ordinal_4" -> {
                        argCount = 2
                        val len = arg(1).coerceIn(0, 65536)
                        val blk = heap.alloc(heap.processHeapHandle, 4 + (len + 1) * 2, true)
                        memory.writeU32(blk, len * 2)
                        if (argU(0) != 0L && len > 0) memory.writeWString(blk + 4L, memory.readWString(argU(0), len))
                        retVal = (blk + 4L).toInt()
                    }
                    "SysFreeString", "Ordinal_6" -> {
                        argCount = 1
                        if (argU(0) >= 0x10000L) heap.free(heap.processHeapHandle, argU(0) - 4L)
                        retVal = 0
                    }
                    "SysStringLen", "Ordinal_7" -> {
                        argCount = 1
                        retVal = if (argU(0) >= 0x10000L) memory.readU32(argU(0) - 4L) / 2 else 0
                    }
                    "VariantInit", "Ordinal_8", "VariantClear", "Ordinal_9" -> {
                        argCount = 1
                        if (argU(0) != 0L) memory.zeroMemory(argU(0), 16)
                        retVal = 0
                    }
                    "VarBstrFromBool" -> {
                        argCount = 4
                        emitBstr(if (arg(0) != 0) "True" else "False", 3)
                        retVal = 0 // S_OK
                    }
                    "VarBstrFromI1" -> {
                        argCount = 4
                        emitBstr((arg(0) and 0xFF).toByte().toString(), 3)
                        retVal = 0
                    }
                    "VarBstrFromUI1" -> {
                        argCount = 4
                        emitBstr((arg(0) and 0xFF).toString(), 3)
                        retVal = 0
                    }
                    "VarBstrFromI2" -> {
                        argCount = 4
                        emitBstr((arg(0) and 0xFFFF).toShort().toString(), 3)
                        retVal = 0
                    }
                    "VarBstrFromUI2" -> {
                        argCount = 4
                        emitBstr((arg(0) and 0xFFFF).toString(), 3)
                        retVal = 0
                    }
                    "VarBstrFromI4" -> {
                        argCount = 4
                        emitBstr(arg(0).toString(), 3)
                        retVal = 0
                    }
                    "VarBstrFromUI4" -> {
                        argCount = 4
                        emitBstr(argU(0).toString(), 3)
                        retVal = 0
                    }
                    "VarBstrFromR4" -> {
                        argCount = 4
                        emitBstr(java.lang.Float.intBitsToFloat(arg(0)).toString(), 3)
                        retVal = 0
                    }
                    "VarBstrFromR8" -> {
                        argCount = 5
                        val d = java.lang.Double.longBitsToDouble(memory.readU64(espBase + 4L))
                        emitBstr(d.toString(), 4)
                        retVal = 0
                    }
                    "VarBstrFromDate" -> {
                        argCount = 5
                        val d = java.lang.Double.longBitsToDouble(memory.readU64(espBase + 4L))
                        emitBstr(d.toString(), 4)
                        retVal = 0
                    }
                    "VarBstrFromCy" -> {
                        argCount = 5
                        val cy = memory.readU64(espBase + 4L)
                        emitBstr((cy / 10000.0).toString(), 4)
                        retVal = 0
                    }
                    "VarBstrFromStr" -> {
                        argCount = 4
                        val s = if (argU(0) != 0L) memory.readWString(argU(0)) else ""
                        emitBstr(s, 3)
                        retVal = 0
                    }
                    "VarBstrFromDisp", "VarBstrFromUnknown" -> {
                        argCount = 4
                        emitBstr("", 3)
                        retVal = 0
                    }
                    else -> {
                        argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0
                        retVal = 0
                    }
                }
            }

            family == "shell32" -> {
                when (fn) {
                    "SHGetFolderPathA", "SHGetFolderPathW" -> {
                        argCount = 5
                        val path = resolveCsidlPath(arg(1) and 0xFF)
                        if (argU(4) != 0L) {
                            if (fn.endsWith("W")) memory.writeWString(argU(4), path) else memory.writeCString(argU(4), path)
                        }
                        retVal = 0 // S_OK
                    }
                    "SHGetSpecialFolderPathA", "SHGetSpecialFolderPathW" -> {
                        argCount = 4
                        val path = resolveCsidlPath(arg(2) and 0xFF)
                        if (argU(1) != 0L) {
                            if (fn.endsWith("W")) memory.writeWString(argU(1), path) else memory.writeCString(argU(1), path)
                        }
                        retVal = 1 // TRUE
                    }
                    "SHGetSpecialFolderLocation" -> {
                        argCount = 3
                        val path = resolveCsidlPath(arg(1) and 0xFF)
                        val pidlPtr = argU(2)
                        val bytes = path.toByteArray(Charsets.ISO_8859_1)
                        val mem = heap.alloc(heap.processHeapHandle, 8 + bytes.size + 4, true)
                        val cb = 6 + bytes.size + 1
                        memory.writeU16(mem, cb)
                        memory.writeU32(mem + 2L, 0x5049444C) // "PIDL"
                        memory.writeBytes(mem + 6L, bytes)
                        memory.writeU8(mem + 6L + bytes.size, 0)
                        memory.writeU16(mem + cb.toLong(), 0)
                        if (pidlPtr != 0L) memory.writeU32(pidlPtr, mem.toInt())
                        argsDesc = "csidl=${arg(1)}->\"$path\""
                        retVal = 0 // S_OK
                    }
                    "SHGetPathFromIDListA", "SHGetPathFromIDListW" -> {
                        argCount = 2
                        val pidl = argU(0)
                        val outBuf = argU(1)
                        val path = if (pidl != 0L && memory.isMapped(pidl) && memory.readU32(pidl + 2L) == 0x5049444C) {
                            memory.readCString(pidl + 6L)
                        } else {
                            "C:\\Users\\ExeCore\\Documents"
                        }
                        if (outBuf != 0L && memory.isMapped(outBuf)) {
                            if (fn.endsWith("W")) memory.writeWString(outBuf, path) else memory.writeCString(outBuf, path)
                            retVal = 1
                        } else retVal = 0
                    }
                    "SHGetMalloc" -> {
                        argCount = 1
                        val outPtr = argU(0)
                        if (outPtr != 0L) memory.writeU32(outPtr, ensureShellMallocObject().toInt())
                        retVal = 0 // S_OK
                    }
                    "ILFree" -> {
                        argCount = 1
                        val pidl = argU(0)
                        if (pidl != 0L) heap.free(heap.processHeapHandle, pidl)
                        retVal = 0
                    }
                    "SHChangeNotify" -> { argCount = 4; retVal = 0 }
                    "CommandLineToArgvW" -> {
                        argCount = 2
                        val ptrArr = heap.alloc(heap.processHeapHandle, 8, true)
                        memory.writeU32(ptrArr, moduleNameWAddr.toInt())
                        if (argU(1) != 0L) memory.writeU32(argU(1), 1)
                        retVal = ptrArr.toInt()
                    }
                    "SetCurrentProcessExplicitAppUserModelID" -> { argCount = 1; retVal = 0 }
                    "SHGetKnownFolderPath" -> {
                        argCount = 4
                        val outPtr = argU(3)
                        if (outPtr != 0L) {
                            val s = "C:\\Users\\ExeCore\\Documents"
                            val mem = heap.alloc(heap.processHeapHandle, (s.length + 1) * 2, true)
                            memory.writeWString(mem, s)
                            memory.writeU32(outPtr, mem.toInt())
                        }
                        retVal = 0
                    }
                    "SHGetFileInfoA", "SHGetFileInfoW" -> { argCount = 5; retVal = 1 }
                    "ExtractIconA", "ExtractIconW" -> { argCount = 3; retVal = 0x1001 }
                    "ExtractIconExA", "ExtractIconExW" -> { argCount = 5; retVal = 0 }
                    "SHBrowseForFolderA", "SHBrowseForFolderW" -> { argCount = 1; retVal = 0 }
                    "SHFileOperationA", "SHFileOperationW" -> { argCount = 1; retVal = 0 }
                    "ShellExecuteA", "ShellExecuteW" -> { argCount = 6; retVal = 42 }
                    "ShellExecuteExA", "ShellExecuteExW" -> { argCount = 1; retVal = 1 }
                    "DragAcceptFiles" -> { argCount = 2; retVal = 0 }
                    "DragQueryFileA", "DragQueryFileW" -> { argCount = 4; retVal = 0 }
                    "DragFinish" -> { argCount = 1; retVal = 0 }
                    else -> {
                        argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0
                        retVal = 1
                        argsDesc = recordUnstubbed(imp.dllName, fn, argCount)
                    }
                }
            }

            family == "dwmapi" -> {
                when (fn) {
                    "DwmIsCompositionEnabled" -> { argCount = 1; if (argU(0) != 0L) memory.writeU32(argU(0), 0); retVal = 0 }
                    else -> { argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0; retVal = 0 }
                }
            }

            family == "gdiplus" -> {
                when (fn) {
                    "GdiplusStartup" -> { argCount = 3; if (argU(0) != 0L) memory.writeU32(argU(0), 1); retVal = 0 }
                    "GdiplusShutdown" -> { argCount = 1; retVal = 0 }
                    "GdipAlloc" -> { argCount = 1; retVal = heap.alloc(heap.processHeapHandle, arg(0), true).toInt() }
                    "GdipFree" -> { argCount = 1; heap.free(heap.processHeapHandle, argU(0)); retVal = 0 }
                    "GdipCreateFromHDC", "GdipGetImageGraphicsContext", "GdipCloneImage" -> {
                        argCount = 2; if (argU(1) != 0L) memory.writeU32(argU(1), nextGdiPlusObj++); retVal = 0
                    }
                    "GdipCreatePen1" -> { argCount = 4; if (argU(3) != 0L) memory.writeU32(argU(3), nextGdiPlusObj++); retVal = 0 }
                    "GdipCreateSolidFill" -> { argCount = 2; if (argU(1) != 0L) memory.writeU32(argU(1), nextGdiPlusObj++); retVal = 0 }
                    "GdipCreateBitmapFromScan0" -> { argCount = 6; if (argU(5) != 0L) memory.writeU32(argU(5), nextGdiPlusObj++); retVal = 0 }
                    "GdipCreateBitmapFromHBITMAP" -> {
                        argCount = 3; if (argU(2) != 0L) memory.writeU32(argU(2), nextGdiPlusObj++); retVal = 0
                    }
                    "GdipCreateHBITMAPFromBitmap" -> {
                        // GdipCreateHBITMAPFromBitmap(GpBitmap* bitmap, HBITMAP* hbmReturn, ARGB background)
                        argCount = 3; if (argU(1) != 0L) memory.writeU32(argU(1), nextGdiPlusObj++); retVal = 0
                    }
                    "GdipCreateBitmapFromStream", "GdipLoadImageFromStream" -> {
                        argCount = 2; if (argU(1) != 0L) memory.writeU32(argU(1), nextGdiPlusObj++); retVal = 0
                    }
                    "GdipCreateBitmapFromResource" -> {
                        argCount = 3; if (argU(2) != 0L) memory.writeU32(argU(2), nextGdiPlusObj++); retVal = 0
                    }
                    "GdipDisposeImage", "GdipDeleteGraphics", "GdipDeletePen", "GdipDeleteBrush" -> {
                        argCount = 1; retVal = 0
                    }
                    "GdipCloneBitmapAreaI" -> { argCount = 7; if (argU(6) != 0L) memory.writeU32(argU(6), nextGdiPlusObj++); retVal = 0 }
                    "GdipGetImageWidth", "GdipGetImageHeight" -> { argCount = 2; if (argU(1) != 0L) memory.writeU32(argU(1), 16); retVal = 0 }
                    else -> { argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0; retVal = 0 }
                }
            }

            family == "uxtheme" -> {
                when (fn) {
                    "OpenThemeData" -> { argCount = 2; retVal = 0x42000001 }
                    "CloseThemeData" -> { argCount = 1; retVal = 0 }
                    "IsThemeActive", "IsAppThemed" -> { argCount = 0; retVal = 1 }
                    else -> { argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0; retVal = 0 }
                }
            }

            dll.startsWith("rpcrt4") -> {
                when (fn) {
                    "UuidCreate" -> {
                        argCount = 1
                        val out = argU(0)
                        if (out != 0L) for (i in 0 until 16) memory.writeU8(out + i, prng.nextInt(256))
                        retVal = 0
                    }
                    "UuidToStringW" -> {
                        argCount = 2
                        val p = heap.alloc(heap.processHeapHandle, 80, true)
                        memory.writeWString(p, "12345678-1234-4123-8123-123456789abc")
                        if (argU(1) != 0L) memory.writeU32(argU(1), p.toInt())
                        retVal = 0
                    }
                    "RpcStringFreeA", "RpcStringFreeW" -> {
                        argCount = 1
                        if (argU(0) != 0L) heap.free(heap.processHeapHandle, memory.readU32(argU(0)).toLong() and 0xFFFFFFFFL)
                        retVal = 0
                    }
                    else -> { argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0; retVal = 0 }
                }
            }

            family == "shlwapi" -> {
                when (fn) {
                    "PathFindFileNameA", "PathFindFileNameW" -> {
                        argCount = 1
                        val p = argU(0)
                        if (p == 0L) {
                            retVal = 0
                        } else if (fn.endsWith("W")) {
                            val s = memory.readWString(p)
                            val idx = maxOf(s.lastIndexOf('\\'), s.lastIndexOf('/'))
                            retVal = (p + if (idx >= 0) (idx + 1) * 2L else 0L).toInt()
                        } else {
                            val s = memory.readCString(p)
                            val idx = maxOf(s.lastIndexOf('\\'), s.lastIndexOf('/'))
                            retVal = (p + if (idx >= 0) (idx + 1).toLong() else 0L).toInt()
                        }
                    }
                    "PathFindExtensionA", "PathFindExtensionW" -> {
                        argCount = 1
                        val p = argU(0)
                        if (p == 0L) {
                            retVal = 0
                        } else if (fn.endsWith("W")) {
                            val s = memory.readWString(p)
                            val slash = maxOf(s.lastIndexOf('\\'), s.lastIndexOf('/'))
                            val dot = s.lastIndexOf('.')
                            retVal = (p + (if (dot > slash) dot else s.length) * 2L).toInt()
                        } else {
                            val s = memory.readCString(p)
                            val slash = maxOf(s.lastIndexOf('\\'), s.lastIndexOf('/'))
                            val dot = s.lastIndexOf('.')
                            retVal = (p + (if (dot > slash) dot else s.length).toLong()).toInt()
                        }
                    }
                    "PathRemoveFileSpecA", "PathRemoveFileSpecW" -> {
                        argCount = 1
                        val p = argU(0)
                        val isW = fn.endsWith("W")
                        if (p != 0L) {
                            val s = if (isW) memory.readWString(p) else memory.readCString(p)
                            val slash = maxOf(s.lastIndexOf('\\'), s.lastIndexOf('/'))
                            if (slash >= 0) {
                                val next = if (slash <= 2 && s.length >= 2 && s[1] == ':') s.substring(0, slash + 1) else s.substring(0, slash)
                                if (isW) memory.writeWString(p, next) else memory.writeCString(p, next)
                                retVal = 1
                            } else retVal = 0
                        } else retVal = 0
                    }
                    "PathAppendA", "PathAppendW" -> {
                        argCount = 2
                        val dst = argU(0); val more = argU(1)
                        val isW = fn.endsWith("W")
                        if (dst != 0L && more != 0L) {
                            val base = (if (isW) memory.readWString(dst) else memory.readCString(dst)).trimEnd('\\', '/')
                            val sub = (if (isW) memory.readWString(more) else memory.readCString(more)).trimStart('\\', '/')
                            val joined = if (base.isEmpty()) sub else if (sub.isEmpty()) base else "$base\\$sub"
                            if (isW) memory.writeWString(dst, joined) else memory.writeCString(dst, joined)
                            retVal = 1
                        } else retVal = 0
                    }
                    "PathCombineA", "PathCombineW" -> {
                        argCount = 3
                        val dst = argU(0); val dPtr = argU(1); val fPtr = argU(2)
                        val isW = fn.endsWith("W")
                        if (dst != 0L) {
                            val d = if (dPtr == 0L) "" else (if (isW) memory.readWString(dPtr) else memory.readCString(dPtr)).trimEnd('\\', '/')
                            val f = if (fPtr == 0L) "" else (if (isW) memory.readWString(fPtr) else memory.readCString(fPtr)).trimStart('\\', '/')
                            val joined = if (d.isEmpty()) f else if (f.isEmpty()) d else "$d\\$f"
                            if (isW) memory.writeWString(dst, joined) else memory.writeCString(dst, joined)
                        }
                        retVal = dst.toInt()
                    }
                    "PathFileExistsA", "PathFileExistsW" -> {
                        argCount = 1
                        val p = if (fn.endsWith("W")) memory.readWString(argU(0)) else memory.readCString(argU(0))
                        retVal = if (vfs.getEntry(p) != null) 1 else 0
                    }
                    "SHRegGetValueA", "SHRegGetValueW" -> { argCount = 7; retVal = 2 }
                    "StrCpyNW" -> {
                        argCount = 3
                        val dst = argU(0); val src = argU(1); val maxN = arg(2).coerceAtLeast(1)
                        if (dst != 0L && src != 0L) memory.writeWString(dst, memory.readWString(src).take(maxN - 1))
                        retVal = dst.toInt()
                    }
                    "StrCatBuffW" -> {
                        argCount = 3
                        val dst = argU(0); val src = argU(1); val maxN = arg(2).coerceAtLeast(1)
                        if (dst != 0L && src != 0L) {
                            memory.writeWString(dst, (memory.readWString(dst) + memory.readWString(src)).take(maxN - 1))
                        }
                        retVal = dst.toInt()
                    }
                    "StrDupW" -> {
                        argCount = 1
                        val s = if (argU(0) != 0L) memory.readWString(argU(0)) else ""
                        val buf = heap.alloc(heap.processHeapHandle, (s.length + 1) * 2, true)
                        memory.writeWString(buf, s)
                        retVal = buf.toInt()
                    }
                    "StrCmpIW", "StrCmpLogicalW" -> {
                        argCount = 2
                        val a = memory.readWString(argU(0))
                        val b = memory.readWString(argU(1))
                        retVal = a.compareTo(b, ignoreCase = true).coerceIn(-1, 1)
                    }
                    "StrCmpNIW" -> {
                        argCount = 3
                        val n = arg(2).coerceAtLeast(0)
                        val a = memory.readWString(argU(0)).take(n)
                        val b = memory.readWString(argU(1)).take(n)
                        retVal = a.compareTo(b, ignoreCase = true).coerceIn(-1, 1)
                    }
                    "GetDpiForMonitor" -> {
                        argCount = 4
                        if (argU(2) != 0L && memory.isMapped(argU(2))) memory.writeU32(argU(2), 96)
                        if (argU(3) != 0L && memory.isMapped(argU(3))) memory.writeU32(argU(3), 96)
                        retVal = 0 // S_OK
                    }
                    "GetScaleFactorForMonitor" -> {
                        argCount = 2
                        if (argU(1) != 0L && memory.isMapped(argU(1))) memory.writeU32(argU(1), 100)
                        retVal = 0
                    }
                    "SetProcessDpiAwareness" -> { argCount = 1; retVal = 0 }
                    "GetProcessDpiAwareness" -> {
                        argCount = 2
                        if (argU(1) != 0L && memory.isMapped(argU(1))) memory.writeU32(argU(1), 1)
                        retVal = 0
                    }
                    else -> {
                        argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0
                        retVal = 0
                        argsDesc = recordUnstubbed(imp.dllName, fn, argCount)
                    }
                }
            }

            family == "version" -> {
                when (fn) {
                    "GetFileVersionInfoSizeA", "GetFileVersionInfoSizeW", "GetFileVersionInfoSizeExW" -> {
                        argCount = if (fn.contains("Ex")) 3 else 2
                        val img = loadedImage
                        val ver = if (img != null) {
                            PeResourceReader.findResource(
                                memory,
                                img,
                                PeResourceReader.ResourceKey.Id(16), // RT_VERSION
                                PeResourceReader.ResourceKey.Id(1)
                            )
                        } else null
                        val sz = ver?.size ?: 0
                        val outHandle = if (fn.contains("Ex")) argU(2) else argU(1)
                        if (outHandle != 0L) memory.writeU32(outHandle, 0)
                        retVal = sz
                    }
                    "GetFileVersionInfoA", "GetFileVersionInfoW", "GetFileVersionInfoExW" -> {
                        argCount = if (fn.contains("Ex")) 5 else 4
                        val img = loadedImage
                        val ver = if (img != null) {
                            PeResourceReader.findResource(
                                memory,
                                img,
                                PeResourceReader.ResourceKey.Id(16),
                                PeResourceReader.ResourceKey.Id(1)
                            )
                        } else null
                        val lenIdx = if (fn.contains("Ex")) 3 else 2
                        val dstIdx = if (fn.contains("Ex")) 4 else 3
                        val dst = argU(dstIdx)
                        val maxLen = arg(lenIdx)
                        if (ver != null && dst != 0L && maxLen > 0) {
                            val toCopy = minOf(ver.size, maxLen)
                            memory.writeBytes(dst, memory.readBytes(ver.dataVa, toCopy))
                            retVal = 1
                        } else retVal = 0
                    }
                    "VerQueryValueA", "VerQueryValueW" -> {
                        argCount = 4
                        val pBlock = argU(0); val subPtr = argU(1); val outBufPtr = argU(2); val outLenPtr = argU(3)
                        val sub = if (subPtr == 0L) "" else if (fn.endsWith("W")) memory.readWString(subPtr) else memory.readCString(subPtr)
                        var ok = 0
                        if (pBlock != 0L && outBufPtr != 0L && memory.isMapped(pBlock)) {
                            if (sub == "\\") {
                                var foundVa = 0L
                                for (off in 0 until 256 step 4) {
                                    if (memory.isMapped(pBlock + off + 4) && memory.readU32(pBlock + off) == 0xFEEF04BD.toInt()) {
                                        foundVa = pBlock + off
                                        break
                                    }
                                }
                                if (foundVa != 0L) {
                                    memory.writeU32(outBufPtr, foundVa.toInt())
                                    if (outLenPtr != 0L) memory.writeU32(outLenPtr, 52)
                                    ok = 1
                                }
                            } else if (sub.equals("\\VarFileInfo\\Translation", ignoreCase = true)) {
                                val blk = heap.alloc(heap.processHeapHandle, 4, false)
                                memory.writeU32(blk, 0x04B00409)
                                memory.writeU32(outBufPtr, blk.toInt())
                                if (outLenPtr != 0L) memory.writeU32(outLenPtr, 4)
                                ok = 1
                            }
                        }
                        retVal = ok
                    }
                    else -> { argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0; retVal = 0 }
                }
            }

            family == "dinput" -> {
                when (fn) {
                    "DirectInputCreateA", "DirectInputCreateW", "DirectInputCreateEx", "DirectInput8Create" -> {
                        argCount = if (fn.endsWith("Ex") || fn == "DirectInput8Create") 5 else 4
                        val ppOut = if (fn == "DirectInput8Create") argU(3) else argU(2)
                        if (ppOut != 0L && memory.isMapped(ppOut)) memory.writeU32(ppOut, 0)
                        retVal = 0x80004005.toInt() // E_FAIL -> clean Win32 mouse/kbd fallback
                    }
                    else -> {
                        argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0
                        retVal = 0x80004005.toInt()
                    }
                }
            }

            family == "dsound" -> {
                when (fn) {
                    "DirectSoundCreate", "DirectSoundCreate8" -> {
                        argCount = 3
                        val ppOut = argU(1)
                        val dsObj = ensureDirectSoundComObject()
                        if (ppOut != 0L && memory.isMapped(ppOut)) memory.writeU32(ppOut, dsObj.toInt())
                        retVal = 0 // DS_OK
                        argsDesc = "ds=0x${hex32(dsObj)}"
                    }
                    "DirectSoundCaptureCreate" -> {
                        argCount = 3
                        val ppOut = argU(1)
                        if (ppOut != 0L && memory.isMapped(ppOut)) memory.writeU32(ppOut, 0)
                        retVal = 0x80004005.toInt()
                    }
                    "DirectSoundEnumerateA", "DirectSoundEnumerateW",
                    "DirectSoundCaptureEnumerateA", "DirectSoundCaptureEnumerateW" -> {
                        argCount = 2
                        retVal = 0
                    }
                    "IDirectSound::QueryInterface" -> {
                        argCount = 3
                        val ppOut = argU(2)
                        if (ppOut != 0L && memory.isMapped(ppOut)) memory.writeU32(ppOut, arg(0))
                        retVal = 0
                    }
                    "IDirectSound::AddRef" -> { argCount = 1; retVal = 1 }
                    "IDirectSound::Release" -> { argCount = 1; retVal = 0 }
                    "IDirectSound::CreateSoundBuffer" -> {
                        argCount = 4 // this, lpcDSBufferDesc, lplpDirectSoundBuffer, pUnkOuter
                        val descVa = argU(1)
                        val ppOut = argU(2)
                        if (descVa == 0L || !memory.isMapped(descVa) || ppOut == 0L || !memory.isMapped(ppOut)) {
                            retVal = 0x80070057.toInt() // DSERR_INVALIDPARAM
                        } else {
                            val dsFlags = memory.readU32(descVa + 4L)
                            val isPrimary = (dsFlags and 0x00000001) != 0
                            var bufBytes = memory.readU32(descVa + 8L)
                            if (bufBytes <= 0) bufBytes = if (isPrimary) 32768 else 4096
                            val wfxPtr = memory.readU32(descVa + 16L).toLong() and 0xFFFFFFFFL
                            var channels = 2
                            var sampleRate = 22050
                            var bitsPerSample = 16
                            if (wfxPtr != 0L && memory.isMapped(wfxPtr)) {
                                channels = memory.readU16(wfxPtr + 2L).coerceIn(1, 2)
                                sampleRate = memory.readU32(wfxPtr + 4L).coerceIn(8000, 96000)
                                bitsPerSample = memory.readU16(wfxPtr + 14L).let { if (it <= 8) 8 else 16 }
                            }
                            val alignedSize = ((bufBytes.coerceIn(4096, 2 * 1024 * 1024) + 4095) / 4096) * 4096L
                            val guestBufVa = memory.allocateDynamic(
                                nextDsBufGuestVa,
                                alignedSize,
                                VirtualMemory.PROT_RW,
                                "DSBufferPCM"
                            )
                            nextDsBufGuestVa += alignedSize
                            val bufState = audio.createDirectSoundBuffer(
                                isPrimary = isPrimary,
                                bufferBytes = bufBytes.coerceIn(if (isPrimary) 4096 else 256, 2 * 1024 * 1024),
                                guestBufferVa = guestBufVa,
                                sampleRate = sampleRate,
                                channels = channels,
                                bitsPerSample = bitsPerSample
                            )
                            val vtbl = ensureDirectSoundBufferVtbl()
                            val comObj = heap.alloc(heap.processHeapHandle, 16, true)
                            memory.writeU32(comObj + 0L, vtbl.toInt())
                            memory.writeU32(comObj + 4L, bufState.id)
                            memory.writeU32(ppOut, comObj.toInt())
                            retVal = 0 // DS_OK
                            argsDesc = "id=${bufState.id}, bytes=${bufState.bufferBytes}, ${sampleRate}Hz/${channels}ch/${bitsPerSample}b"
                        }
                    }
                    "IDirectSound::GetCaps" -> {
                        argCount = 2
                        val capsVa = argU(1)
                        if (capsVa != 0L && memory.isMapped(capsVa)) {
                            memory.zeroMemory(capsVa, 96)
                            memory.writeU32(capsVa + 0L, 96)
                            memory.writeU32(capsVa + 4L, 0x00000FFF)
                            memory.writeU32(capsVa + 8L, 8000)
                            memory.writeU32(capsVa + 12L, 96000)
                            memory.writeU32(capsVa + 16L, 1)
                            memory.writeU32(capsVa + 20L, 32)
                            memory.writeU32(capsVa + 24L, 32)
                            memory.writeU32(capsVa + 28L, 32)
                        }
                        retVal = 0
                    }
                    "IDirectSound::DuplicateSoundBuffer" -> {
                        argCount = 3
                        val origVa = argU(1)
                        val ppOut = argU(2)
                        val origId = if (origVa != 0L && memory.isMapped(origVa)) memory.readU32(origVa + 4L) else 0
                        val orig = audio.getDirectSoundBuffer(origId)
                        if (orig != null && ppOut != 0L && memory.isMapped(ppOut)) {
                            val dup = audio.createDirectSoundBuffer(
                                isPrimary = orig.isPrimary,
                                bufferBytes = orig.bufferBytes,
                                guestBufferVa = orig.guestBufferVa,
                                sampleRate = orig.sampleRate,
                                channels = orig.channels,
                                bitsPerSample = orig.bitsPerSample
                            )
                            audio.writeDirectSoundSpan(dup.id, 0, orig.backingBytes, orig.bufferBytes)
                            val vtbl = ensureDirectSoundBufferVtbl()
                            val comObj = heap.alloc(heap.processHeapHandle, 16, true)
                            memory.writeU32(comObj + 0L, vtbl.toInt())
                            memory.writeU32(comObj + 4L, dup.id)
                            memory.writeU32(ppOut, comObj.toInt())
                            retVal = 0
                        } else {
                            retVal = 0x80070057.toInt()
                        }
                    }
                    "IDirectSound::SetCooperativeLevel" -> { argCount = 3; retVal = 0 }
                    "IDirectSound::Compact" -> { argCount = 1; retVal = 0 }
                    "IDirectSound::GetSpeakerConfig" -> {
                        argCount = 2
                        if (argU(1) != 0L && memory.isMapped(argU(1))) memory.writeU32(argU(1), 2) // DSSPEAKER_STEREO
                        retVal = 0
                    }
                    "IDirectSound::SetSpeakerConfig" -> { argCount = 2; retVal = 0 }
                    "IDirectSound::Initialize" -> { argCount = 2; retVal = 0 }
                    "IDirectSoundBuffer::QueryInterface" -> {
                        argCount = 3
                        if (argU(2) != 0L && memory.isMapped(argU(2))) memory.writeU32(argU(2), arg(0))
                        retVal = 0
                    }
                    "IDirectSoundBuffer::AddRef" -> { argCount = 1; retVal = 1 }
                    "IDirectSoundBuffer::Release" -> {
                        argCount = 1
                        val thisVa = argU(0)
                        val bufId = if (thisVa != 0L && memory.isMapped(thisVa)) memory.readU32(thisVa + 4L) else 0
                        audio.releaseDirectSoundBuffer(bufId)
                        retVal = 0
                    }
                    "IDirectSoundBuffer::GetCaps" -> {
                        argCount = 2
                        val thisVa = argU(0)
                        val capsVa = argU(1)
                        val bufId = if (thisVa != 0L && memory.isMapped(thisVa)) memory.readU32(thisVa + 4L) else 0
                        val buf = audio.getDirectSoundBuffer(bufId)
                        if (buf != null && capsVa != 0L && memory.isMapped(capsVa)) {
                            memory.zeroMemory(capsVa, 20)
                            memory.writeU32(capsVa + 0L, 20)
                            memory.writeU32(capsVa + 4L, if (buf.isPrimary) 0x00000001 else 0x000080E0)
                            memory.writeU32(capsVa + 8L, buf.bufferBytes)
                        }
                        retVal = 0
                    }
                    "IDirectSoundBuffer::GetCurrentPosition" -> {
                        argCount = 3
                        val thisVa = argU(0)
                        val bufId = if (thisVa != 0L && memory.isMapped(thisVa)) memory.readU32(thisVa + 4L) else 0
                        val (playPos, writePos) = audio.getDirectSoundPosition(bufId)
                        if (argU(1) != 0L && memory.isMapped(argU(1))) memory.writeU32(argU(1), playPos)
                        if (argU(2) != 0L && memory.isMapped(argU(2))) memory.writeU32(argU(2), writePos)
                        retVal = 0
                    }
                    "IDirectSoundBuffer::GetFormat" -> {
                        argCount = 4
                        val thisVa = argU(0)
                        val bufId = if (thisVa != 0L && memory.isMapped(thisVa)) memory.readU32(thisVa + 4L) else 0
                        val buf = audio.getDirectSoundBuffer(bufId)
                        val wfxVa = argU(1)
                        val sizeAlloc = arg(2)
                        val outWritten = argU(3)
                        if (buf != null) {
                            if (wfxVa != 0L && memory.isMapped(wfxVa) && sizeAlloc >= 16) {
                                memory.writeU16(wfxVa + 0L, 1) // WAVE_FORMAT_PCM
                                memory.writeU16(wfxVa + 2L, buf.channels)
                                memory.writeU32(wfxVa + 4L, buf.sampleRate)
                                memory.writeU32(wfxVa + 8L, buf.bytesPerSec)
                                memory.writeU16(wfxVa + 12L, buf.blockAlign)
                                memory.writeU16(wfxVa + 14L, buf.bitsPerSample)
                                if (sizeAlloc >= 18) memory.writeU16(wfxVa + 16L, 0)
                            }
                            if (outWritten != 0L && memory.isMapped(outWritten)) memory.writeU32(outWritten, 18)
                        }
                        retVal = 0
                    }
                    "IDirectSoundBuffer::GetVolume" -> {
                        argCount = 2
                        val thisVa = argU(0)
                        val bufId = if (thisVa != 0L && memory.isMapped(thisVa)) memory.readU32(thisVa + 4L) else 0
                        val buf = audio.getDirectSoundBuffer(bufId)
                        if (argU(1) != 0L && memory.isMapped(argU(1))) memory.writeU32(argU(1), buf?.volumeMillibels ?: 0)
                        retVal = 0
                    }
                    "IDirectSoundBuffer::GetPan" -> {
                        argCount = 2
                        val thisVa = argU(0)
                        val bufId = if (thisVa != 0L && memory.isMapped(thisVa)) memory.readU32(thisVa + 4L) else 0
                        val buf = audio.getDirectSoundBuffer(bufId)
                        if (argU(1) != 0L && memory.isMapped(argU(1))) memory.writeU32(argU(1), buf?.panMillibels ?: 0)
                        retVal = 0
                    }
                    "IDirectSoundBuffer::GetFrequency" -> {
                        argCount = 2
                        val thisVa = argU(0)
                        val bufId = if (thisVa != 0L && memory.isMapped(thisVa)) memory.readU32(thisVa + 4L) else 0
                        val buf = audio.getDirectSoundBuffer(bufId)
                        if (argU(1) != 0L && memory.isMapped(argU(1))) memory.writeU32(argU(1), buf?.sampleRate ?: 22050)
                        retVal = 0
                    }
                    "IDirectSoundBuffer::GetStatus" -> {
                        argCount = 2
                        val thisVa = argU(0)
                        val bufId = if (thisVa != 0L && memory.isMapped(thisVa)) memory.readU32(thisVa + 4L) else 0
                        val buf = audio.getDirectSoundBuffer(bufId)
                        val st = if (buf != null && buf.playing) {
                            1 or (if (buf.looping) 4 else 0)
                        } else 0
                        if (argU(1) != 0L && memory.isMapped(argU(1))) memory.writeU32(argU(1), st)
                        retVal = 0
                    }
                    "IDirectSoundBuffer::Initialize" -> { argCount = 3; retVal = 0 }
                    "IDirectSoundBuffer::Lock" -> {
                        argCount = 8 // this, offset, bytes, ppv1, pdw1, ppv2, pdw2, flags
                        val thisVa = argU(0)
                        val bufId = if (thisVa != 0L && memory.isMapped(thisVa)) memory.readU32(thisVa + 4L) else 0
                        val buf = audio.getDirectSoundBuffer(bufId)
                        if (buf == null) {
                            retVal = 0x80070057.toInt()
                        } else {
                            val flags = arg(7)
                            val offsetRaw = if ((flags and 0x01) != 0) {
                                audio.getDirectSoundPosition(bufId).second
                            } else {
                                arg(1)
                            }
                            val reqBytes = if ((flags and 0x02) != 0) {
                                buf.bufferBytes
                            } else {
                                arg(2).coerceIn(0, buf.bufferBytes)
                            }
                            val start = ((offsetRaw % buf.bufferBytes) + buf.bufferBytes) % buf.bufferBytes
                            val part1 = kotlin.math.min(reqBytes, buf.bufferBytes - start)
                            val part2 = reqBytes - part1
                            val ppv1 = argU(3); val pdw1 = argU(4)
                            val ppv2 = argU(5); val pdw2 = argU(6)
                            if (ppv1 != 0L && memory.isMapped(ppv1)) memory.writeU32(ppv1, (buf.guestBufferVa + start).toInt())
                            if (pdw1 != 0L && memory.isMapped(pdw1)) memory.writeU32(pdw1, part1)
                            if (ppv2 != 0L && memory.isMapped(ppv2)) memory.writeU32(ppv2, if (part2 > 0) buf.guestBufferVa.toInt() else 0)
                            if (pdw2 != 0L && memory.isMapped(pdw2)) memory.writeU32(pdw2, part2)
                            retVal = 0
                        }
                    }
                    "IDirectSoundBuffer::Unlock" -> {
                        argCount = 5 // this, pv1, dw1, pv2, dw2
                        val thisVa = argU(0)
                        val bufId = if (thisVa != 0L && memory.isMapped(thisVa)) memory.readU32(thisVa + 4L) else 0
                        val buf = audio.getDirectSoundBuffer(bufId)
                        if (buf != null) {
                            val pv1 = argU(1); val dw1 = arg(2)
                            val pv2 = argU(3); val dw2 = arg(4)
                            if (pv1 != 0L && dw1 > 0 && memory.isMapped(pv1)) {
                                val off1 = ((pv1 - buf.guestBufferVa).toInt()).coerceIn(0, buf.bufferBytes - 1)
                                val len1 = dw1.coerceIn(0, buf.bufferBytes)
                                val span1 = ByteArray(len1) { i -> memory.readU8(pv1 + i).toByte() }
                                audio.writeDirectSoundSpan(bufId, off1, span1, len1)
                            }
                            if (pv2 != 0L && dw2 > 0 && memory.isMapped(pv2)) {
                                val off2 = ((pv2 - buf.guestBufferVa).toInt()).coerceIn(0, buf.bufferBytes - 1)
                                val len2 = dw2.coerceIn(0, buf.bufferBytes)
                                val span2 = ByteArray(len2) { i -> memory.readU8(pv2 + i).toByte() }
                                audio.writeDirectSoundSpan(bufId, off2, span2, len2)
                            }
                        }
                        retVal = 0
                    }
                    "IDirectSoundBuffer::Play" -> {
                        argCount = 4
                        val thisVa = argU(0)
                        val bufId = if (thisVa != 0L && memory.isMapped(thisVa)) memory.readU32(thisVa + 4L) else 0
                        val looping = (arg(3) and 1) != 0
                        audio.playDirectSoundBuffer(bufId, looping)
                        retVal = 0
                    }
                    "IDirectSoundBuffer::Stop" -> {
                        argCount = 1
                        val thisVa = argU(0)
                        val bufId = if (thisVa != 0L && memory.isMapped(thisVa)) memory.readU32(thisVa + 4L) else 0
                        audio.stopDirectSoundBuffer(bufId)
                        retVal = 0
                    }
                    "IDirectSoundBuffer::SetCurrentPosition" -> {
                        argCount = 2
                        val thisVa = argU(0)
                        val bufId = if (thisVa != 0L && memory.isMapped(thisVa)) memory.readU32(thisVa + 4L) else 0
                        audio.setDirectSoundCursor(bufId, arg(1))
                        retVal = 0
                    }
                    "IDirectSoundBuffer::SetFormat" -> {
                        argCount = 2
                        val thisVa = argU(0)
                        val bufId = if (thisVa != 0L && memory.isMapped(thisVa)) memory.readU32(thisVa + 4L) else 0
                        val wfxPtr = argU(1)
                        if (wfxPtr != 0L && memory.isMapped(wfxPtr)) {
                            val ch = memory.readU16(wfxPtr + 2L).coerceIn(1, 2)
                            val sr = memory.readU32(wfxPtr + 4L).coerceIn(8000, 96000)
                            val bps = memory.readU16(wfxPtr + 14L).let { if (it <= 8) 8 else 16 }
                            audio.setDirectSoundFormat(bufId, sr, ch, bps)
                        }
                        retVal = 0
                    }
                    "IDirectSoundBuffer::SetVolume" -> {
                        argCount = 2
                        val thisVa = argU(0)
                        val bufId = if (thisVa != 0L && memory.isMapped(thisVa)) memory.readU32(thisVa + 4L) else 0
                        audio.setDirectSoundVolume(bufId, arg(1))
                        retVal = 0
                    }
                    "IDirectSoundBuffer::SetPan" -> {
                        argCount = 2
                        val thisVa = argU(0)
                        val bufId = if (thisVa != 0L && memory.isMapped(thisVa)) memory.readU32(thisVa + 4L) else 0
                        audio.setDirectSoundPan(bufId, arg(1))
                        retVal = 0
                    }
                    "IDirectSoundBuffer::SetFrequency" -> {
                        argCount = 2
                        val thisVa = argU(0)
                        val bufId = if (thisVa != 0L && memory.isMapped(thisVa)) memory.readU32(thisVa + 4L) else 0
                        audio.setDirectSoundFrequency(bufId, arg(1))
                        retVal = 0
                    }
                    "IDirectSoundBuffer::Restore" -> { argCount = 1; retVal = 0 }
                    else -> {
                        argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 1
                        retVal = 0
                    }
                }
            }

            family == "winmm" -> {
                when (fn) {
                    "timeGetTime" -> { argCount = 0; retVal = (System.currentTimeMillis() - startTimeMs).toInt() }
                    "timeBeginPeriod", "timeEndPeriod" -> { argCount = 1; retVal = 0 }
                    "PlaySoundA", "PlaySoundW" -> { argCount = 3; retVal = 1 }
                    "waveOutGetNumDevs" -> { argCount = 0; retVal = 1 }
                    "waveOutGetDevCapsA", "waveOutGetDevCapsW" -> {
                        argCount = 3
                        val capsPtr = argU(1)
                        val cb = arg(2)
                        val isW = fn.endsWith("W")
                        if (capsPtr != 0L && memory.isMapped(capsPtr) && cb >= 52) {
                            memory.zeroMemory(capsPtr, cb.coerceAtMost(128))
                            memory.writeU16(capsPtr + 0L, 1) // wMid
                            memory.writeU16(capsPtr + 2L, 1) // wPid
                            memory.writeU32(capsPtr + 4L, 0x0100) // vDriverVersion
                            val name = "ExeCore Audio Mixer"
                            if (isW && cb >= 84) {
                                memory.writeWString(capsPtr + 8L, name.take(31))
                                memory.writeU32(capsPtr + 72L, 0x0FFF)
                                memory.writeU16(capsPtr + 76L, 2)
                                memory.writeU16(capsPtr + 78L, 0)
                                memory.writeU32(capsPtr + 80L, 0x000C)
                            } else {
                                memory.writeCString(capsPtr + 8L, name.take(31))
                                memory.writeU32(capsPtr + 40L, 0x0FFF)
                                memory.writeU16(capsPtr + 44L, 2)
                                memory.writeU16(capsPtr + 46L, 0)
                                memory.writeU32(capsPtr + 48L, 0x000C)
                            }
                        }
                        retVal = 0
                    }
                    "waveOutOpen" -> {
                        argCount = 6 // phwo, uDeviceID, pwfx, dwCallback, dwInstance, fdwOpen
                        val phwo = argU(0)
                        val wfxPtr = argU(2)
                        val cbTarget = arg(3)
                        val fdwOpen = arg(5)
                        var channels = 2
                        var sampleRate = 22050
                        var bitsPerSample = 16
                        if (wfxPtr != 0L && memory.isMapped(wfxPtr)) {
                            channels = memory.readU16(wfxPtr + 2L).coerceIn(1, 2)
                            sampleRate = memory.readU32(wfxPtr + 4L).coerceIn(8000, 96000)
                            bitsPerSample = memory.readU16(wfxPtr + 14L).let { if (it <= 8) 8 else 16 }
                        }
                        if ((fdwOpen and 0x0001) != 0) {
                            retVal = 0 // WAVE_FORMAT_QUERY
                        } else {
                            val hWave = audio.openWaveOut(sampleRate, channels, bitsPerSample)
                            if (phwo != 0L && memory.isMapped(phwo)) memory.writeU32(phwo, hWave)
                            waveOutCallbacks[hWave] = cbTarget to fdwOpen
                            if ((fdwOpen and 0x00070000) == 0x00010000 && cbTarget != 0) {
                                display.postMessage(cbTarget, 0x03BB, hWave, 0) // MM_WOM_OPEN
                            }
                            retVal = 0
                            argsDesc = "hwo=0x${hex32(hWave.toLong())}, ${sampleRate}Hz/${channels}ch/${bitsPerSample}b"
                        }
                    }
                    "waveOutPrepareHeader" -> {
                        argCount = 3
                        val pwh = argU(1)
                        if (pwh != 0L && memory.isMapped(pwh)) {
                            val flags = memory.readU32(pwh + 16L)
                            memory.writeU32(pwh + 16L, flags or 0x02) // WHDR_PREPARED
                        }
                        retVal = 0
                    }
                    "waveOutUnprepareHeader" -> {
                        argCount = 3
                        val pwh = argU(1)
                        if (pwh != 0L && memory.isMapped(pwh)) {
                            val flags = memory.readU32(pwh + 16L)
                            memory.writeU32(pwh + 16L, flags and 0x02.inv())
                        }
                        retVal = 0
                    }
                    "waveOutWrite" -> {
                        argCount = 3
                        val hwo = arg(0)
                        val pwh = argU(1)
                        if (pwh != 0L && memory.isMapped(pwh)) {
                            val lpData = memory.readU32(pwh + 0L).toLong() and 0xFFFFFFFFL
                            val dwLen = memory.readU32(pwh + 4L).coerceIn(0, 1024 * 1024)
                            val pcm = if (lpData != 0L && dwLen > 0 && memory.isMapped(lpData)) {
                                ByteArray(dwLen) { idx -> memory.readU8(lpData + idx).toByte() }
                            } else ByteArray(0)
                            audio.submitWaveOutBuffer(hwo, pwh, pcm)
                            memory.writeU32(pwh + 16L, 0x03) // WHDR_DONE | WHDR_PREPARED
                            val cb = waveOutCallbacks[hwo]
                            if (cb != null && (cb.second and 0x00070000) == 0x00010000 && cb.first != 0) {
                                display.postMessage(cb.first, 0x03BD, hwo, pwh.toInt()) // MM_WOM_DONE
                            }
                            retVal = 0
                        } else {
                            retVal = 5 // MMSYSERR_INVALHANDLE
                        }
                    }
                    "waveOutReset" -> {
                        argCount = 1
                        val hwo = arg(0)
                        retVal = if (audio.resetWaveOut(hwo)) 0 else 5
                    }
                    "waveOutClose" -> {
                        argCount = 1
                        val hwo = arg(0)
                        val cb = waveOutCallbacks.remove(hwo)
                        if (cb != null && (cb.second and 0x00070000) == 0x00010000 && cb.first != 0) {
                            display.postMessage(cb.first, 0x03BC, hwo, 0) // MM_WOM_CLOSE
                        }
                        retVal = if (audio.closeWaveOut(hwo)) 0 else 5
                    }
                    "waveOutPause" -> { argCount = 1; retVal = if (audio.pauseWaveOut(arg(0), true)) 0 else 5 }
                    "waveOutRestart" -> { argCount = 1; retVal = if (audio.pauseWaveOut(arg(0), false)) 0 else 5 }
                    "waveOutGetPosition" -> {
                        argCount = 3 // hwo, pmmt, cbmmt
                        val hwo = arg(0)
                        val pmmt = argU(1)
                        if (pmmt != 0L && memory.isMapped(pmmt)) {
                            val wType = memory.readU32(pmmt + 0L)
                            if (wType == 2) { // TIME_SAMPLES
                                memory.writeU32(pmmt + 4L, audio.getWaveOutPositionSamples(hwo).toInt())
                            } else { // TIME_BYTES (4)
                                memory.writeU32(pmmt + 0L, 4)
                                memory.writeU32(pmmt + 4L, audio.getWaveOutPositionBytes(hwo).toInt())
                            }
                        }
                        retVal = 0
                    }
                    "waveOutGetVolume" -> {
                        argCount = 2
                        if (argU(1) != 0L && memory.isMapped(argU(1))) {
                            memory.writeU32(argU(1), audio.getWaveOutVolume(arg(0)))
                        }
                        retVal = 0
                    }
                    "waveOutSetVolume" -> {
                        argCount = 2
                        retVal = if (audio.setWaveOutVolume(arg(0), arg(1))) 0 else 5
                    }
                    "joyGetNumDevs" -> { argCount = 0; retVal = 0 }
                    "joyGetPos", "joyGetPosEx" -> { argCount = 2; retVal = 165 } // JOYERR_NOCANDO
                    "joyGetDevCapsA", "joyGetDevCapsW" -> { argCount = 3; retVal = 165 }
                    else -> { argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0; retVal = 0 }
                }
            }

            family == "imm32" -> {
                when (fn) {
                    "ImmGetContext" -> { argCount = 1; retVal = 0 }
                    "ImmReleaseContext" -> { argCount = 2; retVal = 1 }
                    "ImmAssociateContext" -> { argCount = 2; retVal = 0 }
                    "ImmDisableIME" -> { argCount = 1; retVal = 1 }
                    else -> { argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0; retVal = 0 }
                }
            }

            family == "msimg32" -> {
                when (fn) {
                    "GradientFill" -> { argCount = 6; retVal = 1 }
                    "TransparentBlt", "AlphaBlend" -> { argCount = 11; retVal = 1 }
                    else -> { argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0; retVal = 0 }
                }
            }

            family == "netapi32" -> {
                when (fn) {
                    "NetWkstaGetInfo" -> {
                        argCount = 3
                        val level = arg(1); val outPtr = argU(2)
                        if (level == 100 || level == 101 || level == 102) {
                            val buf = heap.alloc(heap.processHeapHandle, 128, true)
                            val compAddr = buf + 32L
                            val domAddr = buf + 64L
                            val rootAddr = buf + 96L
                            memory.writeWString(compAddr, "EXECORE-PC")
                            memory.writeWString(domAddr, "WORKGROUP")
                            memory.writeWString(rootAddr, "C:\\Windows")
                            memory.writeU32(buf + 0, 500)            // wki100_platform_id = PLATFORM_ID_NT
                            memory.writeU32(buf + 4, compAddr.toInt())
                            memory.writeU32(buf + 8, domAddr.toInt())
                            memory.writeU32(buf + 12, 10)            // wki100_ver_major
                            memory.writeU32(buf + 16, 0)             // wki100_ver_minor
                            if (level >= 101) memory.writeU32(buf + 20, rootAddr.toInt())
                            if (level >= 102) memory.writeU32(buf + 24, 1)
                            if (outPtr != 0L) memory.writeU32(outPtr, buf.toInt())
                            retVal = 0 // NERR_Success
                        } else {
                            if (outPtr != 0L) memory.writeU32(outPtr, 0)
                            retVal = 124 // ERROR_INVALID_LEVEL
                        }
                    }
                    "NetServerGetInfo" -> {
                        argCount = 3
                        val level = arg(1); val outPtr = argU(2)
                        if (level == 100 || level == 101 || level == 102) {
                            val buf = heap.alloc(heap.processHeapHandle, 160, true)
                            val nameAddr = buf + 32L
                            val commentAddr = buf + 64L
                            memory.writeWString(nameAddr, "EXECORE-PC")
                            memory.writeWString(commentAddr, "ExeCore Win32 Node")
                            memory.writeU32(buf + 0, 500)
                            memory.writeU32(buf + 4, nameAddr.toInt())
                            if (level >= 101) {
                                memory.writeU32(buf + 8, 10)
                                memory.writeU32(buf + 12, 0)
                                memory.writeU32(buf + 16, 0x00001003) // SV_TYPE_WORKSTATION | SV_TYPE_SERVER | SV_TYPE_NT
                                memory.writeU32(buf + 20, commentAddr.toInt())
                            }
                            if (outPtr != 0L) memory.writeU32(outPtr, buf.toInt())
                            retVal = 0
                        } else {
                            if (outPtr != 0L) memory.writeU32(outPtr, 0)
                            retVal = 124
                        }
                    }
                    "NetWkstaUserGetInfo" -> {
                        argCount = 3
                        val level = arg(1); val outPtr = argU(2)
                        if (level == 0 || level == 1) {
                            val buf = heap.alloc(heap.processHeapHandle, 128, true)
                            val userAddr = buf + 32L; val domAddr = buf + 64L
                            memory.writeWString(userAddr, "ExeCore")
                            memory.writeWString(domAddr, "EXECORE-PC")
                            memory.writeU32(buf + 0, userAddr.toInt())
                            if (level == 1) {
                                memory.writeU32(buf + 4, domAddr.toInt())
                                memory.writeU32(buf + 8, domAddr.toInt())
                                memory.writeU32(buf + 12, domAddr.toInt())
                            }
                            if (outPtr != 0L) memory.writeU32(outPtr, buf.toInt())
                            retVal = 0
                        } else {
                            if (outPtr != 0L) memory.writeU32(outPtr, 0)
                            retVal = 124
                        }
                    }
                    "NetGetJoinInformation" -> {
                        argCount = 3
                        val buf = heap.alloc(heap.processHeapHandle, 64, true)
                        memory.writeWString(buf, "WORKGROUP")
                        if (argU(1) != 0L) memory.writeU32(argU(1), buf.toInt())
                        if (argU(2) != 0L) memory.writeU32(argU(2), 2) // NetSetupWorkgroupName
                        retVal = 0
                    }
                    "NetApiBufferAllocate" -> {
                        argCount = 2
                        val blk = heap.alloc(heap.processHeapHandle, arg(0).coerceAtLeast(1), true)
                        if (argU(1) != 0L) memory.writeU32(argU(1), blk.toInt())
                        retVal = 0
                    }
                    "NetApiBufferReallocate" -> {
                        argCount = 3
                        val blk = heap.realloc(heap.processHeapHandle, argU(0), arg(1).coerceAtLeast(1), true)
                        if (argU(2) != 0L) memory.writeU32(argU(2), blk.toInt())
                        retVal = 0
                    }
                    "NetApiBufferSize" -> {
                        argCount = 2
                        if (argU(1) != 0L) memory.writeU32(argU(1), heap.sizeOf(heap.processHeapHandle, argU(0)).coerceAtLeast(0))
                        retVal = 0
                    }
                    "NetApiBufferFree" -> {
                        argCount = 1
                        if (argU(0) >= 0x10000L) heap.free(heap.processHeapHandle, argU(0))
                        retVal = 0
                    }
                    else -> {
                        argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0
                        retVal = 50 // ERROR_NOT_SUPPORTED (do not claim NERR_Success=0)
                    }
                }
            }

            family == "secur32" -> {
                when (fn) {
                    "GetUserNameExA", "GetUserNameExW" -> {
                        argCount = 3
                        val u = "EXECORE-PC\\ExeCore"; val isW = fn.endsWith("W")
                        if (argU(1) != 0L) {
                            if (isW) memory.writeWString(argU(1), u) else memory.writeCString(argU(1), u)
                        }
                        if (argU(2) != 0L) memory.writeU32(argU(2), u.length)
                        retVal = 1
                    }
                    "GetComputerObjectNameA", "GetComputerObjectNameW" -> {
                        argCount = 3
                        val c = "EXECORE-PC"; val isW = fn.endsWith("W")
                        if (argU(1) != 0L) {
                            if (isW) memory.writeWString(argU(1), c) else memory.writeCString(argU(1), c)
                        }
                        if (argU(2) != 0L) memory.writeU32(argU(2), c.length)
                        retVal = 1
                    }
                    else -> { argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0; retVal = 0 }
                }
            }

            family == "userenv" -> {
                when (fn) {
                    "GetUserProfileDirectoryA", "GetUserProfileDirectoryW" -> {
                        argCount = 3
                        val p = "C:\\Users\\ExeCore"
                        if (argU(1) != 0L) {
                            if (fn.endsWith("W")) memory.writeWString(argU(1), p) else memory.writeCString(argU(1), p)
                        }
                        if (argU(2) != 0L) memory.writeU32(argU(2), p.length + 1)
                        retVal = 1
                    }
                    "GetProfilesDirectoryA", "GetProfilesDirectoryW" -> {
                        argCount = 2
                        val p = "C:\\Users"
                        if (argU(0) != 0L) {
                            if (fn.endsWith("W")) memory.writeWString(argU(0), p) else memory.writeCString(argU(0), p)
                        }
                        if (argU(1) != 0L) memory.writeU32(argU(1), p.length + 1)
                        retVal = 1
                    }
                    else -> { argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0; retVal = 1 }
                }
            }

            family == "powrprof" -> {
                when (fn) {
                    "PowerDeterminePlatformRole" -> { argCount = 0; retVal = 1 }
                    "CallNtPowerInformation" -> { argCount = 5; retVal = 0 }
                    "GetPwrCapabilities" -> { argCount = 1; if (argU(0) != 0L) memory.zeroMemory(argU(0), 76); retVal = 1 }
                    else -> { argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0; retVal = 0 }
                }
            }

            family == "psapi" -> {
                when (fn) {
                    "EnumProcesses" -> { argCount = 3; if (argU(0) != 0L) memory.writeU32(argU(0), 1004); if (argU(2) != 0L) memory.writeU32(argU(2), 4); retVal = 1 }
                    "EnumProcessModules" -> { argCount = 4; if (argU(1) != 0L) memory.writeU32(argU(1), (loadedImage?.actualImageBase ?: 0x00400000L).toInt()); if (argU(3) != 0L) memory.writeU32(argU(3), 4); retVal = 1 }
                    "GetModuleBaseNameA", "GetModuleBaseNameW", "GetModuleFileNameExA", "GetModuleFileNameExW" -> {
                        argCount = 4
                        val s = loadedImage?.parsed?.fileName ?: "app.exe"
                        val buf = argU(2); val maxN = arg(3).coerceAtLeast(1)
                        val cut = s.take(maxN - 1)
                        if (buf != 0L) if (fn.endsWith("W")) memory.writeWString(buf, cut) else memory.writeCString(buf, cut)
                        retVal = cut.length
                    }
                    "GetProcessMemoryInfo" -> {
                        argCount = 3
                        val p = argU(1)
                        if (p != 0L) {
                            memory.zeroMemory(p, 40)
                            memory.writeU32(p + 0, 40)
                            memory.writeU32(p + 8, 16 * 1024 * 1024)
                            memory.writeU32(p + 12, 16 * 1024 * 1024)
                        }
                        retVal = 1
                    }
                    else -> { argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0; retVal = 0 }
                }
            }

            family == "wtsapi32" -> {
                when (fn) {
                    "WTSQuerySessionInformationA", "WTSQuerySessionInformationW" -> {
                        argCount = 5
                        val infoClass = arg(2); val outPtr = argU(3); val bytesPtr = argU(4)
                        val isW = fn.endsWith("W")
                        if (infoClass == 4) { // WTSSessionId
                            val b = heap.alloc(heap.processHeapHandle, 4, true)
                            memory.writeU32(b, 1)
                            if (outPtr != 0L) memory.writeU32(outPtr, b.toInt())
                            if (bytesPtr != 0L) memory.writeU32(bytesPtr, 4)
                        } else {
                            val txt = if (infoClass == 5) "ExeCore" else "EXECORE-PC"
                            val b = heap.alloc(heap.processHeapHandle, 64, true)
                            if (isW) memory.writeWString(b, txt) else memory.writeCString(b, txt)
                            if (outPtr != 0L) memory.writeU32(outPtr, b.toInt())
                            if (bytesPtr != 0L) memory.writeU32(bytesPtr, (txt.length + 1) * if (isW) 2 else 1)
                        }
                        retVal = 1
                    }
                    "WTSFreeMemory" -> { argCount = 1; if (argU(0) >= 0x10000L) heap.free(heap.processHeapHandle, argU(0)); retVal = 0 }
                    "WTSRegisterSessionNotification" -> { argCount = 2; retVal = 1 }
                    "WTSUnRegisterSessionNotification" -> { argCount = 1; retVal = 1 }
                    else -> { argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0; retVal = 0 }
                }
            }

            family == "crypt32" -> {
                when (fn) {
                    "BCryptGenRandom" -> {
                        argCount = 4
                        val buf = argU(1); val len = arg(2).coerceIn(0, 4096)
                        if (buf != 0L) for (i in 0 until len) memory.writeU8(buf + i, prng.nextInt(256))
                        retVal = 0
                    }
                    "BCryptOpenAlgorithmProvider" -> { argCount = 4; if (argU(0) != 0L) memory.writeU32(argU(0), 0x44000020); retVal = 0 }
                    "BCryptCloseAlgorithmProvider" -> { argCount = 2; retVal = 0 }
                    else -> { argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0; retVal = 0 }
                }
            }

            family == "ws2_32" -> {
                val wsaFn = when (fn) {
                    "Ordinal_1" -> "accept"
                    "Ordinal_2" -> "bind"
                    "Ordinal_3" -> "closesocket"
                    "Ordinal_4" -> "connect"
                    "Ordinal_5" -> "getpeername"
                    "Ordinal_6" -> "getsockname"
                    "Ordinal_7" -> "getsockopt"
                    "Ordinal_8" -> "htonl"
                    "Ordinal_9" -> "htons"
                    "Ordinal_10" -> "inet_addr"
                    "Ordinal_11" -> "inet_ntoa"
                    "Ordinal_12" -> "ioctlsocket"
                    "Ordinal_13" -> "listen"
                    "Ordinal_14" -> "ntohl"
                    "Ordinal_15" -> "ntohs"
                    "Ordinal_16" -> "recv"
                    "Ordinal_17" -> "recvfrom"
                    "Ordinal_18" -> "select"
                    "Ordinal_19" -> "send"
                    "Ordinal_20" -> "sendto"
                    "Ordinal_21" -> "setsockopt"
                    "Ordinal_22" -> "shutdown"
                    "Ordinal_23" -> "socket"
                    "Ordinal_51" -> "gethostbyaddr"
                    "Ordinal_52" -> "gethostbyname"
                    "Ordinal_53" -> "getprotobyname"
                    "Ordinal_54" -> "getprotobynumber"
                    "Ordinal_55" -> "getservbyname"
                    "Ordinal_56" -> "getservbyport"
                    "Ordinal_57" -> "gethostname"
                    "Ordinal_101" -> "WSAAsyncSelect"
                    "Ordinal_111" -> "WSAGetLastError"
                    "Ordinal_112" -> "WSASetLastError"
                    "Ordinal_115" -> "WSAStartup"
                    "Ordinal_116" -> "WSACleanup"
                    "Ordinal_151" -> "__WSAFDIsSet"
                    else -> fn
                }
                when (wsaFn) {
                    "WSAStartup" -> {
                        argCount = 2
                        val reqVer = arg(0) and 0xFFFF
                        val wsaPtr = argU(1)
                        if (wsaPtr != 0L && memory.isMapped(wsaPtr)) {
                            memory.zeroMemory(wsaPtr, 400)
                            memory.writeU16(wsaPtr + 0, if (reqVer != 0) reqVer else 0x0202)
                            memory.writeU16(wsaPtr + 2, 0x0202)
                            memory.writeCString(wsaPtr + 4, "WinSock 2.0")
                            memory.writeCString(wsaPtr + 261, "Running")
                            memory.writeU16(wsaPtr + 390, 32767)
                            memory.writeU16(wsaPtr + 392, 65467)
                        }
                        wsaLastError = 0
                        retVal = 0
                    }
                    "WSACleanup" -> { argCount = 0; wsaLastError = 0; retVal = 0 }
                    "WSAGetLastError" -> { argCount = 0; retVal = wsaLastError }
                    "WSASetLastError" -> { argCount = 1; wsaLastError = arg(0); retVal = 0 }
                    "htons", "ntohs" -> {
                        argCount = 1
                        val v = arg(0) and 0xFFFF
                        retVal = ((v and 0xFF) shl 8) or ((v ushr 8) and 0xFF)
                    }
                    "htonl", "ntohl" -> {
                        argCount = 1
                        val v = arg(0)
                        retVal = ((v and 0xFF) shl 24) or ((v and 0xFF00) shl 8) or
                            ((v ushr 8) and 0xFF00) or ((v ushr 24) and 0xFF)
                    }
                    "inet_addr" -> {
                        argCount = 1
                        val s = memory.readCString(argU(0)).trim()
                        val parts = s.split('.')
                        retVal = if (parts.size == 4 && parts.all { it.toIntOrNull() in 0..255 }) {
                            val p = parts.map { it.toInt() }
                            p[0] or (p[1] shl 8) or (p[2] shl 16) or (p[3] shl 24)
                        } else -1
                    }
                    "inet_ntoa" -> {
                        argCount = 1
                        val a = arg(0)
                        val ip = "${a and 0xFF}.${(a ushr 8) and 0xFF}.${(a ushr 16) and 0xFF}.${(a ushr 24) and 0xFF}"
                        if (wsaAddrBuffer == 0L) wsaAddrBuffer = heap.alloc(heap.processHeapHandle, 64, true)
                        memory.writeCString(wsaAddrBuffer, ip)
                        retVal = wsaAddrBuffer.toInt()
                    }
                    "gethostname" -> {
                        argCount = 2
                        val buf = argU(0); val len = arg(1).coerceAtLeast(1)
                        val name = "EXECORE-PC".take(len - 1)
                        if (buf != 0L && memory.isMapped(buf)) memory.writeCString(buf, name)
                        retVal = 0
                    }
                    "WSAAsyncSelect", "WSAEventSelect", "setsockopt", "getsockopt", "ioctlsocket", "shutdown", "closesocket", "bind", "listen", "getsockname", "getpeername" -> {
                        argCount = Win32ApiRegistry.lookupStdcallArgCount(family, wsaFn) ?: 1
                        retVal = 0
                    }
                    "socket" -> { argCount = 3; retVal = 0x5200 }
                    "connect", "send", "recv", "sendto", "recvfrom", "accept", "select", "getaddrinfo", "GetAddrInfoW", "gethostbyname", "gethostbyaddr", "getprotobyname", "getservbyname" -> {
                        argCount = Win32ApiRegistry.lookupStdcallArgCount(family, wsaFn) ?: 3
                        wsaLastError = if (wsaFn == "recv" || wsaFn == "recvfrom") 10035 else 10061 // WSAEWOULDBLOCK / WSAECONNREFUSED
                        retVal = if (wsaFn.startsWith("get")) 0 else -1
                    }
                    "WSACreateEvent" -> { argCount = 0; retVal = 0x5201 }
                    "WSACloseEvent", "WSASetEvent", "WSAResetEvent" -> { argCount = 1; retVal = 1 }
                    "__WSAFDIsSet" -> { argCount = 2; retVal = 0 }
                    else -> {
                        argCount = Win32ApiRegistry.lookupStdcallArgCount(family, wsaFn)
                            ?: Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0
                        retVal = 0
                    }
                }
            }

            family == "comdlg32" || family == "hhctrl" || family == "winspool" ||
            family == "mpr" || family == "dbghelp" -> {
                argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0
                retVal = 0
            }

            else -> {
                argCount = Win32ApiRegistry.lookupStdcallArgCount(family, fn) ?: 0
                retVal = 0
                argsDesc = recordUnstubbed(imp.dllName, fn, argCount)
            }
            }
        }
    }

    private fun writeMsgStruct(ptr: Long, m: VirtualDisplayServer.WinMessage) {
        memory.writeU32(ptr + 0, m.hwnd)
        memory.writeU32(ptr + 4, m.msg)
        memory.writeU32(ptr + 8, m.wParam)
        memory.writeU32(ptr + 12, m.lParam)
        memory.writeU32(ptr + 16, m.timeMs)
        memory.writeU32(ptr + 20, 0)
        memory.writeU32(ptr + 24, 0)
    }

    private fun decodeGlPixelsToArgb(w: Int, h: Int, format: Int, type: Int, ptr: Long): IntArray? {
        if (type != 0x1401 && type != 0x8035 && type != 0x8367) return null // GL_UNSIGNED_BYTE / REV
        val bpp = when (format) {
            0x1908, 0x80E1 -> 4 // GL_RGBA / GL_BGRA
            0x1907, 0x80E0 -> 3 // GL_RGB / GL_BGR
            0x190A -> 2         // GL_LUMINANCE_ALPHA
            0x1909, 0x1906 -> 1 // GL_LUMINANCE / GL_ALPHA
            else -> return null
        }
        val rowPixels = if (glPixelUnpackRowLength > 0) glPixelUnpackRowLength else w
        val rowBytes = rowPixels * bpp
        val totalRead = (h - 1).toLong() * rowBytes + w.toLong() * bpp
        if (totalRead <= 0L || totalRead > 8_388_608L) return null
        val raw = memory.readBytes(ptr, totalRead.toInt())
        val out = IntArray(w * h)
        var dst = 0
        for (y in 0 until h) {
            val rowStart = y * rowBytes
            for (x in 0 until w) {
                val p = rowStart + x * bpp
                val argb = when (format) {
                    0x1908 -> {
                        val r = raw[p].toInt() and 0xFF
                        val g = raw[p + 1].toInt() and 0xFF
                        val b = raw[p + 2].toInt() and 0xFF
                        val a = raw[p + 3].toInt() and 0xFF
                        (a shl 24) or (r shl 16) or (g shl 8) or b
                    }
                    0x80E1 -> {
                        val b = raw[p].toInt() and 0xFF
                        val g = raw[p + 1].toInt() and 0xFF
                        val r = raw[p + 2].toInt() and 0xFF
                        val a = raw[p + 3].toInt() and 0xFF
                        (a shl 24) or (r shl 16) or (g shl 8) or b
                    }
                    0x1907 -> {
                        val r = raw[p].toInt() and 0xFF
                        val g = raw[p + 1].toInt() and 0xFF
                        val b = raw[p + 2].toInt() and 0xFF
                        (0xFF shl 24) or (r shl 16) or (g shl 8) or b
                    }
                    0x80E0 -> {
                        val b = raw[p].toInt() and 0xFF
                        val g = raw[p + 1].toInt() and 0xFF
                        val r = raw[p + 2].toInt() and 0xFF
                        (0xFF shl 24) or (r shl 16) or (g shl 8) or b
                    }
                    0x190A -> {
                        val lum = raw[p].toInt() and 0xFF
                        val a = raw[p + 1].toInt() and 0xFF
                        (a shl 24) or (lum shl 16) or (lum shl 8) or lum
                    }
                    0x1906 -> {
                        val a = raw[p].toInt() and 0xFF
                        (a shl 24) or 0x00FFFFFF
                    }
                    else -> {
                        val lum = raw[p].toInt() and 0xFF
                        (0xFF shl 24) or (lum shl 16) or (lum shl 8) or lum
                    }
                }
                out[dst++] = argb
            }
        }
        return out
    }

    private fun writeWin32FindDataA(ptr: Long, file: VirtualFileSystem.VfsFile) {
        if (ptr == 0L || !memory.isMapped(ptr)) return
        memory.zeroMemory(ptr, 320)
        val attrs = if (file.isDirectory) 0x10 else 0x80 // FILE_ATTRIBUTE_DIRECTORY / NORMAL
        val ft = (file.modifiedTimeMs + 11644473600000L) * 10000L
        memory.writeU32(ptr + 0, attrs)
        memory.writeU64(ptr + 4, ft)
        memory.writeU64(ptr + 12, ft)
        memory.writeU64(ptr + 20, ft)
        memory.writeU32(ptr + 28, 0) // nFileSizeHigh
        memory.writeU32(ptr + 32, file.data.size) // nFileSizeLow
        memory.writeCString(ptr + 44, file.displayName.take(255))
    }

    private fun writeWin32FindDataW(ptr: Long, file: VirtualFileSystem.VfsFile) {
        if (ptr == 0L || !memory.isMapped(ptr)) return
        memory.zeroMemory(ptr, 592)
        val attrs = if (file.isDirectory) 0x10 else 0x80
        val ft = (file.modifiedTimeMs + 11644473600000L) * 10000L
        memory.writeU32(ptr + 0, attrs)
        memory.writeU64(ptr + 4, ft)
        memory.writeU64(ptr + 12, ft)
        memory.writeU64(ptr + 20, ft)
        memory.writeU32(ptr + 28, 0) // nFileSizeHigh
        memory.writeU32(ptr + 32, file.data.size) // nFileSizeLow
        memory.writeWString(ptr + 44, file.displayName.take(259))
    }

    private fun allocBstr(text: String): Int {
        val blk = heap.alloc(heap.processHeapHandle, 4 + (text.length + 1) * 2, true)
        memory.writeU32(blk, text.length * 2)
        memory.writeWString(blk + 4L, text)
        return (blk + 4L).toInt()
    }

    private fun formatCPrintf(fmt: String, varargBaseAddr: Long): String =
        formatCPrintfCore(fmt, varargBaseAddr, wideDefault = false)

    private fun ensureD3d9ComObject(): Long {
        if (d3d9ObjAddr != 0L) return d3d9ObjAddr
        val mem = memory.allocateDynamic(0x70100000L, 4096L, VirtualMemory.PROT_RW, "IDirect3D9_COM")
        val vtbl = mem + 64L
        memory.writeU32(mem, vtbl.toInt())

        val slots = mapOf(
            0 to "IDirect3D9::QueryInterface",
            1 to "IDirect3D9::AddRef",
            2 to "IDirect3D9::Release",
            4 to "IDirect3D9::GetAdapterCount",
            16 to "IDirect3D9::CreateDevice"
        )
        for (i in 0 until 24) {
            val stub = 0x70010000L + i * 4L
            val name = slots[i] ?: "IDirect3D9::Method$i"
            stubMap[stub] = ImportedFunction("d3d9.dll", name, null, i, 0L, 0L, stub)
            memory.writeU32(vtbl + i * 4L, stub.toInt())
        }
        d3d9ObjAddr = mem
        return mem
    }

    private fun ensureD3d9DeviceComObject(): Long {
        if (d3d9DeviceAddr != 0L) return d3d9DeviceAddr
        val mem = memory.allocateDynamic(0x70110000L, 4096L, VirtualMemory.PROT_RW, "IDirect3DDevice9_COM")
        val vtbl = mem + 64L
        memory.writeU32(mem, vtbl.toInt())

        val slots = mapOf(
            2 to "IDirect3DDevice9::Release",
            17 to "IDirect3DDevice9::Present",
            41 to "IDirect3DDevice9::BeginScene",
            42 to "IDirect3DDevice9::EndScene",
            43 to "IDirect3DDevice9::Clear",
            57 to "IDirect3DDevice9::SetRenderState",
            83 to "IDirect3DDevice9::DrawPrimitiveUP",
            89 to "IDirect3DDevice9::SetFVF"
        )
        for (i in 0 until 120) {
            val stub = 0x70011000L + i * 4L
            val name = slots[i] ?: "IDirect3DDevice9::Method$i"
            stubMap[stub] = ImportedFunction("d3d9.dll", name, null, i, 0L, 0L, stub)
            memory.writeU32(vtbl + i * 4L, stub.toInt())
        }
        d3d9DeviceAddr = mem
        return mem
    }

    private fun ensureDirectSoundComObject(): Long {
        if (dsoundObjAddr != 0L) return dsoundObjAddr
        val mem = memory.allocateDynamic(0x70120000L, 4096L, VirtualMemory.PROT_RW, "IDirectSound_COM")
        val vtbl = mem + 64L
        memory.writeU32(mem, vtbl.toInt())

        val slots = mapOf(
            0 to "IDirectSound::QueryInterface",
            1 to "IDirectSound::AddRef",
            2 to "IDirectSound::Release",
            3 to "IDirectSound::CreateSoundBuffer",
            4 to "IDirectSound::GetCaps",
            5 to "IDirectSound::DuplicateSoundBuffer",
            6 to "IDirectSound::SetCooperativeLevel",
            7 to "IDirectSound::Compact",
            8 to "IDirectSound::GetSpeakerConfig",
            9 to "IDirectSound::SetSpeakerConfig",
            10 to "IDirectSound::Initialize"
        )
        for (i in 0 until 16) {
            val stub = 0x70012000L + i * 4L
            val name = slots[i] ?: "IDirectSound::Method$i"
            stubMap[stub] = ImportedFunction("dsound.dll", name, null, i, 0L, 0L, stub)
            memory.writeU32(vtbl + i * 4L, stub.toInt())
        }
        dsoundObjAddr = mem
        return mem
    }

    private fun ensureDirectSoundBufferVtbl(): Long {
        if (dsoundBufVtblAddr != 0L) return dsoundBufVtblAddr
        val vtbl = memory.allocateDynamic(0x70130000L, 4096L, VirtualMemory.PROT_RW, "IDirectSoundBuffer_VTBL")
        val slots = mapOf(
            0 to "IDirectSoundBuffer::QueryInterface",
            1 to "IDirectSoundBuffer::AddRef",
            2 to "IDirectSoundBuffer::Release",
            3 to "IDirectSoundBuffer::GetCaps",
            4 to "IDirectSoundBuffer::GetCurrentPosition",
            5 to "IDirectSoundBuffer::GetFormat",
            6 to "IDirectSoundBuffer::GetVolume",
            7 to "IDirectSoundBuffer::GetPan",
            8 to "IDirectSoundBuffer::GetFrequency",
            9 to "IDirectSoundBuffer::GetStatus",
            10 to "IDirectSoundBuffer::Initialize",
            11 to "IDirectSoundBuffer::Lock",
            12 to "IDirectSoundBuffer::Play",
            13 to "IDirectSoundBuffer::SetCurrentPosition",
            14 to "IDirectSoundBuffer::SetFormat",
            15 to "IDirectSoundBuffer::SetVolume",
            16 to "IDirectSoundBuffer::SetPan",
            17 to "IDirectSoundBuffer::SetFrequency",
            18 to "IDirectSoundBuffer::Stop",
            19 to "IDirectSoundBuffer::Unlock",
            20 to "IDirectSoundBuffer::Restore"
        )
        for (i in 0 until 24) {
            val stub = 0x70013000L + i * 4L
            val name = slots[i] ?: "IDirectSoundBuffer::Method$i"
            stubMap[stub] = ImportedFunction("dsound.dll", name, null, i, 0L, 0L, stub)
            memory.writeU32(vtbl + i * 4L, stub.toInt())
        }
        dsoundBufVtblAddr = vtbl
        return vtbl
    }

    private fun probeAndAttachMuiFallback(hModule: Int, moduleFileName: String) {
        val baseName = moduleFileName.substringAfterLast('\\').substringAfterLast('/')
        if (baseName.isEmpty() || baseName.endsWith(".mui", ignoreCase = true)) return
        val muiFileName = "$baseName.mui"
        val candidatePaths = listOf(
            "C:\\Users\\ExeCore\\en-US\\$muiFileName",
            "C:\\Windows\\System32\\en-US\\$muiFileName",
            "C:\\Temp\\en-US\\$muiFileName",
            "C:\\Users\\ExeCore\\$muiFileName",
            "C:\\Temp\\$muiFileName"
        )
        var muiBytes: ByteArray? = null
        for (p in candidatePaths) {
            val found = vfs.getFileBytes(p)
            if (found != null && found.size >= 64) {
                muiBytes = found
                break
            }
        }
        if (muiBytes == null) {
            val match = vfs.getAllEntries().firstOrNull {
                !it.isDirectory && it.displayName.equals(muiFileName, ignoreCase = true) && it.data.size >= 64
            }
            muiBytes = match?.data
        }
        if (muiBytes != null) {
            runCatching {
                val parsedMui = PeLoader.parse(muiFileName, muiBytes)
                val loadedMui = PeLoader.loadResourceModule(parsedMui, memory, 0x68000000L)
                muiFallbackImages[hModule] = loadedMui
            }
        }
    }

    private fun resolveResourceTargetImages(hModuleArg: Int): List<LoadedPeImage> {
        val primary = loadedImage
        val primaryHandle = primary?.actualImageBase?.toInt() ?: 0
        val effectiveHandle = if (hModuleArg == 0) primaryHandle else hModuleArg
        val out = ArrayList<LoadedPeImage>(4)
        moduleImages[effectiveHandle]?.let { out.add(it) }
        muiFallbackImages[effectiveHandle]?.let { out.add(it) }
        if (primary != null && primary !in out) out.add(primary)
        muiFallbackImages[primaryHandle]?.let { if (it !in out) out.add(it) }
        return out
    }

    private fun cleanDllName(dllName: String): String =
        dllName.lowercase().substringAfterLast('\\').substringAfterLast('/').let {
            if (it.contains('.')) it else "$it.dll"
        }

    private fun findVfsDllBytes(dllName: String): ByteArray? {
        val clean = cleanDllName(dllName)
        return vfs.getFileBytes(dllName)
            ?: vfs.getFileBytes("C:\\Users\\ExeCore\\$clean")
            ?: vfs.getFileBytes("C:\\Windows\\System32\\$clean")
            ?: vfs.getFileBytes("C:\\Windows\\System32\\en-US\\$clean")
            ?: vfs.getAllEntries().firstOrNull {
                !it.isDirectory && it.displayName.equals(clean, ignoreCase = true) && it.data.size >= 64
            }?.data
    }

    private fun resolveCrtDataImportAddress(imp: ImportedFunction): Long? {
        if (Win32ApiRegistry.normalizeDllFamily(imp.dllName) != "msvcrt") return null
        return when (imp.functionName) {
            "_acmdln" -> crtAcmdlnAddr
            "_wcmdln" -> crtWcmdlnAddr
            "__argc" -> crtArgcAddr
            "__argv" -> crtArgvAddr
            "__wargv" -> crtWargvAddr
            "_environ" -> crtEnvAddr
            "_wenviron" -> crtWenvAddr
            "_commode" -> crtCommodeAddr
            "_fmode" -> crtFmodeAddr
            "_adjust_fdiv" -> crtAdjustFdivAddr
            "__mb_cur_max" -> crtMbCurMaxAddr
            "_pctype" -> crtPctypePtrAddr
            "_iob" -> crtIobAddr
            "_HUGE" -> crtHugeAddr
            "??_7type_info@@6B@" -> crtTypeInfoVtblAddr
            else -> null
        }
    }

    private fun allocateDynamicStub(imp: ImportedFunction): Long {
        val stub = nextDynamicStub
        nextDynamicStub += 4L
        if (!memory.isMapped(stub)) {
            memory.mapRegion(stub and 0xFFFFF000L, 0x10000L, VirtualMemory.PROT_RX, "Win32DynamicStubs")
        }
        memory.writeU8(stub, 0xC3)
        stubMap[stub] = imp
        return stub
    }

    private fun resolveExportAddress(
        dllImage: LoadedPeImage,
        funcName: String?,
        ordinal: Int?,
        depth: Int = 0
    ): Long? {
        if (depth > 8) return null
        val exp = when {
            funcName != null ->
                dllImage.parsed.exports.firstOrNull { it.name == funcName }
                    ?: dllImage.parsed.exports.firstOrNull { it.name.equals(funcName, ignoreCase = true) }
            ordinal != null ->
                dllImage.parsed.exports.firstOrNull { it.ordinal == ordinal }
            else -> null
        } ?: return null

        val fwd = exp.forwarderName
        if (fwd != null) {
            val dotIdx = fwd.indexOf('.')
            if (dotIdx > 0 && dotIdx + 1 < fwd.length) {
                val targetDll = fwd.substring(0, dotIdx)
                val targetFn = fwd.substring(dotIdx + 1)
                if (Win32ApiRegistry.isEmulatedOsDll(targetDll)) {
                    return registerDynamicExport(cleanDllName(targetDll), targetFn)
                } else {
                    val targetMod = loadRealUserDll(targetDll)
                    if (targetMod != null) {
                        return resolveExportAddress(targetMod, targetFn, null, depth + 1)
                    }
                }
            }
            return null
        }
        return if (exp.rva != 0L) dllImage.actualImageBase + exp.rva else null
    }

    private fun bindModuleImports(modImage: LoadedPeImage, alreadyHasStubs: Boolean) {
        val modBase = modImage.actualImageBase
        for (dll in modImage.parsed.imports) {
            val clean = cleanDllName(dll.dllName)
            val useRealDll = !Win32ApiRegistry.isEmulatedOsDll(clean) && findVfsDllBytes(dll.dllName) != null
            val realDllImg = if (useRealDll) loadRealUserDll(dll.dllName) else null

            for (fn in dll.functions) {
                val iatVa = modBase + fn.iatRva
                val crtDataAddr = resolveCrtDataImportAddress(fn)
                if (crtDataAddr != null) {
                    memory.writeU32(iatVa, crtDataAddr.toInt())
                    (modImage.addressLabels as? MutableMap<Long, String>)?.put(
                        iatVa,
                        "DATA:${dll.dllName}!${fn.functionName}"
                    )
                    if (fn.boundStubAddress != 0L) {
                        stubMap.remove(fn.boundStubAddress)
                        resolvedStubCache.remove(fn.boundStubAddress)
                    }
                    continue
                }
                if (realDllImg != null) {
                    val expVa = resolveExportAddress(realDllImg, fn.functionName, fn.ordinal)
                    if (expVa != null) {
                        memory.writeU32(iatVa, expVa.toInt())
                        (modImage.addressLabels as? MutableMap<Long, String>)?.put(
                            iatVa,
                            "IAT:${dll.dllName}!${fn.displayName}->0x${hex32(expVa)}"
                        )
                        if (fn.boundStubAddress != 0L) {
                            stubMap.remove(fn.boundStubAddress)
                            resolvedStubCache.remove(fn.boundStubAddress)
                        }
                        continue
                    }
                }
                if (!alreadyHasStubs) {
                    val stubAddr = allocateDynamicStub(fn)
                    memory.writeU32(iatVa, stubAddr.toInt())
                }
            }
        }
    }

    private fun loadRealUserDll(dllName: String): LoadedPeImage? {
        val clean = cleanDllName(dllName)
        dllToHModule[clean]?.let { existingHMod ->
            return moduleImages[existingHMod]
        }
        if (!loadingDllStack.add(clean)) return null
        return try {
            val vfsBytes = findVfsDllBytes(dllName) ?: return null
            if (vfsBytes.size < 64) return null
            val parsed = runCatching { PeLoader.parse(clean, vfsBytes) }.getOrNull() ?: return null
            val loadedDll = runCatching { PeLoader.loadExecutableDll(parsed, memory) }.getOrNull() ?: return null
            val hMod = loadedDll.actualImageBase.toInt()
            dllToHModule[clean] = hMod
            hModuleToDll[hMod] = clean
            moduleImages[hMod] = loadedDll
            executableUserDlls.add(clean)
            bindModuleImports(loadedDll, alreadyHasStubs = false)
            pendingUserDllInits.addLast(loadedDll)
            loadedDll
        } finally {
            loadingDllStack.remove(clean)
        }
    }

    private fun executePendingUserDllInits(cpu: CpuState) {
        val runner = cpuRunner ?: return
        while (pendingUserDllInits.isNotEmpty() && !cpu.halted) {
            val dllImg = pendingUserDllInits.removeFirst()
            for (cb in dllImg.tlsCallbacks) {
                if (cb != 0L && !cpu.halted) {
                    runner.invokeStdcall3(cb, dllImg.actualImageBase.toInt(), 1, 0)
                }
            }
            if (dllImg.entryPointVa != 0L && !cpu.halted) {
                runner.invokeStdcall3(dllImg.entryPointVa, dllImg.actualImageBase.toInt(), 1, 0)
            }
        }
    }

    private fun resolveOrCreateHModule(dllName: String): Int {
        val clean = cleanDllName(dllName)
        return dllToHModule.getOrPut(clean) {
            val vfsBytes = findVfsDllBytes(dllName)
            if (vfsBytes != null && vfsBytes.size >= 64) {
                if (!Win32ApiRegistry.isEmulatedOsDll(clean)) {
                    val loadedExec = loadRealUserDll(dllName)
                    if (loadedExec != null) {
                        return@getOrPut loadedExec.actualImageBase.toInt()
                    }
                }
                val loadedVfs = runCatching {
                    val parsed = PeLoader.parse(clean, vfsBytes)
                    PeLoader.loadResourceModule(parsed, memory, 0x69000000L)
                }.getOrNull()
                if (loadedVfs != null) {
                    val handle = loadedVfs.actualImageBase.toInt()
                    hModuleToDll[handle] = clean
                    moduleImages[handle] = loadedVfs
                    return@getOrPut handle
                }
            }
            val handle = nextHModule
            nextHModule += 0x10000
            hModuleToDll[handle] = clean
            // Map valid minimal DOS + PE32 NT headers at synthetic HMODULE in case CRT/PE inspectors validate them
            if (!memory.isMapped(handle.toLong() and 0xFFFFFFFFL)) {
                val base = handle.toLong() and 0xFFFFFFFFL
                memory.mapRegion(base, 0x1000L, VirtualMemory.PROT_READ, "DLL:$clean")
                memory.writeU16(base, 0x5A4D) // MZ
                memory.writeU32(base + 0x3CL, 0x40)
                val nt = base + 0x40L
                memory.writeU32(nt + 0, 0x00004550) // PE\0\0
                memory.writeU16(nt + 4, 0x014C)     // IMAGE_FILE_MACHINE_I386
                memory.writeU16(nt + 6, 0)          // NumberOfSections
                memory.writeU16(nt + 20, 0xE0)      // SizeOfOptionalHeader
                memory.writeU16(nt + 22, 0x2102)    // EXECUTABLE_IMAGE | 32BIT_MACHINE | DLL
                val opt = nt + 24L
                memory.writeU16(opt + 0, 0x010B)    // PE32 Magic
                memory.writeU32(opt + 28, handle)   // ImageBase
                memory.writeU32(opt + 32, 0x1000)   // SectionAlignment
                memory.writeU32(opt + 36, 0x0200)   // FileAlignment
                memory.writeU32(opt + 56, 0x1000)   // SizeOfImage
                memory.writeU32(opt + 60, 0x0200)   // SizeOfHeaders
            }
            handle
        }
    }

    private fun registerDynamicExport(dllName: String, procName: String): Long {
        val cleanDll = dllName.lowercase().substringAfterLast('\\').substringAfterLast('/')
        val key = "$cleanDll!$procName"
        return dynamicExports.getOrPut(key) {
            val stub = nextDynamicStub
            nextDynamicStub += 4L
            memory.writeU8(stub, 0xC3)
            stubMap[stub] = ImportedFunction(cleanDll, procName, null, 0, 0L, 0L, stub)
            stub
        }
    }

    private fun readGuestPtr(addr: Long): Long =
        runCatching { memory.readU32(addr).toLong() and 0xFFFFFFFFL }.getOrDefault(0L)

    private fun captureGuestContext(context: Long, cpu: CpuState, eip: Long) {
        memory.writeU32(context + 0x00L, 0x00010007) // CONTEXT_FULL (x86)
        memory.writeU32(context + 0x8CL, 0)          // SegGs
        memory.writeU32(context + 0x90L, cpu.fs)     // SegFs
        memory.writeU32(context + 0x94L, cpu.es)     // SegEs
        memory.writeU32(context + 0x98L, cpu.ds)     // SegDs
        memory.writeU32(context + 0x9CL, cpu.edi)
        memory.writeU32(context + 0xA0L, cpu.esi)
        memory.writeU32(context + 0xA4L, cpu.ebx)
        memory.writeU32(context + 0xA8L, cpu.edx)
        memory.writeU32(context + 0xACL, cpu.ecx)
        memory.writeU32(context + 0xB0L, cpu.eax)
        memory.writeU32(context + 0xB4L, cpu.ebp)
        memory.writeU32(context + 0xB8L, eip.toInt())
        memory.writeU32(context + 0xBCL, cpu.cs)
        memory.writeU32(context + 0xC0L, cpu.eflags)
        memory.writeU32(context + 0xC4L, cpu.esp)
        memory.writeU32(context + 0xC8L, cpu.ss)
    }

    private fun applyGuestContext(context: Long, cpu: CpuState) {
        cpu.edi = memory.readU32(context + 0x9CL)
        cpu.esi = memory.readU32(context + 0xA0L)
        cpu.ebx = memory.readU32(context + 0xA4L)
        cpu.edx = memory.readU32(context + 0xA8L)
        cpu.ecx = memory.readU32(context + 0xACL)
        cpu.eax = memory.readU32(context + 0xB0L)
        cpu.ebp = memory.readU32(context + 0xB4L)
        cpu.eip = readGuestPtr(context + 0xB8L)
        cpu.eflags = memory.readU32(context + 0xC0L)
        cpu.esp = memory.readU32(context + 0xC4L)
    }

    /**
     * Dispatches a software exception through the guest x86 SEH chain (FS:[0]).
     * Returns true when a handler continued execution (context applied), false when
     * the exception is unhandled and the process should terminate.
     */
    private fun dispatchSehException(ctx: ApiCallContext): Boolean {
        val cpu = ctx.cpu
        val code = ctx.arg(0)
        val flags = ctx.arg(1)
        val nparams = ctx.arg(2).coerceIn(0, 15)
        val paramsPtr = ctx.argU(3)
        val retAddr = ctx.retAddr
        lastMessageBoxText = null
        appendConsoleText(
            "[KERNEL] RaiseException code=0x${Integer.toHexString(code)} " +
                "flags=0x${Integer.toHexString(flags)} params=$nparams\n"
        )
        val runner = cpuRunner ?: return false
        if (sehDispatchDepth >= 4) return false
        sehDispatchDepth++
        try {
            val exceptionRecord = heap.alloc(heap.processHeapHandle, 0x50, true)
            val context = heap.alloc(heap.processHeapHandle, 0x2CC, true)
            if (exceptionRecord == 0L || context == 0L) return false

            memory.writeU32(exceptionRecord + 0x00L, code)
            memory.writeU32(exceptionRecord + 0x04L, flags)
            memory.writeU32(exceptionRecord + 0x08L, 0)
            memory.writeU32(exceptionRecord + 0x0CL, retAddr.toInt())
            memory.writeU32(exceptionRecord + 0x10L, nparams)
            for (i in 0 until nparams) {
                val p = paramsPtr + i * 4L
                val v = if (paramsPtr != 0L && memory.isMapped(p)) memory.readU32(p) else 0
                memory.writeU32(exceptionRecord + 0x14L + i * 4L, v)
            }
            captureGuestContext(context, cpu, retAddr)

            var registration = readGuestPtr(cpu.fsBase) // FS:[0] -> EXCEPTION_REGISTRATION_RECORD
            var guard = 0
            while (registration != 0L && registration != 0xFFFFFFFFL && guard++ < 32) {
                val next = readGuestPtr(registration)
                val handler = readGuestPtr(registration + 4L)
                if (handler == 0L || handler == 0xFFFFFFFFL || !memory.isMapped(handler)) break
                appendConsoleText(
                    "[KERNEL] SEH handler 0x${handler.toString(16)} frame=0x${registration.toString(16)}\n"
                )
                val result = runner.invokeStdcall4(
                    handler,
                    exceptionRecord.toInt(),
                    registration.toInt(),
                    context.toInt(),
                    0
                )
                if (cpu.halted) return true
                if (result == 0) { // ExceptionContinueExecution
                    applyGuestContext(context, cpu)
                    appendConsoleText("[KERNEL] SEH continued at EIP=0x${cpu.eip.toString(16)}\n")
                    return true
                }
                registration = next // ExceptionContinueSearch
            }
            appendRecentTrace(16)
            return false
        } finally {
            sehDispatchDepth--
        }
    }

    private fun recordUnstubbed(dll: String, fn: String, args: Int): String {
        val key = "$dll!$fn"
        if (unstubbedLogged.add(key)) {
            appendConsoleText("[KERNEL] Unimplemented Win32 API stubbed: $key (stdcall args=$args)\n")
        }
        return "(stubbed args=$args)"
    }

    private fun handleWin32SendMessage(
        hwnd: Int,
        msg: Int,
        wParam: Int,
        lParam: Long,
        isWide: Boolean
    ): Int {
        val lParamInt = lParam.toInt()
        when (msg) {
            0x000C -> { // WM_SETTEXT
                val txt = if (isWide) memory.readWString(lParam) else memory.readCString(lParam)
                display.setWindowText(hwnd, txt)
                return 1
            }
            0x000D -> { // WM_GETTEXT
                val txt = display.getWindowText(hwnd).take((wParam - 1).coerceAtLeast(0))
                if (lParam != 0L && wParam > 0) {
                    if (isWide) memory.writeWString(lParam, txt) else memory.writeCString(lParam, txt)
                }
                return txt.length
            }
            0x000E -> return display.getWindowText(hwnd).length // WM_GETTEXTLENGTH
            0x0028 -> { // WM_NEXTDLGCTL
                if (lParam != 0L) display.invalidateRect(wParam)
                return 0
            }
            0x00B1 -> return 0 // EM_SETSEL
            0x00B6, 0x00B7 -> { // EM_LINESCROLL / EM_SCROLLCARET
                display.getWindow(hwnd)?.scrollToEnd = true
                return 1
            }
            0x00C2 -> { // EM_REPLACESEL
                val txt = if (lParam != 0L) {
                    if (isWide) memory.readWString(lParam) else memory.readCString(lParam)
                } else ""
                val cur = display.getWindowText(hwnd)
                val merged = (cur + txt).let { if (it.length > 16384) it.takeLast(16384) else it }
                display.getWindow(hwnd)?.scrollToEnd = true
                display.setWindowText(hwnd, merged)
                return 1
            }
            0x00F1 -> return 0 // BM_SETCHECK
        }
        val wndProc = display.getWindowProc(hwnd)
        return if (wndProc != 0L && wndProc !in X86Cpu.STUB_BASE..X86Cpu.STUB_END) {
            cpuRunner?.invokeWndProc(wndProc, hwnd, msg, wParam, lParamInt) ?: 0
        } else 0
    }

    private fun openDialog(
        dlg: PeResourceReader.ParsedDialog?,
        dlgProc: Long,
        initParam: Int,
        parentHwnd: Int = 0
    ): Int {
        display.destroyHiddenDialogs(excludeHwnd = parentHwnd)
        val img = loadedImage
        val dlgTitle = dlg?.title?.ifBlank { img?.parsed?.fileName ?: "Dialog" } ?: "Dialog"
        val isChildDlg = parentHwnd != 0 && dlg != null
        val scaleX = if (isChildDlg) {
            1.5f
        } else if (dlg != null) {
            minOf(2.4f, (display.width - 24f) / maxOf(1, dlg.w).toFloat()).coerceAtLeast(0.8f)
        } else 1f
        val scaleY = if (isChildDlg) {
            1.625f
        } else if (dlg != null) {
            minOf(2.2f, (display.height - 24f) / maxOf(1, dlg.h).toFloat()).coerceAtLeast(0.8f)
        } else 1f
        val dlgW = if (parentHwnd != 0 && dlg != null) maxOf(1, (dlg.w * scaleX).toInt()) else display.width
        val dlgH = if (parentHwnd != 0 && dlg != null) maxOf(1, (dlg.h * scaleY).toInt()) else display.height
        val hwndDlg = display.createWindow(
            className = "#32770",
            title = dlgTitle,
            style = dlg?.style ?: 0x10C80000,
            x = 0,
            y = 0,
            w = dlgW,
            h = dlgH,
            parentHwnd = parentHwnd,
            controlId = 0,
            wndProcOverride = dlgProc,
            isDialog = true
        )

        var firstCtrlHwnd = 0
        if (dlg != null && dlg.items.isNotEmpty()) {
            val padX = if (isChildDlg) 0 else 12
            val padY = if (isChildDlg) 0 else 12
            for (item in dlg.items) {
                val cx = padX + (item.x * scaleX).toInt()
                val cy = padY + (item.y * scaleY).toInt()
                val cw = maxOf(12, (item.w * scaleX).toInt())
                val ch = maxOf(12, (item.h * scaleY).toInt())
                val childHwnd = display.createWindow(
                    className = item.className,
                    title = item.title,
                    style = item.style,
                    x = cx,
                    y = cy,
                    w = cw,
                    h = ch,
                    parentHwnd = hwndDlg,
                    controlId = item.id
                )
                if (firstCtrlHwnd == 0) firstCtrlHwnd = childHwnd
            }
        }

        if (dlgProc != 0L) {
            // WM_INITDIALOG = 0x0110
            cpuRunner?.invokeWndProc(dlgProc, hwndDlg, 0x0110, firstCtrlHwnd, initParam)
        }
        return hwndDlg
    }

    private fun formatCPrintfW(fmt: String, varargBaseAddr: Long): String =
        formatCPrintfCore(fmt, varargBaseAddr, wideDefault = true)

    private fun formatCPrintfCore(fmt: String, varargBaseAddr: Long, wideDefault: Boolean): String {
        val sb = StringBuilder()
        var i = 0
        var argOffset = 0L
        while (i < fmt.length) {
            val ch = fmt[i]
            if (ch != '%' || i + 1 >= fmt.length) {
                sb.append(ch)
                i++
                continue
            }
            i++
            if (fmt[i] == '%') {
                sb.append('%')
                i++
                continue
            }

            // 1. Flags: '-', '+', ' ', '#', '0'
            var leftAlign = false
            var plusSign = false
            var spaceSign = false
            var altForm = false
            var zeroPad = false
            while (i < fmt.length) {
                when (fmt[i]) {
                    '-' -> leftAlign = true
                    '+' -> plusSign = true
                    ' ' -> spaceSign = true
                    '#' -> altForm = true
                    '0' -> zeroPad = true
                    else -> break
                }
                i++
            }
            if (leftAlign) zeroPad = false

            // 2. Width
            var width = 0
            if (i < fmt.length && fmt[i] == '*') {
                val w = memory.readU32(varargBaseAddr + argOffset)
                argOffset += 4L
                i++
                if (w < 0) {
                    leftAlign = true
                    zeroPad = false
                    width = -w
                } else {
                    width = w
                }
            } else {
                while (i < fmt.length && fmt[i].isDigit()) {
                    width = width * 10 + (fmt[i] - '0')
                    i++
                }
            }

            // 3. Precision
            var precision = -1
            if (i < fmt.length && fmt[i] == '.') {
                i++
                if (i < fmt.length && fmt[i] == '*') {
                    val p = memory.readU32(varargBaseAddr + argOffset)
                    argOffset += 4L
                    i++
                    precision = if (p >= 0) p else -1
                } else {
                    precision = 0
                    while (i < fmt.length && fmt[i].isDigit()) {
                        precision = precision * 10 + (fmt[i] - '0')
                        i++
                    }
                }
            }

            // 4. Length modifiers
            var isLongLong = false
            var isLong = false
            var isHalf = false
            if (i < fmt.length) {
                when {
                    fmt.startsWith("I64", i) -> { isLongLong = true; i += 3 }
                    fmt.startsWith("I32", i) -> { i += 3 }
                    fmt[i] == 'I' -> { i++ }
                    fmt.startsWith("ll", i) -> { isLongLong = true; i += 2 }
                    fmt[i] == 'l' -> { isLong = true; i++ }
                    fmt.startsWith("hh", i) -> { isHalf = true; i += 2 }
                    fmt[i] == 'h' -> { isHalf = true; i++ }
                    fmt[i] == 'z' || fmt[i] == 't' || fmt[i] == 'j' || fmt[i] == 'L' -> { i++ }
                }
            }
            if (i >= fmt.length) break

            val spec = fmt[i++]
            var signPrefix = ""
            var body = ""
            when (spec) {
                'f', 'F', 'e', 'E', 'g', 'G' -> {
                    val dbl = Double.fromBits(memory.readU64(varargBaseAddr + argOffset))
                    argOffset += 8L
                    if (dbl.isNaN()) {
                        body = if (spec.isUpperCase()) "NAN" else "nan"
                    } else if (dbl.isInfinite()) {
                        if (dbl < 0) signPrefix = "-" else if (plusSign) signPrefix = "+" else if (spaceSign) signPrefix = " "
                        body = if (spec.isUpperCase()) "INF" else "inf"
                    } else {
                        val absD = kotlin.math.abs(dbl)
                        val isNeg = java.lang.Double.doubleToRawLongBits(dbl) < 0L
                        if (isNeg) signPrefix = "-" else if (plusSign) signPrefix = "+" else if (spaceSign) signPrefix = " "
                        val p = if (precision >= 0) precision.coerceIn(0, 20) else 6
                        body = when (spec) {
                            'f', 'F' -> {
                                val f = "%.${p}f".format(java.util.Locale.US, absD)
                                if (altForm && '.' !in f) "$f." else f
                            }
                            'e', 'E' -> {
                                val eChar = if (spec == 'E') 'E' else 'e'
                                val raw = "%.${p}$eChar".format(java.util.Locale.US, absD)
                                if (altForm && '.' !in raw) raw.replace("$eChar", ".$eChar") else raw
                            }
                            else -> {
                                val gp = maxOf(1, p)
                                val gChar = if (spec == 'G') 'G' else 'g'
                                val raw = "%.${gp}$gChar".format(java.util.Locale.US, absD)
                                if (altForm && '.' !in raw) {
                                    val eIdx = raw.indexOfAny(charArrayOf('e', 'E'))
                                    if (eIdx >= 0) raw.substring(0, eIdx) + "." + raw.substring(eIdx) else "$raw."
                                } else raw
                            }
                        }
                    }
                }
                'd', 'i' -> {
                    val v = if (isLongLong) {
                        val u64 = memory.readU64(varargBaseAddr + argOffset)
                        argOffset += 8L
                        u64
                    } else {
                        val u32 = memory.readU32(varargBaseAddr + argOffset)
                        argOffset += 4L
                        u32.toLong()
                    }
                    if (v < 0L) {
                        signPrefix = "-"
                        body = if (v == Long.MIN_VALUE) "9223372036854775808" else (-v).toString()
                    } else {
                        if (plusSign) signPrefix = "+" else if (spaceSign) signPrefix = " "
                        body = if (precision == 0 && v == 0L) "" else v.toString()
                    }
                    if (precision > body.length) {
                        body = "0".repeat(precision - body.length) + body
                    }
                }
                'u', 'x', 'X', 'o', 'p' -> {
                    val v = if (isLongLong) {
                        val u64 = memory.readU64(varargBaseAddr + argOffset)
                        argOffset += 8L
                        u64
                    } else {
                        val u32 = memory.readU32(varargBaseAddr + argOffset)
                        argOffset += 4L
                        u32.toLong() and 0xFFFFFFFFL
                    }
                    val radix = when (spec) {
                        'u' -> 10
                        'o' -> 8
                        else -> 16
                    }
                    body = if (precision == 0 && v == 0L) "" else {
                        java.lang.Long.toUnsignedString(v, radix).let {
                            if (spec == 'X' || spec == 'p') it.uppercase() else it
                        }
                    }
                    if (precision > body.length) {
                        body = "0".repeat(precision - body.length) + body
                    }
                    if (altForm && v != 0L) {
                        when (spec) {
                            'o' -> if (!body.startsWith("0")) body = "0$body"
                            'x' -> signPrefix = "0x"
                            'X' -> signPrefix = "0X"
                        }
                    }
                }
                'c', 'C' -> {
                    val rawVal = memory.readU32(varargBaseAddr + argOffset)
                    argOffset += 4L
                    val useWide = if (spec == 'C') !wideDefault else if (isLong) true else if (isHalf) false else wideDefault
                    body = (rawVal and if (useWide) 0xFFFF else 0xFF).toChar().toString()
                }
                's', 'S' -> {
                    val ptr = memory.readU32(varargBaseAddr + argOffset).toLong() and 0xFFFFFFFFL
                    argOffset += 4L
                    val useWide = if (spec == 'S') !wideDefault else if (isLong) true else if (isHalf) false else wideDefault
                    val s = if (ptr == 0L || !memory.isMapped(ptr)) "(null)" else if (useWide) memory.readWString(ptr) else memory.readCString(ptr)
                    body = if (precision >= 0 && precision < s.length) s.take(precision) else s
                }
                'n' -> {
                    val ptr = memory.readU32(varargBaseAddr + argOffset).toLong() and 0xFFFFFFFFL
                    argOffset += 4L
                    if (ptr != 0L && memory.isMapped(ptr)) memory.writeU32(ptr, sb.length)
                }
                else -> body = "%$spec"
            }

            val totalLen = signPrefix.length + body.length
            val padCount = (width - totalLen).coerceAtLeast(0).coerceAtMost(1024)
            if (padCount > 0) {
                if (leftAlign) {
                    sb.append(signPrefix).append(body).append(" ".repeat(padCount))
                } else if (zeroPad && spec !in charArrayOf('s', 'S', 'c', 'C')) {
                    sb.append(signPrefix).append("0".repeat(padCount)).append(body)
                } else {
                    sb.append(" ".repeat(padCount)).append(signPrefix).append(body)
                }
            } else {
                sb.append(signPrefix).append(body)
            }
        }
        return sb.toString()
    }

    private fun scanCInput(
        src: String,
        fmt: String,
        varargBaseAddr: Long,
        wideDefault: Boolean,
        secure: Boolean
    ): Int {
        var si = 0
        var fi = 0
        var argOffset = 0L
        var matched = 0

        fun skipWs() {
            while (si < src.length && src[si].isWhitespace()) si++
        }

        while (fi < fmt.length) {
            val fch = fmt[fi]
            if (fch.isWhitespace()) {
                while (fi < fmt.length && fmt[fi].isWhitespace()) fi++
                skipWs()
                continue
            }
            if (fch != '%') {
                if (si >= src.length || src[si] != fch) break
                si++
                fi++
                continue
            }
            fi++
            if (fi >= fmt.length) break
            if (fmt[fi] == '%') {
                if (si >= src.length || src[si] != '%') break
                si++
                fi++
                continue
            }

            var suppress = false
            if (fmt[fi] == '*') { suppress = true; fi++ }

            var maxWidth = Int.MAX_VALUE
            var hasWidth = false
            var wAcc = 0
            while (fi < fmt.length && fmt[fi].isDigit()) {
                hasWidth = true
                wAcc = wAcc * 10 + (fmt[fi] - '0')
                fi++
            }
            if (hasWidth) maxWidth = maxOf(1, wAcc)

            var isLongLong = false
            var isLong = false
            var isHalf = false
            var isHalfHalf = false
            if (fi < fmt.length) {
                when {
                    fmt.startsWith("I64", fi) -> { isLongLong = true; fi += 3 }
                    fmt.startsWith("I32", fi) -> { fi += 3 }
                    fmt.startsWith("ll", fi) -> { isLongLong = true; fi += 2 }
                    fmt[fi] == 'l' -> { isLong = true; fi++ }
                    fmt.startsWith("hh", fi) -> { isHalfHalf = true; fi += 2 }
                    fmt[fi] == 'h' -> { isHalf = true; fi++ }
                    fmt[fi] == 'L' -> { isLong = true; fi++ }
                }
            }
            if (fi >= fmt.length) break
            val spec = fmt[fi++]

            if (spec == 'n') {
                if (!suppress) {
                    val ptr = memory.readU32(varargBaseAddr + argOffset).toLong() and 0xFFFFFFFFL
                    argOffset += 4L
                    if (ptr != 0L && memory.isMapped(ptr)) memory.writeU32(ptr, si)
                }
                continue
            }

            if (spec != 'c' && spec != 'C') skipWs()
            if (si >= src.length) break

            val startSi = si
            when (spec) {
                'd', 'i', 'u', 'x', 'X', 'o', 'p' -> {
                    val endLimit = minOf(src.length, si + maxWidth)
                    var sign = 1
                    var cur = si
                    if (cur < endLimit && (src[cur] == '+' || src[cur] == '-')) {
                        if (src[cur] == '-') sign = -1
                        cur++
                    }
                    var base = when (spec) {
                        'x', 'X', 'p' -> 16
                        'o' -> 8
                        'i' -> 0
                        else -> 10
                    }
                    if (base == 0) {
                        if (cur + 1 < endLimit && src[cur] == '0' && (src[cur + 1] == 'x' || src[cur + 1] == 'X')) {
                            base = 16; cur += 2
                        } else if (cur < endLimit && src[cur] == '0') {
                            base = 8
                        } else {
                            base = 10
                        }
                    } else if (base == 16 && cur + 1 < endLimit && src[cur] == '0' && (src[cur + 1] == 'x' || src[cur + 1] == 'X')) {
                        cur += 2
                    }
                    val digStart = cur
                    while (cur < endLimit && Character.digit(src[cur], base) >= 0) cur++
                    if (cur == digStart) break
                    val token = src.substring(digStart, cur)
                    si = cur
                    val unsignedVal = runCatching { java.lang.Long.parseUnsignedLong(token, base) }.getOrElse { 0L }
                    val finalVal = if (sign < 0) -unsignedVal else unsignedVal
                    if (!suppress) {
                        val ptr = memory.readU32(varargBaseAddr + argOffset).toLong() and 0xFFFFFFFFL
                        argOffset += 4L
                        if (ptr != 0L && memory.isMapped(ptr)) {
                            when {
                                isLongLong -> memory.writeU64(ptr, finalVal)
                                isHalfHalf -> memory.writeU8(ptr, finalVal.toInt())
                                isHalf -> memory.writeU16(ptr, finalVal.toInt())
                                else -> memory.writeU32(ptr, finalVal.toInt())
                            }
                        }
                        matched++
                    }
                }
                'f', 'F', 'e', 'E', 'g', 'G' -> {
                    val endLimit = minOf(src.length, si + maxWidth)
                    val sub = src.substring(si, endLimit)
                    val m = Regex("^[+-]?(?:\\d+\\.?\\d*|\\.\\d+)(?:[eE][+-]?\\d+)?").find(sub) ?: break
                    val dbl = m.value.toDoubleOrNull() ?: break
                    si += m.value.length
                    if (!suppress) {
                        val ptr = memory.readU32(varargBaseAddr + argOffset).toLong() and 0xFFFFFFFFL
                        argOffset += 4L
                        if (ptr != 0L && memory.isMapped(ptr)) {
                            if (isLong || isLongLong) {
                                memory.writeU64(ptr, dbl.toBits())
                            } else {
                                memory.writeU32(ptr, dbl.toFloat().toRawBits())
                            }
                        }
                        matched++
                    }
                }
                's', 'S' -> {
                    val endLimit = minOf(src.length, si + maxWidth)
                    var cur = si
                    while (cur < endLimit && !src[cur].isWhitespace()) cur++
                    if (cur == startSi) break
                    val token = src.substring(startSi, cur)
                    si = cur
                    if (!suppress) {
                        val ptr = memory.readU32(varargBaseAddr + argOffset).toLong() and 0xFFFFFFFFL
                        argOffset += 4L
                        val bufLimit = if (secure) {
                            val lim = memory.readU32(varargBaseAddr + argOffset)
                            argOffset += 4L
                            maxOf(1, lim) - 1
                        } else Int.MAX_VALUE
                        val useWide = if (spec == 'S') !wideDefault else if (isLong) true else if (isHalf) false else wideDefault
                        val clipped = token.take(bufLimit)
                        if (ptr != 0L && memory.isMapped(ptr)) {
                            if (useWide) memory.writeWString(ptr, clipped) else memory.writeCString(ptr, clipped)
                        }
                        matched++
                    }
                }
                'c', 'C' -> {
                    val count = if (hasWidth) maxWidth else 1
                    if (si + count > src.length) break
                    val chunk = src.substring(si, si + count)
                    si += count
                    if (!suppress) {
                        val ptr = memory.readU32(varargBaseAddr + argOffset).toLong() and 0xFFFFFFFFL
                        argOffset += 4L
                        if (secure) argOffset += 4L
                        val useWide = if (spec == 'C') !wideDefault else if (isLong) true else if (isHalf) false else wideDefault
                        if (ptr != 0L && memory.isMapped(ptr)) {
                            for (k in chunk.indices) {
                                if (useWide) memory.writeU16(ptr + k * 2L, chunk[k].code)
                                else memory.writeU8(ptr + k.toLong(), chunk[k].code and 0xFF)
                            }
                        }
                        matched++
                    }
                }
                else -> break
            }
        }
        return matched
    }

    private fun resolveLocaleInfoString(ltype: Int): String {
        return when (ltype and 0xFFFF) {
            0x0001 -> "0409"                    // LOCALE_ILANGUAGE
            0x0002 -> "English (United States)" // LOCALE_SLANGUAGE
            0x0003 -> "English"                 // LOCALE_SABBREVLANGNAME (abbrev)
            0x0004 -> "English"                 // LOCALE_SNATIVELANGNAME
            0x0005 -> "1"                       // LOCALE_ICOUNTRY
            0x0006 -> "United States"           // LOCALE_SCOUNTRY
            0x0007 -> "USA"                     // LOCALE_SABBREVCTRYNAME
            0x0008 -> "United States"           // LOCALE_SNATIVECTRYNAME
            0x000B -> "437"                     // LOCALE_IDEFAULTCODEPAGE
            0x000C -> ","                       // LOCALE_SLIST
            0x000D -> "1"                       // LOCALE_IMEASURE (1 = US)
            0x000E -> "."                       // LOCALE_SDECIMAL
            0x000F -> ","                       // LOCALE_STHOUSAND
            0x0010 -> "3;0"                     // LOCALE_SGROUPING
            0x0011 -> "2"                       // LOCALE_IDIGITS
            0x0012 -> "1"                       // LOCALE_ILZERO
            0x0013 -> "0123456789"              // LOCALE_SNATIVEDIGITS
            0x0014 -> "$"                       // LOCALE_SCURRENCY
            0x0015 -> "USD"                     // LOCALE_SINTLSYMBOL
            0x0016 -> "."                       // LOCALE_SMONDECIMALSEP
            0x0017 -> ","                       // LOCALE_SMONTHOUSANDSEP
            0x0018 -> "3;0"                     // LOCALE_SMONGROUPING
            0x0019 -> "2"                       // LOCALE_ICURRDIGITS
            0x001A -> "2"                       // LOCALE_IINTLCURRDIGITS
            0x001B -> "0"                       // LOCALE_ICURRENCY
            0x001C -> "0"                       // LOCALE_INEGCURR
            0x001D -> "/"                       // LOCALE_SDATE
            0x001E -> ":"                       // LOCALE_STIME
            0x001F -> "M/d/yyyy"                // LOCALE_SSHORTDATE
            0x0020 -> "dddd, MMMM d, yyyy"      // LOCALE_SLONGDATE
            0x0021 -> "0"                       // LOCALE_IDATE
            0x0022 -> "0"                       // LOCALE_ILDATE
            0x0023 -> "0"                       // LOCALE_ITIME
            0x0024 -> "1"                       // LOCALE_ICENTURY
            0x0025 -> "0"                       // LOCALE_ITLZERO
            0x0026 -> "0"                       // LOCALE_IDAYLZERO
            0x0027 -> "0"                       // LOCALE_IMONLZERO
            0x0028 -> "AM"                      // LOCALE_S1159
            0x0029 -> "PM"                      // LOCALE_S2359
            0x0050 -> ""                        // LOCALE_SPOSITIVESIGN
            0x0051 -> "-"                       // LOCALE_SNEGATIVESIGN
            0x0059 -> "en"                      // LOCALE_SISO639LANGNAME
            0x005A -> "US"                      // LOCALE_SISO3166CTRYNAME
            0x005C -> "en-US"                   // LOCALE_SNAME
            0x006D -> "1"                       // LOCALE_IPAPERSIZE
            0x1001 -> "English"                 // LOCALE_SENGLANGUAGE
            0x1002 -> "United States"           // LOCALE_SENGCOUNTRY
            0x1003 -> "h:mm:ss tt"              // LOCALE_STIMEFORMAT
            0x1004 -> "1252"                    // LOCALE_IDEFAULTANSICODEPAGE
            0x1005 -> "0"                       // LOCALE_ITIMEMARKPOSN
            0x1006 -> "MMMM yyyy"               // LOCALE_SYEARMONTH
            0x1009 -> "1"                       // LOCALE_ICALENDARTYPE
            0x100B -> "1"                       // LOCALE_IOPTIONALCALENDAR
            0x100C -> "6"                       // LOCALE_IFIRSTDAYOFWEEK
            0x100D -> "0"                       // LOCALE_IFIRSTWEEKOFYEAR
            0x1010 -> "1"                       // LOCALE_INEGNUMBER
            0x1014 -> "1"                       // LOCALE_IDIGITSUBSTITUTION
            0x1015 -> "0123456789"              // LOCALE_SNATIVEDIGITS/alt
            else -> "en-US"
        }
    }

    private fun resolveCalendarInfoStrings(calType: Int): List<String> {
        val c = calType and 0xFFFF
        return when (c) {
            0x0001 -> listOf("1") // CAL_ICALINTVALUE (Gregorian)
            0x0002 -> listOf("Gregorian Calendar") // CAL_SCALNAME
            0x0003 -> listOf("0") // CAL_IYEAROFFSETRANGE
            0x0004 -> listOf("A.D.") // CAL_SERASTRING
            0x0005 -> listOf("M/d/yyyy", "M/d/yy", "yyyy-MM-dd") // CAL_SSHORTDATE
            0x0006 -> listOf("dddd, MMMM d, yyyy", "MMMM d, yyyy") // CAL_SLONGDATE
            0x0007 -> listOf("Monday")
            0x0008 -> listOf("Tuesday")
            0x0009 -> listOf("Wednesday")
            0x000A -> listOf("Thursday")
            0x000B -> listOf("Friday")
            0x000C -> listOf("Saturday")
            0x000D -> listOf("Sunday")
            0x000E -> listOf("Mon")
            0x000F -> listOf("Tue")
            0x0010 -> listOf("Wed")
            0x0011 -> listOf("Thu")
            0x0012 -> listOf("Fri")
            0x0013 -> listOf("Sat")
            0x0014 -> listOf("Sun")
            0x0015 -> listOf("January")
            0x0016 -> listOf("February")
            0x0017 -> listOf("March")
            0x0018 -> listOf("April")
            0x0019 -> listOf("May")
            0x001A -> listOf("June")
            0x001B -> listOf("July")
            0x001C -> listOf("August")
            0x001D -> listOf("September")
            0x001E -> listOf("October")
            0x001F -> listOf("November")
            0x0020 -> listOf("December")
            0x0021 -> listOf("") // CAL_SMONTHNAME13
            0x0022 -> listOf("Jan")
            0x0023 -> listOf("Feb")
            0x0024 -> listOf("Mar")
            0x0025 -> listOf("Apr")
            0x0026 -> listOf("May")
            0x0027 -> listOf("Jun")
            0x0028 -> listOf("Jul")
            0x0029 -> listOf("Aug")
            0x002A -> listOf("Sep")
            0x002B -> listOf("Oct")
            0x002C -> listOf("Nov")
            0x002D -> listOf("Dec")
            0x002E -> listOf("")
            0x002F -> listOf("MMMM yyyy") // CAL_SYEARMONTH
            0x0030 -> listOf("2029") // CAL_ITWODIGITYEARMAX
            0x0037 -> listOf("M/d/yyyy") // CAL_SSHORTESTDAYNAME / fallback
            else -> listOf("M/d/yyyy")
        }
    }

    private fun parseCLong(
        strPtr: Long,
        endPtrOut: Long,
        baseIn: Int,
        wide: Boolean,
        signed: Boolean,
        bits64: Boolean
    ): Pair<Long, Long> {
        if (strPtr == 0L || !memory.isMapped(strPtr)) {
            if (endPtrOut != 0L && memory.isMapped(endPtrOut)) memory.writeU32(endPtrOut, strPtr.toInt())
            return 0L to strPtr
        }
        val charSize = if (wide) 2L else 1L
        fun chAt(idx: Int): Int = if (wide) {
            if (memory.isMapped(strPtr + idx * 2L)) memory.readU16(strPtr + idx * 2L) else 0
        } else {
            memory.readU8Safe(strPtr + idx.toLong()) ?: 0
        }

        var i = 0
        while (i < 512) {
            val c = chAt(i)
            if (c == 0x20 || c in 0x09..0x0D) i++ else break
        }
        var neg = false
        val signCh = chAt(i)
        if (signCh == '-'.code) {
            neg = true; i++
        } else if (signCh == '+'.code) {
            i++
        }

        var radix = baseIn
        if (radix == 0) {
            val c0 = chAt(i)
            val c1 = chAt(i + 1)
            if (c0 == '0'.code && (c1 == 'x'.code || c1 == 'X'.code)) {
                radix = 16; i += 2
            } else if (c0 == '0'.code) {
                radix = 8
            } else {
                radix = 10
            }
        } else if (radix == 16 && chAt(i) == '0'.code && (chAt(i + 1) == 'x'.code || chAt(i + 1) == 'X'.code)) {
            i += 2
        }

        if (radix !in 2..36) {
            if (endPtrOut != 0L && memory.isMapped(endPtrOut)) memory.writeU32(endPtrOut, strPtr.toInt())
            return 0L to strPtr
        }

        var acc = 0uL
        var anyDigit = false
        while (i < 512) {
            val c = chAt(i)
            val digit = when (c) {
                in '0'.code..'9'.code -> c - '0'.code
                in 'a'.code..'z'.code -> 10 + (c - 'a'.code)
                in 'A'.code..'Z'.code -> 10 + (c - 'A'.code)
                else -> -1
            }
            if (digit !in 0 until radix) break
            anyDigit = true
            acc = acc * radix.toULong() + digit.toULong()
            i++
        }
        val finalEnd = if (anyDigit) strPtr + i * charSize else strPtr
        if (endPtrOut != 0L && memory.isMapped(endPtrOut)) {
            memory.writeU32(endPtrOut, finalEnd.toInt())
        }
        if (!anyDigit) return 0L to finalEnd
        val raw = if (neg) (-(acc.toLong())) else acc.toLong()
        val masked = if (bits64) raw else {
            if (signed) raw.toInt().toLong() else (raw and 0xFFFFFFFFL)
        }
        return masked to finalEnd
    }

    private fun logTrace(dll: String, fn: String, args: String, ret: String) {
        traceSink?.invoke(dll, fn, args, ret)
        synchronized(traceLog) {
            if (traceLog.size >= 250) traceLog.removeFirst()
            traceLog.addLast(SyscallTraceEntry(++traceSeq, dll, fn, args, ret))
        }
    }

    private fun hex32(v: Long): String = (v and 0xFFFFFFFFL).toString(16).uppercase().padStart(8, '0')

    private fun resetRegistry() {
        registryKeys.clear()
        openRegKeys.clear()
        nextRegHandle = 0x44000100
        ensureRegKey("HKCR")
        ensureRegKey("HKCU")
        ensureRegKey("HKLM")
        ensureRegKey("HKU")
        ensureRegKey("HKCC")
        seedRegString("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion", "ProgramFilesDir", "C:\\Program Files")
        seedRegString("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion", "CommonFilesDir", "C:\\Program Files\\Common Files")
        seedRegString("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion", "SystemRoot", "C:\\Windows")
        seedRegString("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "CurrentVersion", "6.1")
        seedRegString("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "ProductName", "Microsoft Windows 7")
        seedRegString("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "SystemRoot", "C:\\Windows")
        seedRegString("HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders", "Desktop", "C:\\Users\\ExeCore\\Desktop")
        seedRegString("HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders", "Programs", "C:\\Users\\ExeCore\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs")
        seedRegString("HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders", "Start Menu", "C:\\Users\\ExeCore\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu")
        seedRegString("HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders", "Personal", "C:\\Users\\ExeCore\\Documents")
        seedRegString("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders", "Common Desktop", "C:\\Users\\Public\\Desktop")
        seedRegString("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders", "Common Programs", "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs")
        seedRegString("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders", "Common Start Menu", "C:\\ProgramData\\Microsoft\\Windows\\Start Menu")
        seedRegString("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders", "Common AppData", "C:\\ProgramData")
    }

    private fun seedRegString(keyPath: String, valueName: String, text: String) {
        val normKey = normalizeRegPath(keyPath)
        val map = ensureRegKey(normKey)
        map[valueName.lowercase()] = RegValueEntry(valueName, 1, text.toByteArray(Charsets.ISO_8859_1) + byteArrayOf(0), text)
    }

    private fun isPredefinedRegRoot(hKey: Int): Boolean = when (hKey.toLong() and 0xFFFFFFFFL) {
        0x80000000L, 0x80000001L, 0x80000002L, 0x80000003L, 0x80000005L -> true
        else -> false
    }

    private fun readNullableRegStr(ptr: Long, isWide: Boolean): String {
        if (ptr == 0L || !memory.isMapped(ptr)) return ""
        return if (isWide) memory.readWString(ptr) else memory.readCString(ptr)
    }

    private fun normalizeRegPath(path: String): String {
        return path.trim('\\', '/').replace('/', '\\').lowercase()
    }

    private fun resolveRegPath(hKey: Int, subKey: String): String? {
        val base = when (hKey.toLong() and 0xFFFFFFFFL) {
            0x80000000L -> "hkcr"
            0x80000001L -> "hkcu"
            0x80000002L -> "hklm"
            0x80000003L -> "hku"
            0x80000005L -> "hkcc"
            else -> openRegKeys[hKey]
        } ?: return null
        val subClean = subKey.trim('\\', '/').replace('/', '\\').lowercase()
        return if (subClean.isEmpty()) base else "$base\\$subClean"
    }

    private fun ensureRegKey(normPath: String): LinkedHashMap<String, RegValueEntry> {
        val clean = normalizeRegPath(normPath)
        val parts = clean.split('\\').filter { it.isNotEmpty() }
        var cur = ""
        for (p in parts) {
            cur = if (cur.isEmpty()) p else "$cur\\$p"
            registryKeys.getOrPut(cur) { linkedMapOf() }
        }
        return registryKeys.getOrPut(clean) { linkedMapOf() }
    }

    private fun regOpenOrCreateKey(
        hKey: Int,
        subKey: String,
        create: Boolean,
        outPtr: Long,
        dispPtr: Long = 0L
    ): Int {
        val fullPath = resolveRegPath(hKey, subKey) ?: return 6 // ERROR_INVALID_HANDLE
        val existed = registryKeys.containsKey(fullPath)
        if (!existed) {
            if (!create) return 2 // ERROR_FILE_NOT_FOUND
            ensureRegKey(fullPath)
        }
        val handle = nextRegHandle++
        openRegKeys[handle] = fullPath
        if (outPtr != 0L && memory.isMapped(outPtr)) memory.writeU32(outPtr, handle)
        if (dispPtr != 0L && memory.isMapped(dispPtr)) memory.writeU32(dispPtr, if (existed) 2 else 1)
        return 0
    }

    private fun listRegSubkeys(normPath: String): List<String> {
        val prefix = "$normPath\\"
        return registryKeys.keys
            .filter { it.startsWith(prefix) && !it.substring(prefix.length).contains('\\') }
            .map { it.substring(prefix.length) }
            .sorted()
    }

    private fun regSetValueInternal(
        fullPath: String,
        valName: String,
        isWide: Boolean,
        dwType: Int,
        dataPtr: Long,
        cbData: Int
    ): Int {
        val map = registryKeys[fullPath] ?: return 6
        val size = cbData.coerceIn(0, 65536)
        val rawBytes = if (dataPtr != 0L && memory.isMapped(dataPtr) && size > 0) {
            memory.readBytes(dataPtr, size)
        } else {
            ByteArray(0)
        }
        val text = if ((dwType == 1 || dwType == 2) && dataPtr != 0L && memory.isMapped(dataPtr)) {
            if (isWide) memory.readWString(dataPtr) else memory.readCString(dataPtr)
        } else null
        map[valName.lowercase()] = RegValueEntry(valName, dwType, rawBytes, text)
        return 0
    }

    private fun regQueryValueInternal(
        fullPath: String?,
        valName: String,
        isWide: Boolean,
        typePtr: Long,
        dataPtr: Long,
        cbDataPtr: Long
    ): Int {
        if (fullPath == null) return 2
        val map = registryKeys[fullPath] ?: return 2
        val entry = map[valName.lowercase()] ?: return 2
        if (typePtr != 0L && memory.isMapped(typePtr)) memory.writeU32(typePtr, entry.type)
        val encoded: ByteArray = if (entry.text != null && (entry.type == 1 || entry.type == 2)) {
            if (isWide) {
                (entry.text + "\u0000").toByteArray(Charsets.UTF_16LE)
            } else {
                entry.text.toByteArray(Charsets.ISO_8859_1) + byteArrayOf(0)
            }
        } else {
            entry.bytes
        }
        if (cbDataPtr == 0L || !memory.isMapped(cbDataPtr)) return 87
        val bufCap = memory.readU32(cbDataPtr)
        val needed = encoded.size
        if (dataPtr == 0L) {
            memory.writeU32(cbDataPtr, needed)
            return 0
        }
        if (bufCap < needed) {
            memory.writeU32(cbDataPtr, needed)
            return 234 // ERROR_MORE_DATA
        }
        if (memory.isMapped(dataPtr) && encoded.isNotEmpty()) {
            memory.writeBytes(dataPtr, encoded)
        }
        memory.writeU32(cbDataPtr, needed)
        return 0
    }

    private fun resolveCsidlPath(csidl: Int): String = when (csidl and 0xFF) {
        0x00, 0x10 -> "C:\\Users\\ExeCore\\Desktop"
        0x02 -> "C:\\Users\\ExeCore\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs"
        0x05 -> "C:\\Users\\ExeCore\\Documents"
        0x06 -> "C:\\Users\\ExeCore\\Favorites"
        0x07 -> "C:\\Users\\ExeCore\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"
        0x0B -> "C:\\Users\\ExeCore\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu"
        0x14 -> "C:\\Windows\\Fonts"
        0x16 -> "C:\\ProgramData\\Microsoft\\Windows\\Start Menu"
        0x17 -> "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs"
        0x18 -> "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"
        0x19 -> "C:\\Users\\Public\\Desktop"
        0x1A -> "C:\\Users\\ExeCore\\AppData\\Roaming"
        0x1C -> "C:\\Users\\ExeCore\\AppData\\Local"
        0x23 -> "C:\\ProgramData"
        0x24 -> "C:\\Windows"
        0x25 -> "C:\\Windows\\System32"
        0x26 -> "C:\\Program Files"
        0x28 -> "C:\\Users\\ExeCore"
        0x2B -> "C:\\Program Files\\Common Files"
        else -> "C:\\Users\\ExeCore\\Documents"
    }

    private var shellMallocObjAddr: Long = 0L

    private fun ensureShellMallocObject(): Long {
        if (shellMallocObjAddr != 0L && memory.isMapped(shellMallocObjAddr)) return shellMallocObjAddr
        val obj = heap.alloc(heap.processHeapHandle, 8, true)
        val vtbl = heap.alloc(heap.processHeapHandle, 36, true)
        // IMalloc vtable: QueryInterface, AddRef, Release, Alloc, Realloc, Free, GetSize, DidAlloc, HeapMinimize
        val methods = listOf(
            "COM_QueryInterface", "COM_AddRef", "COM_Release",
            "IMalloc_Alloc", "IMalloc_Realloc", "IMalloc_Free",
            "IMalloc_GetSize", "IMalloc_DidAlloc", "IMalloc_HeapMinimize"
        )
        for ((i, name) in methods.withIndex()) {
            memory.writeU32(vtbl + i * 4L, registerDynamicExport("ole32.dll", name).toInt())
        }
        memory.writeU32(obj, vtbl.toInt())
        shellMallocObjAddr = obj
        return obj
    }

    private fun blitDibToDisplay(
        hdc: Int,
        xDest: Int,
        yDest: Int,
        dstW: Int,
        dstH: Int,
        xSrc: Int,
        ySrc: Int,
        startScan: Int,
        cLines: Int,
        bitsPtr: Long,
        bmiPtr: Long,
        colorUse: Int,
        explicitSrcW: Int = 0,
        explicitSrcH: Int = 0
    ): Int {
        if (bitsPtr == 0L || bmiPtr == 0L || !memory.isMapped(bitsPtr) || !memory.isMapped(bmiPtr)) return 0
        if (cLines <= 0 || dstW <= 0 || dstH <= 0) return 0
        val biSize = memory.readU32(bmiPtr)
        if (biSize < 12) return 0
        val bmpW: Int
        val bmpH: Int
        val bpp: Int
        val compression: Int
        val clrUsed: Int
        val paletteOffset: Long
        if (biSize == 12) {
            bmpW = memory.readU16(bmiPtr + 4)
            val h16 = memory.readU16(bmiPtr + 6)
            bmpH = if (h16 >= 0x8000) h16 - 0x10000 else h16
            bpp = memory.readU16(bmiPtr + 10)
            compression = 0
            clrUsed = 0
            paletteOffset = bmiPtr + 12L
        } else {
            bmpW = memory.readU32(bmiPtr + 4)
            bmpH = memory.readU32(bmiPtr + 8)
            bpp = memory.readU16(bmiPtr + 14)
            compression = memory.readU32(bmiPtr + 16)
            clrUsed = memory.readU32(bmiPtr + 32)
            val maskBytes = if (biSize == 40 && compression == 3) 12L else 0L
            paletteOffset = bmiPtr + biSize.toLong() + maskBytes
        }
        val absH = kotlin.math.abs(bmpH)
        if (bmpW <= 0 || absH <= 0 || bmpW > 4096 || absH > 4096) return 0
        val bottomUp = bmpH > 0
        val paletteCount = when {
            bpp > 8 -> 0
            clrUsed > 0 -> minOf(clrUsed, 256)
            else -> 1 shl bpp
        }
        val palEntrySize = if (biSize == 12) 3 else 4
        val palette = IntArray(256)
        if (paletteCount > 0 && colorUse == 0) {
            for (i in 0 until paletteCount) {
                val pAddr = paletteOffset + i * palEntrySize.toLong()
                if (!memory.isMapped(pAddr)) break
                val b = memory.readU8(pAddr)
                val g = memory.readU8(pAddr + 1)
                val r = memory.readU8(pAddr + 2)
                palette[i] = (0xFF shl 24) or (r shl 16) or (g shl 8) or b
            }
        }
        val srcW = (if (explicitSrcW > 0) explicitSrcW else dstW).coerceIn(1, bmpW)
        val srcH = (if (explicitSrcH != 0) kotlin.math.abs(explicitSrcH) else cLines).coerceIn(1, absH)
        val rowStride = (((bmpW * bpp + 31) / 32) * 4)
        val pixels = IntArray(srcW * srcH)
        for (row in 0 until srcH) {
            val imgY = ySrc + row
            if (imgY !in 0 until absH) continue
            val dibScan = if (bottomUp) (absH - 1 - imgY) else imgY
            val bufScan = dibScan - startScan
            if (bufScan !in 0 until cLines) continue
            val linePtr = bitsPtr + bufScan.toLong() * rowStride.toLong()
            if (!memory.isMapped(linePtr)) continue
            for (col in 0 until srcW) {
                val sx = xSrc + col
                if (sx !in 0 until bmpW) continue
                val argb = when (bpp) {
                    1 -> {
                        val b = memory.readU8(linePtr + (sx ushr 3))
                        palette[(b ushr (7 - (sx and 7))) and 1]
                    }
                    4 -> {
                        val b = memory.readU8(linePtr + (sx ushr 1))
                        val idx = if ((sx and 1) == 0) (b ushr 4) and 0xF else b and 0xF
                        palette[idx]
                    }
                    8 -> {
                        val idx = memory.readU8(linePtr + sx)
                        palette[idx]
                    }
                    16 -> {
                        val v = memory.readU16(linePtr + sx * 2L)
                        val r = ((v ushr 10) and 0x1F) * 255 / 31
                        val g = ((v ushr 5) and 0x1F) * 255 / 31
                        val b = (v and 0x1F) * 255 / 31
                        (0xFF shl 24) or (r shl 16) or (g shl 8) or b
                    }
                    24 -> {
                        val p = linePtr + sx * 3L
                        val b = memory.readU8(p)
                        val g = memory.readU8(p + 1)
                        val r = memory.readU8(p + 2)
                        (0xFF shl 24) or (r shl 16) or (g shl 8) or b
                    }
                    32 -> {
                        val p = linePtr + sx * 4L
                        val b = memory.readU8(p)
                        val g = memory.readU8(p + 1)
                        val r = memory.readU8(p + 2)
                        (0xFF shl 24) or (r shl 16) or (g shl 8) or b
                    }
                    else -> 0xFF000000.toInt()
                }
                pixels[row * srcW + col] = argb
            }
        }
        display.blitArgbBitmap(hdc, xDest, yDest, dstW, dstH, pixels, srcW, srcH)
        return cLines
    }

    private fun resolveIniText(filePath: String): String? {
        val direct = vfs.getFileBytes(filePath)
            ?: if (!filePath.contains('\\') && !filePath.contains('/')) {
                vfs.getFileBytes("C:\\Windows\\$filePath")
            } else null
        return direct?.let { String(it, Charsets.ISO_8859_1) }
    }

    private fun parseIniSections(text: String): LinkedHashMap<String, LinkedHashMap<String, String>> {
        val result = LinkedHashMap<String, LinkedHashMap<String, String>>()
        var currentSection = ""
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith(";") || line.startsWith("#")) continue
            if (line.startsWith("[") && line.endsWith("]")) {
                currentSection = line.substring(1, line.length - 1).trim().lowercase()
                result.getOrPut(currentSection) { linkedMapOf() }
            } else {
                val eq = line.indexOf('=')
                if (eq > 0) {
                    val k = line.substring(0, eq).trim().lowercase()
                    var v = line.substring(eq + 1).trim()
                    if (v.length >= 2 && ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith('\'') && v.endsWith('\'')))) {
                        v = v.substring(1, v.length - 1)
                    }
                    result.getOrPut(currentSection) { linkedMapOf() }[k] = v
                }
            }
        }
        return result
    }

    private fun readIniString(filePath: String, section: String, key: String): String? {
        val txt = resolveIniText(filePath) ?: return null
        val map = parseIniSections(txt)
        return map[section.trim().lowercase()]?.get(key.trim().lowercase())
    }

    private fun readIniInt(filePath: String, section: String, key: String, defaultVal: Int): Int {
        val raw = readIniString(filePath, section, key) ?: return defaultVal
        return raw.trim().toIntOrNull() ?: defaultVal
    }

    private fun listIniSections(filePath: String): List<String> {
        val txt = resolveIniText(filePath) ?: return emptyList()
        return parseIniSections(txt).keys.filter { it.isNotEmpty() }
    }

    private fun listIniKeys(filePath: String, section: String): List<String> {
        val txt = resolveIniText(filePath) ?: return emptyList()
        return parseIniSections(txt)[section.trim().lowercase()]?.keys?.toList() ?: emptyList()
    }

    private fun writeMultiSzBuffer(buf: Long, maxChars: Int, items: List<String>, isWide: Boolean): Int {
        if (buf == 0L || !memory.isMapped(buf) || maxChars <= 1) return 0
        var pos = 0
        for (item in items) {
            if (pos + item.length + 2 >= maxChars) break
            if (isWide) memory.writeWString(buf + pos * 2L, item) else memory.writeCString(buf + pos.toLong(), item)
            pos += item.length + 1
        }
        if (isWide) memory.writeU16(buf + pos * 2L, 0) else memory.writeU8(buf + pos.toLong(), 0)
        return pos
    }

    private fun writeIniString(filePath: String, section: String, key: String?, value: String?): Boolean {
        val path = if (!filePath.contains('\\') && !filePath.contains('/')) "C:\\Windows\\$filePath" else filePath
        val existing = resolveIniText(path) ?: ""
        val map = parseIniSections(existing)
        val secKey = section.trim().lowercase()
        if (key == null) {
            map.remove(secKey)
        } else if (value == null) {
            map[secKey]?.remove(key.trim().lowercase())
        } else {
            map.getOrPut(secKey) { linkedMapOf() }[key.trim().lowercase()] = value
        }
        val sb = StringBuilder()
        for ((sec, entries) in map) {
            if (sec.isNotEmpty()) sb.append('[').append(sec).append("]\r\n")
            for ((k, v) in entries) {
                sb.append(k).append('=').append(v).append("\r\n")
            }
        }
        vfs.putFile(path, sb.toString().toByteArray(Charsets.ISO_8859_1))
        return true
    }
}
