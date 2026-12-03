package com.example

import com.example.core.assembler.X86PeAssembler
import com.example.core.cpu.CpuState
import com.example.core.cpu.X86Cpu
import com.example.core.gpu.GpuCommandStream
import com.example.core.kernel.VirtualDisplayServer
import com.example.core.kernel.VirtualFileSystem
import com.example.core.kernel.VirtualHeap
import com.example.core.kernel.Win32Kernel
import com.example.core.memory.VirtualMemory
import com.example.core.pe.PeLoader
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

/**
 * End-to-end integration tests constructing and executing realistic C-compiled
 * Windows PE32 (.exe) binaries (MSVC / MinGW GCC / TinyCC ABI patterns):
 * - 5-section PE32 layout (.text, .rdata, .data, .idata, .reloc)
 * - CRT startup sequence (GetModuleHandleExA, GetStartupInfoA, FlsAlloc/SetValue/GetValue,
 *   VirtualQuery, __set_app_type, __getmainargs, atexit, ExitProcess)
 * - FF 25 [iat_va] indirect JMP import thunks called via E8 rel32
 * - F3 C3 (rep ret) & C-style EBP stack frames
 * - FirstThunk-only IAT descriptors (OriginalFirstThunk == 0)
 * - x87 FPU (FLD/FSIN/FCOS/FADDP/FSTP m64) + SSE2 scalar float math (CVTSI2SS/MULSS/ADDSS)
 * - Hardware GPU execution via opengl32.dll (GL_QUADS + glFrustum + SwapBuffers) and d3d9.dll COM vtables
 */
class RealExeSuiteTest {

    private data class ExecResult(
        val cpuState: CpuState,
        val kernel: Win32Kernel,
        val display: VirtualDisplayServer,
        val gpu: GpuCommandStream,
        val vfs: VirtualFileSystem
    )

    private fun runPeBinary(fileName: String, peBytes: ByteArray, maxSteps: Int = 50_000): ExecResult {
        val memory = VirtualMemory()
        val vfs = VirtualFileSystem(null)
        val heap = VirtualHeap(memory)
        val display = VirtualDisplayServer()
        val gpu = GpuCommandStream()
        val kernel = Win32Kernel(memory, vfs, heap, display, gpu)
        val cpuState = CpuState()
        val cpu = X86Cpu(memory, cpuState, kernel)
        kernel.cpuRunner = cpu

        val parsed = PeLoader.parse(fileName, peBytes)
        val loaded = PeLoader.loadIntoMemory(parsed, memory)
        kernel.attachImage(loaded)
        cpuState.reset(loaded.entryPointVa, loaded.stackTop, loaded.tebAddress)

        var steps = 0
        while (!cpuState.halted && steps < maxSteps) {
            cpu.step()
            steps++
        }
        return ExecResult(cpuState, kernel, display, gpu, vfs)
    }

    /**
     * Synthesizes an authentic 5-section MinGW/MSVC-style PE32 .exe:
     * - .text (0x1000): machine code containing C subroutines + FF 25 IAT JMP thunks
     * - .rdata (0x2000): read-only C string literals & IEEE-754 float/double constants
     * - .data (0x3000): writable C globals + uninitialized tail (.bss semantics: VirtualSize > SizeOfRawData)
     * - .idata (0x4000): Import Directory Table + ILT/IAT
     * - .reloc (0x5000): Base Relocation Table
     */
    private fun buildRealisticCStylePe32(
        subsystem: Int,
        imageBase: Long = 0x00400000L,
        useFirstThunkOnly: Boolean = false,
        imports: Map<String, List<String>>,
        rdataBytes: ByteArray,
        dataBytes: ByteArray,
        bssExtraBytes: Int = 256,
        rsrcBytes: ByteArray? = null,
        codeBuilder: (iatVaMap: Map<String, Long>, rdataBase: Long, dataBase: Long, textBase: Long) -> ByteArray
    ): ByteArray {
        val textRva = 0x1000L
        val rdataRva = 0x2000L
        val dataRva = 0x3000L
        val idataRva = 0x4000L
        val relocRva = 0x5000L
        val rsrcRva = 0x6000L

        val (idataBytes, iatVaMap) = buildImportSection(imageBase, idataRva, imports, useFirstThunkOnly)
        val textBytes = codeBuilder(iatVaMap, imageBase + rdataRva, imageBase + dataRva, imageBase + textRva)
        val relocBytes = byteArrayOf(
            0x00, 0x10, 0x00, 0x00, // PageRVA = 0x1000
            0x0C, 0x00, 0x00, 0x00, // BlockSize = 12
            0x00, 0x30, 0x00, 0x00  // IMAGE_REL_BASED_HIGHLOW at +0, +padding
        )

        val fileAlign = 0x200
        val secAlign = 0x1000
        fun alignUp(v: Int, a: Int) = ((v + a - 1) / a) * a

        val headerSize = 0x400
        val textRaw = alignUp(maxOf(1, textBytes.size), fileAlign)
        val rdataRaw = alignUp(maxOf(1, rdataBytes.size), fileAlign)
        val dataRaw = alignUp(maxOf(1, dataBytes.size), fileAlign)
        val idataRaw = alignUp(maxOf(1, idataBytes.size), fileAlign)
        val relocRaw = alignUp(relocBytes.size, fileAlign)
        val rsrcRaw = if (rsrcBytes != null) alignUp(maxOf(1, rsrcBytes.size), fileAlign) else 0

        val textOff = headerSize
        val rdataOff = textOff + textRaw
        val dataOff = rdataOff + rdataRaw
        val idataOff = dataOff + dataRaw
        val relocOff = idataOff + idataRaw
        val rsrcOff = relocOff + relocRaw
        val totalSize = rsrcOff + rsrcRaw

        val sectionCount = if (rsrcBytes != null) 6 else 5
        val sizeOfImage = if (rsrcBytes != null) {
            rsrcRva.toInt() + alignUp(maxOf(1, rsrcBytes.size), secAlign)
        } else {
            0x6000
        }

        val pe = ByteArray(totalSize)
        pe[0] = 'M'.code.toByte(); pe[1] = 'Z'.code.toByte()
        w32(pe, 0x3C, 0x80)
        val nt = 0x80
        pe[nt] = 'P'.code.toByte(); pe[nt + 1] = 'E'.code.toByte()

        val coff = nt + 4
        w16(pe, coff + 0, 0x014C) // x86
        w16(pe, coff + 2, sectionCount)
        w16(pe, coff + 16, 0xE0)
        w16(pe, coff + 18, 0x0102) // EXECUTABLE_IMAGE | 32BIT_MACHINE

        val opt = coff + 20
        w16(pe, opt + 0, 0x010B)
        pe[opt + 2] = 14; pe[opt + 3] = 35
        w32(pe, opt + 4, textRaw)
        w32(pe, opt + 8, rdataRaw + dataRaw + idataRaw + relocRaw + rsrcRaw)
        w32(pe, opt + 12, bssExtraBytes)
        w32(pe, opt + 16, textRva.toInt())
        w32(pe, opt + 20, textRva.toInt())
        w32(pe, opt + 24, dataRva.toInt())
        w32(pe, opt + 28, imageBase.toInt())
        w32(pe, opt + 32, secAlign)
        w32(pe, opt + 36, fileAlign)
        w16(pe, opt + 40, 6); w16(pe, opt + 48, 6)
        w32(pe, opt + 56, sizeOfImage)
        w32(pe, opt + 60, headerSize)
        w16(pe, opt + 68, subsystem)
        w32(pe, opt + 72, 0x100000)
        w32(pe, opt + 76, 0x10000)
        w32(pe, opt + 80, 0x100000)
        w32(pe, opt + 84, 0x10000)
        w32(pe, opt + 92, 16)

        // Import Table (DataDirectory[1])
        w32(pe, opt + 104, idataRva.toInt())
        w32(pe, opt + 108, idataBytes.size)
        // Resource Table (DataDirectory[2])
        if (rsrcBytes != null) {
            w32(pe, opt + 112, rsrcRva.toInt())
            w32(pe, opt + 116, rsrcBytes.size)
        }
        // Base Relocation Table (DataDirectory[5])
        w32(pe, opt + 136, relocRva.toInt())
        w32(pe, opt + 140, relocBytes.size)

        val sec = opt + 224
        writeSec(pe, sec + 0, ".text", maxOf(1, textBytes.size), textRva.toInt(), textRaw, textOff, 0x60000020)
        writeSec(pe, sec + 40, ".rdata", maxOf(1, rdataBytes.size), rdataRva.toInt(), rdataRaw, rdataOff, 0x40000040)
        writeSec(pe, sec + 80, ".data", maxOf(1, dataBytes.size + bssExtraBytes), dataRva.toInt(), dataRaw, dataOff, 0xC0000040.toInt())
        writeSec(pe, sec + 120, ".idata", maxOf(1, idataBytes.size), idataRva.toInt(), idataRaw, idataOff, 0xC0000040.toInt())
        writeSec(pe, sec + 160, ".reloc", relocBytes.size, relocRva.toInt(), relocRaw, relocOff, 0x42000040)
        if (rsrcBytes != null) {
            writeSec(pe, sec + 200, ".rsrc", maxOf(1, rsrcBytes.size), rsrcRva.toInt(), rsrcRaw, rsrcOff, 0x40000040)
        }

        System.arraycopy(textBytes, 0, pe, textOff, textBytes.size)
        System.arraycopy(rdataBytes, 0, pe, rdataOff, rdataBytes.size)
        System.arraycopy(dataBytes, 0, pe, dataOff, dataBytes.size)
        System.arraycopy(idataBytes, 0, pe, idataOff, idataBytes.size)
        System.arraycopy(relocBytes, 0, pe, relocOff, relocBytes.size)
        if (rsrcBytes != null) {
            System.arraycopy(rsrcBytes, 0, pe, rsrcOff, rsrcBytes.size)
        }
        return pe
    }

    @Test
    fun realisticCCompiledCrtAndFpuSseExecutableRunsToCompletion() {
        // .rdata layout:
        // +0:  "MingwCrtExe: fls=%d, mod=0x%08X, mem=0x%08X, fpu=%.2f, sse=%d\n\0"
        // +80: float 3.5f (4 bytes)
        // +88: double 0.0 (8 bytes)
        val fmtStr = "MingwCrtExe: fls=%d, mod=0x%08X, mem=0x%08X, fpu=%.2f, sse=%d\n\u0000"
        val rdata = ByteArray(128)
        System.arraycopy(fmtStr.toByteArray(Charsets.US_ASCII), 0, rdata, 0, fmtStr.length)
        w32(rdata, 80, 3.5f.toRawBits())

        val data = ByteArray(128) // Writable C globals + .bss tail (StartupInfo at +0, MBI at +72, FPU result at +104, hMod at +112)

        val imports = linkedMapOf(
            "kernel32.dll" to listOf(
                "GetModuleHandleExA", "GetStartupInfoA", "FlsAlloc", "FlsSetValue",
                "FlsGetValue", "VirtualQuery", "GetProcessHeap", "HeapAlloc", "HeapFree", "ExitProcess"
            ),
            "msvcrt.dll" to listOf("__set_app_type", "__getmainargs", "atexit", "printf")
        )

        val peBytes = buildRealisticCStylePe32(
            subsystem = 3,
            imports = imports,
            rdataBytes = rdata,
            dataBytes = data
        ) { iat, rdataBase, dataBase, _ ->
            val code = ByteArrayOutputStream()
            fun b(vararg v: Int) = v.forEach { code.write(it and 0xFF) }
            fun dw(v: Int) { b(v, v ushr 8, v ushr 16, v ushr 24) }

            val thunkOffsets = LinkedHashMap<String, Int>()
            // Main code at start, reserve relocations for calls to FF 25 thunks placed after code
            val callPatches = mutableListOf<Pair<Int, String>>()
            fun callThunk(sym: String) {
                b(0xE8)
                callPatches.add(code.size() to sym)
                dw(0)
            }

            // C-style CRT prologue:
            // push ebp; mov ebp, esp
            b(0x55, 0x89, 0xE5)
            // __set_app_type(1)
            b(0x6A, 0x01); callThunk("msvcrt.dll!__set_app_type"); b(0x83, 0xC4, 0x04)
            // GetStartupInfoA(dataBase + 0)
            b(0x68); dw(dataBase.toInt()); callThunk("kernel32.dll!GetStartupInfoA")
            // GetModuleHandleExA(0, 0, dataBase + 112)
            b(0x68); dw((dataBase + 112).toInt()); b(0x6A, 0x00, 0x6A, 0x00); callThunk("kernel32.dll!GetModuleHandleExA")
            // VirtualQuery(rdataBase, dataBase + 72, 28)
            b(0x6A, 28); b(0x68); dw((dataBase + 72).toInt()); b(0x68); dw(rdataBase.toInt()); callThunk("kernel32.dll!VirtualQuery")
            // FlsAlloc(0) -> eax = slot; push eax; FlsSetValue(slot, 0x1337)
            b(0x6A, 0x00); callThunk("kernel32.dll!FlsAlloc")
            b(0x89, 0xC6) // mov esi, eax (slot)
            b(0x68, 0x37, 0x13, 0x00, 0x00, 0x56); callThunk("kernel32.dll!FlsSetValue")
            b(0x56); callThunk("kernel32.dll!FlsGetValue") // eax = 0x1337
            b(0x89, 0xC3) // mov ebx, eax (flsVal = 0x1337)

            // HeapAlloc(GetProcessHeap(), 8, 64) -> edi
            callThunk("kernel32.dll!GetProcessHeap")
            b(0x6A, 64, 0x6A, 8, 0x50); callThunk("kernel32.dll!HeapAlloc")
            b(0x89, 0xC7) // mov edi, eax

            // x87 FPU: FLD1; FLD1; FADDP -> 2.0; FLDPI -> pi; FADDP -> 2.0 + pi (~5.14159)
            // FSTP qword [dataBase + 104]
            b(0xD9, 0xE8) // FLD1
            b(0xD9, 0xE8) // FLD1
            b(0xDE, 0xC1) // FADDP ST(1), ST(0) -> 2.0
            b(0xD9, 0xEB) // FLDPI -> pi
            b(0xDE, 0xC1) // FADDP -> 5.14159
            b(0xDD, 0x1D); dw((dataBase + 104).toInt()) // FSTP m64

            // SSE2 scalar float: CVTSI2SS xmm0, 12; MULSS xmm0, [rdataBase+80] (3.5f) -> 42.0 -> CVTTSS2SI ecx, xmm0
            b(0xB8); dw(12) // mov eax, 12
            b(0xF3, 0x0F, 0x2A, 0xC0) // cvtsi2ss xmm0, eax
            b(0xF3, 0x0F, 0x59, 0x05); dw((rdataBase + 80).toInt()) // mulss xmm0, [3.5f]
            b(0xF3, 0x0F, 0x2C, 0xC8) // cvttss2si ecx, xmm0 -> 42

            // printf(fmt, ebx=0x1337, [dataBase+112]=imageBase, edi=heapPtr, qword[dataBase+104]=5.14, ecx=42)
            b(0x51) // push ecx (42)
            b(0xFF, 0x35); dw((dataBase + 108).toInt()) // push hi(double)
            b(0xFF, 0x35); dw((dataBase + 104).toInt()) // push lo(double)
            b(0x57) // push edi (mem)
            b(0xFF, 0x35); dw((dataBase + 112).toInt()) // push hMod
            b(0x53) // push ebx (0x1337 = 4919)
            b(0x68); dw(rdataBase.toInt()) // push fmtStr
            callThunk("msvcrt.dll!printf")
            b(0x83, 0xC4, 28) // add esp, 28

            // Call helper subroutine ending in rep ret (F3 C3)
            b(0xE8)
            val helperRelOff = code.size()
            dw(0)

            // ExitProcess(0)
            b(0x6A, 0x00); callThunk("kernel32.dll!ExitProcess")

            // Helper sub: mov eax, 0; rep ret (F3 C3)
            val helperOff = code.size()
            b(0x31, 0xC0, 0xF3, 0xC3)

            // Emit FF 25 <iat_va> IAT JMP thunks (authentic MSVC/MinGW style)
            for (sym in imports.flatMap { (d, fns) -> fns.map { "$d!$it" } }) {
                thunkOffsets[sym] = code.size()
                b(0xFF, 0x25)
                dw(iat.getValue(sym).toInt())
            }

            val bytes = code.toByteArray()
            w32(bytes, helperRelOff, helperOff - (helperRelOff + 4))
            for ((patchOff, sym) in callPatches) {
                val targetOff = thunkOffsets.getValue(sym)
                w32(bytes, patchOff, targetOff - (patchOff + 4))
            }
            bytes
        }

        val res = runPeBinary("mingw_crt_probe.exe", peBytes)
        assertNull("Unexpected CPU fault: ${res.cpuState.faultMessage}", res.cpuState.faultMessage)
        assertEquals(0, res.cpuState.exitCode)
        val out = res.kernel.getConsoleText()
        assertTrue("Expected fls=4919 in output, got:\n$out", out.contains("fls=4919"))
        assertTrue("Expected mod=0x00400000 in output, got:\n$out", out.contains("mod=0x00400000"))
        assertTrue("Expected fpu=5.14 in output, got:\n$out", out.contains("fpu=5.14"))
        assertTrue("Expected sse=42 in output, got:\n$out", out.contains("sse=42"))
    }

    @Test
    fun realisticFirstThunkOnlyD3d9ComExeRendersAndLogsToVfs() {
        // Tests OriginalFirstThunk == 0 (FirstThunk-only IAT) + Direct3D 9 COM vtable calls + VFS log file
        val asmResult = X86PeAssembler.assembleToPe(
            """
            .subsystem gui
            .data
                logPath db "C:\\Temp\\d3d9_bench.log", 0
                logText db "Direct3D9 COM HAL Device Verified OK\r\n", 0
                d3dpp resb 64
                pD3D dd 0
                pDev dd 0
                bytesWritten dd 0
                quadVerts:
                    dd 100.0f, 100.0f, 0.0f, 1.0f, 0xFFFF0000
                    dd 540.0f, 100.0f, 0.0f, 1.0f, 0xFF00FF00
                    dd 540.0f, 340.0f, 0.0f, 1.0f, 0xFF0000FF
                    dd 100.0f, 340.0f, 0.0f, 1.0f, 0xFFFFFF00
            .code
            start:
                push 32
                call [d3d9!Direct3DCreate9]
                mov [pD3D], eax

                ; IDirect3D9::GetAdapterCount(this) -> slot 4 = offset 16
                push eax
                mov ecx, [eax]
                call [ecx+16]

                ; IDirect3D9::CreateDevice(this, 0, 1, 0, 0x20, &d3dpp, &pDev) -> slot 16 = offset 64
                push pDev
                push d3dpp
                push 0x20
                push 0
                push 1
                push 0
                mov eax, [pD3D]
                push eax
                mov ecx, [eax]
                call [ecx+64]

                ; IDirect3DDevice9::Clear(...)
                push 0
                push 1.0f
                push 0xFF101824
                push 1
                push 0
                push 0
                mov eax, [pDev]
                push eax
                mov ecx, [eax]
                call [ecx+172]

                ; BeginScene / SetFVF / DrawPrimitiveUP(TRIANGLEFAN=6, primCount=2, quadVerts, 20) / EndScene / Present
                mov eax, [pDev]
                push eax
                mov ecx, [eax]
                call [ecx+164]

                push 0x104
                mov eax, [pDev]
                push eax
                mov ecx, [eax]
                call [ecx+356]

                push 20
                push quadVerts
                push 2
                push 6 ; D3DPT_TRIANGLEFAN
                mov eax, [pDev]
                push eax
                mov ecx, [eax]
                call [ecx+332]

                mov eax, [pDev]
                push eax
                mov ecx, [eax]
                call [ecx+168]

                push 0
                push 0
                push 0
                push 0
                mov eax, [pDev]
                push eax
                mov ecx, [eax]
                call [ecx+68]

                ; Write GPU benchmark confirmation to C:\Temp\d3d9_bench.log
                push 0
                push 0x80
                push 2
                push 0
                push 0
                push 0x40000000
                push logPath
                call [kernel32!CreateFileA]
                mov ebx, eax

                push 0
                push bytesWritten
                push 38
                push logText
                push ebx
                call [kernel32!WriteFile]

                push ebx
                call [kernel32!CloseHandle]

                push 0
                call [kernel32!ExitProcess]
            """.trimIndent()
        )

        // Zero out OriginalFirstThunk in .idata to verify FirstThunk-only PE import loading
        val patchedPe = asmResult.peBytes.copyOf()
        val parsedOrig = PeLoader.parse("d3d9_firstthunk.exe", patchedPe)
        val idataSec = parsedOrig.sections.first { it.name == ".idata" }
        val descStart = idataSec.pointerToRawData.toInt()
        for (i in 0 until parsedOrig.imports.size) {
            w32(patchedPe, descStart + i * 20, 0) // Zero OriginalFirstThunk
        }

        val res = runPeBinary("d3d9_firstthunk.exe", patchedPe)
        assertNull("Unexpected CPU fault: ${res.cpuState.faultMessage}", res.cpuState.faultMessage)
        assertEquals(0, res.cpuState.exitCode)

        val scene = res.gpu.getPublishedScene()
        assertTrue(scene.activeApi.contains("Direct3D 9"))
        assertEquals(1L, scene.frameNumber)
        assertEquals(1L, scene.totalDrawCalls)
        assertEquals(4L, scene.totalVertices)
        assertEquals(GpuCommandStream.PRIM_TRIANGLE_FAN, scene.batches.single().primitiveType)

        val logBytes = res.vfs.getFileBytes("C:\\Temp\\d3d9_bench.log")
        assertNotNull(logBytes)
        assertTrue(logBytes!!.decodeToString().contains("Direct3D9 COM HAL Device Verified OK"))
    }

    @Test
    fun msvcWWinMainCrtAndApiSetStdcallArityVerified() {
        // Reproduces real Windows MSVC wWinMainCRTStartup imports across API-Sets, kernel32,
        // advapi32, comctl32, ole32, and ucrtbase, verifying zero stack skew (ESP == EBP),
        // FS:[0] TEB reads/writes, _initterm execution, GetProcAddress (name & ordinal), SSE2 & x87 ops.
        val rdata = ByteArrayOutputStream()
        fun writeUtf16Z(s: String): Int {
            val off = rdata.size()
            for (ch in s) {
                rdata.write(ch.code and 0xFF)
                rdata.write((ch.code ushr 8) and 0xFF)
            }
            rdata.write(0); rdata.write(0)
            return off
        }
        fun writeAsciiZ(s: String): Int {
            val off = rdata.size()
            rdata.write(s.toByteArray(Charsets.US_ASCII))
            rdata.write(0)
            return off
        }

        val wAdvapiOff = writeUtf16Z("advapi32.dll")
        val wUser32Off = writeUtf16Z("user32.dll")
        val wSampleOff = writeUtf16Z("Calc7")
        val aOpenTokenOff = writeAsciiZ("OpenThreadToken")
        val aProbeOff = writeAsciiZ("ExeCore")
        while (rdata.size() % 16 != 0) rdata.write(0)
        val sseVecOff = rdata.size()
        repeat(16) { rdata.write(0x2A) }
        val initTableOff = rdata.size()
        // Reserve 16 bytes for _initterm function pointer table [initFnVa, 0]
        repeat(16) { rdata.write(0) }

        val rdataBytes = rdata.toByteArray()
        val dataBytes = ByteArray(256)
        // Pre-seed qword at data+200 for LOCK CMPXCHG8B (lo=0x11223344, hi=0x55667788)
        w32(dataBytes, 200, 0x11223344)
        w32(dataBytes, 204, 0x55667788)
        // Pre-seed qword at data+208 = 123456 for FILD m64 / FISTP m64
        w32(dataBytes, 208, 123456)
        w32(dataBytes, 212, 0)

        val imports = linkedMapOf(
            "api-ms-win-core-heap-l1-1-0.dll" to listOf("HeapSetInformation"),
            "kernel32.dll" to listOf(
                "VerSetConditionMask", "VerifyVersionInfoW", "GetStringTypeW",
                "GetStartupInfoW", "GetModuleHandleExW", "LoadLibraryExW",
                "GetProcAddress", "MultiByteToWideChar", "GetEnvironmentStringsW",
                "FreeEnvironmentStringsW", "ExitProcess"
            ),
            "advapi32.dll" to listOf("RegisterTraceGuidsW", "UnregisterTraceGuids"),
            "comctl32.dll" to listOf("InitCommonControlsEx"),
            "ole32.dll" to listOf("CoInitializeEx", "CoUninitialize"),
            "ucrtbase.dll" to listOf("__wgetmainargs", "_initterm", "_initterm_e")
        )

        val peBytes = buildRealisticCStylePe32(
            subsystem = 2,
            imports = imports,
            rdataBytes = rdataBytes,
            dataBytes = dataBytes
        ) { iat, rdataBase, dataBase, textBase ->
            val code = ByteArrayOutputStream()
            fun b(vararg v: Int) = v.forEach { code.write(it and 0xFF) }
            fun dw(v: Int) { b(v, v ushr 8, v ushr 16, v ushr 24) }
            val thunkOffsets = LinkedHashMap<String, Int>()
            val callPatches = mutableListOf<Pair<Int, String>>()
            val failJumps = mutableListOf<Int>()
            fun callThunk(sym: String) {
                b(0xE8); callPatches.add(code.size() to sym); dw(0)
            }
            fun checkEsp() {
                // cmp esp, ebp; jne fail
                b(0x39, 0xEC, 0x0F, 0x85)
                failJumps.add(code.size()); dw(0)
            }

            // Entry point: save ESP in EBP as stack-balance invariant
            b(0x89, 0xE5) // mov ebp, esp

            // 1. FS:[0] TEB access (MSVC SEH prologue pattern)
            b(0x64, 0xA1, 0x00, 0x00, 0x00, 0x00) // mov eax, fs:[0]
            b(0x64, 0xA3, 0x00, 0x00, 0x00, 0x00) // mov fs:[0], eax

            // 2. api-ms-win-core-heap-l1-1-0.dll!HeapSetInformation (4 args)
            b(0x6A, 0x00, 0x6A, 0x00, 0x6A, 0x01, 0x6A, 0x00)
            callThunk("api-ms-win-core-heap-l1-1-0.dll!HeapSetInformation")
            checkEsp()

            // 3. kernel32!GetStartupInfoW (1 arg)
            b(0x68); dw((dataBase + 32).toInt())
            callThunk("kernel32.dll!GetStartupInfoW")
            checkEsp()

            // 4. VerSetConditionMask (4 DWORD args incl 64-bit mask) + VerifyVersionInfoW (4 args)
            b(0x6A, 0x03, 0x6A, 0x02, 0x6A, 0x00, 0x6A, 0x00)
            callThunk("kernel32.dll!VerSetConditionMask")
            checkEsp()
            b(0x52, 0x50, 0x6A, 0x02); b(0x68); dw((dataBase + 32).toInt())
            callThunk("kernel32.dll!VerifyVersionInfoW")
            checkEsp()

            // 5. GetStringTypeW (MUST be 4 args, not 5!)
            b(0x68); dw((dataBase + 112).toInt())
            b(0x6A, 0x05)
            b(0x68); dw((rdataBase + wSampleOff).toInt())
            b(0x6A, 0x01)
            callThunk("kernel32.dll!GetStringTypeW")
            checkEsp()

            // 6. GetModuleHandleExW (3) + LoadLibraryExW (3) + GetProcAddress(name & ordinal)
            b(0x68); dw((dataBase + 16).toInt())
            b(0x68); dw((rdataBase + wAdvapiOff).toInt())
            b(0x6A, 0x00)
            callThunk("kernel32.dll!GetModuleHandleExW")
            checkEsp()

            b(0x6A, 0x00, 0x6A, 0x00); b(0x68); dw((rdataBase + wUser32Off).toInt())
            callThunk("kernel32.dll!LoadLibraryExW")
            checkEsp()

            // GetProcAddress(hAdvapi32, "OpenThreadToken") -> call stub with 4 stdcall args!
            b(0x68); dw((rdataBase + aOpenTokenOff).toInt())
            b(0xFF, 0x35); dw((dataBase + 16).toInt())
            callThunk("kernel32.dll!GetProcAddress")
            checkEsp()
            b(0x6A, 0x00, 0x6A, 0x00, 0x6A, 0x01, 0x6A, 0x00)
            b(0xFF, 0xD0) // call eax (OpenThreadToken: 4 args)
            checkEsp()

            // GetProcAddress(hAdvapi32, MAKEINTRESOURCE(1)) -> ordinal lookup
            b(0x6A, 0x01)
            b(0xFF, 0x35); dw((dataBase + 16).toInt())
            callThunk("kernel32.dll!GetProcAddress")
            checkEsp()
            b(0xFF, 0xD0) // call eax (Ordinal_1)
            checkEsp()

            // 7. MultiByteToWideChar two-step (6 args x 2)
            b(0x6A, 0x00, 0x6A, 0x00, 0x6A, -1)
            b(0x68); dw((rdataBase + aProbeOff).toInt())
            b(0x6A, 0x00, 0x6A, 0x00)
            callThunk("kernel32.dll!MultiByteToWideChar")
            checkEsp()
            b(0x6A, 32); b(0x68); dw((dataBase + 128).toInt()); b(0x6A, -1)
            b(0x68); dw((rdataBase + aProbeOff).toInt())
            b(0x6A, 0x00, 0x6A, 0x00)
            callThunk("kernel32.dll!MultiByteToWideChar")
            checkEsp()

            // 8. GetEnvironmentStringsW + FreeEnvironmentStringsW
            callThunk("kernel32.dll!GetEnvironmentStringsW")
            checkEsp()
            b(0x50)
            callThunk("kernel32.dll!FreeEnvironmentStringsW")
            checkEsp()

            // 9. advapi32 RegisterTraceGuidsW (8) + UnregisterTraceGuids (2: 64-bit handle)
            repeat(8) { b(0x6A, 0x00) }
            callThunk("advapi32.dll!RegisterTraceGuidsW")
            checkEsp()
            b(0x6A, 0x00, 0x6A, 0x00)
            callThunk("advapi32.dll!UnregisterTraceGuids")
            checkEsp()

            // 10. comctl32!InitCommonControlsEx (1) + ole32!CoInitializeEx (2) + CoUninitialize (0)
            b(0x68); dw((dataBase + 32).toInt())
            callThunk("comctl32.dll!InitCommonControlsEx")
            checkEsp()
            b(0x6A, 0x02, 0x6A, 0x00)
            callThunk("ole32.dll!CoInitializeEx")
            checkEsp()
            callThunk("ole32.dll!CoUninitialize")
            checkEsp()

            // 11. ucrtbase!__wgetmainargs (cdecl 5 args) + _initterm/_initterm_e (cdecl 2 args)
            b(0x68); dw((dataBase + 32).toInt())
            b(0x6A, 0x00)
            b(0x68); dw((dataBase + 28).toInt())
            b(0x68); dw((dataBase + 24).toInt())
            b(0x68); dw((dataBase + 20).toInt())
            callThunk("ucrtbase.dll!__wgetmainargs")
            b(0x83, 0xC4, 20)
            checkEsp()

            b(0x68); dw((rdataBase + initTableOff + 8).toInt())
            b(0x68); dw((rdataBase + initTableOff).toInt())
            callThunk("ucrtbase.dll!_initterm")
            b(0x83, 0xC4, 8)
            checkEsp()

            // Verify initFn callback wrote 0xCAFEBABE into [dataBase + 0]
            b(0x81, 0x3D); dw(dataBase.toInt()); dw(0xCAFEBABE.toInt())
            b(0x0F, 0x85); failJumps.add(code.size()); dw(0)

            // 12. SSE2 & CMPXCHG8B & x87 instructions
            b(0x0F, 0x57, 0xC0) // xorps xmm0, xmm0
            b(0xF3, 0x0F, 0x6F, 0x05); dw((rdataBase + sseVecOff).toInt()) // movdqu xmm0, [sseVec]
            b(0x66, 0x0F, 0x74, 0xC0) // pcmpeqb xmm0, xmm0
            b(0x66, 0x0F, 0xD7, 0xC0) // pmovmskb eax, xmm0 -> 0xFFFF
            b(0x3D); dw(0xFFFF)
            b(0x0F, 0x85); failJumps.add(code.size()); dw(0)

            // lock cmpxchg8b [data+200]: EDX:EAX=0x55667788:0x11223344 -> ECX:EBX=0xAA:0xBB
            b(0xB8); dw(0x11223344)
            b(0xBA); dw(0x55667788)
            b(0xBB); dw(0x000000BB)
            b(0xB9); dw(0x000000AA)
            b(0xF0, 0x0F, 0xC7, 0x0D); dw((dataBase + 200).toInt())
            b(0x0F, 0x85); failJumps.add(code.size()); dw(0)

            // x87: fnclex; fild qword [data+208]; fistp qword [data+216]
            b(0xDB, 0xE2)
            b(0xDF, 0x2D); dw((dataBase + 208).toInt())
            b(0xDF, 0x3D); dw((dataBase + 216).toInt())
            b(0x81, 0x3D); dw((dataBase + 216).toInt()); dw(123456)
            b(0x0F, 0x85); failJumps.add(code.size()); dw(0)

            // Success -> ExitProcess(0)
            b(0x6A, 0x00); callThunk("kernel32.dll!ExitProcess")

            // Failure label -> ExitProcess(1)
            val failOff = code.size()
            b(0x6A, 0x01); callThunk("kernel32.dll!ExitProcess")

            // CRT initializer function called via _initterm: writes 0xCAFEBABE to [dataBase]
            val initFnOff = code.size()
            b(0xC7, 0x05); dw(dataBase.toInt()); dw(0xCAFEBABE.toInt())
            b(0x31, 0xC0, 0xC3) // xor eax, eax; ret

            // IAT JMP thunks
            for (sym in imports.flatMap { (d, fns) -> fns.map { "$d!$it" } }) {
                thunkOffsets[sym] = code.size()
                b(0xFF, 0x25); dw(iat.getValue(sym).toInt())
            }

            val bytes = code.toByteArray()
            for (j in failJumps) w32(bytes, j, failOff - (j + 4))
            for ((patchOff, sym) in callPatches) {
                val targetOff = thunkOffsets.getValue(sym)
                w32(bytes, patchOff, targetOff - (patchOff + 4))
            }
            // Patch initTable[0] in rdata inside the returned PE later? Let's write initFn VA directly
            // into rdataBytes before buildImportSection? No, rdataBytes is copied after codeBuilder returns!
            w32(rdataBytes, initTableOff, (textBase + initFnOff).toInt())
            bytes
        }

        val res = runPeBinary("msvc_wwinmain_crt.exe", peBytes)
        assertNull("Unexpected CPU fault: ${res.cpuState.faultMessage}", res.cpuState.faultMessage)
        assertEquals("ESP imbalance or CRT verification failure", 0, res.cpuState.exitCode)
        val envAddr = res.kernel.memory.readU32(0x00403000L + 200)
        assertEquals(0x000000BB, envAddr)
        assertEquals(0x000000AA, res.kernel.memory.readU32(0x00403000L + 204))
    }

    @Test
    fun authenticWin32ResourceDialogCalculatorEndToEnd() {
        // Builds a GUI PE32 with a real .rsrc section (DataDirectory[2]) containing RT_DIALOG (100)
        // and RT_STRING (1), executes SetProcessDPIAware + RegisterClassExW (ATOM resolution) +
        // DialogBoxParamW, and injects live pointer clicks "7", "+", "7", "=" through VirtualDisplayServer.
        val rsrcBytes = buildCalculatorResourceSection(rsrcRva = 0x6000)

        val rdata = ByteArrayOutputStream()
        fun writeUtf16Z(s: String): Int {
            val off = rdata.size()
            for (ch in s) {
                rdata.write(ch.code and 0xFF)
                rdata.write((ch.code ushr 8) and 0xFF)
            }
            rdata.write(0); rdata.write(0)
            return off
        }
        val wZeroOff = writeUtf16Z("0")
        val wPlusOff = writeUtf16Z("+")
        val wCustomClsOff = writeUtf16Z("CalcPanel")
        val wCustomTitleOff = writeUtf16Z("Ready")
        val rdataBytes = rdata.toByteArray()

        // .data offsets: +0=curVal, +4=lhsVal, +8=opActive, +16..63=WNDCLASSEXW, +80..143=stringBuf
        val dataBytes = ByteArray(192)
        w32(dataBytes, 16, 48) // WNDCLASSEXW.cbSize

        val imports = linkedMapOf(
            "kernel32.dll" to listOf("GetModuleHandleW", "ExitProcess"),
            "user32.dll" to listOf(
                "SetProcessDPIAware", "LoadStringW", "DialogBoxParamW", "EndDialog",
                "SetDlgItemTextW", "SetDlgItemInt", "RegisterClassExW", "CreateWindowExW"
            )
        )

        val peBytes = buildRealisticCStylePe32(
            subsystem = 2,
            imports = imports,
            rdataBytes = rdataBytes,
            dataBytes = dataBytes,
            rsrcBytes = rsrcBytes
        ) { iat, rdataBase, dataBase, textBase ->
            val code = ByteArrayOutputStream()
            fun b(vararg v: Int) = v.forEach { code.write(it and 0xFF) }
            fun dw(v: Int) { b(v, v ushr 8, v ushr 16, v ushr 24) }
            val thunkOffsets = LinkedHashMap<String, Int>()
            val callPatches = mutableListOf<Pair<Int, String>>()
            fun callThunk(sym: String) {
                b(0xE8); callPatches.add(code.size() to sym); dw(0)
            }

            // WinMain entry:
            b(0x89, 0xE5) // mov ebp, esp
            callThunk("user32.dll!SetProcessDPIAware")
            b(0x6A, 0x00); callThunk("kernel32.dll!GetModuleHandleW")
            b(0x89, 0xC6) // mov esi, eax (hInstance)

            // LoadStringW(hInst, 1, data+80, 32)
            b(0x6A, 32); b(0x68); dw((dataBase + 80).toInt()); b(0x6A, 0x01); b(0x56)
            callThunk("user32.dll!LoadStringW")

            // RegisterClassExW(&wndClassEx) -> ATOM in eax, saved at data+12
            b(0x68); dw((dataBase + 16).toInt())
            callThunk("user32.dll!RegisterClassExW")
            b(0xA3); dw((dataBase + 12).toInt()) // mov [data+12], atom

            // DialogBoxParamW(hInst, 100, 0, dlgProc, 0)
            b(0x6A, 0x00)
            val dlgProcPushOff = code.size()
            b(0x68); dw(0)
            b(0x6A, 0x00, 0x6A, 100, 0x56)
            callThunk("user32.dll!DialogBoxParamW")

            // ExitProcess(result)
            b(0x50); callThunk("kernel32.dll!ExitProcess")

            // DialogProc(hDlg=[ebp+8], msg=[ebp+12], wParam=[ebp+16], lParam=[ebp+20])
            val dlgProcOff = code.size()
            b(0x55, 0x89, 0xE5) // push ebp; mov ebp, esp
            b(0x8B, 0x45, 0x0C) // mov eax, [ebp+12] (msg)

            // if (msg == WM_INITDIALOG 0x110)
            b(0x3D); dw(0x0110)
            b(0x0F, 0x85); val jNotInitOff = code.size(); dw(0)
            // Create child window using registered ATOM to exercise ATOM resolution
            b(0x6A, 0x00, 0x6A, 0x00); b(0x68); dw(500)
            b(0xFF, 0x75, 0x08) // push hDlg
            b(0x6A, 20, 0x6A, 80); b(0x68); dw(200); b(0x6A, 10)
            b(0x68); dw(0x50000000) // WS_CHILD | WS_VISIBLE
            b(0x68); dw((rdataBase + wCustomTitleOff).toInt())
            b(0xFF, 0x35); dw((dataBase + 12).toInt()) // ATOM class
            b(0x6A, 0x00)
            callThunk("user32.dll!CreateWindowExW")
            // SetDlgItemTextW(hDlg, 403, L"0")
            b(0x68); dw((rdataBase + wZeroOff).toInt())
            b(0x68); dw(403)
            b(0xFF, 0x75, 0x08)
            callThunk("user32.dll!SetDlgItemTextW")
            b(0xB8); dw(1) // return TRUE
            b(0xC9, 0xC2, 0x10, 0x00)

            val notInitOff = code.size()
            // if (msg == WM_COMMAND 0x111)
            b(0x3D); dw(0x0111)
            b(0x0F, 0x85); val jDefOff = code.size(); dw(0)
            b(0x8B, 0x45, 0x10) // mov eax, wParam
            b(0x25); dw(0xFFFF) // low word = controlId

            // id == 137 ('7')
            b(0x3D); dw(137)
            b(0x0F, 0x85); val jNot7Off = code.size(); dw(0)
            b(0xA1); dw(dataBase.toInt()) // eax = curVal
            b(0x6B, 0xC0, 10) // imul eax, eax, 10
            b(0x83, 0xC0, 7)  // add eax, 7
            b(0xA3); dw(dataBase.toInt()) // curVal = eax
            b(0x6A, 0x01, 0x50); b(0x68); dw(403); b(0xFF, 0x75, 0x08)
            callThunk("user32.dll!SetDlgItemInt")
            b(0xB8); dw(1); b(0xC9, 0xC2, 0x10, 0x00)

            val not7Off = code.size()
            // id == 193 ('+')
            b(0x3D); dw(193)
            b(0x0F, 0x85); val jNotPlusOff = code.size(); dw(0)
            b(0xA1); dw(dataBase.toInt())
            b(0xA3); dw((dataBase + 4).toInt()) // lhsVal = curVal
            b(0xC7, 0x05); dw(dataBase.toInt()); dw(0) // curVal = 0
            b(0x68); dw((rdataBase + wPlusOff).toInt()); b(0x68); dw(403); b(0xFF, 0x75, 0x08)
            callThunk("user32.dll!SetDlgItemTextW")
            b(0xB8); dw(1); b(0xC9, 0xC2, 0x10, 0x00)

            val notPlusOff = code.size()
            // id == 121 ('=')
            b(0x3D); dw(121)
            b(0x0F, 0x85); val jNotEqOff = code.size(); dw(0)
            b(0xA1); dw(dataBase.toInt()) // curVal
            b(0x03, 0x05); dw((dataBase + 4).toInt()) // add eax, [lhsVal]
            b(0xA3); dw(dataBase.toInt())
            b(0x89, 0xC3) // ebx = result
            b(0x6A, 0x01, 0x53); b(0x68); dw(403); b(0xFF, 0x75, 0x08)
            callThunk("user32.dll!SetDlgItemInt")
            b(0x53); b(0xFF, 0x75, 0x08)
            callThunk("user32.dll!EndDialog")
            b(0xB8); dw(1); b(0xC9, 0xC2, 0x10, 0x00)

            val defRetOff = code.size()
            b(0x31, 0xC0, 0xC9, 0xC2, 0x10, 0x00)

            // Dummy class wndProc at [dataBase + 16 + 8]
            val childProcOff = code.size()
            b(0x31, 0xC0, 0xC2, 0x10, 0x00)

            for (sym in imports.flatMap { (d, fns) -> fns.map { "$d!$it" } }) {
                thunkOffsets[sym] = code.size()
                b(0xFF, 0x25); dw(iat.getValue(sym).toInt())
            }

            val bytes = code.toByteArray()
            w32(bytes, dlgProcPushOff + 1, (textBase + dlgProcOff).toInt())
            w32(bytes, jNotInitOff, notInitOff - (jNotInitOff + 4))
            w32(bytes, jDefOff, defRetOff - (jDefOff + 4))
            w32(bytes, jNot7Off, not7Off - (jNot7Off + 4))
            w32(bytes, jNotPlusOff, notPlusOff - (jNotPlusOff + 4))
            w32(bytes, jNotEqOff, defRetOff - (jNotEqOff + 4))
            for ((patchOff, sym) in callPatches) {
                val targetOff = thunkOffsets.getValue(sym)
                w32(bytes, patchOff, targetOff - (patchOff + 4))
            }
            w32(dataBytes, 16 + 8, (textBase + childProcOff).toInt())
            w32(dataBytes, 16 + 40, (rdataBase + wCustomClsOff).toInt())
            bytes
        }

        val memory = VirtualMemory()
        val vfs = VirtualFileSystem(null)
        val heap = VirtualHeap(memory)
        val display = VirtualDisplayServer()
        val gpu = GpuCommandStream()
        val kernel = Win32Kernel(memory, vfs, heap, display, gpu)
        val cpuState = CpuState()
        val cpu = X86Cpu(memory, cpuState, kernel)
        kernel.cpuRunner = cpu

        val parsed = PeLoader.parse("Calculator_rsrc.exe", peBytes)
        val loaded = PeLoader.loadIntoMemory(parsed, memory)
        kernel.attachImage(loaded)
        cpuState.reset(loaded.entryPointVa, loaded.stackTop, loaded.tebAddress)

        // Simulate user tapping "7", "+", "7", "=" on the rendered Calculator dialog
        val clickThread = Thread {
            val deadline = System.currentTimeMillis() + 5_000L
            while (System.currentTimeMillis() < deadline && !cpuState.halted) {
                val ctrls = display.getAllChildControls()
                if (ctrls.any { it.controlId == 137 } && ctrls.any { it.controlId == 121 }) {
                    break
                }
                Thread.sleep(15)
            }
            fun clickCtrl(id: Int) {
                val c = display.getAllChildControls().first { it.controlId == id }
                val cx = c.x + c.w / 2
                val cy = c.y + c.h / 2
                display.injectPointerEvent(cx, cy, VirtualDisplayServer.WM_LBUTTONDOWN)
                Thread.sleep(20)
                display.injectPointerEvent(cx, cy, VirtualDisplayServer.WM_LBUTTONUP)
                Thread.sleep(30)
            }
            clickCtrl(137) // 7
            clickCtrl(193) // +
            clickCtrl(137) // 7
            clickCtrl(121) // =
        }
        clickThread.start()

        var steps = 0
        while (!cpuState.halted && steps < 100_000) {
            cpu.step()
            steps++
        }
        clickThread.join(2000)

        assertNull("Unexpected CPU fault: ${cpuState.faultMessage}", cpuState.faultMessage)
        assertEquals("Expected 7 + 7 = 14", 14, cpuState.exitCode)
        assertTrue(display.hasGuiWindow)
        assertEquals("Windows Calculator", display.activeWindowTitle)
        assertEquals("14", display.getWindowText(display.getDlgItem(display.mainHwnd, 403)))
        assertEquals("ExeCore Calc", memory.readWString(0x00403000L + 80))
        assertTrue(display.getAllChildControls().any { it.className == "CALCPANEL" && it.controlId == 500 })
    }

    private fun buildCalculatorResourceSection(rsrcRva: Int): ByteArray {
        // Build RT_DIALOG (id 5) -> id 100 -> lang 0x0409
        // and RT_STRING (id 6) -> block 1 (id 1 = "ExeCore Calc") -> lang 0x0409
        val out = ByteArrayOutputStream()
        fun emitDirHeader(idCount: Int) {
            repeat(12) { out.write(0) }
            out.write(0); out.write(0) // NumberOfNamedEntries
            out.write(idCount and 0xFF); out.write((idCount ushr 8) and 0xFF)
        }
        fun emitEntry(id: Int, offset: Int) {
            out.write(id and 0xFF); out.write((id ushr 8) and 0xFF)
            out.write((id ushr 16) and 0xFF); out.write((id ushr 24) and 0xFF)
            out.write(offset and 0xFF); out.write((offset ushr 8) and 0xFF)
            out.write((offset ushr 16) and 0xFF); out.write((offset ushr 24) and 0xFF)
        }

        // Fixed directory layout offsets:
        // 0x00: Root Dir (16 + 2*8 = 32 bytes -> ends 0x20)
        // 0x20: Type 5 (RT_DIALOG) Name Dir (16 + 8 = 24 bytes -> ends 0x38)
        // 0x38: Type 6 (RT_STRING) Name Dir (16 + 8 = 24 bytes -> ends 0x50)
        // 0x50: Lang Dir Dialog 100 (16 + 8 = 24 bytes -> ends 0x68)
        // 0x68: Lang Dir String Block 1 (16 + 8 = 24 bytes -> ends 0x80)
        // 0x80: Data Entry Dialog (16 bytes -> ends 0x90)
        // 0x90: Data Entry String (16 bytes -> ends 0xA0)
        emitDirHeader(2)
        emitEntry(5, 0x80000020.toInt())
        emitEntry(6, 0x80000038.toInt())

        emitDirHeader(1); emitEntry(100, 0x80000050.toInt())
        emitDirHeader(1); emitEntry(1, 0x80000068.toInt())
        emitDirHeader(1); emitEntry(0x0409, 0x00000080)
        emitDirHeader(1); emitEntry(0x0409, 0x00000090)

        // Reserve 32 bytes for the two Data Entries at 0x80 and 0x90
        repeat(32) { out.write(0) }

        fun writeUtf16Z(buf: ByteArrayOutputStream, s: String) {
            for (c in s) { buf.write(c.code and 0xFF); buf.write((c.code ushr 8) and 0xFF) }
            buf.write(0); buf.write(0)
        }
        fun writeU16(buf: ByteArrayOutputStream, v: Int) {
            buf.write(v and 0xFF); buf.write((v ushr 8) and 0xFF)
        }
        fun writeU32(buf: ByteArrayOutputStream, v: Int) {
            buf.write(v and 0xFF); buf.write((v ushr 8) and 0xFF)
            buf.write((v ushr 16) and 0xFF); buf.write((v ushr 24) and 0xFF)
        }

        // Build DLGTEMPLATE at 0xA0
        val dlgOff = out.size()
        val dlg = ByteArrayOutputStream()
        writeU32(dlg, 0x10C80040) // WS_VISIBLE | WS_CAPTION | DS_SETFONT
        writeU32(dlg, 0)
        writeU16(dlg, 5) // 5 controls
        writeU16(dlg, 0); writeU16(dlg, 0); writeU16(dlg, 220); writeU16(dlg, 150)
        writeU16(dlg, 0) // menu
        writeU16(dlg, 0) // class
        writeUtf16Z(dlg, "Windows Calculator")
        writeU16(dlg, 9) // font size
        writeUtf16Z(dlg, "Segoe UI")

        fun addItem(id: Int, style: Int, x: Int, y: Int, w: Int, h: Int, clsOrd: Int, text: String) {
            while (dlg.size() % 4 != 0) dlg.write(0)
            writeU32(dlg, style); writeU32(dlg, 0)
            writeU16(dlg, x); writeU16(dlg, y); writeU16(dlg, w); writeU16(dlg, h)
            writeU16(dlg, id)
            writeU16(dlg, 0xFFFF); writeU16(dlg, clsOrd)
            writeUtf16Z(dlg, text)
            writeU16(dlg, 0) // extra bytes
        }
        addItem(403, 0x50810002, 10, 10, 180, 22, 0x0081, "0") // EDIT
        addItem(137, 0x50010000, 10, 45, 40, 24, 0x0080, "7")
        addItem(193, 0x50010000, 60, 45, 40, 24, 0x0080, "+")
        addItem(121, 0x50010000, 110, 45, 40, 24, 0x0080, "=")
        addItem(181, 0x50010000, 160, 45, 40, 24, 0x0080, "C")

        val dlgBytes = dlg.toByteArray()
        out.write(dlgBytes)
        while (out.size() % 4 != 0) out.write(0)

        // Build RT_STRING block 1 (slot 0 empty, slot 1 = "ExeCore Calc")
        val strOff = out.size()
        val strBuf = ByteArrayOutputStream()
        writeU16(strBuf, 0) // slot 0 empty
        val appTitle = "ExeCore Calc"
        writeU16(strBuf, appTitle.length)
        for (c in appTitle) writeU16(strBuf, c.code)
        val strBytes = strBuf.toByteArray()
        out.write(strBytes)

        val result = out.toByteArray()
        // Patch Data Entry Dialog at 0x80
        w32(result, 0x80, rsrcRva + dlgOff)
        w32(result, 0x84, dlgBytes.size)
        w32(result, 0x88, 1200)
        // Patch Data Entry String at 0x90
        w32(result, 0x90, rsrcRva + strOff)
        w32(result, 0x94, strBytes.size)
        w32(result, 0x98, 1200)
        return result
    }

    @Test
    fun crtDataImportsSearchPathDepAndFtol2SseVerified() {
        val dataBytes = ByteArray(256)
        val rdata = ByteArrayOutputStream()
        val propName = "CalcObj\u0000"
        val propOff = rdata.size()
        for (c in propName) { rdata.write(c.code); rdata.write(0) }
        val rdataBytes = rdata.toByteArray()

        val imports = linkedMapOf(
            "kernel32.dll" to listOf("GetSystemDirectoryW", "SetSearchPathMode", "SetProcessDEPPolicy", "ExitProcess"),
            "msvcrt.dll" to listOf("_wcmdln", "_adjust_fdiv", "_ftol2_sse", "__pctype_func"),
            "user32.dll" to listOf("GetDesktopWindow", "SetPropW", "GetPropW", "GetMonitorInfoW", "MonitorFromWindow")
        )

        val peBytes = buildRealisticCStylePe32(
            subsystem = 2,
            imports = imports,
            rdataBytes = rdataBytes,
            dataBytes = dataBytes
        ) { iat, rdataBase, dataBase, _ ->
            val code = ByteArrayOutputStream()
            fun b(vararg v: Int) = v.forEach { code.write(it and 0xFF) }
            fun dw(v: Int) { b(v, v ushr 8, v ushr 16, v ushr 24) }
            val thunkOffsets = LinkedHashMap<String, Int>()
            val callPatches = mutableListOf<Pair<Int, String>>()
            val failJumps = mutableListOf<Int>()
            fun callThunk(sym: String) { b(0xE8); callPatches.add(code.size() to sym); dw(0) }
            fun checkEsp() { b(0x39, 0xEC, 0x0F, 0x85); failJumps.add(code.size()); dw(0) }

            b(0x89, 0xE5) // mov ebp, esp

            // GetSystemDirectoryW(data+0, 64) -> 19 ("C:\Windows\System32")
            b(0x6A, 64); b(0x68); dw(dataBase.toInt())
            callThunk("kernel32.dll!GetSystemDirectoryW")
            checkEsp()
            b(0x83, 0xF8, 19); b(0x0F, 0x85); failJumps.add(code.size()); dw(0)

            // SetSearchPathMode(1) & SetProcessDEPPolicy(1) - exact Calculator.exe sequence
            b(0x6A, 0x01); callThunk("kernel32.dll!SetSearchPathMode"); checkEsp()
            b(0x6A, 0x01); callThunk("kernel32.dll!SetProcessDEPPolicy"); checkEsp()

            // Dereference _wcmdln CRT data import: mov eax, [iat[_wcmdln]]; mov eax, [eax]; cmp word [eax], '"'
            b(0xA1); dw(iat.getValue("msvcrt.dll!_wcmdln").toInt())
            b(0x8B, 0x00) // [crtWcmdlnAddr] -> commandLineWAddr
            b(0x66, 0x81, 0x38, 0x22, 0x00) // cmp word [eax], '"'
            b(0x0F, 0x85); failJumps.add(code.size()); dw(0)

            // Dereference _adjust_fdiv data import
            b(0xA1); dw(iat.getValue("msvcrt.dll!_adjust_fdiv").toInt())
            b(0x8B, 0x00) // 0

            // _ftol2_sse: fld1; fadd st(0), st(0); fadd st(0), st(0) -> 4.0 -> call _ftol2_sse (no args) -> eax=4
            b(0xD9, 0xE8, 0xDC, 0xC0, 0xDC, 0xC0)
            callThunk("msvcrt.dll!_ftol2_sse")
            checkEsp()
            b(0x83, 0xF8, 4); b(0x0F, 0x85); failJumps.add(code.size()); dw(0)

            // SetPropW(hwnd, "CalcObj", 0x12345678) -> GetPropW -> verify
            b(0x68); dw(0x12345678); b(0x68); dw((rdataBase + propOff).toInt()); b(0x6A, 0x01)
            callThunk("user32.dll!SetPropW"); checkEsp()
            b(0x68); dw((rdataBase + propOff).toInt()); b(0x6A, 0x01)
            callThunk("user32.dll!GetPropW"); checkEsp()
            b(0x3D); dw(0x12345678); b(0x0F, 0x85); failJumps.add(code.size()); dw(0)

            b(0x6A, 0x00); callThunk("kernel32.dll!ExitProcess")

            val failOff = code.size()
            b(0x6A, 0x01); callThunk("kernel32.dll!ExitProcess")

            for (sym in imports.flatMap { (d, fns) -> fns.map { "$d!$it" } }) {
                thunkOffsets[sym] = code.size()
                b(0xFF, 0x25); dw(iat.getValue(sym).toInt())
            }

            val bytes = code.toByteArray()
            for (j in failJumps) w32(bytes, j, failOff - (j + 4))
            for ((patchOff, sym) in callPatches) w32(bytes, patchOff, thunkOffsets.getValue(sym) - (patchOff + 4))
            bytes
        }

        val res = runPeBinary("calc_crt_probe.exe", peBytes)
        assertNull("Unexpected CPU fault: ${res.cpuState.faultMessage}", res.cpuState.faultMessage)
        assertEquals(0, res.cpuState.exitCode)
        assertEquals("C:\\Windows\\System32", res.kernel.memory.readWString(0x00403000L))
    }

    @Test
    fun realDownloadedWindowsCalculatorsExecuteWithoutCpuFaults() {
        val candidates = listOf(
            java.io.File("/tmp/ros_calc_ext/calc.exe"),
            java.io.File("/tmp/xp_calc.exe"),
            java.io.File("/tmp/win32calc_ext/syswow64/win32calc.exe")
        ).filter { it.exists() && it.isFile }

        if (candidates.isEmpty()) return

        for (exeFile in candidates) {
            val bytes = exeFile.readBytes()
            val memory = VirtualMemory()
            val vfs = VirtualFileSystem(null)
            val heap = VirtualHeap(memory)
            val display = VirtualDisplayServer()
            val gpu = GpuCommandStream()
            val kernel = Win32Kernel(memory, vfs, heap, display, gpu)
            val cpuState = CpuState()
            val cpu = X86Cpu(memory, cpuState, kernel)
            kernel.cpuRunner = cpu

            val parsed = PeLoader.parse(exeFile.name, bytes)
            val loaded = PeLoader.loadIntoMemory(parsed, memory)
            val companionMui = listOf(
                java.io.File(exeFile.parentFile, "en-US/${exeFile.name}.mui"),
                java.io.File(exeFile.parentFile, "${exeFile.name}.mui")
            ).firstOrNull { it.exists() && it.isFile }
            if (companionMui != null) {
                vfs.putFile("C:\\Users\\ExeCore\\en-US\\${exeFile.name}.mui", companionMui.readBytes())
            }
            kernel.attachImage(loaded)
            cpuState.reset(loaded.entryPointVa, loaded.stackTop, loaded.tebAddress)

            var steps = 0
            var idleTicks = 0
            while (!cpuState.halted && steps < 3_000_000) {
                cpu.step()
                steps++
                if (kernel.isMessagePumpIdle) {
                    idleTicks++
                } else {
                    idleTicks = 0
                }
                // Wait until GUI window + controls are populated and message loop goes idle
                if (display.hasGuiWindow && kernel.isMessagePumpIdle &&
                    (display.getAllChildControls().size > 1 || idleTicks > 200 || steps > 1_200_000)
                ) {
                    display.postQuitMessage(0)
                    display.endDialog(display.mainHwnd, 0)
                    break
                }
                if (idleTicks > 500) break
            }

            val ctrlSummary = display.getAllChildControls().take(15).joinToString(", ") {
                "${it.className}(${it.controlId}:'${it.title}'@${it.x},${it.y},${it.w}x${it.h})"
            }
            val traceSummary = if (display.getAllChildControls().size <= 5 || cpuState.faultMessage != null) {
                kernel.getTraceSnapshot().take(60).reversed().joinToString("\n") {
                    "  [${it.seq}] ${it.dll}!${it.function}(${it.argsSummary}) -> ${it.returnHex}"
                }
            } else ""
            println(
                "=== ${exeFile.absolutePath} === steps=$steps eip=0x${cpuState.eip.toString(16)} esp=0x${cpuState.esp.toString(16)} halted=${cpuState.halted} " +
                    "exit=${cpuState.exitCode} gui=${display.hasGuiWindow} title='${display.activeWindowTitle}' " +
                    "ctrls=${display.getAllChildControls().size} idle=${kernel.isMessagePumpIdle} fault=${cpuState.faultMessage}\n" +
                    "ctrlsSample=[$ctrlSummary]\n" +
                    (if (cpuState.faultMessage != null) {
                        val sp = cpuState.esp.toLong() and 0xFFFFFFFFL
                        (if (memory.isMapped(sp)) {
                            "topStack=[0x${memory.readU32(sp).toLong().and(0xFFFFFFFFL).toString(16)}, 0x${memory.readU32(sp + 4L).toLong().and(0xFFFFFFFFL).toString(16)}] "
                        } else "") +
                        "w0x1001e=${display.getWindow(0x1001e)?.let { "${it.className} proc=0x${it.wndProc.toString(16)}" }}\n"
                    } else "") +
                    "console:\n${kernel.getConsoleText()}\n$traceSummary"
            )
            assertNull(
                "${exeFile.name} faulted after $steps steps: ${cpuState.faultMessage}\n${kernel.getConsoleText()}",
                cpuState.faultMessage
            )
        }
    }

    @Test
    fun realDownloadedWindowsCalculatorsComputeInteractiveArithmetic() {
        val rosCalc = java.io.File("/tmp/ros_calc_ext/calc.exe")
        if (rosCalc.exists() && rosCalc.isFile) {
            val memory = VirtualMemory()
            val vfs = VirtualFileSystem(null)
            val heap = VirtualHeap(memory)
            val display = VirtualDisplayServer()
            val gpu = GpuCommandStream()
            val kernel = Win32Kernel(memory, vfs, heap, display, gpu)
            val cpuState = CpuState()
            val cpu = X86Cpu(memory, cpuState, kernel)
            kernel.cpuRunner = cpu

            val parsed = PeLoader.parse(rosCalc.name, rosCalc.readBytes())
            val loaded = PeLoader.loadIntoMemory(parsed, memory)
            kernel.attachImage(loaded)
            cpuState.reset(loaded.entryPointVa, loaded.stackTop, loaded.tebAddress)

            fun pumpUntilIdle(maxSteps: Int = 200_000) {
                var s = 0
                var idleStreak = 0
                while (!cpuState.halted && s < maxSteps) {
                    cpu.step()
                    s++
                    if (kernel.isMessagePumpIdle) {
                        idleStreak++
                        if (idleStreak >= 3) break
                    } else {
                        idleStreak = 0
                    }
                }
            }

            pumpUntilIdle(500_000)
            assertTrue("ReactOS Calc should create GUI window", display.hasGuiWindow)
            assertEquals("ReactOS Calculator", display.activeWindowTitle)

            fun clickButton(label: String) {
                val c = display.getAllChildControls().first {
                    it.className == "BUTTON" && it.visible && it.enabled && it.title == label
                }
                val cx = c.x + c.w / 2
                val cy = c.y + c.h / 2
                display.injectPointerEvent(cx, cy, VirtualDisplayServer.WM_LBUTTONDOWN)
                display.injectPointerEvent(cx, cy, VirtualDisplayServer.WM_LBUTTONUP)
                pumpUntilIdle(100_000)
            }

            fun readDisplay(): String =
                display.getWindowText(display.getDlgItem(display.mainHwnd, 1074))

            assertEquals("0.", readDisplay())

            // 7 + 7 = 14.
            clickButton("7")
            clickButton("+")
            clickButton("7")
            clickButton("=")
            assertEquals("14.", readDisplay())

            // Clear -> 9 * 6 = 54.
            clickButton("C")
            assertEquals("0.", readDisplay())
            clickButton("9")
            clickButton("*")
            clickButton("6")
            clickButton("=")
            assertEquals("54.", readDisplay())

            // Clear -> 84 / 2 = 42.
            clickButton("C")
            clickButton("8")
            clickButton("4")
            clickButton("/")
            clickButton("2")
            clickButton("=")
            assertEquals("42.", readDisplay())

            assertNull("ROS calc faulted: ${cpuState.faultMessage}", cpuState.faultMessage)
            assertEquals("", kernel.getConsoleText())
        }

        val win32Calc = java.io.File("/tmp/win32calc_ext/syswow64/win32calc.exe")
        if (win32Calc.exists() && win32Calc.isFile) {
            val memory = VirtualMemory()
            val vfs = VirtualFileSystem(null)
            val heap = VirtualHeap(memory)
            val display = VirtualDisplayServer()
            val gpu = GpuCommandStream()
            val kernel = Win32Kernel(memory, vfs, heap, display, gpu)
            val cpuState = CpuState()
            val cpu = X86Cpu(memory, cpuState, kernel)
            kernel.cpuRunner = cpu

            val mui = java.io.File("/tmp/win32calc_ext/syswow64/en-US/win32calc.exe.mui")
            if (mui.exists()) {
                vfs.putFile("C:\\Users\\ExeCore\\en-US\\win32calc.exe.mui", mui.readBytes())
            }
            val parsed = PeLoader.parse(win32Calc.name, win32Calc.readBytes())
            val loaded = PeLoader.loadIntoMemory(parsed, memory)
            kernel.attachImage(loaded)
            cpuState.reset(loaded.entryPointVa, loaded.stackTop, loaded.tebAddress)

            fun pumpUntilIdle(maxSteps: Int = 2_000_000) {
                var s = 0
                var idleStreak = 0
                while (!cpuState.halted && s < maxSteps) {
                    cpu.step()
                    s++
                    if (kernel.isMessagePumpIdle) {
                        idleStreak++
                        if (idleStreak >= 3) break
                    } else {
                        idleStreak = 0
                    }
                }
            }

            pumpUntilIdle(2_500_000)
            assertTrue("win32calc should create GUI window", display.hasGuiWindow)
            assertEquals("Calculator", display.activeWindowTitle)

            fun clickId(id: Int) {
                val c = display.getAllChildControls().first { it.controlId == id }
                val cx = c.x + c.w / 2
                val cy = c.y + c.h / 2
                display.injectPointerEvent(cx, cy, VirtualDisplayServer.WM_LBUTTONDOWN)
                display.injectPointerEvent(cx, cy, VirtualDisplayServer.WM_LBUTTONUP)
                pumpUntilIdle(300_000)
            }

            fun readDisp150(): String =
                display.getWindowText(display.getDlgItem(display.mainHwnd, 150))

            assertEquals("0", readDisp150())

            // 7 + 7 = 14
            clickId(137) // 7
            clickId(93)  // +
            clickId(137) // 7
            clickId(121) // =
            assertEquals("14", readDisp150())

            // C -> 9 * 6 = 54
            clickId(81)  // C
            assertEquals("0", readDisp150())
            clickId(139) // 9
            clickId(92)  // *
            clickId(136) // 6
            clickId(121) // =
            assertEquals("54", readDisp150())

            assertNull("WIN32CALC faulted: ${cpuState.faultMessage}", cpuState.faultMessage)
        }
    }

    @Test
    fun pebLdrKuserSharedAndTlsCallbackExecutePriorToEntry() {
        val dataBytes = ByteArray(256)
        val rdataBytes = ByteArray(256)
        val imports = linkedMapOf(
            "kernel32.dll" to listOf("ExitProcess")
        )

        val peBytes = buildRealisticCStylePe32(
            subsystem = 3,
            imports = imports,
            rdataBytes = rdataBytes,
            dataBytes = dataBytes
        ) { iat, rdataBase, dataBase, textBase ->
            val code = ByteArrayOutputStream()
            fun b(vararg v: Int) = v.forEach { code.write(it and 0xFF) }
            fun dw(v: Int) { b(v, v ushr 8, v ushr 16, v ushr 24) }
            val failJumps = mutableListOf<Int>()
            val callPatches = mutableListOf<Pair<Int, String>>()
            fun callThunk(sym: String) { b(0xE8); callPatches.add(code.size() to sym); dw(0) }

            // Entry at textBase+0: verify TLS callback already set [dataBase+0] = 0x715C411B
            b(0x81, 0x3D); dw(dataBase.toInt()); dw(0x715C411B)
            b(0x0F, 0x85); failJumps.add(code.size()); dw(0)

            // Verify PEB->Ldr->InLoadOrderModuleList.Flink -> DllBase == 0x00400000
            b(0x64, 0xA1, 0x30, 0x00, 0x00, 0x00) // mov eax, fs:[0x30]
            b(0x8B, 0x40, 0x0C) // mov eax, [eax+0x0C] (PEB_LDR_DATA)
            b(0x8B, 0x40, 0x0C) // mov eax, [eax+0x0C] (InLoadOrderModuleList.Flink -> LDR_DATA_TABLE_ENTRY)
            b(0x8B, 0x40, 0x18) // mov eax, [eax+0x18] (DllBase)
            b(0x3D); dw(0x00400000)
            b(0x0F, 0x85); failJumps.add(code.size()); dw(0)

            // Verify KUSER_SHARED_DATA NtMajorVersion == 10 at 0x7FFE026C & 'C' at 0x7FFE0030
            b(0xA1); dw(0x7FFE026C)
            b(0x83, 0xF8, 10)
            b(0x0F, 0x85); failJumps.add(code.size()); dw(0)
            b(0x66, 0x81, 0x3D); dw(0x7FFE0030); b(0x43, 0x00) // cmp word [0x7FFE0030], 'C'
            b(0x0F, 0x85); failJumps.add(code.size()); dw(0)

            b(0x6A, 0x00); callThunk("kernel32.dll!ExitProcess")

            val failOff = code.size()
            b(0x6A, 0x01); callThunk("kernel32.dll!ExitProcess")

            // TLS Callback(hMod, reason=1, reserved): writes 0x715C411B into [dataBase]
            val tlsCbOff = code.size()
            b(0xC7, 0x05); dw(dataBase.toInt()); dw(0x715C411B)
            b(0xC2, 0x0C, 0x00) // ret 12

            val exitThunkOff = code.size()
            b(0xFF, 0x25); dw(iat.getValue("kernel32.dll!ExitProcess").toInt())

            val bytes = code.toByteArray()
            for (j in failJumps) w32(bytes, j, failOff - (j + 4))
            for ((patchOff, _) in callPatches) w32(bytes, patchOff, exitThunkOff - (patchOff + 4))

            // Populate IMAGE_TLS_DIRECTORY32 at rdataBase+0 and callback array at rdataBase+64
            w32(rdataBytes, 0, (dataBase + 128).toInt()) // StartAddressOfRawData
            w32(rdataBytes, 4, (dataBase + 144).toInt()) // EndAddressOfRawData
            w32(rdataBytes, 8, (dataBase + 160).toInt()) // AddressOfIndex
            w32(rdataBytes, 12, (rdataBase + 64).toInt()) // AddressOfCallBacks
            w32(rdataBytes, 64, (textBase + tlsCbOff).toInt())
            w32(rdataBytes, 68, 0)
            bytes
        }.copyOf()

        // Patch PE .rdata & DataDirectory[9] (TLS) directly in built PE image
        val parsed = PeLoader.parse("tls_probe.exe", peBytes)
        val rdataSec = parsed.sections.first { it.name == ".rdata" }
        System.arraycopy(rdataBytes, 0, peBytes, rdataSec.pointerToRawData.toInt(), rdataBytes.size)
        val peOff = ((peBytes[0x3C].toInt() and 0xFF) or
            ((peBytes[0x3D].toInt() and 0xFF) shl 8) or
            ((peBytes[0x3E].toInt() and 0xFF) shl 16) or
            ((peBytes[0x3F].toInt() and 0xFF) shl 24))
        val ddTlsOff = peOff + 24 + 96 + 9 * 8
        w32(peBytes, ddTlsOff + 0, rdataSec.virtualAddress.toInt())
        w32(peBytes, ddTlsOff + 4, 24)

        val res = runPeBinary("tls_probe.exe", peBytes)
        assertNull("Unexpected CPU fault: ${res.cpuState.faultMessage}", res.cpuState.faultMessage)
        assertEquals(0, res.cpuState.exitCode)
    }

    @Test
    fun cooperativeModalDialogAndIndirectTemplateDoNotBlockCpuStep() {
        // Build in-memory DLGTEMPLATE at dataBase+0
        val dataBuf = ByteArrayOutputStream()
        fun dwBuf(buf: ByteArrayOutputStream, v: Int) {
            buf.write(v and 0xFF); buf.write((v ushr 8) and 0xFF)
            buf.write((v ushr 16) and 0xFF); buf.write((v ushr 24) and 0xFF)
        }
        fun wBuf(buf: ByteArrayOutputStream, v: Int) {
            buf.write(v and 0xFF); buf.write((v ushr 8) and 0xFF)
        }
        fun utf16Z(buf: ByteArrayOutputStream, s: String) {
            for (c in s) wBuf(buf, c.code)
            wBuf(buf, 0)
        }
        dwBuf(dataBuf, 0x10C80000) // style: WS_VISIBLE | WS_CAPTION
        dwBuf(dataBuf, 0)
        wBuf(dataBuf, 1) // 1 item
        wBuf(dataBuf, 0); wBuf(dataBuf, 0); wBuf(dataBuf, 180); wBuf(dataBuf, 100)
        wBuf(dataBuf, 0); wBuf(buf = dataBuf, v = 0)
        utf16Z(dataBuf, "Indirect Modal")
        while (dataBuf.size() % 4 != 0) dataBuf.write(0)
        // Dialog item id=200 BUTTON "Close"
        dwBuf(dataBuf, 0x50010000); dwBuf(dataBuf, 0)
        wBuf(dataBuf, 20); wBuf(dataBuf, 20); wBuf(dataBuf, 80); wBuf(dataBuf, 30)
        wBuf(dataBuf, 200)
        wBuf(dataBuf, 0xFFFF); wBuf(dataBuf, 0x0080)
        utf16Z(dataBuf, "Close")
        wBuf(dataBuf, 0)

        val dataBytes = dataBuf.toByteArray().copyOf(512)
        val imports = linkedMapOf(
            "kernel32.dll" to listOf("ExitProcess"),
            "user32.dll" to listOf("DialogBoxIndirectParamW", "EndDialog")
        )

        val peBytes = buildRealisticCStylePe32(
            subsystem = 2,
            imports = imports,
            rdataBytes = ByteArray(64),
            dataBytes = dataBytes
        ) { iat, _, dataBase, textBase ->
            val code = ByteArrayOutputStream()
            fun b(vararg v: Int) = v.forEach { code.write(it and 0xFF) }
            fun dw(v: Int) { b(v, v ushr 8, v ushr 16, v ushr 24) }
            val callPatches = mutableListOf<Pair<Int, String>>()
            val thunkOffsets = LinkedHashMap<String, Int>()
            fun callThunk(sym: String) { b(0xE8); callPatches.add(code.size() to sym); dw(0) }

            // DialogBoxIndirectParamW(0, dataBase, 0, dlgProc, 0)
            b(0x6A, 0x00)
            val pushProcOff = code.size()
            b(0x68); dw(0)
            b(0x6A, 0x00)
            b(0x68); dw(dataBase.toInt())
            b(0x6A, 0x00)
            callThunk("user32.dll!DialogBoxIndirectParamW")
            b(0x50) // push eax (dialog return value = 77)
            callThunk("kernel32.dll!ExitProcess")

            // DlgProc(hwnd, msg, wParam, lParam)
            val dlgProcOff = code.size()
            b(0x55, 0x89, 0xE5)
            // if msg == WM_COMMAND (0x0111) && loword(wParam) == 200 -> EndDialog(hwnd, 77)
            b(0x81, 0x7D, 0x0C); dw(0x0111)
            b(0x0F, 0x85); val jNotCmd = code.size(); dw(0)
            b(0x8B, 0x45, 0x10, 0x25); dw(0xFFFF)
            b(0x3D); dw(200)
            b(0x0F, 0x85); val jNot200 = code.size(); dw(0)
            b(0x6A, 77)
            b(0xFF, 0x75, 0x08) // push hwnd
            callThunk("user32.dll!EndDialog")
            val retTrueOff = code.size()
            b(0xB8, 0x01, 0x00, 0x00, 0x00, 0x5D, 0xC2, 0x10, 0x00)
            val retFalseOff = code.size()
            b(0x31, 0xC0, 0x5D, 0xC2, 0x10, 0x00)

            for (sym in imports.flatMap { (d, fns) -> fns.map { "$d!$it" } }) {
                thunkOffsets[sym] = code.size()
                b(0xFF, 0x25); dw(iat.getValue(sym).toInt())
            }
            val bytes = code.toByteArray()
            w32(bytes, pushProcOff + 1, (textBase + dlgProcOff).toInt())
            w32(bytes, jNotCmd, retFalseOff - (jNotCmd + 4))
            w32(bytes, jNot200, retFalseOff - (jNot200 + 4))
            for ((patchOff, sym) in callPatches) w32(bytes, patchOff, thunkOffsets.getValue(sym) - (patchOff + 4))
            bytes
        }

        val memory = VirtualMemory()
        val vfs = VirtualFileSystem(null)
        val heap = VirtualHeap(memory)
        val display = VirtualDisplayServer()
        val gpu = GpuCommandStream()
        val kernel = Win32Kernel(memory, vfs, heap, display, gpu)
        val cpuState = CpuState()
        val cpu = X86Cpu(memory, cpuState, kernel)
        kernel.cpuRunner = cpu

        val parsed = PeLoader.parse("modal_indirect.exe", peBytes)
        val loaded = PeLoader.loadIntoMemory(parsed, memory)
        kernel.attachImage(loaded)
        cpuState.reset(loaded.entryPointVa, loaded.stackTop, loaded.tebAddress)

        // Step only until DialogBoxIndirectParamW opens the dialog and yields cooperatively
        var bootSteps = 0
        while (!display.hasGuiWindow && !cpuState.halted && bootSteps < 100) {
            cpu.step()
            bootSteps++
        }
        assertTrue("DialogBoxIndirectParamW should open dialog quickly", display.hasGuiWindow)
        assertTrue("Modal dialog should yield cooperatively rather than blocking", !cpuState.halted)
        assertEquals("Indirect Modal", display.activeWindowTitle)

        // Dispatch queued WM_PAINT and confirm pump reaches cooperative idle state
        var idleSteps = 0
        while (!kernel.isMessagePumpIdle && idleSteps < 10) {
            cpu.step()
            idleSteps++
        }
        assertTrue(kernel.isMessagePumpIdle)

        val btn = display.getAllChildControls().first { it.controlId == 200 }
        display.injectPointerEvent(btn.x + btn.w / 2, btn.y + btn.h / 2, VirtualDisplayServer.WM_LBUTTONDOWN)
        display.injectPointerEvent(btn.x + btn.w / 2, btn.y + btn.h / 2, VirtualDisplayServer.WM_LBUTTONUP)

        var tailSteps = 0
        while (!cpuState.halted && tailSteps < 100) {
            cpu.step()
            tailSteps++
        }
        assertNull("Unexpected CPU fault: ${cpuState.faultMessage}", cpuState.faultMessage)
        assertTrue(cpuState.halted)
        assertEquals(77, cpuState.exitCode)
    }

    @Test
    fun newWin32ApisAndX86Sse2FpuOpcodesExecuteAccurately() {
        val rdata = ByteArrayOutputStream()
        fun wStr(s: String): Int {
            val off = rdata.size()
            for (c in s) { rdata.write(c.code and 0xFF); rdata.write((c.code ushr 8) and 0xFF) }
            rdata.write(0); rdata.write(0)
            return off
        }
        val pathOff = wStr("C:\\Windows\\calc.exe")
        val subOff = wStr("bin")
        while (rdata.size() % 16 != 0) rdata.write(0)
        // NaN double (all 1s) at rdata+nanOff
        val nanOff = rdata.size()
        repeat(8) { rdata.write(0xFF) }
        // 4 DWORD vector [1, 2, 3, 4] at rdata+vecOff
        val vecOff = rdata.size()
        for (v in 1..4) {
            rdata.write(v); rdata.write(0); rdata.write(0); rdata.write(0)
        }
        val dataBytes = ByteArray(256)
        // Write XLAT lookup table at data+128: table[5] = 0x42
        dataBytes[128 + 5] = 0x42
        // Write float 3.6f at data+160 -> FRNDINT -> 4
        val fBits = java.lang.Float.floatToRawIntBits(3.6f)
        w32(dataBytes, 160, fBits)

        val imports = linkedMapOf(
            "kernel32.dll" to listOf("ExitProcess", "InitOnceExecuteOnce"),
            "shlwapi.dll" to listOf("PathFindFileNameW", "PathAppendW"),
            "winmm.dll" to listOf("timeGetTime"),
            "user32.dll" to listOf("CharUpperW")
        )

        val peBytes = buildRealisticCStylePe32(
            subsystem = 3,
            imports = imports,
            rdataBytes = rdata.toByteArray(),
            dataBytes = dataBytes
        ) { iat, rdataBase, dataBase, textBase ->
            val code = ByteArrayOutputStream()
            fun b(vararg v: Int) = v.forEach { code.write(it and 0xFF) }
            fun dw(v: Int) { b(v, v ushr 8, v ushr 16, v ushr 24) }
            val failJumps = mutableListOf<Int>()
            val callPatches = mutableListOf<Pair<Int, String>>()
            val thunkOffsets = LinkedHashMap<String, Int>()
            fun callThunk(sym: String) { b(0xE8); callPatches.add(code.size() to sym); dw(0) }
            fun checkEsp() { b(0x39, 0xEC, 0x0F, 0x85); failJumps.add(code.size()); dw(0) }

            b(0x89, 0xE5) // mov ebp, esp

            // 1. CharUpperW('a') -> 'A' (0x41)
            b(0x6A, 'a'.code)
            callThunk("user32.dll!CharUpperW")
            checkEsp()
            b(0x83, 0xF8, 'A'.code); b(0x0F, 0x85); failJumps.add(code.size()); dw(0)

            // 2. shlwapi!PathFindFileNameW("C:\\Windows\\calc.exe") -> "calc.exe" ('c' = 0x63)
            b(0x68); dw((rdataBase + pathOff).toInt())
            callThunk("shlwapi.dll!PathFindFileNameW")
            checkEsp()
            b(0x66, 0x83, 0x38, 'c'.code); b(0x0F, 0x85); failJumps.add(code.size()); dw(0)

            // 3. InitOnceExecuteOnce(&data[0], initCb, 0x55, &data[4]) -> calls initCb once
            b(0x68); dw((dataBase + 4).toInt())
            b(0x6A, 0x55)
            val initPushOff = code.size(); b(0x68); dw(0)
            b(0x68); dw(dataBase.toInt())
            callThunk("kernel32.dll!InitOnceExecuteOnce")
            checkEsp()
            b(0x83, 0xF8, 1); b(0x0F, 0x85); failJumps.add(code.size()); dw(0)
            // Verify [data+4] == 0x55
            b(0x83, 0x3D); dw((dataBase + 4).toInt()); b(0x55)
            b(0x0F, 0x85); failJumps.add(code.size()); dw(0)

            // 4. winmm!timeGetTime
            callThunk("winmm.dll!timeGetTime")
            checkEsp()

            // 5. SSE2 PSHUFD + PADDD + UCOMISD NaN
            b(0xF3, 0x0F, 0x6F, 0x05); dw((rdataBase + vecOff).toInt()) // movdqu xmm0, [1,2,3,4]
            b(0x66, 0x0F, 0x70, 0xC8, 0x1B) // pshufd xmm1, xmm0, 0x1B -> [4,3,2,1]
            b(0x66, 0x0F, 0xFE, 0xC8) // paddd xmm1, xmm0 -> [5,5,5,5]
            b(0x66, 0x0F, 0x7E, 0xC8) // movd eax, xmm1 -> 5
            b(0x83, 0xF8, 5); b(0x0F, 0x85); failJumps.add(code.size()); dw(0)

            // ucomisd xmm0, [nan]: NaN -> PF=1 (jp) and CF=1 (jc)
            b(0x66, 0x0F, 0x2E, 0x05); dw((rdataBase + nanOff).toInt())
            b(0x0F, 0x8B); failJumps.add(code.size()); dw(0) // jnp fail

            // 6. XLAT: ebx = dataBase+128, al = 5 -> al == 0x42
            b(0xBB); dw((dataBase + 128).toInt())
            b(0xB8, 0x05, 0x00, 0x00, 0x00)
            b(0xD7) // xlat
            b(0x3C, 0x42); b(0x0F, 0x85); failJumps.add(code.size()); dw(0)

            // 7. POP [esp+4] post-pop ESP semantics: push 0x77; push 0x11 -> pop [esp+0] overwrites 0x77 with 0x11 -> pop eax == 0x11
            b(0x6A, 0x77, 0x6A, 0x11)
            b(0x8F, 0x44, 0x24, 0x00) // pop dword [esp+0]
            b(0x58) // pop eax -> 0x11
            b(0x83, 0xF8, 0x11); b(0x0F, 0x85); failJumps.add(code.size()); dw(0)

            // 8. x87 FRNDINT: fld dword [data+160] (3.6); frndint; fistp dword [data+164] -> 4
            b(0xD9, 0x05); dw((dataBase + 160).toInt())
            b(0xD9, 0xFC) // frndint
            b(0xDB, 0x1D); dw((dataBase + 164).toInt())
            b(0x83, 0x3D); dw((dataBase + 164).toInt()); b(0x04)
            b(0x0F, 0x85); failJumps.add(code.size()); dw(0)

            b(0x6A, 0x00); callThunk("kernel32.dll!ExitProcess")

            val failOff = code.size()
            b(0x6A, 0x01); callThunk("kernel32.dll!ExitProcess")

            // InitOnceCallback(InitOnce, Param, Context): *Context = Param; return 1
            val initCbOff = code.size()
            b(0x55, 0x89, 0xE5)
            b(0x8B, 0x45, 0x0C) // eax = Param
            b(0x8B, 0x4D, 0x10) // ecx = Context
            b(0x89, 0x01)       // mov [ecx], eax
            b(0xB8, 0x01, 0x00, 0x00, 0x00, 0x5D, 0xC2, 0x0C, 0x00)

            for (sym in imports.flatMap { (d, fns) -> fns.map { "$d!$it" } }) {
                thunkOffsets[sym] = code.size()
                b(0xFF, 0x25); dw(iat.getValue(sym).toInt())
            }
            val bytes = code.toByteArray()
            w32(bytes, initPushOff + 1, (textBase + initCbOff).toInt())
            for (j in failJumps) w32(bytes, j, failOff - (j + 4))
            for ((patchOff, sym) in callPatches) w32(bytes, patchOff, thunkOffsets.getValue(sym) - (patchOff + 4))
            bytes
        }

        val res = runPeBinary("opcodes_and_apis.exe", peBytes)
        assertNull("Unexpected CPU fault: ${res.cpuState.faultMessage}", res.cpuState.faultMessage)
        assertEquals(0, res.cpuState.exitCode)
    }

    @Test
    fun calculatorStartupDllSecurityApisPreserveStdcallStack() {
        val rdataBytes = ByteArray(256)
        // Put empty UTF-16 string "" at rdataBase+0, and "CALC\0" at rdataBase+16
        val wLabel = "CALC"
        for (i in wLabel.indices) {
            rdataBytes[16 + i * 2] = wLabel[i].code.toByte()
        }
        val imports = linkedMapOf(
            "kernel32.dll" to listOf(
                "SetThreadLocale",
                "SetDefaultDllDirectories",
                "SetDllDirectoryW",
                "SetErrorMode",
                "SetProcessDEPPolicy",
                "SetProcessMitigationPolicy",
                "CompareStringOrdinal",
                "ExitProcess"
            )
        )
        val peBytes = buildRealisticCStylePe32(
            subsystem = 2,
            imports = imports,
            rdataBytes = rdataBytes,
            dataBytes = ByteArray(64)
        ) { iat, rdataBase, _, _ ->
            val code = ByteArrayOutputStream()
            fun b(vararg v: Int) = v.forEach { code.write(it and 0xFF) }
            fun dw(v: Int) { b(v, v ushr 8, v ushr 16, v ushr 24) }
            fun callIat(name: String) {
                b(0xFF, 0x15)
                dw(iat.getValue("kernel32.dll!$name").toInt())
            }
            // Entry: call helper_sub (rel32 = +5 -> jumps past ExitProcess block)
            // E8 <rel32>; push eax; call ExitProcess
            b(0xE8)
            val callRelPos = code.size()
            dw(0)
            b(0x50) // push eax (exit code = CompareStringOrdinal result == 2)
            callIat("ExitProcess")

            // helper_sub (no EBP frame! bare RET relies on exact ESP after all stdcall APIs)
            val subOffset = code.size()
            val curBytes = code.toByteArray()
            val rel = subOffset - (callRelPos + 4)
            curBytes[callRelPos + 0] = (rel and 0xFF).toByte()
            curBytes[callRelPos + 1] = ((rel ushr 8) and 0xFF).toByte()
            curBytes[callRelPos + 2] = ((rel ushr 16) and 0xFF).toByte()
            curBytes[callRelPos + 3] = ((rel ushr 24) and 0xFF).toByte()
            code.reset()
            code.write(curBytes)

            // SetThreadLocale(0x0409)
            b(0x68); dw(0x0409); callIat("SetThreadLocale")
            // SetDefaultDllDirectories(0x0800)
            b(0x68); dw(0x0800); callIat("SetDefaultDllDirectories")
            // SetDllDirectoryW(rdataBase)
            b(0x68); dw(rdataBase.toInt()); callIat("SetDllDirectoryW")
            // SetErrorMode(0x8003)
            b(0x68); dw(0x8003); callIat("SetErrorMode")
            // SetProcessDEPPolicy(1)
            b(0x6A, 0x01); callIat("SetProcessDEPPolicy")
            // SetProcessMitigationPolicy(1, rdataBase, 4)
            b(0x6A, 0x04, 0x68); dw(rdataBase.toInt()); b(0x6A, 0x01); callIat("SetProcessMitigationPolicy")
            // CompareStringOrdinal(rdataBase+16, -1, rdataBase+16, -1, 1) -> returns 2 (CSTR_EQUAL)
            b(0x6A, 0x01, 0x6A, 0xFF, 0x68); dw((rdataBase + 16).toInt())
            b(0x6A, 0xFF, 0x68); dw((rdataBase + 16).toInt())
            callIat("CompareStringOrdinal")
            // bare RET: only lands back before ExitProcess if ESP was preserved across every API call!
            b(0xC3)
            code.toByteArray()
        }

        val res = runPeBinary(
            fileName = "calc_dep_startup.exe",
            peBytes = peBytes,
            maxSteps = 500
        )
        assertNull("Unexpected CPU fault: ${res.cpuState.faultMessage}", res.cpuState.faultMessage)
        assertEquals(2, res.cpuState.exitCode)
        assertEquals("", res.kernel.getConsoleText())
    }

    @Test
    fun findFirstFileWAndNetWkstaGetInfoPreserveStackAndReturnValidData() {
        val rdataBytes = ByteArray(256)
        fun writeUtf16(off: Int, text: String) {
            for (i in text.indices) {
                rdataBytes[off + i * 2] = (text[i].code and 0xFF).toByte()
                rdataBytes[off + i * 2 + 1] = ((text[i].code ushr 8) and 0xFF).toByte()
            }
        }
        // rdata+0: L"C:\\Windows\\*"
        writeUtf16(0, "C:\\Windows\\*")
        // rdata+64: L"C:\\NoSuchFile_XYZ_*.bin"
        writeUtf16(64, "C:\\NoSuchFile_XYZ_*.bin")

        val imports = linkedMapOf(
            "kernel32.dll" to listOf(
                "FindFirstFileW",
                "FindNextFileW",
                "FindClose",
                "ExitProcess"
            ),
            "netapi32.dll" to listOf(
                "NetWkstaGetInfo",
                "NetApiBufferFree"
            )
        )

        val peBytes = buildRealisticCStylePe32(
            subsystem = 2,
            imports = imports,
            rdataBytes = rdataBytes,
            dataBytes = ByteArray(1024),
            bssExtraBytes = 1024
        ) { iat, rdataBase, dataBase, _ ->
            val code = ByteArrayOutputStream()
            fun b(vararg v: Int) = v.forEach { code.write(it and 0xFF) }
            fun dw(v: Int) { b(v, v ushr 8, v ushr 16, v ushr 24) }
            fun callIat(sym: String) {
                b(0xFF, 0x15)
                dw(iat.getValue(sym).toInt())
            }

            // Entry: call test_sub; push eax; call ExitProcess
            b(0xE8)
            val callRelPos = code.size()
            dw(0)
            b(0x50) // push eax
            callIat("kernel32.dll!ExitProcess")

            val subOffset = code.size()
            val cur = code.toByteArray()
            w32(cur, callRelPos, subOffset - (callRelPos + 4))
            code.reset()
            code.write(cur)

            val findDataVa = dataBase.toInt()            // 592 bytes for WIN32_FIND_DATAW
            val outPtrVa = (dataBase + 700).toInt()      // LPBYTE* for NetWkstaGetInfo
            val savedFileNameChar = (dataBase + 704).toInt()

            // FindFirstFileW(L"C:\\Windows\\*", &findData) -> ESI = handle
            b(0x68); dw(findDataVa)
            b(0x68); dw(rdataBase.toInt())
            callIat("kernel32.dll!FindFirstFileW")
            b(0x89, 0xC6) // mov esi, eax
            // cmp esi, -1; jne ok1
            b(0x83, 0xFE, 0xFF, 0x75, 0x04)
            b(0x31, 0xC0, 0xC3) // xor eax, eax; ret (fail 0)

            // Verify WIN32_FIND_DATAW.cFileName[0] != 0 (at findDataVa + 44)
            // movzx eax, word [findDataVa + 44]; test eax, eax; jnz ok2
            b(0x0F, 0xB7, 0x05); dw(findDataVa + 44)
            b(0xA3); dw(savedFileNameChar)
            b(0x85, 0xC0, 0x75, 0x04)
            b(0x6A, 0x01, 0x58, 0xC3) // push 1; pop eax; ret

            // FindNextFileW(handle, &findData)
            b(0x68); dw(findDataVa)
            b(0x56) // push esi
            callIat("kernel32.dll!FindNextFileW")

            // FindClose(handle)
            b(0x56)
            callIat("kernel32.dll!FindClose")

            // FindFirstFileW(L"C:\\NoSuchFile_XYZ_*.bin", &findData) must be INVALID_HANDLE_VALUE (-1)
            b(0x68); dw(findDataVa)
            b(0x68); dw((rdataBase + 64).toInt())
            callIat("kernel32.dll!FindFirstFileW")
            b(0x83, 0xF8, 0xFF, 0x74, 0x04) // cmp eax, -1; je ok3
            b(0x6A, 0x02, 0x58, 0xC3) // fail 2

            // NetWkstaGetInfo(NULL, 100, &outPtr)
            b(0x68); dw(outPtrVa)
            b(0x6A, 100)
            b(0x6A, 0x00)
            callIat("netapi32.dll!NetWkstaGetInfo")
            b(0x85, 0xC0, 0x74, 0x04) // test eax, eax; jz ok4
            b(0x6A, 0x03, 0x58, 0xC3) // fail 3

            // Read WKSTA_INFO_100: edi = [outPtrVa]; read [edi + 0x0C] (wki100_ver_major) into ebx
            b(0x8B, 0x3D); dw(outPtrVa) // mov edi, [outPtrVa]
            b(0x8B, 0x5F, 0x0C) // mov ebx, [edi + 0x0C]
            // Verify computername ptr [edi + 4] != 0
            b(0x8B, 0x47, 0x04, 0x85, 0xC0, 0x75, 0x04)
            b(0x6A, 0x04, 0x58, 0xC3) // fail 4

            // NetApiBufferFree(edi)
            b(0x57)
            callIat("netapi32.dll!NetApiBufferFree")
            b(0x85, 0xC0, 0x74, 0x04)
            b(0x6A, 0x05, 0x58, 0xC3) // fail 5

            // Return ebx (= wki100_ver_major == 10)
            b(0x89, 0xD8) // mov eax, ebx
            b(0xC3) // bare ret relies on exact ESP!
            code.toByteArray()
        }

        val res = runPeBinary("calc_find_netwksta.exe", peBytes, maxSteps = 1000)
        assertNull("Unexpected CPU fault: ${res.cpuState.faultMessage}", res.cpuState.faultMessage)
        assertEquals(10, res.cpuState.exitCode)
        assertEquals("", res.kernel.getConsoleText())
    }

    @Test
    fun win32FileMappingVersionStationAndEnvironmentApisWorkEndToEnd() {
        val rdataBytes = ByteArray(256)
        fun writeUtf16(off: Int, text: String) {
            for (i in text.indices) {
                rdataBytes[off + i * 2] = (text[i].code and 0xFF).toByte()
                rdataBytes[off + i * 2 + 1] = ((text[i].code ushr 8) and 0xFF).toByte()
            }
        }
        // rdata+0: L"C:\\Windows"
        writeUtf16(0, "C:\\Windows")
        // rdata+32: L"SystemRoot"
        writeUtf16(32, "SystemRoot")

        val imports = linkedMapOf(
            "kernel32.dll" to listOf(
                "GetFileAttributesExW",
                "GetEnvironmentVariableW",
                "CreateFileMappingW",
                "MapViewOfFile",
                "UnmapViewOfFile",
                "CloseHandle",
                "ExitProcess"
            ),
            "ntdll.dll" to listOf(
                "RtlGetVersion"
            ),
            "user32.dll" to listOf(
                "GetProcessWindowStation",
                "GetUserObjectInformationW",
                "GetSystemMetrics"
            )
        )

        val peBytes = buildRealisticCStylePe32(
            subsystem = 2,
            imports = imports,
            rdataBytes = rdataBytes,
            dataBytes = ByteArray(1024),
            bssExtraBytes = 512
        ) { iat, rdataBase, dataBase, _ ->
            val code = ByteArrayOutputStream()
            fun b(vararg v: Int) = v.forEach { code.write(it and 0xFF) }
            fun dw(v: Int) { b(v, v ushr 8, v ushr 16, v ushr 24) }
            fun callIat(sym: String) {
                b(0xFF, 0x15)
                dw(iat.getValue(sym).toInt())
            }

            b(0xE8)
            val callRelPos = code.size()
            dw(0)
            b(0x50)
            callIat("kernel32.dll!ExitProcess")

            val subOffset = code.size()
            val cur = code.toByteArray()
            w32(cur, callRelPos, subOffset - (callRelPos + 4))
            code.reset()
            code.write(cur)

            val attrBuf = dataBase.toInt()            // 36 bytes
            val osVerBuf = (dataBase + 64).toInt()    // 284 bytes
            val envBuf = (dataBase + 384).toInt()     // 128 bytes
            val uoiBuf = (dataBase + 520).toInt()     // 12 bytes
            val neededVa = (dataBase + 540).toInt()   // 4 bytes

            // GetFileAttributesExW(L"C:\\Windows", 0, attrBuf) -> TRUE
            b(0x68); dw(attrBuf)
            b(0x6A, 0x00)
            b(0x68); dw(rdataBase.toInt())
            callIat("kernel32.dll!GetFileAttributesExW")
            b(0x85, 0xC0, 0x75, 0x04); b(0x6A, 0x01, 0x58, 0xC3)

            // RtlGetVersion(osVerBuf) with dwOSVersionInfoSize = 276
            b(0xC7, 0x05); dw(osVerBuf); dw(276)
            b(0x68); dw(osVerBuf)
            callIat("ntdll.dll!RtlGetVersion")
            // Check dwMajorVersion == 10 at osVerBuf + 4
            b(0x83, 0x3D); dw(osVerBuf + 4); b(10)
            b(0x74, 0x04); b(0x6A, 0x02, 0x58, 0xC3)

            // GetEnvironmentVariableW(L"SystemRoot", envBuf, 64) -> > 0
            b(0x6A, 64)
            b(0x68); dw(envBuf)
            b(0x68); dw((rdataBase + 32).toInt())
            callIat("kernel32.dll!GetEnvironmentVariableW")
            b(0x85, 0xC0, 0x75, 0x04); b(0x6A, 0x03, 0x58, 0xC3)

            // GetProcessWindowStation() -> eax; GetUserObjectInformationW(eax, 1, uoiBuf, 12, neededVa)
            callIat("user32.dll!GetProcessWindowStation")
            b(0x68); dw(neededVa)
            b(0x6A, 12)
            b(0x68); dw(uoiBuf)
            b(0x6A, 1) // UOI_FLAGS
            b(0x50)
            callIat("user32.dll!GetUserObjectInformationW")
            b(0x85, 0xC0, 0x75, 0x04); b(0x6A, 0x04, 0x58, 0xC3)
            // Check WSF_VISIBLE (bit 0) at uoiBuf + 8
            b(0xF6, 0x05); dw(uoiBuf + 8); b(0x01)
            b(0x75, 0x04); b(0x6A, 0x05, 0x58, 0xC3)

            // GetSystemMetrics(0) -> > 0
            b(0x6A, 0)
            callIat("user32.dll!GetSystemMetrics")
            b(0x85, 0xC0, 0x75, 0x04); b(0x6A, 0x06, 0x58, 0xC3)

            // CreateFileMappingW(-1, NULL, PAGE_READWRITE=4, 0, 4096, NULL) -> esi
            b(0x6A, 0x00)
            b(0x68); dw(4096)
            b(0x6A, 0x00)
            b(0x6A, 0x04)
            b(0x6A, 0x00)
            b(0x6A, 0xFF)
            callIat("kernel32.dll!CreateFileMappingW")
            b(0x89, 0xC6, 0x85, 0xF6, 0x75, 0x04); b(0x6A, 0x07, 0x58, 0xC3)

            // MapViewOfFile(esi, 0xF001F, 0, 0, 4096) -> edi
            b(0x68); dw(4096)
            b(0x6A, 0x00, 0x6A, 0x00)
            b(0x68); dw(0x000F001F)
            b(0x56)
            callIat("kernel32.dll!MapViewOfFile")
            b(0x89, 0xC7, 0x85, 0xFF, 0x75, 0x04); b(0x6A, 0x08, 0x58, 0xC3)

            // Write 0x12345678 into [edi], read back into ebx, unmap + close
            b(0xC7, 0x07); dw(0x12345678)
            b(0x8B, 0x1F)
            b(0x57); callIat("kernel32.dll!UnmapViewOfFile")
            b(0x56); callIat("kernel32.dll!CloseHandle")
            b(0x81, 0xFB); dw(0x12345678); b(0x74, 0x04); b(0x6A, 0x09, 0x58, 0xC3)

            b(0x31, 0xC0, 0xC3) // return 0 = all checks passed & ESP clean!
            code.toByteArray()
        }

        val res = runPeBinary("win32_env_map_station.exe", peBytes, maxSteps = 2000)
        assertNull("Unexpected CPU fault: ${res.cpuState.faultMessage}", res.cpuState.faultMessage)
        assertEquals(0, res.cpuState.exitCode)
        assertEquals("", res.kernel.getConsoleText())
    }

    @Test
    fun x87ExtendedFloatAndSse2IntegerOpcodesExecuteAccurately() {
        val dataBytes = ByteArray(128)
        val imports = linkedMapOf(
            "kernel32.dll" to listOf("ExitProcess")
        )
        val peBytes = buildRealisticCStylePe32(
            subsystem = 2,
            imports = imports,
            rdataBytes = ByteArray(64),
            dataBytes = dataBytes
        ) { iat, _, dataBase, _ ->
            val code = ByteArrayOutputStream()
            fun b(vararg v: Int) = v.forEach { code.write(it and 0xFF) }
            fun dw(v: Int) { b(v, v ushr 8, v ushr 16, v ushr 24) }
            fun failWith(codeVal: Int) {
                b(0x6A, codeVal)
                b(0xFF, 0x15); dw(iat.getValue("kernel32.dll!ExitProcess").toInt())
            }

            val f80Va = dataBase.toInt()
            val f64OutVa = (dataBase + 16).toInt()

            // 1) CPUID leaf 1 must NOT advertise unimplemented SSSE3 (ECX bit 9 == 0)
            b(0xB8); dw(1)
            b(0x0F, 0xA2) // cpuid
            b(0xF7, 0xC1); dw(0x200) // test ecx, 0x200
            b(0x74, 0x08) // jz +8
            failWith(1)

            // 2) x87: push 42.0 via FILD -> store 80-bit FSTP m80 -> reload FLD m80 -> FISTP dword
            b(0xC7, 0x05); dw(dataBase.toInt() + 32); dw(42)
            b(0xDB, 0x05); dw(dataBase.toInt() + 32) // fild dword [data+32]
            b(0xDB, 0x3D); dw(f80Va) // fstp tbyte [f80Va]
            b(0xDB, 0x2D); dw(f80Va) // fld tbyte [f80Va]
            b(0xDD, 0x1D); dw(f64OutVa) // fstp qword [f64OutVa]
            b(0xDD, 0x05); dw(f64OutVa) // fld qword [f64OutVa]
            // FTST on +42.0 -> C3=0, C2=0, C0=0 (st0 > 0)
            b(0xD9, 0xE4) // ftst
            b(0xDF, 0xE0) // fnstsw ax
            b(0x25); dw(0x4500) // and eax, 0x4500
            b(0x85, 0xC0, 0x74, 0x08) // jz +8
            failWith(2)
            // Extract integer back via FISTP
            b(0xDB, 0x1D); dw(dataBase.toInt() + 36) // fistp dword [data+36]
            b(0x83, 0x3D); dw(dataBase.toInt() + 36); b(42)
            b(0x74, 0x08)
            failWith(3)

            // 3) SSE2: MOVD XMM0, EAX (-5); MOVD XMM1, ECX (0); PCMPGTD XMM0, XMM1 -> all zeros (since -5 < 0)
            b(0xB8); dw(-5)
            b(0x66, 0x0F, 0x6E, 0xC0) // movd xmm0, eax
            b(0x31, 0xC9) // xor ecx, ecx
            b(0x66, 0x0F, 0x6E, 0xC9) // movd xmm1, ecx
            b(0x66, 0x0F, 0x62, 0xC0) // punpckldq xmm0, xmm0
            b(0x66, 0x0F, 0x66, 0xC1) // pcmpgtd xmm0, xmm1
            b(0x0F, 0x50, 0xC0) // movmskps eax, xmm0
            b(0x85, 0xC0, 0x74, 0x08) // jz +8
            failWith(4)

            // Flip comparison: PCMPGTD XMM1, XMM0 -> lane0 & lane1 sign bits set => mask bits 0 & 1 = 0x3
            b(0xB8); dw(-5)
            b(0x66, 0x0F, 0x6E, 0xC0) // movd xmm0, eax
            b(0x66, 0x0F, 0x62, 0xC0) // punpckldq xmm0, xmm0
            b(0x66, 0x0F, 0x66, 0xC8) // pcmpgtd xmm1, xmm0
            b(0x0F, 0x50, 0xC1) // movmskps eax, xmm1
            b(0x83, 0xE0, 0x03) // and eax, 3
            b(0x83, 0xF8, 0x03, 0x74, 0x08) // cmp eax, 3; je +8
            failWith(5)

            b(0x6A, 0x00)
            b(0xFF, 0x15); dw(iat.getValue("kernel32.dll!ExitProcess").toInt())
            code.toByteArray()
        }

        val res = runPeBinary("x87_sse2_probe.exe", peBytes, maxSteps = 500)
        assertNull("Unexpected CPU fault: ${res.cpuState.faultMessage}", res.cpuState.faultMessage)
        assertEquals(0, res.cpuState.exitCode)
    }

    @Test
    fun serviceManagerAndNtLicenseStdcallAritiesCleanlyReturn() {
        val dataBytes = ByteArray(128)
        val rdata = ByteArrayOutputStream()
        fun wWStr(s: String): Int {
            val off = rdata.size()
            for (ch in s) {
                rdata.write(ch.code and 0xFF)
                rdata.write((ch.code ushr 8) and 0xFF)
            }
            rdata.write(0); rdata.write(0)
            return off
        }
        val licNameOff = wWStr("Shell-InBoxGames-FreeCell-EnableGame")
        val imports = linkedMapOf(
            "kernel32.dll" to listOf("ExitProcess"),
            "ntdll.dll" to listOf("NtQueryLicenseValue"),
            "advapi32.dll" to listOf("OpenSCManagerW", "OpenServiceW", "QueryServiceStatusEx", "CloseServiceHandle")
        )
        val peBytes = buildRealisticCStylePe32(
            subsystem = 2,
            imports = imports,
            rdataBytes = rdata.toByteArray(),
            dataBytes = dataBytes
        ) { iat, rdataBase, dataBase, _ ->
            val code = ByteArrayOutputStream()
            fun b(vararg v: Int) = v.forEach { code.write(it and 0xFF) }
            fun dw(v: Int) { b(v, v ushr 8, v ushr 16, v ushr 24) }
            fun failWith(codeVal: Int) {
                b(0x6A, codeVal)
                b(0xFF, 0x15); dw(iat.getValue("kernel32.dll!ExitProcess").toInt())
            }

            val licTypePtr = dataBase.toInt()
            val licDataBuf = (dataBase + 16).toInt()
            val licLenPtr = (dataBase + 32).toInt()
            val unicodeStrPtr = (dataBase + 48).toInt()
            val svcStatusPtr = (dataBase + 64).toInt()
            val bytesNeededPtr = (dataBase + 104).toInt()

            // Prepare UNICODE_STRING at unicodeStrPtr (Length=72, MaxLen=74, Buffer=rdataBase+licNameOff)
            b(0xC7, 0x05); dw(unicodeStrPtr); dw((74 shl 16) or 72)
            b(0xC7, 0x05); dw(unicodeStrPtr + 4); dw(rdataBase.toInt() + licNameOff)

            // Save ESP in EBX to verify exact stdcall stack cleanup across all calls
            b(0x89, 0xE3) // mov ebx, esp

            // 1) NtQueryLicenseValue(ValueName, Type, Data, DataSize, ResultDataSize) - 5 stdcall args
            b(0x68); dw(licLenPtr)
            b(0x6A, 4)
            b(0x68); dw(licDataBuf)
            b(0x68); dw(licTypePtr)
            b(0x68); dw(unicodeStrPtr)
            b(0xFF, 0x15); dw(iat.getValue("ntdll.dll!NtQueryLicenseValue").toInt())
            // Check ESP restored (ebx == esp) & EAX == 0xC0000034 (STATUS_OBJECT_NAME_NOT_FOUND)
            b(0x39, 0xDC, 0x74, 0x08) // cmp esp, ebx; je +8
            failWith(10)
            b(0x3D); dw(0xC0000034.toInt()); b(0x74, 0x08)
            failWith(11)

            // 2) OpenSCManagerW(null, null, SC_MANAGER_CONNECT=1) -> non-zero handle
            b(0x6A, 1, 0x6A, 0, 0x6A, 0)
            b(0xFF, 0x15); dw(iat.getValue("advapi32.dll!OpenSCManagerW").toInt())
            b(0x39, 0xDC, 0x74, 0x08)
            failWith(12)
            b(0x85, 0xC0, 0x75, 0x08) // test eax, eax; jnz +8
            failWith(13)

            // 3) CloseServiceHandle(hScm) - 1 stdcall arg
            b(0x50)
            b(0xFF, 0x15); dw(iat.getValue("advapi32.dll!CloseServiceHandle").toInt())
            b(0x39, 0xDC, 0x74, 0x08)
            failWith(14)

            // 4) QueryServiceStatusEx(0, 0, buf, 36, &bytesNeeded) - 5 stdcall args
            b(0x68); dw(bytesNeededPtr)
            b(0x6A, 36)
            b(0x68); dw(svcStatusPtr)
            b(0x6A, 0, 0x6A, 0)
            b(0xFF, 0x15); dw(iat.getValue("advapi32.dll!QueryServiceStatusEx").toInt())
            b(0x39, 0xDC, 0x74, 0x08)
            failWith(15)

            b(0x6A, 0x00)
            b(0xFF, 0x15); dw(iat.getValue("kernel32.dll!ExitProcess").toInt())
            code.toByteArray()
        }

        val res = runPeBinary("scm_license_arities.exe", peBytes, maxSteps = 500)
        assertNull("Unexpected CPU fault: ${res.cpuState.faultMessage}", res.cpuState.faultMessage)
        assertEquals(0, res.cpuState.exitCode)
    }

    @Test
    fun nestedChildDialogContainerAeroButtonSkinAndScaledHitTestWork() {
        val display = VirtualDisplayServer()
        // Scratch EDIT created first must not prevent CalcFrame from becoming mainHwnd
        display.createWindow("EDIT", "", 0x10000000, -2147483648, 0, -2147483648, 0, 0, 0)
        val topFrame = display.createWindow("CalcFrame", "Calculator", 0x00CA0000, 0, 0, 210, 263, 0, 0)
        val innerFrame = display.createWindow("CalcFrame", "", 0x40000000, 0, 0, 210, 263, topFrame, 0)
        assertEquals(topFrame, display.mainHwnd)
        assertEquals("Calculator", display.activeWindowTitle)

        // Nested #32770 display panel & keypad container
        val dispPanel = display.createWindow("#32770", "calc_x86_en.exe", 0x40000048, 10, 10, 190, 50, innerFrame, 0, isDialog = true)
        val exprStatic = display.createWindow("STATIC", "", 0x50020002, 4, 3, 182, 13, dispPanel, 404)
        val mainLcd = display.createWindow("STATIC", "0", 0x50020002, 0, 9, 185, 16, dispPanel, 150)
        // Blank overlay STATIC created after mainLcd must not cover mainLcd pixels
        display.createWindow("STATIC", "", 0x50020002, 17, 18, 166, 30, dispPanel, 158)

        val keypadPanel = display.createWindow("#32770", "calc_x86_en.exe", 0x40000040, 10, 65, 190, 190, innerFrame, 0, isDialog = true)
        val btn2 = display.createWindow("BUTTON", "2", 0x50000000, 39, 128, 34, 27, keypadPanel, 132)
        val btnPlus = display.createWindow("BUTTON", "+", 0x50000000, 117, 160, 34, 27, keypadPanel, 93)
        val btn3 = display.createWindow("BUTTON", "3", 0x50000000, 78, 128, 34, 27, keypadPanel, 133)
        val btnEq = display.createWindow("BUTTON", "=", 0x50000000, 156, 128, 34, 58, keypadPanel, 121)
        val btnRecip = display.createWindow("BUTTON", "1/\uD835\uDC65", 0x50000000, 156, 96, 34, 27, keypadPanel, 114)
        val btnBksp = display.createWindow("BUTTON", "\uF013", 0x50000000, 0, 32, 34, 27, keypadPanel, 83)

        // Aero skinning subclass clears BUTTON window text after reading caption
        listOf(btn2, btnPlus, btn3, btnEq, btnRecip, btnBksp).forEach { display.setWindowText(it, "") }
        display.showWindow(topFrame, 5)
        display.showWindow(innerFrame, 5)
        display.showWindow(dispPanel, 5)
        display.showWindow(keypadPanel, 5)
        display.setWindowText(exprStatic, "2 +")
        display.setWindowText(mainLcd, "5")

        val btn2Win = display.getWindow(btn2)!!
        assertEquals("2", display.getControlEffectiveTitle(btn2Win))
        assertEquals("1/\uD835\uDC65", display.getControlEffectiveTitle(display.getWindow(btnRecip)!!))
        assertEquals("\uF013", display.getControlEffectiveTitle(display.getWindow(btnBksp)!!))

        // Compact multi-control frame scales up cleanly inside 640x440 & maps pointer events via screen bounds
        val b2 = display.getControlScreenBounds(btn2Win)
        assertTrue("Expected compact Calc button scaled > logical 34px, got ${b2[2]}", b2[2] > 34)
        display.injectPointerEvent(b2[0] + b2[2] / 2, b2[1] + b2[3] / 2, VirtualDisplayServer.WM_LBUTTONDOWN)
        display.injectPointerEvent(b2[0] + b2[2] / 2, b2[1] + b2[3] / 2, VirtualDisplayServer.WM_LBUTTONUP)
        val cmdMsg = generateSequence { display.pollMessage(remove = true) }
            .firstOrNull { it.msg == VirtualDisplayServer.WM_COMMAND && (it.wParam and 0xFFFF) == 132 }
        assertNotNull("Expected WM_COMMAND(132) routed to parent keypad panel on scaled click", cmdMsg)
        assertEquals(keypadPanel, cmdMsg!!.hwnd)
    }

    @Test
    fun largeSequentialFileIoCrossPageMemoryAndLargeHeapAllocWork() {
        val rdata = ByteArrayOutputStream()
        fun aStr(s: String): Int {
            val off = rdata.size()
            rdata.write(s.toByteArray(Charsets.US_ASCII))
            rdata.write(0)
            return off
        }
        val filePathOff = aStr("C:\\Temp\\big_seq.bin")
        val dataBytes = ByteArray(1024)

        val imports = linkedMapOf(
            "kernel32.dll" to listOf(
                "GetProcessHeap", "HeapAlloc", "HeapFree",
                "CreateFileA", "WriteFile", "SetFilePointer", "SetEndOfFile",
                "FlushFileBuffers", "ReadFile", "CloseHandle", "ExitProcess"
            )
        )

        val peBytes = buildRealisticCStylePe32(
            subsystem = 2,
            imports = imports,
            rdataBytes = rdata.toByteArray(),
            dataBytes = dataBytes,
            bssExtraBytes = 1024
        ) { iat, rdataBase, dataBase, _ ->
            val code = ByteArrayOutputStream()
            fun b(vararg v: Int) = v.forEach { code.write(it and 0xFF) }
            fun dw(v: Int) { b(v, v ushr 8, v ushr 16, v ushr 24) }
            fun callIat(name: String) {
                b(0xFF, 0x15)
                dw(iat.getValue("kernel32.dll!$name").toInt())
            }
            fun failWith(codeVal: Int) {
                b(0x6A, codeVal) // 2 bytes
                callIat("ExitProcess") // 6 bytes => total 8 bytes
            }

            // 1. Allocate 52 MB (hunk_megs-style) via HeapAlloc and write/read across a 4KB page boundary
            callIat("GetProcessHeap")
            b(0x89, 0xC6) // mov esi, eax (hHeap)
            b(0x68); dw(52 * 1024 * 1024)
            b(0x6A, 0x08) // HEAP_ZERO_MEMORY
            b(0x56)
            callIat("HeapAlloc")
            b(0x85, 0xC0, 0x75, 0x08); failWith(1)
            b(0x89, 0xC7) // mov edi, eax (52MB base)
            // Cross-page write at edi + 4094 (2 bytes in page 0, 2 bytes in page 1)
            b(0xC7, 0x87); dw(4094); dw(0xCAFEBABE.toInt())
            b(0x81, 0xBF); dw(4094); dw(0xCAFEBABE.toInt())
            b(0x74, 0x08); failWith(2)
            // Also write a pattern at edi + 0x100000 and read back later
            b(0xC7, 0x87); dw(0x100000); dw(0x13572468)
            b(0x81, 0xBF); dw(0x100000); dw(0x13572468)
            b(0x74, 0x08); failWith(3)
            b(0x57, 0x6A, 0x00, 0x56); callIat("HeapFree")

            // 2. Sequential WriteFile growing beyond 16KB across 2 chunks + SetFilePointer/SetEndOfFile + ReadFile verify
            b(0x68); dw(16384)
            b(0x6A, 0x08) // zeroed
            b(0x56)
            callIat("HeapAlloc")
            b(0x89, 0xC7) // edi = 16KB staging buffer
            // Fill chunk start/end markers in staging buffer
            b(0xC7, 0x07); dw(0x41424344) // "DCBA" at +0
            b(0xC7, 0x87); dw(16380); dw(0x5A595857)

            val hFileVa = (dataBase + 0).toInt()
            val ioCountVa = (dataBase + 4).toInt()
            // CreateFileA("C:\\Temp\\big_seq.bin", GENERIC_READ|GENERIC_WRITE, 0, NULL, CREATE_ALWAYS=2, 0x80, NULL)
            b(0x6A, 0x00, 0x68); dw(0x80)
            b(0x6A, 0x02, 0x6A, 0x00, 0x6A, 0x00)
            b(0x68); dw(0xC0000000.toInt())
            b(0x68); dw((rdataBase + filePathOff).toInt())
            callIat("CreateFileA")
            b(0x83, 0xF8, 0xFF, 0x75, 0x08); failWith(4)
            b(0xA3); dw(hFileVa)

            // Write two 16KB chunks = 32768 bytes, then truncate to 20000 via SetEndOfFile
            repeat(2) {
                b(0x6A, 0x00); b(0x68); dw(ioCountVa); b(0x68); dw(16384); b(0x57); b(0xFF, 0x35); dw(hFileVa)
                callIat("WriteFile")
                b(0x85, 0xC0, 0x75, 0x08); failWith(5)
            }
            b(0xFF, 0x35); dw(hFileVa); callIat("FlushFileBuffers")

            // Seek to 20000 and SetEndOfFile
            b(0x6A, 0x00, 0x6A, 0x00); b(0x68); dw(20000); b(0xFF, 0x35); dw(hFileVa)
            callIat("SetFilePointer")
            b(0xFF, 0x35); dw(hFileVa); callIat("SetEndOfFile")
            b(0x85, 0xC0, 0x75, 0x08); failWith(6)

            // Rewind to 0 and read 16 bytes back into data+32
            b(0x6A, 0x00, 0x6A, 0x00, 0x6A, 0x00); b(0xFF, 0x35); dw(hFileVa)
            callIat("SetFilePointer")
            b(0x6A, 0x00); b(0x68); dw(ioCountVa); b(0x6A, 16); b(0x68); dw((dataBase + 32).toInt())
            b(0xFF, 0x35); dw(hFileVa); callIat("ReadFile")
            b(0x81, 0x3D); dw((dataBase + 32).toInt()); dw(0x41424344)
            b(0x74, 0x08); failWith(7)

            b(0xFF, 0x35); dw(hFileVa); callIat("CloseHandle")
            b(0x57, 0x6A, 0x00, 0x56); callIat("HeapFree")
            b(0x6A, 0x00); callIat("ExitProcess")
            code.toByteArray()
        }

        val res = runPeBinary("large_file_heap.exe", peBytes, maxSteps = 10_000)
        assertNull("Unexpected CPU fault: ${res.cpuState.faultMessage}", res.cpuState.faultMessage)
        assertEquals(0, res.cpuState.exitCode)
        val saved = res.vfs.getFileBytes("C:\\Temp\\big_seq.bin")
        assertNotNull(saved)
        assertEquals(20_000, saved!!.size)
    }

    @Test
    fun registryIniShellPidlEditMessagesAndDialogCleanupWork() {
        val rdata = ByteArrayOutputStream()
        fun aStr(s: String): Int {
            val off = rdata.size()
            rdata.write(s.toByteArray(Charsets.US_ASCII))
            rdata.write(0)
            return off
        }
        val regChildSubOff = aStr("Software\\ExeCoreTest\\Video")
        val regEnumRootOff = aStr("Software\\ExeCoreTest")
        val valNameOff = aStr("Renderer")
        val valStrOff = aStr("OpenGL")
        val iniFileOff = aStr("C:\\Temp\\q3config.ini")
        val iniSecOff = aStr("Video")
        val iniKeyOff = aStr("Mode")
        val iniValOff = aStr("1024x768")
        val iniDefOff = aStr("640x480")
        val clsNameOff = aStr("ExeCoreWndCls")
        val winTitleOff = aStr("ExeCore Quake Host")
        val editClsOff = aStr("EDIT")
        val line1Off = aStr("line1\n")
        val line2Off = aStr("line2")

        val dataBytes = ByteArray(1024)
        val imports = linkedMapOf(
            "kernel32.dll" to listOf(
                "GetModuleHandleA", "WritePrivateProfileStringA", "GetPrivateProfileStringA", "ExitProcess"
            ),
            "advapi32.dll" to listOf(
                "RegCreateKeyExA", "RegSetValueExA", "RegQueryValueExA", "RegEnumKeyExA", "RegCloseKey"
            ),
            "shell32.dll" to listOf(
                "SHGetSpecialFolderLocation", "SHGetPathFromIDListA", "SHGetMalloc"
            ),
            "user32.dll" to listOf(
                "RegisterClassA", "CreateWindowExA", "FindWindowA",
                "SendMessageA", "RegisterHotKey", "UnregisterHotKey"
            )
        )

        val peBytes = buildRealisticCStylePe32(
            subsystem = 2,
            imports = imports,
            rdataBytes = rdata.toByteArray(),
            dataBytes = dataBytes,
            bssExtraBytes = 512
        ) { iat, rdataBase, dataBase, textBase ->
            val code = ByteArrayOutputStream()
            fun b(vararg v: Int) = v.forEach { code.write(it and 0xFF) }
            fun dw(v: Int) { b(v, v ushr 8, v ushr 16, v ushr 24) }
            fun callIat(dll: String, name: String) {
                b(0xFF, 0x15)
                dw(iat.getValue("$dll!$name").toInt())
            }
            fun failWith(codeVal: Int) {
                b(0x6A, codeVal) // 2 bytes
                callIat("kernel32.dll", "ExitProcess") // 6 bytes => total 8 bytes
            }

            // Stack balance baseline
            b(0x89, 0xE5) // mov ebp, esp

            val hKeyVa = (dataBase + 0).toInt()
            val hEnumKeyVa = (dataBase + 4).toInt()
            val cbDataVa = (dataBase + 8).toInt()
            val regOutBufVa = (dataBase + 16).toInt() // 64 bytes
            val enumNameVa = (dataBase + 80).toInt()  // 64 bytes
            val iniOutVa = (dataBase + 160).toInt()   // 64 bytes
            val pidlPtrVa = (dataBase + 224).toInt()
            val shellPathVa = (dataBase + 240).toInt() // 260 bytes
            val pMallocVa = (dataBase + 500).toInt()
            val wndClsVa = (dataBase + 520).toInt()   // 40 bytes WNDCLASSA
            val wmCreateSeenVa = (dataBase + 564).toInt()
            val hwndMainVa = (dataBase + 568).toInt()
            val hwndEditVa = (dataBase + 572).toInt()

            // 1. Registry: RegCreateKeyExA(HKEY_CURRENT_USER=0x80000001, "Software\\ExeCoreTest\\Video", ..., &hKey, NULL)
            b(0x6A, 0x00); b(0x68); dw(hKeyVa); b(0x6A, 0x00, 0x68); dw(0xF003F)
            b(0x6A, 0x00, 0x6A, 0x00, 0x6A, 0x00)
            b(0x68); dw((rdataBase + regChildSubOff).toInt())
            b(0x68); dw(0x80000001.toInt())
            callIat("advapi32.dll", "RegCreateKeyExA")
            b(0x85, 0xC0, 0x74, 0x08); failWith(10)

            // RegSetValueExA(hKey, "Renderer", 0, REG_SZ=1, "OpenGL", 7)
            b(0x6A, 7); b(0x68); dw((rdataBase + valStrOff).toInt())
            b(0x6A, 0x01, 0x6A, 0x00)
            b(0x68); dw((rdataBase + valNameOff).toInt())
            b(0xFF, 0x35); dw(hKeyVa)
            callIat("advapi32.dll", "RegSetValueExA")
            b(0x85, 0xC0, 0x74, 0x08); failWith(11)

            // RegQueryValueExA(hKey, "Renderer", NULL, NULL, regOutBufVa, &cbData)
            b(0xC7, 0x05); dw(cbDataVa); dw(64)
            b(0x68); dw(cbDataVa); b(0x68); dw(regOutBufVa)
            b(0x6A, 0x00, 0x6A, 0x00)
            b(0x68); dw((rdataBase + valNameOff).toInt())
            b(0xFF, 0x35); dw(hKeyVa)
            callIat("advapi32.dll", "RegQueryValueExA")
            b(0x85, 0xC0, 0x74, 0x08); failWith(12)
            // First 4 chars == "Open" ('nepO' = 0x6E65704F)
            b(0x81, 0x3D); dw(regOutBufVa); dw(0x6E65704F)
            b(0x74, 0x08); failWith(13)
            b(0xFF, 0x35); dw(hKeyVa); callIat("advapi32.dll", "RegCloseKey")

            // Open parent "Software\\ExeCoreTest" and RegEnumKeyExA(0) -> "Video"
            b(0x6A, 0x00); b(0x68); dw(hEnumKeyVa); b(0x6A, 0x00, 0x68); dw(0xF003F)
            b(0x6A, 0x00, 0x6A, 0x00, 0x6A, 0x00)
            b(0x68); dw((rdataBase + regEnumRootOff).toInt())
            b(0x68); dw(0x80000001.toInt())
            callIat("advapi32.dll", "RegCreateKeyExA")
            b(0xC7, 0x05); dw(cbDataVa); dw(64)
            b(0x6A, 0x00, 0x6A, 0x00, 0x6A, 0x00, 0x6A, 0x00)
            b(0x68); dw(cbDataVa); b(0x68); dw(enumNameVa)
            b(0x6A, 0x00); b(0xFF, 0x35); dw(hEnumKeyVa)
            callIat("advapi32.dll", "RegEnumKeyExA")
            b(0x85, 0xC0, 0x74, 0x08); failWith(14)
            // Check "vide" = 0x65646976 (registry keys are case-insensitive / normalized lowercase)
            b(0x81, 0x3D); dw(enumNameVa); dw(0x65646976)
            b(0x74, 0x08); failWith(15)
            b(0xFF, 0x35); dw(hEnumKeyVa); callIat("advapi32.dll", "RegCloseKey")

            // 2. INI: WritePrivateProfileStringA + GetPrivateProfileStringA
            b(0x68); dw((rdataBase + iniFileOff).toInt())
            b(0x68); dw((rdataBase + iniValOff).toInt())
            b(0x68); dw((rdataBase + iniKeyOff).toInt())
            b(0x68); dw((rdataBase + iniSecOff).toInt())
            callIat("kernel32.dll", "WritePrivateProfileStringA")
            b(0x68); dw((rdataBase + iniFileOff).toInt())
            b(0x6A, 64)
            b(0x68); dw(iniOutVa)
            b(0x68); dw((rdataBase + iniDefOff).toInt())
            b(0x68); dw((rdataBase + iniKeyOff).toInt())
            b(0x68); dw((rdataBase + iniSecOff).toInt())
            callIat("kernel32.dll", "GetPrivateProfileStringA")
            b(0x83, 0xF8, 8); b(0x74, 0x08); failWith(16) // "1024x768".length == 8
            b(0x81, 0x3D); dw(iniOutVa); dw(0x34323031) // "1024"
            b(0x74, 0x08); failWith(17)

            // 3. SHELL32 PIDL + SHGetMalloc -> IMalloc::Free
            b(0x68); dw(pidlPtrVa); b(0x6A, 0x05); b(0x6A, 0x00) // CSIDL_PERSONAL = 5
            callIat("shell32.dll", "SHGetSpecialFolderLocation")
            b(0x85, 0xC0, 0x74, 0x08); failWith(18)
            b(0x68); dw(shellPathVa); b(0xFF, 0x35); dw(pidlPtrVa)
            callIat("shell32.dll", "SHGetPathFromIDListA")
            b(0x85, 0xC0, 0x75, 0x08); failWith(19)
            b(0x68); dw(pMallocVa); callIat("shell32.dll", "SHGetMalloc")
            b(0x85, 0xC0, 0x74, 0x08); failWith(20)
            // IMalloc::Free(pMalloc, pidl) is vtable slot 5 (offset 20)
            b(0xFF, 0x35); dw(pidlPtrVa)
            b(0x8B, 0x05); dw(pMallocVa)
            b(0x50)
            b(0x8B, 0x08) // ecx = [eax] (vtable) -> wait: 8B 08 is mov ecx, [eax]!
            b(0xFF, 0x51, 20) // call [ecx+20]

            // 4. RegisterClassA + CreateWindowExA (validates CREATESTRUCTA inside WM_CREATE) + FindWindowA + EDIT EM_SETSEL/EM_REPLACESEL + RegisterHotKey
            b(0x6A, 0x00); callIat("kernel32.dll", "GetModuleHandleA")
            b(0x89, 0xC6) // esi = hInst
            val wndProcPatchOff = code.size()
            b(0xC7, 0x05); dw(wndClsVa + 4); dw(0)
            b(0x89, 0x35); dw(wndClsVa + 16) // hInstance
            b(0xC7, 0x05); dw(wndClsVa + 36); dw((rdataBase + clsNameOff).toInt())
            b(0x68); dw(wndClsVa); callIat("user32.dll", "RegisterClassA")
            b(0x66, 0x85, 0xC0, 0x75, 0x08); failWith(21)

            // CreateWindowExA(0, clsName, winTitle, WS_VISIBLE=0x10000000, 10, 20, 400, 300, 0, 0, hInst, 0x7788)
            b(0x68); dw(0x7788); b(0x56); b(0x6A, 0x00, 0x6A, 0x00)
            b(0x68); dw(300); b(0x68); dw(400); b(0x6A, 20, 0x6A, 10)
            b(0x68); dw(0x10000000); b(0x68); dw((rdataBase + winTitleOff).toInt())
            b(0x68); dw((rdataBase + clsNameOff).toInt()); b(0x6A, 0x00)
            callIat("user32.dll", "CreateWindowExA")
            b(0xA3); dw(hwndMainVa)
            // Verify WM_CREATE saw CREATESTRUCT->lpCreateParams == 0x7788 and cs->cx == 400
            b(0x83, 0x3D); dw(wmCreateSeenVa); b(0x01)
            b(0x74, 0x08); failWith(22)

            // FindWindowA("ExeCoreWndCls", "ExeCore Quake Host") == hwndMain
            b(0x68); dw((rdataBase + winTitleOff).toInt())
            b(0x68); dw((rdataBase + clsNameOff).toInt())
            callIat("user32.dll", "FindWindowA")
            b(0x3B, 0x05); dw(hwndMainVa)
            b(0x74, 0x08); failWith(23)

            // Child EDIT control + EM_SETSEL + EM_REPLACESEL
            b(0x6A, 0x00, 0x56); b(0x6A, 100); b(0xFF, 0x35); dw(hwndMainVa)
            b(0x6A, 80); b(0x68); dw(200); b(0x6A, 5, 0x6A, 5)
            b(0x68); dw(0x50000000); b(0x6A, 0x00)
            b(0x68); dw((rdataBase + editClsOff).toInt()); b(0x6A, 0x00)
            callIat("user32.dll", "CreateWindowExA")
            b(0xA3); dw(hwndEditVa)

            // EM_SETSEL (0x00B1), EM_REPLACESEL (0x00C2) x 2
            b(0x6A, 0x00, 0x6A, 0x00, 0x68); dw(0x00B1); b(0xFF, 0x35); dw(hwndEditVa)
            callIat("user32.dll", "SendMessageA")
            b(0x68); dw((rdataBase + line1Off).toInt()); b(0x6A, 0x00, 0x68); dw(0x00C2); b(0xFF, 0x35); dw(hwndEditVa)
            callIat("user32.dll", "SendMessageA")
            b(0x68); dw((rdataBase + line2Off).toInt()); b(0x6A, 0x00, 0x68); dw(0x00C2); b(0xFF, 0x35); dw(hwndEditVa)
            callIat("user32.dll", "SendMessageA")

            // RegisterHotKey(hwndMain, 1, 0, 0x09) + UnregisterHotKey(hwndMain, 1)
            b(0x6A, 0x09, 0x6A, 0x00, 0x6A, 0x01); b(0xFF, 0x35); dw(hwndMainVa)
            callIat("user32.dll", "RegisterHotKey")
            b(0x6A, 0x01); b(0xFF, 0x35); dw(hwndMainVa)
            callIat("user32.dll", "UnregisterHotKey")

            // Stack check: esp must equal ebp!
            b(0x39, 0xEC, 0x74, 0x08); failWith(24)

            b(0x6A, 0x00); callIat("kernel32.dll", "ExitProcess")

            // WndProc(hwnd, msg, wParam, lParam): validate WM_CREATE CREATESTRUCTA
            val wndProcOff = code.size()
            b(0x55, 0x89, 0xE5)
            b(0x83, 0x7D, 0x0C, 0x01) // cmp dword [ebp+12], WM_CREATE (1)
            b(0x75, 26) // skip 3 + 6 + 2 + 7 + 2 + 6 = 26 bytes
            b(0x8B, 0x45, 0x14) // eax = lParam (3 bytes)
            b(0x81, 0x38); dw(0x7788) // cs->lpCreateParams == 0x7788 (6 bytes)
            b(0x75, 15) // skip 7 + 2 + 6 = 15 bytes
            b(0x81, 0x78, 20); dw(400) // cs->cx == 400 (7 bytes)
            b(0x75, 6)  // skip 6 bytes
            b(0xFE, 0x05); dw(wmCreateSeenVa) // 6 bytes
            b(0x31, 0xC0, 0x5D, 0xC2, 0x10, 0x00)

            val bytes = code.toByteArray()
            w32(bytes, wndProcPatchOff + 6, (textBase + wndProcOff).toInt())
            bytes
        }

        val res = runPeBinary("reg_ini_shell_wnd.exe", peBytes, maxSteps = 5_000)
        assertNull("Unexpected CPU fault: ${res.cpuState.faultMessage}", res.cpuState.faultMessage)
        assertEquals(0, res.cpuState.exitCode)
        val editHwnd = res.display.getAllChildControls().first { it.controlId == 100 }.hwnd
        assertEquals("line1\nline2", res.display.getWindowText(editHwnd))

        // Verify destroyHiddenDialogs cleans up hidden wizard pages while keeping visible dialogs
        val hiddenDlg = res.display.createWindow("#32770", "HiddenPage", 0x00C80000, 0, 0, 100, 100, 0, 0, isDialog = true)
        res.display.createWindow("BUTTON", "OldBtn", 0x50000000, 10, 10, 40, 20, hiddenDlg, 999)
        res.display.showWindow(hiddenDlg, 0) // SW_HIDE
        res.display.destroyHiddenDialogs()
        assertNull(res.display.getWindow(hiddenDlg))
        assertTrue(res.display.getAllChildControls().none { it.controlId == 999 })
    }

    @Test
    fun winsockOrdinalsAndOpenGlTexturesArrayElementBlendWork() {
        val rdata = ByteArrayOutputStream()
        fun dwBuf(vararg ints: Int): Int {
            val off = rdata.size()
            for (v in ints) {
                rdata.write(v and 0xFF); rdata.write((v ushr 8) and 0xFF)
                rdata.write((v ushr 16) and 0xFF); rdata.write((v ushr 24) and 0xFF)
            }
            return off
        }
        fun fltBuf(vararg floats: Float): Int = dwBuf(*floats.map { it.toRawBits() }.toIntArray())

        // GL_QUADS fullscreen vertices (normalized device coords after glLoadIdentity)
        val vertsOff = fltBuf(
            -1f, -1f, 0f,
             1f, -1f, 0f,
             1f,  1f, 0f,
            -1f,  1f, 0f
        )
        val uvsOff = fltBuf(
            0f, 0f,
            1f, 0f,
            1f, 1f,
            0f, 1f
        )
        // Red RGBA pixel block (4x4) for glTexImage2D, and bright Green 2x2 sub-block for glTexSubImage2D
        val texFullOff = rdata.size()
        repeat(16) {
            rdata.write(0x80); rdata.write(0x10); rdata.write(0x10); rdata.write(0xFF) // RGBA=(128,16,16,255)
        }
        val texSubOff = rdata.size()
        repeat(4) {
            rdata.write(0x20); rdata.write(0xFF); rdata.write(0x20); rdata.write(0xFF) // RGBA=(32,255,32,255)
        }

        val dataBytes = ByteArray(1024)
        val imports = linkedMapOf(
            "kernel32.dll" to listOf("ExitProcess"),
            "wsock32.dll" to listOf(
                "Ordinal_115", // WSAStartup
                "Ordinal_23",  // socket
                "Ordinal_21",  // setsockopt
                "Ordinal_12",  // ioctlsocket
                "Ordinal_9",   // htons
                "Ordinal_2",   // bind
                "Ordinal_17",  // recvfrom
                "Ordinal_111"  // WSAGetLastError
            ),
            "user32.dll" to listOf("CreateWindowExA", "GetDC"),
            "gdi32.dll" to listOf("ChoosePixelFormat", "SetPixelFormat", "SwapBuffers"),
            "opengl32.dll" to listOf(
                "wglCreateContext", "wglMakeCurrent", "glClearColor", "glClear",
                "glMatrixMode", "glLoadIdentity", "glEnable", "glBlendFunc",
                "glGenTextures", "glBindTexture", "glTexImage2D", "glTexSubImage2D",
                "glEnableClientState", "glVertexPointer", "glTexCoordPointer",
                "glColor4f", "glBegin", "glArrayElement", "glEnd"
            )
        )

        val peBytes = buildRealisticCStylePe32(
            subsystem = 2,
            imports = imports,
            rdataBytes = rdata.toByteArray(),
            dataBytes = dataBytes,
            bssExtraBytes = 512
        ) { iat, rdataBase, dataBase, _ ->
            val code = ByteArrayOutputStream()
            fun b(vararg v: Int) = v.forEach { code.write(it and 0xFF) }
            fun dw(v: Int) { b(v, v ushr 8, v ushr 16, v ushr 24) }
            fun callIat(dll: String, name: String) {
                b(0xFF, 0x15)
                dw(iat.getValue("$dll!$name").toInt())
            }
            fun failWith(codeVal: Int) {
                b(0x6A, codeVal) // 2 bytes
                callIat("kernel32.dll", "ExitProcess") // 6 bytes => total 8 bytes
            }

            b(0x89, 0xE5) // mov ebp, esp

            val wsaDataVa = dataBase.toInt()
            val sockAddrVa = (dataBase + 420).toInt()
            val nonBlockVa = (dataBase + 440).toInt()
            val recvBufVa = (dataBase + 448).toInt()
            val fromLenVa = (dataBase + 512).toInt()
            val texIdVa = (dataBase + 516).toInt()
            val pfdVa = (dataBase + 528).toInt()

            // 1. WSOCK32 ordinal calls (exact Q3 net_win32 init + nonblocking recvfrom -> WSAEWOULDBLOCK)
            b(0x68); dw(wsaDataVa); b(0x68); dw(0x0101)
            callIat("wsock32.dll", "Ordinal_115") // WSAStartup
            b(0x85, 0xC0, 0x74, 0x08); failWith(30)

            b(0x6A, 17, 0x6A, 2, 0x6A, 2) // socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
            callIat("wsock32.dll", "Ordinal_23")
            b(0x89, 0xC6) // esi = socket
            b(0x83, 0xFE, 0xFF, 0x75, 0x08); failWith(31)

            b(0x6A, 0x04); b(0x68); dw(nonBlockVa); b(0x6A, 0x20); b(0x68); dw(0xFFFF); b(0x56)
            callIat("wsock32.dll", "Ordinal_21") // setsockopt
            b(0x68); dw(nonBlockVa); b(0x68); dw(0x8004667E.toInt()); b(0x56)
            callIat("wsock32.dll", "Ordinal_12") // ioctlsocket
            b(0x68); dw(27960)
            callIat("wsock32.dll", "Ordinal_9")  // htons
            b(0x6A, 16); b(0x68); dw(sockAddrVa); b(0x56)
            callIat("wsock32.dll", "Ordinal_2")  // bind

            // recvfrom(sock, buf, 64, 0, from, &fromlen) -> -1 & WSAGetLastError == 10035 (WSAEWOULDBLOCK)
            b(0x68); dw(fromLenVa); b(0x68); dw(sockAddrVa); b(0x6A, 0x00, 0x6A, 64)
            b(0x68); dw(recvBufVa); b(0x56)
            callIat("wsock32.dll", "Ordinal_17")
            b(0x83, 0xF8, 0xFF, 0x74, 0x08); failWith(32)
            callIat("wsock32.dll", "Ordinal_111") // WSAGetLastError
            b(0x3D); dw(10035); b(0x74, 0x08); failWith(33)

            // Verify zero ESP skew after 8 ordinal Winsock calls
            b(0x39, 0xEC, 0x74, 0x08); failWith(34)

            // 2. OpenGL context + texture upload + glTexSubImage2D + glArrayElement + additive glBlendFunc
            b(0x6A, 0x00); callIat("user32.dll", "GetDC")
            b(0x89, 0xC7) // edi = hdc
            b(0x68); dw(pfdVa); b(0x57); callIat("gdi32.dll", "ChoosePixelFormat")
            b(0x68); dw(pfdVa); b(0x50); b(0x57); callIat("gdi32.dll", "SetPixelFormat")
            b(0x57); callIat("opengl32.dll", "wglCreateContext")
            b(0x50); b(0x57); callIat("opengl32.dll", "wglMakeCurrent")

            b(0x6A, 0x00, 0x6A, 0x00, 0x6A, 0x00, 0x6A, 0x00)
            callIat("opengl32.dll", "glClearColor")
            b(0x68); dw(0x4000); callIat("opengl32.dll", "glClear")
            b(0x68); dw(0x1701); callIat("opengl32.dll", "glMatrixMode")
            callIat("opengl32.dll", "glLoadIdentity")
            b(0x68); dw(0x1700); callIat("opengl32.dll", "glMatrixMode")
            callIat("opengl32.dll", "glLoadIdentity")

            b(0x68); dw(0x0DE1); callIat("opengl32.dll", "glEnable") // GL_TEXTURE_2D
            b(0x68); dw(0x0BE2); callIat("opengl32.dll", "glEnable") // GL_BLEND
            b(0x6A, 0x01); b(0x68); dw(0x0302); callIat("opengl32.dll", "glBlendFunc") // (GL_SRC_ALPHA, GL_ONE)

            b(0x68); dw(texIdVa); b(0x6A, 0x01); callIat("opengl32.dll", "glGenTextures")
            b(0xFF, 0x35); dw(texIdVa); b(0x68); dw(0x0DE1); callIat("opengl32.dll", "glBindTexture")
            // glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, 4, 4, 0, GL_RGBA=0x1908, GL_UNSIGNED_BYTE=0x1401, texFull)
            b(0x68); dw((rdataBase + texFullOff).toInt())
            b(0x68); dw(0x1401); b(0x68); dw(0x1908); b(0x6A, 0x00, 0x6A, 0x04, 0x6A, 0x04, 0x68); dw(0x1908)
            b(0x6A, 0x00); b(0x68); dw(0x0DE1); callIat("opengl32.dll", "glTexImage2D")
            // glTexSubImage2D(GL_TEXTURE_2D, 0, 1, 1, 2, 2, GL_RGBA, GL_UNSIGNED_BYTE, texSub)
            b(0x68); dw((rdataBase + texSubOff).toInt())
            b(0x68); dw(0x1401); b(0x68); dw(0x1908); b(0x6A, 0x02, 0x6A, 0x02, 0x6A, 0x01, 0x6A, 0x01)
            b(0x6A, 0x00); b(0x68); dw(0x0DE1); callIat("opengl32.dll", "glTexSubImage2D")

            // Client arrays + glBegin(GL_QUADS=7) + glArrayElement(0..3) + glEnd()
            b(0x68); dw(0x8074); callIat("opengl32.dll", "glEnableClientState") // GL_VERTEX_ARRAY
            b(0x68); dw(0x8078); callIat("opengl32.dll", "glEnableClientState") // GL_TEXTURE_COORD_ARRAY
            b(0x68); dw((rdataBase + vertsOff).toInt()); b(0x6A, 0x00); b(0x68); dw(0x1406); b(0x6A, 0x03)
            callIat("opengl32.dll", "glVertexPointer")
            b(0x68); dw((rdataBase + uvsOff).toInt()); b(0x6A, 0x00); b(0x68); dw(0x1406); b(0x6A, 0x02)
            callIat("opengl32.dll", "glTexCoordPointer")

            // Draw twice to confirm additive blending accumulates red & green channels
            val oneFloat = 1.0f.toRawBits()
            repeat(2) {
                b(0x68); dw(oneFloat); b(0x68); dw(oneFloat); b(0x68); dw(oneFloat); b(0x68); dw(oneFloat)
                callIat("opengl32.dll", "glColor4f")
                b(0x6A, 0x07); callIat("opengl32.dll", "glBegin")
                for (vi in 0 until 4) {
                    b(0x6A, vi); callIat("opengl32.dll", "glArrayElement")
                }
                callIat("opengl32.dll", "glEnd")
            }

            b(0x57); callIat("gdi32.dll", "SwapBuffers")

            // Stack check: esp must equal ebp across all GL calls
            b(0x39, 0xEC, 0x74, 0x08); failWith(35)

            b(0x6A, 0x00); callIat("kernel32.dll", "ExitProcess")
            code.toByteArray()
        }

        val res = runPeBinary("wsock_gl_q3_probe.exe", peBytes, maxSteps = 5_000)
        assertNull("Unexpected CPU fault: ${res.cpuState.faultMessage}", res.cpuState.faultMessage)
        assertEquals(0, res.cpuState.exitCode)

        val scene = res.gpu.getPublishedScene()
        assertEquals(1L, scene.frameNumber)
        assertEquals(2, scene.batches.size)
        assertTrue(scene.batches.all { it.textureEnabled && it.blendDst == 1 })

        val fb = IntArray(64 * 64)
        res.gpu.renderSnapshotToArgb(fb, 64, 64)
        // Center pixel samples the glTexSubImage2D green patch (0x20, 0xFF, 0x20), doubled cleanly
        val center = fb[32 * 64 + 32]
        val cr = (center ushr 16) and 0xFF
        val cg = (center ushr 8) and 0xFF
        assertTrue("Expected bright green subtexture center pixel, got r=$cr g=$cg", cg > 200 && cr >= 60)
        // Corner pixel samples outer red glTexImage2D border (0x80, 0x10, 0x10) -> doubled additively to ~255 red
        val corner = fb[2 * 64 + 2]
        val rCorner = (corner ushr 16) and 0xFF
        val gCorner = (corner ushr 8) and 0xFF
        assertTrue("Expected bright red outer border pixel, got r=$rCorner g=$gCorner", rCorner > 200 && gCorner < 60)
    }

    @Test
    fun memory_bulk_copy_fill_and_cstring_across_page_boundaries_work() {
        val mem = VirtualMemory()
        val base = mem.allocateDynamic(0L, 16 * 1024L, 0x04)

        // Page-spanning fillDwords with non-uniform 32-bit pattern (crosses 4KB boundary at +4096)
        mem.fillDwords(base + 4088, 0x12345678, 64)
        assertEquals(0x12345678, mem.readU32(base + 4088))
        assertEquals(0x12345678, mem.readU32(base + 4092))
        assertEquals(0x12345678, mem.readU32(base + 4096))
        assertEquals(0x12345678, mem.readU32(base + 4088 + 63 * 4))
        assertEquals(base + 4088 + 63 * 4, mem.lastWriteAddress)

        // Page-spanning uniform fillBytes and copyMemory
        val src = base + 3900
        val dst = base + 8100
        val payload = ByteArray(600) { i -> ((i * 7 + 3) and 0xFF).toByte() }
        mem.writeBytes(src, payload)
        mem.copyMemory(dst, src, payload.size)
        for (i in payload.indices) {
            assertEquals("Mismatch at offset $i", payload[i].toInt() and 0xFF, mem.readU8(dst + i))
        }

        // Long C-string (>256 bytes, crossing 4KB boundary)
        val longStr = "A".repeat(310) + "_END_OF_LONG_CSTRING_" + "Z".repeat(200)
        val strAddr = base + 4000
        mem.writeCString(strAddr, longStr)
        assertEquals(longStr, mem.readCString(strAddr))
    }

    @Test
    fun heap_free_split_reuse_and_realloc_preserve_data() {
        val mem = VirtualMemory()
        val heap = VirtualHeap(mem)
        val h = heap.createHeap(0x10000)

        val p1 = heap.alloc(h, 128, zeroMemory = true)
        val p2 = heap.alloc(h, 64, zeroMemory = false)
        assertTrue(p1 != 0L && p2 != 0L)
        mem.writeU32(p1, 0xCAFEBABE.toInt())
        mem.writeU32(p1 + 124, 0x0BADF00D)

        // Grow via realloc and check data preservation
        val p1Realloc = heap.realloc(h, p1, 256, zeroMemory = true)
        assertTrue(p1Realloc != 0L)
        assertEquals(0xCAFEBABE.toInt(), mem.readU32(p1Realloc))
        assertEquals(0x0BADF00D, mem.readU32(p1Realloc + 124))
        assertEquals(0, mem.readU32(p1Realloc + 252))

        // realloc() freed p1 (128B) into the free list before returning p1Realloc;
        // freeing p1Realloc adds a second free slot. alloc(64) first-fits p1 and splits 128 -> 64 + 64.
        assertTrue(heap.free(h, p1Realloc))
        val pReuse = heap.alloc(h, 64, zeroMemory = true)
        assertEquals("Expected tail-split reuse of freed 128B p1 block", p1, pReuse)
        val pTail = heap.alloc(h, 64, zeroMemory = false)
        assertEquals("Expected remainder of split free block", p1 + 64, pTail)

        val (count, totalBytes) = heap.stats()
        assertEquals(3, count) // p2, pReuse, pTail
        assertTrue(totalBytes >= 192)
    }

    @Test
    fun x86_bulk_rep_movs_stos_and_unsigned_div64_and_stepBatchFast_work() {
        val mem = VirtualMemory()
        val vfs = VirtualFileSystem(null)
        val heap = VirtualHeap(mem)
        val display = VirtualDisplayServer()
        val gpu = GpuCommandStream()
        val kernel = Win32Kernel(mem, vfs, heap, display, gpu)
        val state = CpuState()
        val cpu = X86Cpu(mem, state, kernel)

        val codeBase = 0x00401000L
        mem.mapRegion(0x00401000L, 4096L, 0x20, "code")
        mem.mapRegion(0x00402000L, 4096L, 0x04, "stack")
        val dataBuf = mem.allocateDynamic(0L, 16 * 1024L, 0x04)

        // Machine code:
        // 0: mov edi, dataBuf+4000 ; BF imm32
        // 5: mov eax, 0x11223344  ; B8 imm32
        // 10: mov ecx, 512        ; B9 imm32
        // 15: rep stosd           ; F3 AB
        // 17: mov esi, dataBuf+4000 ; BE imm32
        // 22: mov edi, dataBuf+8180 ; BF imm32
        // 27: mov ecx, 2048       ; B9 imm32
        // 32: rep movsb           ; F3 A4
        // 34: mov esi, dataBuf+4000 ; BE imm32
        // 39: mov edi, dataBuf+4004 ; BF imm32 (forward overlap: repeats first 4 bytes!)
        // 44: mov ecx, 16         ; B9 imm32
        // 49: rep movsb           ; F3 A4
        // 51: mov edx, 1          ; BA 01 00 00 00
        // 56: xor eax, eax        ; 31 C0  (0x00000001_00000000 / 3 = 0x55555555 rem 1)
        // 58: mov ebx, 3          ; BB 03 00 00 00
        // 63: div ebx             ; F7 F3
        // 65: hlt                 ; F4
        val code = ByteArrayOutputStream()
        fun emit(vararg b: Int) { b.forEach { code.write(it) } }
        fun emit32(v: Int) {
            code.write(v and 0xFF); code.write((v ushr 8) and 0xFF)
            code.write((v ushr 16) and 0xFF); code.write((v ushr 24) and 0xFF)
        }
        emit(0xBF); emit32((dataBuf + 4000).toInt())
        emit(0xB8); emit32(0x11223344)
        emit(0xB9); emit32(512)
        emit(0xF3, 0xAB)
        emit(0xBE); emit32((dataBuf + 4000).toInt())
        emit(0xBF); emit32((dataBuf + 8180).toInt())
        emit(0xB9); emit32(2048)
        emit(0xF3, 0xA4)
        emit(0xBE); emit32((dataBuf + 4000).toInt())
        emit(0xBF); emit32((dataBuf + 4004).toInt())
        emit(0xB9); emit32(16)
        emit(0xF3, 0xA4)
        emit(0xBA); emit32(1)
        emit(0x31, 0xC0)
        val bpAddr = codeBase + code.size()
        emit(0xBB); emit32(3)
        emit(0xF7, 0xF3)
        emit(0xF4)

        mem.writeBytes(codeBase, code.toByteArray())
        state.reset(codeBase, 0x00402F00L, 0L)

        val hitBp = cpu.stepBatchFast(1000, setOf(bpAddr)) { false }
        assertEquals(X86Cpu.BATCH_BREAKPOINT, hitBp)
        assertEquals(bpAddr, state.eip)

        val finish = cpu.stepBatchFast(1000, emptySet()) { false }
        assertEquals(X86Cpu.BATCH_HALTED, finish)

        assertEquals(0x55555555, state.eax)
        assertEquals(1, state.edx)
        assertEquals(0x11223344, mem.readU32(dataBuf + 8180))
        assertEquals(0x11223344, mem.readU32(dataBuf + 8180 + 2044))
        // Forward-overlap REP MOVSB at +4004 must repeat the 0x11223344 pattern across 16 bytes
        assertEquals(0x11223344, mem.readU32(dataBuf + 4012))
    }

    @Test
    fun gpu_coalesces_adjacent_triangle_batches_and_preserves_state_boundaries() {
        val gpu = GpuCommandStream()
        gpu.glMatrixMode(0x1700) // GL_MODELVIEW
        gpu.glLoadIdentity()
        gpu.glClearColor(0f, 0f, 0f, 1f)
        gpu.glClear(0x4000)

        // Two consecutive GL_QUADS calls with identical MVP & texture state -> coalesce into 1 batch of 12 verts (4 tris)
        repeat(2) { idx ->
            gpu.glBegin(7)
            gpu.glColor4f(1f, 0.5f, 0.25f, 1f)
            val x0 = -0.8f + idx * 0.4f
            gpu.glVertex3f(x0, -0.5f, 0f)
            gpu.glVertex3f(x0 + 0.3f, -0.5f, 0f)
            gpu.glVertex3f(x0 + 0.3f, 0.5f, 0f)
            gpu.glVertex3f(x0, 0.5f, 0f)
            gpu.glEnd()
        }

        // Change MVP matrix -> starts a separate batch
        gpu.glPushMatrix()
        gpu.glTranslatef(0.25f, 0f, 0f)
        gpu.glBegin(4) // GL_TRIANGLES
        gpu.glVertex3f(0f, 0f, 0f)
        gpu.glVertex3f(0.1f, 0f, 0f)
        gpu.glVertex3f(0f, 0.1f, 0f)
        gpu.glEnd()
        gpu.glPopMatrix()

        gpu.swapBuffers()
        val scene = gpu.getPublishedScene()
        assertEquals(3, scene.batches.size)
        assertEquals(2, scene.coalescedBatches.size)
        assertEquals(12, scene.coalescedBatches[0].vertexCount)
        assertEquals(3, scene.coalescedBatches[1].vertexCount)
        assertEquals(0.25f, scene.coalescedBatches[1].mvpMatrix[12], 1e-4f)
        assertEquals(0f, scene.coalescedBatches[0].mvpMatrix[12], 1e-4f)
    }

    private fun buildImportSection(
        imageBase: Long,
        idataRva: Long,
        importsByDll: Map<String, List<String>>,
        firstThunkOnly: Boolean
    ): Pair<ByteArray, Map<String, Long>> {
        val idata = ByteArrayOutputStream()
        val dirSize = (importsByDll.size + 1) * 20
        repeat(dirSize) { idata.write(0) }

        val dirEntries = ByteArray(dirSize)
        val iatVaMap = LinkedHashMap<String, Long>()
        var dllIdx = 0

        for ((dll, funcs) in importsByDll) {
            val iltOffset = idata.size()
            val tableSize = (funcs.size + 1) * 4
            repeat(tableSize) { idata.write(0) }

            val iatOffset = idata.size()
            repeat(tableSize) { idata.write(0) }

            val dllNameOff = idata.size()
            idata.write(dll.toByteArray(Charsets.US_ASCII))
            idata.write(0)

            val funcRvas = ArrayList<Int>(funcs.size)
            for ((fIdx, fn) in funcs.withIndex()) {
                if (fn.startsWith("Ordinal_")) {
                    val ord = fn.removePrefix("Ordinal_").toInt()
                    funcRvas.add((0x80000000L or ord.toLong()).toInt())
                } else {
                    val hintOff = idata.size()
                    idata.write(0); idata.write(0)
                    idata.write(fn.toByteArray(Charsets.US_ASCII))
                    idata.write(0)
                    if (idata.size() % 2 != 0) idata.write(0)
                    funcRvas.add((idataRva + hintOff).toInt())
                }
                iatVaMap["$dll!$fn"] = imageBase + idataRva + iatOffset + fIdx * 4L
            }

            val dOff = dllIdx * 20
            w32(dirEntries, dOff + 0, if (firstThunkOnly) 0 else (idataRva + iltOffset).toInt())
            w32(dirEntries, dOff + 12, (idataRva + dllNameOff).toInt())
            w32(dirEntries, dOff + 16, (idataRva + iatOffset).toInt())

            val cur = idata.toByteArray()
            for ((fIdx, rva) in funcRvas.withIndex()) {
                w32(cur, iltOffset + fIdx * 4, rva)
                w32(cur, iatOffset + fIdx * 4, rva)
            }
            idata.reset()
            idata.write(cur)
            dllIdx++
        }

        val finalBytes = idata.toByteArray()
        System.arraycopy(dirEntries, 0, finalBytes, 0, dirSize)
        return finalBytes to iatVaMap
    }

    private fun writeSec(
        pe: ByteArray, off: Int, name: String,
        vSize: Int, vAddr: Int, rawSize: Int, rawPtr: Int, chars: Int
    ) {
        val nb = name.toByteArray(Charsets.US_ASCII)
        System.arraycopy(nb, 0, pe, off, minOf(8, nb.size))
        w32(pe, off + 8, vSize)
        w32(pe, off + 12, vAddr)
        w32(pe, off + 16, rawSize)
        w32(pe, off + 20, rawPtr)
        w32(pe, off + 36, chars)
    }

    private fun w16(b: ByteArray, off: Int, v: Int) {
        b[off] = (v and 0xFF).toByte()
        b[off + 1] = ((v ushr 8) and 0xFF).toByte()
    }

    private fun w32(b: ByteArray, off: Int, v: Int) {
        b[off] = (v and 0xFF).toByte()
        b[off + 1] = ((v ushr 8) and 0xFF).toByte()
        b[off + 2] = ((v ushr 16) and 0xFF).toByte()
        b[off + 3] = ((v ushr 24) and 0xFF).toByte()
    }
}
