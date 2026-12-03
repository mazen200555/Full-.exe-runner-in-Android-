package com.example

import com.example.core.assembler.BuiltInExeCatalog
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
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ExeCoreEngineTest {

    private data class TestRig(
        val memory: VirtualMemory,
        val vfs: VirtualFileSystem,
        val heap: VirtualHeap,
        val display: VirtualDisplayServer,
        val gpu: GpuCommandStream,
        val kernel: Win32Kernel,
        val cpuState: CpuState,
        val cpu: X86Cpu
    )

    private fun bootProgram(id: String): TestRig {
        val memory = VirtualMemory()
        val vfs = VirtualFileSystem(null)
        val heap = VirtualHeap(memory)
        val display = VirtualDisplayServer()
        val gpu = GpuCommandStream()
        val kernel = Win32Kernel(memory, vfs, heap, display, gpu)
        val cpuState = CpuState()
        val cpu = X86Cpu(memory, cpuState, kernel)
        kernel.cpuRunner = cpu

        val prog = BuiltInExeCatalog.programs.first { it.id == id }
        val bytes = prog.compile()
        val parsed = PeLoader.parse(prog.fileName, bytes)
        val loaded = PeLoader.loadIntoMemory(parsed, memory)
        kernel.attachImage(loaded)
        cpuState.reset(loaded.entryPointVa, loaded.stackTop, loaded.tebAddress)
        return TestRig(memory, vfs, heap, display, gpu, kernel, cpuState, cpu)
    }

    @Test
    fun sysinfoExeExecutesCpuidAndWin32Apis() {
        val rig = bootProgram("sysinfo")
        var steps = 0
        while (!rig.cpuState.halted && steps < 10_000) {
            rig.cpu.step()
            steps++
        }
        assertNullFault(rig.cpuState)
        assertEquals(0, rig.cpuState.exitCode)
        val out = rig.kernel.getConsoleText()
        assertTrue("Expected GenuineIntel in output, got:\n$out", out.contains("GenuineIntel"))
        assertTrue("Expected Windows NT 10.0 in output, got:\n$out", out.contains("Windows NT  : 10.0"))
        assertTrue("Expected Heap Block in output, got:\n$out", out.contains("Heap Block"))
    }

    @Test
    fun primesSieveComputesExact25Primes() {
        val rig = bootProgram("primes")
        var steps = 0
        while (!rig.cpuState.halted && steps < 100_000) {
            rig.cpu.step()
            steps++
        }
        assertNullFault(rig.cpuState)
        assertEquals(0, rig.cpuState.exitCode)
        val out = rig.kernel.getConsoleText()
        assertTrue("Expected 25 primes in output, got:\n$out", out.contains("Found 25 primes. Done."))
        assertTrue("Expected prime 97 in output, got:\n$out", out.contains("97"))
    }

    @Test
    fun vfsProbeCreatesAndEnumeratesFiles() {
        val rig = bootProgram("vfs_probe")
        var steps = 0
        while (!rig.cpuState.halted && steps < 25_000) {
            rig.cpu.step()
            steps++
        }
        assertNullFault(rig.cpuState)
        assertEquals(0, rig.cpuState.exitCode)
        val written = rig.vfs.getFileBytes("C:\\Temp\\execore_report.txt")
        assertNotNull(written)
        assertTrue(written!!.decodeToString().contains("ExeCore Win32 VFS write test OK!"))
        assertTrue(rig.kernel.getConsoleText().contains("readme.txt"))
    }

    @Test
    fun paintWin32GuiHandlesControlsAndClose() {
        val rig = bootProgram("paint_gui")
        // Run initial setup + WM_CREATE + WM_PAINT
        var steps = 0
        while (!rig.cpuState.halted && steps < 2_000) {
            rig.cpu.step()
            steps++
            if (rig.display.hasGuiWindow && rig.display.getAllChildControls().size == 3 && rig.display.frameRevision > 2) {
                break
            }
        }
        assertTrue("Expected GUI window active", rig.display.hasGuiWindow)
        assertEquals(3, rig.display.getAllChildControls().size)

        // Click the "Burst" button (x=138..248, y=14..50)
        rig.display.injectPointerEvent(170, 28, VirtualDisplayServer.WM_LBUTTONDOWN)
        rig.display.injectPointerEvent(170, 28, VirtualDisplayServer.WM_LBUTTONUP)
        val revBefore = rig.display.frameRevision
        repeat(600) {
            if (!rig.cpuState.halted) rig.cpu.step()
        }
        assertTrue("Expected Burst button WM_COMMAND to draw on framebuffer", rig.display.frameRevision > revBefore)

        // Close window cleanly
        rig.display.postMessage(rig.display.mainHwnd, VirtualDisplayServer.WM_CLOSE, 0, 0)
        var exitSteps = 0
        while (!rig.cpuState.halted && exitSteps < 3_000) {
            rig.cpu.step()
            exitSteps++
        }
        assertNullFault(rig.cpuState)
        assertEquals(0, rig.cpuState.exitCode)
    }

    @Test
    fun bounceGdiAnimatesAndExitsCleanly() {
        val rig = bootProgram("bounce_gdi")
        var steps = 0
        while (!rig.cpuState.halted && steps < 2_000) {
            rig.cpu.step()
            steps++
            if (rig.display.hasGuiWindow && rig.display.frameRevision > 1) break
        }
        assertTrue(rig.display.hasGuiWindow)
        assertFalse(rig.cpuState.halted)

        // Inject WM_TIMER directly and step
        val revBefore = rig.display.frameRevision
        rig.display.postMessage(rig.display.mainHwnd, VirtualDisplayServer.WM_TIMER, 1, 0)
        repeat(1500) { if (!rig.cpuState.halted) rig.cpu.step() }
        assertTrue("Expected WM_TIMER + WM_PAINT to update framebuffer", rig.display.frameRevision > revBefore)

        rig.display.postMessage(rig.display.mainHwnd, VirtualDisplayServer.WM_CLOSE, 0, 0)
        repeat(2000) { if (!rig.cpuState.halted) rig.cpu.step() }
        assertNullFault(rig.cpuState)
        assertEquals(0, rig.cpuState.exitCode)
    }

    @Test
    fun opengl3dExeRendersGpuPyramidAndRotates() {
        val rig = bootProgram("opengl_3d")
        var steps = 0
        while (!rig.cpuState.halted && steps < 4_000) {
            rig.cpu.step()
            steps++
            if (rig.gpu.getPublishedScene().frameNumber >= 1L) break
        }
        assertNullFault(rig.cpuState)
        assertTrue(rig.display.hasGuiWindow)
        val scene1 = rig.gpu.getPublishedScene()
        assertTrue("Expected OpenGL 32 active API", scene1.activeApi.contains("OpenGL"))
        assertTrue("Expected 2 batches (triangles + quad), got ${scene1.batches.size}", scene1.batches.size == 2)
        assertEquals(12, scene1.batches[0].vertexCount)
        assertEquals(6, scene1.batches[1].vertexCount) // GL_QUADS auto-triangulated into 2 triangles (6 verts)

        val mvpBefore = scene1.batches[0].mvpMatrix.copyOf()

        // Fire WM_TIMER so SSE angle updates and triggers another SwapBuffers frame
        rig.display.postMessage(rig.display.mainHwnd, VirtualDisplayServer.WM_TIMER, 1, 0)
        var timerSteps = 0
        while (!rig.cpuState.halted && timerSteps < 4_000 && rig.gpu.getPublishedScene().frameNumber < 2L) {
            rig.cpu.step()
            timerSteps++
        }
        assertNullFault(rig.cpuState)
        val scene2 = rig.gpu.getPublishedScene()
        assertTrue("Expected frameNumber >= 2, got ${scene2.frameNumber}", scene2.frameNumber >= 2L)
        assertFalse(
            "Expected rotation MVP matrix to change after WM_TIMER SSE step",
            mvpBefore.contentEquals(scene2.batches[0].mvpMatrix)
        )

        rig.display.postMessage(rig.display.mainHwnd, VirtualDisplayServer.WM_CLOSE, 0, 0)
        repeat(2_000) { if (!rig.cpuState.halted) rig.cpu.step() }
        assertNullFault(rig.cpuState)
        assertEquals(0, rig.cpuState.exitCode)
    }

    @Test
    fun d3d9GpuExeUsesComVtablesAndSubmitsGpuBatches() {
        val rig = bootProgram("d3d9_gpu")
        var steps = 0
        while (!rig.cpuState.halted && steps < 4_000) {
            rig.cpu.step()
            steps++
            if (rig.gpu.getPublishedScene().frameNumber >= 1L) break
        }
        assertNullFault(rig.cpuState)
        assertTrue(rig.display.hasGuiWindow)
        val out = rig.kernel.getConsoleText()
        assertTrue("Expected Direct3D 9 COM object log, got:\n$out", out.contains("IDirect3D9=0x7010"))
        assertTrue("Expected IDirect3DDevice9 log, got:\n$out", out.contains("IDirect3DDevice9=0x7011"))

        val scene1 = rig.gpu.getPublishedScene()
        assertTrue("Expected Direct3D 9 active API", scene1.activeApi.contains("Direct3D 9"))
        assertEquals(1, scene1.batches.size)
        assertEquals(6, scene1.batches[0].vertexCount)
        val xBefore = scene1.batches[0].vertexData[0]

        rig.display.postMessage(rig.display.mainHwnd, VirtualDisplayServer.WM_TIMER, 1, 0)
        var timerSteps = 0
        while (!rig.cpuState.halted && timerSteps < 4_000 && rig.gpu.getPublishedScene().frameNumber < 2L) {
            rig.cpu.step()
            timerSteps++
        }
        assertNullFault(rig.cpuState)
        val scene2 = rig.gpu.getPublishedScene()
        assertTrue(scene2.frameNumber >= 2L)
        assertNotEquals(xBefore, scene2.batches[0].vertexData[0], 0.01f)

        rig.display.postMessage(rig.display.mainHwnd, VirtualDisplayServer.WM_CLOSE, 0, 0)
        repeat(2_000) { if (!rig.cpuState.halted) rig.cpu.step() }
        assertNullFault(rig.cpuState)
        assertEquals(0, rig.cpuState.exitCode)
    }

    private fun assertNullFault(state: CpuState) {
        if (state.faultMessage != null) {
            throw AssertionError("Unexpected CPU fault: ${state.faultMessage}")
        }
    }
}
