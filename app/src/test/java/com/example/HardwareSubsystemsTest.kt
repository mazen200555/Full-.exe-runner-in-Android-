package com.example

import com.example.core.assembler.X86PeAssembler
import com.example.core.cpu.CpuState
import com.example.core.cpu.X86Cpu
import com.example.core.gpu.GpuCommandStream
import com.example.core.kernel.VirtualAudioServer
import com.example.core.kernel.VirtualDisplayServer
import com.example.core.kernel.VirtualFileSystem
import com.example.core.kernel.VirtualHeap
import com.example.core.kernel.Win32Kernel
import com.example.core.memory.VirtualMemory
import com.example.core.pe.PeLoader
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class HardwareSubsystemsTest {

    private data class SubsystemRig(
        val memory: VirtualMemory,
        val display: VirtualDisplayServer,
        val gpu: GpuCommandStream,
        val audio: VirtualAudioServer,
        val kernel: Win32Kernel,
        val cpuState: CpuState,
        val cpu: X86Cpu
    )

    private fun runAsm(asm: String, maxSteps: Int = 20_000): SubsystemRig {
        val memory = VirtualMemory()
        val vfs = VirtualFileSystem(null)
        val heap = VirtualHeap(memory)
        val display = VirtualDisplayServer(width = 640, height = 440)
        val gpu = GpuCommandStream()
        val audio = VirtualAudioServer()
        val kernel = Win32Kernel(memory, vfs, heap, display, gpu, audio)
        val cpuState = CpuState()
        val cpu = X86Cpu(memory, cpuState, kernel)
        kernel.cpuRunner = cpu

        val res = X86PeAssembler.assembleToPe(asm)
        val parsed = PeLoader.parse("test_subsys.exe", res.peBytes)
        val loaded = PeLoader.loadIntoMemory(parsed, memory)
        kernel.attachImage(loaded)
        cpuState.reset(loaded.entryPointVa, loaded.stackTop, loaded.tebAddress)

        var steps = 0
        while (!cpuState.halted && steps < maxSteps) {
            cpu.step()
            steps++
        }
        if (cpuState.faultMessage != null) {
            throw AssertionError("Unexpected CPU fault: ${cpuState.faultMessage}")
        }
        assertTrue("Expected executable to halt within $maxSteps steps", cpuState.halted)
        return SubsystemRig(memory, display, gpu, audio, kernel, cpuState, cpu)
    }

    @Test
    fun openglExtensionsMultitextureAndGluPerspectiveWorkEndToEnd() {
        val fovyBits = java.lang.Double.doubleToRawLongBits(60.0)
        val aspectBits = java.lang.Double.doubleToRawLongBits(640.0 / 440.0)
        val zNearBits = java.lang.Double.doubleToRawLongBits(1.0)
        val zFarBits = java.lang.Double.doubleToRawLongBits(100.0)

        fun lo32(v: Long) = "0x" + (v and 0xFFFFFFFFL).toString(16)
        fun hi32(v: Long) = "0x" + ((v ushr 32) and 0xFFFFFFFFL).toString(16)

        val asm = """
            .data
                extActiveTex db "glActiveTextureARB", 0
                extMultiTex  db "glMultiTexCoord2fARB", 0
                extInvalid   db "glNonExistentExtensionXYZ", 0
                texIds       dd 0, 0
                vpOut        dd 0, 0, 0, 0
                tex0Pixels   dd 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF
                tex1Pixels   dd 0xFF808080, 0xFF808080, 0xFF808080, 0xFF808080
                fmtOut       db "EXT=%s|P1=%08X|P2=%08X|INV=%08X|VP=%d,%d,%d,%d", 10, 0
            .text
            start:
                push 1
                call [opengl32!wglCreateContext]
                push eax
                push 1
                call [opengl32!wglMakeCurrent]

                ; Probe extensions
                push extActiveTex
                call [opengl32!wglGetProcAddress]
                mov esi, eax

                push extMultiTex
                call [opengl32!wglGetProcAddress]
                mov edi, eax

                push extInvalid
                call [opengl32!wglGetProcAddress]
                mov ebx, eax

                ; Query GL_EXTENSIONS + GL_VIEWPORT
                push 100
                push 200
                push 12
                push 10
                call [opengl32!glViewport]

                push vpOut
                push 0x0BA2
                call [opengl32!glGetIntegerv]

                push 0x1F03
                call [opengl32!glGetString]

                push [vpOut+12]
                push [vpOut+8]
                push [vpOut+4]
                push [vpOut]
                push ebx
                push edi
                push esi
                push eax
                push fmtOut
                call [msvcrt!printf]
                add esp, 36

                ; Test gluPerspective(60.0, 640/440, 1.0, 100.0)
                push 0x1701 ; GL_PROJECTION
                call [opengl32!glMatrixMode]
                call [opengl32!glLoadIdentity]
                push ${hi32(zFarBits)}
                push ${lo32(zFarBits)}
                push ${hi32(zNearBits)}
                push ${lo32(zNearBits)}
                push ${hi32(aspectBits)}
                push ${lo32(aspectBits)}
                push ${hi32(fovyBits)}
                push ${lo32(fovyBits)}
                call [glu32!gluPerspective]

                ; Setup 2D ortho draw with two texture units modulated
                call [opengl32!glLoadIdentity]
                push 0x1700 ; GL_MODELVIEW
                call [opengl32!glMatrixMode]
                call [opengl32!glLoadIdentity]
                push 440
                push 640
                push 0
                push 0
                call [opengl32!glViewport]

                push texIds
                push 2
                call [opengl32!glGenTextures]

                ; Unit 0: solid white
                push 0x84C0
                call esi
                push [texIds]
                push 0x0DE1
                call [opengl32!glBindTexture]
                push 0x0DE1
                call [opengl32!glEnable]
                push tex0Pixels
                push 0x1401
                push 0x1908
                push 0
                push 2
                push 2
                push 0x1908
                push 0
                push 0x0DE1
                call [opengl32!glTexImage2D]

                ; Unit 1: 50% gray lightmap with GL_MODULATE
                push 0x84C1
                call esi
                push [texIds+4]
                push 0x0DE1
                call [opengl32!glBindTexture]
                push 0x0DE1
                call [opengl32!glEnable]
                push tex1Pixels
                push 0x1401
                push 0x1908
                push 0
                push 2
                push 2
                push 0x1908
                push 0
                push 0x0DE1
                call [opengl32!glTexImage2D]

                ; Alpha test enabled (passes alpha=1.0)
                push 0.5f
                push 0x0204 ; GL_GREATER
                call [opengl32!glAlphaFunc]
                push 0x0BC0 ; GL_ALPHA_TEST
                call [opengl32!glEnable]

                push 0.0f
                push 0.0f
                push 0.0f
                push 1.0f
                call [opengl32!glClearColor]
                push 0x4000
                call [opengl32!glClear]

                push 7 ; GL_QUADS
                call [opengl32!glBegin]
                push 1.0f
                push 1.0f
                push 1.0f
                push 1.0f
                call [opengl32!glColor4f]

                push 0.0f
                push 0.0f
                push 0x84C0
                call edi
                push 0.0f
                push 0.0f
                push 0x84C1
                call edi
                push 0.0f
                push 1.0f
                push -1.0f
                call [opengl32!glVertex3f]

                push 0.0f
                push 1.0f
                push 0x84C0
                call edi
                push 0.0f
                push 1.0f
                push 0x84C1
                call edi
                push 0.0f
                push 1.0f
                push 1.0f
                call [opengl32!glVertex3f]

                push 1.0f
                push 1.0f
                push 0x84C0
                call edi
                push 1.0f
                push 1.0f
                push 0x84C1
                call edi
                push 0.0f
                push -1.0f
                push 1.0f
                call [opengl32!glVertex3f]

                push 1.0f
                push 0.0f
                push 0x84C0
                call edi
                push 1.0f
                push 0.0f
                push 0x84C1
                call edi
                push 0.0f
                push -1.0f
                push -1.0f
                call [opengl32!glVertex3f]

                call [opengl32!glEnd]
                push 1
                call [opengl32!wglSwapBuffers]

                push 0
                call [kernel32!ExitProcess]
        """.trimIndent()

        val rig = runAsm(asm)
        assertEquals(0, rig.cpuState.exitCode)
        val out = rig.kernel.getConsoleText()
        assertTrue("Expected GL_ARB_multitexture in extensions, got:\n$out", out.contains("GL_ARB_multitexture"))
        assertTrue("Expected non-zero wglGetProcAddress results + 0 invalid, got:\n$out", out.contains("INV=00000000"))
        assertTrue("Expected GL_VIEWPORT 10,12,200,100, got:\n$out", out.contains("VP=10,12,200,100"))

        val scene = rig.gpu.getPublishedScene()
        assertEquals(1L, scene.frameNumber)
        assertEquals(1, scene.batches.size)
        val batch = scene.batches[0]
        assertTrue("Expected dual texture units active on batch", batch.textureEnabled && batch.texture1Enabled)
        assertTrue("Expected alphaTestEnabled on batch", batch.alphaTestEnabled)
        assertNotEquals(null, batch.uv1Data)

        // Software rasterizer fallback should produce ~0xFF808080 modulated color at center
        val argb = IntArray(64 * 64)
        rig.gpu.renderSnapshotToArgb(argb, 64, 64)
        val center = argb[32 * 64 + 32]
        val r = (center ushr 16) and 0xFF
        val g = (center ushr 8) and 0xFF
        val b = center and 0xFF
        assertTrue("Expected modulated mid-gray center pixel, got r=$r g=$g b=$b", r in 115..140 && g in 115..140 && b in 115..140)
    }

    @Test
    fun directSoundComBufferLockUnlockPlayAndMixerWork() {
        val asm = """
            .data
                ppDS        dd 0
                ppBuf       dd 0
                pAudio1     dd 0
                dwBytes1    dd 0
                pAudio2     dd 0
                dwBytes2    dd 0
                dwStatus    dd 0
                dwPlayPos   dd 0
                dwWritePos  dd 0
                wfx:
                    dw 1        ; wFormatTag = WAVE_FORMAT_PCM
                    dw 1        ; nChannels = 1
                    dd 22050    ; nSamplesPerSec
                    dd 44100    ; nAvgBytesPerSec
                    dw 2        ; nBlockAlign
                    dw 16       ; wBitsPerSample
                    dw 0        ; cbSize
                dsbd:
                    dd 20       ; dwSize
                    dd 0x00008000 ; DSBCAPS_CTRLDEFAULT
                    dd 4096     ; dwBufferBytes
                    dd 0        ; dwReserved
                    dd wfx      ; lpwfxFormat
                fmtDs db "DS=%08X|BUF=%08X|LOCK=%08X|ST=%d", 10, 0
            .text
            start:
                push 0
                push ppDS
                push 0
                call [dsound!DirectSoundCreate]

                ; IDirectSound::SetCooperativeLevel(this, hwnd=1, DSSCL_PRIORITY=2)
                mov ebx, [ppDS]
                mov eax, [ebx]
                push 2
                push 1
                push ebx
                call [eax+24]

                ; IDirectSound::CreateSoundBuffer(this, &dsbd, &ppBuf, NULL)
                mov ebx, [ppDS]
                mov eax, [ebx]
                push 0
                push ppBuf
                push dsbd
                push ebx
                call [eax+12]

                ; IDirectSoundBuffer::Lock(this, 0, 1024, &pAudio1, &dwBytes1, &pAudio2, &dwBytes2, 0)
                mov ebx, [ppBuf]
                mov eax, [ebx]
                push 0
                push dwBytes2
                push pAudio2
                push dwBytes1
                push pAudio1
                push 1024
                push 0
                push ebx
                call [eax+44]

                ; Write non-zero 16-bit PCM samples into locked pointer (128 dwords = 256 samples)
                mov edi, [pAudio1]
                mov ecx, 128
            fill_pcm:
                mov [edi], 0x2EE02EE0
                add edi, 4
                dec ecx
                jnz fill_pcm

                ; IDirectSoundBuffer::Unlock(this, pAudio1, dwBytes1, pAudio2, dwBytes2)
                mov ebx, [ppBuf]
                mov eax, [ebx]
                push [dwBytes2]
                push [pAudio2]
                push [dwBytes1]
                push [pAudio1]
                push ebx
                call [eax+76]

                ; IDirectSoundBuffer::Play(this, 0, 0, DSBPLAY_LOOPING=1)
                mov ebx, [ppBuf]
                mov eax, [ebx]
                push 1
                push 0
                push 0
                push ebx
                call [eax+48]

                ; IDirectSoundBuffer::GetStatus(this, &dwStatus)
                mov ebx, [ppBuf]
                mov eax, [ebx]
                push dwStatus
                push ebx
                call [eax+36]

                ; IDirectSoundBuffer::GetCurrentPosition(this, &dwPlayPos, &dwWritePos)
                mov ebx, [ppBuf]
                mov eax, [ebx]
                push dwWritePos
                push dwPlayPos
                push ebx
                call [eax+16]

                push [dwStatus]
                push [dwBytes1]
                push [ppBuf]
                push [ppDS]
                push fmtDs
                call [msvcrt!printf]
                add esp, 20

                push 0
                call [kernel32!ExitProcess]
        """.trimIndent()

        val rig = runAsm(asm)
        assertEquals(0, rig.cpuState.exitCode)
        val out = rig.kernel.getConsoleText()
        assertTrue("Expected DSBUFPLAYING|LOOPING status ST=5, got:\n$out", out.contains("ST=5"))
        assertTrue("Expected LOCK=00000400 (1024 bytes), got:\n$out", out.contains("LOCK=00000400"))

        val snap = rig.audio.getStatusSnapshot()
        assertTrue("Expected active voice in audio mixer", snap.isPlaying && snap.activeVoices >= 1)

        val pcmOut = ShortArray(512)
        val mixed = rig.audio.mixFrames(256, outPcm16 = pcmOut)
        assertTrue("Expected mixFrames to synthesize audio", mixed)
        assertTrue("Expected non-zero mixed PCM samples", pcmOut.any { it != 0.toShort() })
        rig.audio.release()
    }

    @Test
    fun winmmWaveOutPlaysPcmChunksAndTracksPosition() {
        val asm = """
            .data
                hWave   dd 0
                pcmBuf  dd 0x40004000, 0x40004000, 0x40004000, 0x40004000
                wfx:
                    dw 1
                    dw 2
                    dd 22050
                    dd 88200
                    dw 4
                    dw 16
                    dw 0
                whdr:
                    dd pcmBuf   ; lpData
                    dd 16       ; dwBufferLength
                    dd 0        ; dwBytesRecorded
                    dd 0        ; dwUser
                    dd 0        ; dwFlags
                    dd 0        ; dwLoops
                    dd 0
                    dd 0
                mmt:
                    dd 4        ; TIME_BYTES
                    dd 0
                    dd 0
                fmtWave db "DEVS=%d|FLAGS=%d|POS=%d", 10, 0
            .text
            start:
                call [winmm!waveOutGetNumDevs]
                mov esi, eax

                push 0
                push 0
                push 0
                push wfx
                push -1
                push hWave
                call [winmm!waveOutOpen]

                push 32
                push whdr
                push [hWave]
                call [winmm!waveOutPrepareHeader]

                push 32
                push whdr
                push [hWave]
                call [winmm!waveOutWrite]

                push 12
                push mmt
                push [hWave]
                call [winmm!waveOutGetPosition]

                push 32
                push whdr
                push [hWave]
                call [winmm!waveOutUnprepareHeader]

                push [mmt+4]
                push [whdr+16]
                push esi
                push fmtWave
                call [msvcrt!printf]
                add esp, 16

                push [hWave]
                call [winmm!waveOutClose]

                push 0
                call [kernel32!ExitProcess]
        """.trimIndent()

        val rig = runAsm(asm)
        assertEquals(0, rig.cpuState.exitCode)
        val out = rig.kernel.getConsoleText()
        assertTrue("Expected DEVS=1|FLAGS=1|POS=16 or FLAGS=3, got:\n$out", out.contains("DEVS=1") && out.contains("POS=16"))
        rig.audio.release()
    }

    @Test
    fun win32KeyboardStateCursorAndMessageDispatchWork() {
        val display = VirtualDisplayServer()
        display.createWindow("TEST", "Win", 0, 0, 0, 640, 440, 0, 0, 0x401000L)

        // Key down 'W' (0x57)
        display.injectKeyDown(0x57, 'w'.code)
        val downState = display.getKeyState(0x57).toInt()
        assertTrue("Expected high bit set in GetKeyState while held", (downState and 0x8000) != 0)
        val asyncDown = display.getAsyncKeyState(0x57).toInt()
        assertTrue("Expected high bit + latch set in GetAsyncKeyState", (asyncDown and 0x8001) == 0x8001)

        val kb = ByteArray(256)
        display.copyKeyboardState(kb)
        assertTrue("Expected 0x80 in GetKeyboardState buffer", (kb[0x57].toInt() and 0x80) != 0)
        assertEquals('w'.code, display.toAsciiChar(0x57, kb))

        // Release 'W'
        display.injectKeyUp(0x57)
        val upState = display.getKeyState(0x57).toInt()
        assertEquals(0, upState and 0x8000)

        val msgs = mutableListOf<Int>()
        while (true) {
            val m = display.pollMessage(remove = true) ?: break
            msgs.add(m.msg)
        }
        assertTrue("Expected WM_KEYDOWN, WM_CHAR, WM_KEYUP sequence", msgs.containsAll(listOf(VirtualDisplayServer.WM_KEYDOWN, VirtualDisplayServer.WM_CHAR, VirtualDisplayServer.WM_KEYUP)))

        // Cursor clip + SetCursorPos + ShowCursor
        display.setClipCursor(100, 100, 300, 200)
        display.setCursorPos(500, 50)
        assertEquals(299 to 100, display.getCursorPos())
        assertEquals(-1, display.showCursor(false))
        assertEquals(0, display.showCursor(true))

        // Also test Win32 API syscalls in guest x86 binary
        val asm = """
            .data
                pt      dd 0, 0
                clipRc  dd 50, 60, 250, 180
                fmtCur  db "XY=%d,%d|SHOW=%d", 10, 0
            .text
            start:
                push clipRc
                call [user32!ClipCursor]

                push 10
                push 400
                call [user32!SetCursorPos]

                push pt
                call [user32!GetCursorPos]

                push 1
                call [user32!ShowCursor]

                push eax
                push [pt+4]
                push [pt]
                push fmtCur
                call [msvcrt!printf]
                add esp, 16

                push 0
                call [kernel32!ExitProcess]
        """.trimIndent()
        val rig = runAsm(asm)
        val out = rig.kernel.getConsoleText()
        assertTrue("Expected XY=249,60|SHOW=1, got:\n$out", out.contains("XY=249,60|SHOW=1"))
    }
}
