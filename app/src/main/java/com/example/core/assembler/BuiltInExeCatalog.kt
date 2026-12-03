package com.example.core.assembler

/**
 * Built-in catalog of authentic, compiled-to-PE32 (.exe) x86 programs
 * exercising Console, CPUID, Heap, Virtual Filesystem, and Win32 GDI GUI subsystems.
 */
object BuiltInExeCatalog {

    data class BuiltInProgram(
        val id: String,
        val fileName: String,
        val title: String,
        val subsystemLabel: String,
        val description: String,
        val asmSource: String
    ) {
        fun compile(): ByteArray = X86PeAssembler.assembleToPe(asmSource).peBytes
    }

    val programs: List<BuiltInProgram> = listOf(
        BuiltInProgram(
            id = "sysinfo",
            fileName = "sysinfo.exe",
            title = "Win32 System Probe",
            subsystemLabel = "Console (CUI)",
            description = "Executes CPUID, queries NT OS version, allocates heap blocks, and prints live telemetry via msvcrt!printf.",
            asmSource = """
                .subsystem console
                .data
                    banner db "=== ExeCore Win32 / IA-32 System Probe ===\n", 0
                    fmtVendor db "CPU Vendor  : %s\n", 0
                    fmtVer db "Windows NT  : %d.%d (Build %d)\n", 0
                    fmtHeap db "Heap Block  : 0x%08X (256 bytes allocated & freed)\n", 0
                    fmtTick db "Uptime Tick : %u ms\n", 0
                    fmtDone db "Probe complete. Calling ExitProcess(0)...\n", 0
                    vendorBuf resb 16
                    osVerBuf resb 160
                .code
                start:
                    push banner
                    call [msvcrt!printf]
                    add esp, 4

                    xor eax, eax
                    cpuid
                    mov edi, vendorBuf
                    mov [edi], ebx
                    mov [edi+4], edx
                    mov [edi+8], ecx
                    byte_zero_done:
                    push vendorBuf
                    push fmtVendor
                    call [msvcrt!printf]
                    add esp, 8

                    mov eax, osVerBuf
                    mov [eax], 148
                    push osVerBuf
                    call [kernel32!GetVersionExA]
                    mov esi, osVerBuf
                    push [esi+12]
                    push [esi+8]
                    push [esi+4]
                    push fmtVer
                    call [msvcrt!printf]
                    add esp, 16

                    call [kernel32!GetProcessHeap]
                    push 256
                    push 8
                    push eax
                    call [kernel32!HeapAlloc]
                    mov ebx, eax
                    push ebx
                    push fmtHeap
                    call [msvcrt!printf]
                    add esp, 8

                    call [kernel32!GetProcessHeap]
                    push ebx
                    push 0
                    push eax
                    call [kernel32!HeapFree]

                    call [kernel32!GetTickCount]
                    push eax
                    push fmtTick
                    call [msvcrt!printf]
                    add esp, 8

                    push fmtDone
                    call [msvcrt!printf]
                    add esp, 4

                    push 0
                    call [kernel32!ExitProcess]
            """.trimIndent()
        ),
        BuiltInProgram(
            id = "primes",
            fileName = "primes_sieve.exe",
            title = "x86 Prime Finder",
            subsystemLabel = "Console (CUI)",
            description = "Pure IA-32 assembly primality loop using DIV, EFLAGS branches, and formatted console output.",
            asmSource = """
                .subsystem console
                .data
                    hdr db "Calculating primes up to 100 on IA-32 CPU:\n", 0
                    fmtNum db "%d ", 0
                    fmtTotal db "\nFound %d primes. Done.\n", 0
                .code
                start:
                    push hdr
                    call [msvcrt!printf]
                    add esp, 4

                    mov esi, 2
                    xor edi, edi
                outer_loop:
                    cmp esi, 100
                    jg finished

                    mov ebx, 2
                inner_loop:
                    mov eax, ebx
                    imul eax, ebx
                    cmp eax, esi
                    jg is_prime

                    mov eax, esi
                    cdq
                    idiv ebx
                    cmp edx, 0
                    je not_prime

                    inc ebx
                    jmp inner_loop

                is_prime:
                    inc edi
                    push esi
                    push fmtNum
                    call [msvcrt!printf]
                    add esp, 8

                not_prime:
                    inc esi
                    jmp outer_loop

                finished:
                    push edi
                    push fmtTotal
                    call [msvcrt!printf]
                    add esp, 8

                    push 0
                    call [kernel32!ExitProcess]
            """.trimIndent()
        ),
        BuiltInProgram(
            id = "paint_gui",
            fileName = "paint_win32.exe",
            title = "Win32 Interactive Paint",
            subsystemLabel = "Windows GUI",
            description = "Full HWND + WndProc message loop with clickable Win32 BUTTONs, GDI touch-drawing, and MessageBoxA.",
            asmSource = """
                .subsystem gui
                .data
                    clsName db "ExeCorePaintCls", 0
                    winTitle db "Win32 GDI Paint (Tap Canvas or Buttons)", 0
                    btnCls db "BUTTON", 0
                    btnClearTxt db "Clear", 0
                    btnShapeTxt db "Burst", 0
                    btnAboutTxt db "About", 0
                    aboutTitle db "ExeCore Win32 GUI", 0
                    aboutBody db "Running native x86 WndProc + GDI32 + User32!", 0
                    hdrText db "Tap/Drag anywhere below to paint with GDI32!", 0
                    wndClass resb 48
                    msgBuf resb 32
                    paintStruct resb 64
                    curColor dd 0x00EEEE22
                    curX dd 320
                    curY dd 220
                    hwndMain dd 0
                .code
                start:
                    mov eax, wndClass
                    mov [eax], 48
                    mov [eax+8], wnd_proc
                    mov [eax+40], clsName
                    push eax
                    call [user32!RegisterClassExA]

                    push 0
                    push 0
                    push 0
                    push 0
                    push 440
                    push 640
                    push 0
                    push 0
                    push 0x10CF0000
                    push winTitle
                    push clsName
                    push 0
                    call [user32!CreateWindowExA]
                    mov [hwndMain], eax

                    push 1
                    push eax
                    call [user32!ShowWindow]

                    ; Create 3 Win32 child BUTTON controls (IDs 101, 102, 103)
                    push 0
                    push 0
                    push 101
                    push [hwndMain]
                    push 36
                    push 110
                    push 14
                    push 16
                    push 0x50000000
                    push btnClearTxt
                    push btnCls
                    push 0
                    call [user32!CreateWindowExA]

                    push 0
                    push 0
                    push 102
                    push [hwndMain]
                    push 36
                    push 110
                    push 14
                    push 138
                    push 0x50000000
                    push btnShapeTxt
                    push btnCls
                    push 0
                    call [user32!CreateWindowExA]

                    push 0
                    push 0
                    push 103
                    push [hwndMain]
                    push 36
                    push 110
                    push 14
                    push 260
                    push 0x50000000
                    push btnAboutTxt
                    push btnCls
                    push 0
                    call [user32!CreateWindowExA]

                msg_loop:
                    push 0
                    push 0
                    push 0
                    push msgBuf
                    call [user32!GetMessageA]
                    cmp eax, 0
                    je exit_app

                    push msgBuf
                    call [user32!TranslateMessage]
                    push msgBuf
                    call [user32!DispatchMessageA]
                    jmp msg_loop

                exit_app:
                    push 0
                    call [kernel32!ExitProcess]

                wnd_proc:
                    push ebp
                    mov ebp, esp
                    ; [ebp+8]=hwnd, [ebp+12]=msg, [ebp+16]=wParam, [ebp+20]=lParam
                    mov eax, [ebp+12]
                    cmp eax, 0x000F ; WM_PAINT
                    je on_paint
                    cmp eax, 0x0201 ; WM_LBUTTONDOWN
                    je on_draw_pt
                    cmp eax, 0x0200 ; WM_MOUSEMOVE
                    je on_mouse_move
                    cmp eax, 0x0111 ; WM_COMMAND
                    je on_command
                    cmp eax, 0x0010 ; WM_CLOSE
                    je on_close

                    push [ebp+20]
                    push [ebp+16]
                    push [ebp+12]
                    push [ebp+8]
                    call [user32!DefWindowProcA]
                    leave
                    ret 16

                on_paint:
                    push paintStruct
                    push [ebp+8]
                    call [user32!BeginPaint]
                    mov ebx, eax

                    push 1
                    push ebx
                    call [gdi32!SetBkMode]
                    push 0x00FFE890
                    push ebx
                    call [gdi32!SetTextColor]
                    push 44
                    push hdrText
                    push 64
                    push 16
                    push ebx
                    call [gdi32!TextOutA]

                    push paintStruct
                    push [ebp+8]
                    call [user32!EndPaint]
                    xor eax, eax
                    leave
                    ret 16

                on_mouse_move:
                    mov eax, [ebp+16]
                    cmp eax, 0
                    je done_proc
                on_draw_pt:
                    mov eax, [ebp+20]
                    mov ecx, eax
                    and ecx, 0xFFFF
                    shr eax, 16
                    and eax, 0xFFFF
                    mov [curX], ecx
                    mov [curY], eax

                    push [ebp+8]
                    call [user32!GetDC]
                    mov ebx, eax

                    push 0x000BF59E
                    call [gdi32!CreateSolidBrush]
                    push eax
                    push ebx
                    call [gdi32!SelectObject]

                    mov ecx, [curX]
                    mov edx, [curY]
                    mov esi, ecx
                    sub esi, 10
                    mov edi, edx
                    sub edi, 10
                    add ecx, 10
                    add edx, 10
                    push edx
                    push ecx
                    push edi
                    push esi
                    push ebx
                    call [gdi32!Ellipse]

                    push ebx
                    push [ebp+8]
                    call [user32!ReleaseDC]
                    jmp done_proc

                on_command:
                    mov eax, [ebp+16]
                    and eax, 0xFFFF
                    cmp eax, 101
                    je cmd_clear
                    cmp eax, 102
                    je cmd_burst
                    cmp eax, 103
                    je cmd_about
                    jmp done_proc

                cmd_clear:
                    push 0
                    push 1
                    push [ebp+8]
                    call [user32!InvalidateRect]
                    jmp done_proc

                cmd_burst:
                    push [ebp+8]
                    call [user32!GetDC]
                    mov ebx, eax
                    push 0x00EE22D3
                    call [gdi32!CreateSolidBrush]
                    push eax
                    push ebx
                    call [gdi32!SelectObject]
                    push 340
                    push 440
                    push 140
                    push 200
                    push ebx
                    call [gdi32!Ellipse]
                    push ebx
                    push [ebp+8]
                    call [user32!ReleaseDC]
                    jmp done_proc

                cmd_about:
                    push 0
                    push aboutTitle
                    push aboutBody
                    push [ebp+8]
                    call [user32!MessageBoxA]
                    jmp done_proc

                on_close:
                    push 0
                    call [user32!PostQuitMessage]
                done_proc:
                    xor eax, eax
                    leave
                    ret 16
            """.trimIndent()
        ),
        BuiltInProgram(
            id = "bounce_gdi",
            fileName = "bounce_gdi.exe",
            title = "GDI Physics Bounce",
            subsystemLabel = "Windows GUI",
            description = "60Hz WM_TIMER driven x86 physics simulation rendering kinetic GDI spheres & telemetry.",
            asmSource = """
                .subsystem gui
                .data
                    clsName db "BounceCls", 0
                    winTitle db "GDI Kinetic Simulation (WM_TIMER)", 0
                    hudFmt db "Pos: (%d, %d)  Bounces: %d", 0
                    hudBuf resb 64
                    wndClass resb 48
                    msgBuf resb 32
                    ps resb 64
                    rect resb 16
                    ballX dd 180
                    ballY dd 140
                    velX dd 7
                    velY dd 5
                    bounces dd 0
                .code
                start:
                    mov eax, wndClass
                    mov [eax], 48
                    mov [eax+8], wnd_proc
                    mov [eax+40], clsName
                    push eax
                    call [user32!RegisterClassExA]

                    push 0
                    push 0
                    push 0
                    push 0
                    push 440
                    push 640
                    push 0
                    push 0
                    push 0x10CF0000
                    push winTitle
                    push clsName
                    push 0
                    call [user32!CreateWindowExA]
                    mov ebx, eax

                    push 1
                    push ebx
                    call [user32!ShowWindow]

                    push 0
                    push 30
                    push 1
                    push ebx
                    call [user32!SetTimer]

                loop_msg:
                    push 0
                    push 0
                    push 0
                    push msgBuf
                    call [user32!GetMessageA]
                    cmp eax, 0
                    je done
                    push msgBuf
                    call [user32!TranslateMessage]
                    push msgBuf
                    call [user32!DispatchMessageA]
                    jmp loop_msg
                done:
                    push 0
                    call [kernel32!ExitProcess]

                wnd_proc:
                    push ebp
                    mov ebp, esp
                    mov eax, [ebp+12]
                    cmp eax, 0x0113 ; WM_TIMER
                    je on_timer
                    cmp eax, 0x000F ; WM_PAINT
                    je on_paint
                    cmp eax, 0x0010 ; WM_CLOSE
                    je on_close
                    push [ebp+20]
                    push [ebp+16]
                    push [ebp+12]
                    push [ebp+8]
                    call [user32!DefWindowProcA]
                    leave
                    ret 16

                on_timer:
                    mov eax, [ballX]
                    add eax, [velX]
                    cmp eax, 30
                    jl flip_x
                    cmp eax, 600
                    jg flip_x
                    jmp store_x
                flip_x:
                    neg [velX]
                    inc [bounces]
                    add eax, [velX]
                store_x:
                    mov [ballX], eax

                    mov eax, [ballY]
                    add eax, [velY]
                    cmp eax, 50
                    jl flip_y
                    cmp eax, 400
                    jg flip_y
                    jmp store_y
                flip_y:
                    neg [velY]
                    inc [bounces]
                    add eax, [velY]
                store_y:
                    mov [ballY], eax

                    push 0
                    push 0
                    push [ebp+8]
                    call [user32!InvalidateRect]
                    xor eax, eax
                    leave
                    ret 16

                on_paint:
                    push ps
                    push [ebp+8]
                    call [user32!BeginPaint]
                    mov ebx, eax

                    mov eax, rect
                    mov [eax], 0
                    mov [eax+4], 0
                    mov [eax+8], 640
                    mov [eax+12], 440
                    push 4
                    call [gdi32!GetStockObject]
                    push eax
                    push rect
                    push ebx
                    call [user32!FillRect]

                    ; Draw outer arena border
                    push 0x0022D3EE
                    push 2
                    push 0
                    call [gdi32!CreatePen]
                    push eax
                    push ebx
                    call [gdi32!SelectObject]
                    push 424
                    push 624
                    push 40
                    push 16
                    push ebx
                    call [gdi32!Rectangle]

                    ; Draw glowing orb
                    push 0x000BF59E
                    call [gdi32!CreateSolidBrush]
                    push eax
                    push ebx
                    call [gdi32!SelectObject]
                    mov ecx, [ballX]
                    mov edx, [ballY]
                    mov esi, ecx
                    sub esi, 22
                    mov edi, edx
                    sub edi, 22
                    add ecx, 22
                    add edx, 22
                    push edx
                    push ecx
                    push edi
                    push esi
                    push ebx
                    call [gdi32!Ellipse]

                    push [bounces]
                    push [ballY]
                    push [ballX]
                    push hudFmt
                    push hudBuf
                    call [msvcrt!sprintf]
                    add esp, 20

                    push 1
                    push ebx
                    call [gdi32!SetBkMode]
                    push 0x00EEEE22
                    push ebx
                    call [gdi32!SetTextColor]
                    push eax
                    push hudBuf
                    push 12
                    push 18
                    push ebx
                    call [gdi32!TextOutA]

                    push ps
                    push [ebp+8]
                    call [user32!EndPaint]
                    xor eax, eax
                    leave
                    ret 16

                on_close:
                    push 0
                    call [user32!PostQuitMessage]
                    xor eax, eax
                    leave
                    ret 16
            """.trimIndent()
        ),
        BuiltInProgram(
            id = "vfs_probe",
            fileName = "vfs_explorer.exe",
            title = "VFS C:\\ Disk Probe",
            subsystemLabel = "Console (CUI)",
            description = "Creates & reads files on C:\\ via CreateFileA/WriteFile/ReadFile and enumerates directories via FindFirstFileA.",
            asmSource = """
                .subsystem console
                .data
                    filePath db "C:\\Temp\\execore_report.txt", 0
                    payload db "ExeCore Win32 VFS write test OK!\r\nSubsystem: kernel32!WriteFile\r\n", 0
                    searchPat db "C:\\Users\\ExeCore\\Documents\\*", 0
                    msgWrote db "Wrote %d bytes to C:\\Temp\\execore_report.txt\n", 0
                    msgList db "Directory listing C:\\Users\\ExeCore\\Documents:\n", 0
                    fmtEntry db "  - %s (%d bytes)\n", 0
                    bytesWritten dd 0
                    findData resb 320
                .code
                start:
                    push 0
                    push 0x80
                    push 2 ; CREATE_ALWAYS
                    push 0
                    push 0
                    push 0x40000000 ; GENERIC_WRITE
                    push filePath
                    call [kernel32!CreateFileA]
                    mov ebx, eax

                    push 0
                    push bytesWritten
                    push 68
                    push payload
                    push ebx
                    call [kernel32!WriteFile]

                    push ebx
                    call [kernel32!CloseHandle]

                    push [bytesWritten]
                    push msgWrote
                    call [msvcrt!printf]
                    add esp, 8

                    push msgList
                    call [msvcrt!printf]
                    add esp, 4

                    push findData
                    push searchPat
                    call [kernel32!FindFirstFileA]
                    mov esi, eax
                    cmp esi, -1
                    je done

                list_loop:
                    mov edi, findData
                    push [edi+32]
                    add edi, 44
                    push edi
                    push fmtEntry
                    call [msvcrt!printf]
                    add esp, 12

                    push findData
                    push esi
                    call [kernel32!FindNextFileA]
                    cmp eax, 0
                    jne list_loop

                    push esi
                    call [kernel32!FindClose]

                done:
                    push 0
                    call [kernel32!ExitProcess]
            """.trimIndent()
        ),
        BuiltInProgram(
            id = "opengl_3d",
            fileName = "opengl_3d.exe",
            title = "OpenGL 3D Pyramid",
            subsystemLabel = "GUI • OpenGL 32",
            description = "Hardware-accelerated opengl32.dll + wglMakeCurrent + SwapBuffers spinning 3D pyramid on Android GLES2 GPU.",
            asmSource = """
                .subsystem gui
                .data
                    clsName db "ExeCoreGLCls", 0
                    winTitle db "OpenGL 32 Hardware 3D Pyramid (GLES2)", 0
                    glLogFmt db "[OpenGL32] GPU Renderer: %s\n", 0
                    pfd resb 40
                    wndClass resb 48
                    msgBuf resb 32
                    ps resb 64
                    hwndMain dd 0
                    hdcMain dd 0
                    hglrcMain dd 0
                    angleFloat dd 15.0f
                    angleStep dd 3.5f
                .code
                start:
                    mov eax, wndClass
                    mov [eax], 48
                    mov [eax+8], wnd_proc
                    mov [eax+40], clsName
                    push eax
                    call [user32!RegisterClassExA]

                    push 0
                    push 0
                    push 0
                    push 0
                    push 440
                    push 640
                    push 0
                    push 0
                    push 0x10CF0000
                    push winTitle
                    push clsName
                    push 0
                    call [user32!CreateWindowExA]
                    mov [hwndMain], eax

                    push 1
                    push eax
                    call [user32!ShowWindow]

                    push 0
                    push 30
                    push 1
                    push [hwndMain]
                    call [user32!SetTimer]

                msg_loop:
                    push 0
                    push 0
                    push 0
                    push msgBuf
                    call [user32!GetMessageA]
                    cmp eax, 0
                    je exit_gl
                    push msgBuf
                    call [user32!TranslateMessage]
                    push msgBuf
                    call [user32!DispatchMessageA]
                    jmp msg_loop

                exit_gl:
                    push 0
                    call [kernel32!ExitProcess]

                wnd_proc:
                    push ebp
                    mov ebp, esp
                    mov eax, [ebp+12]
                    cmp eax, 0x0001 ; WM_CREATE
                    je on_create
                    cmp eax, 0x0113 ; WM_TIMER
                    je on_timer
                    cmp eax, 0x000F ; WM_PAINT
                    je on_paint
                    cmp eax, 0x0010 ; WM_CLOSE
                    je on_close
                    push [ebp+20]
                    push [ebp+16]
                    push [ebp+12]
                    push [ebp+8]
                    call [user32!DefWindowProcA]
                    leave
                    ret 16

                on_create:
                    push [ebp+8]
                    call [user32!GetDC]
                    mov [hdcMain], eax

                    push pfd
                    push eax
                    call [gdi32!ChoosePixelFormat]

                    push pfd
                    push eax
                    push [hdcMain]
                    call [gdi32!SetPixelFormat]

                    push [hdcMain]
                    call [opengl32!wglCreateContext]
                    mov [hglrcMain], eax

                    push eax
                    push [hdcMain]
                    call [opengl32!wglMakeCurrent]

                    push 0x0B71 ; GL_DEPTH_TEST
                    call [opengl32!glEnable]

                    push 1.0f
                    push 0.11f
                    push 0.06f
                    push 0.04f
                    call [opengl32!glClearColor]

                    push 0x1F01 ; GL_RENDERER
                    call [opengl32!glGetString]
                    push eax
                    push glLogFmt
                    call [msvcrt!printf]
                    add esp, 8

                    push [hdcMain]
                    push [ebp+8]
                    call [user32!ReleaseDC]
                    xor eax, eax
                    leave
                    ret 16

                on_timer:
                    movss xmm0, [angleFloat]
                    addss xmm0, [angleStep]
                    movss [angleFloat], xmm0

                    push 0
                    push 0
                    push [ebp+8]
                    call [user32!InvalidateRect]
                    xor eax, eax
                    leave
                    ret 16

                on_paint:
                    push ps
                    push [ebp+8]
                    call [user32!BeginPaint]
                    mov ebx, eax

                    push 0x4100 ; GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT
                    call [opengl32!glClear]

                    push 0x1700 ; GL_MODELVIEW
                    call [opengl32!glMatrixMode]
                    call [opengl32!glLoadIdentity]

                    push 0.72f
                    push 0.82f
                    push 0.72f
                    call [opengl32!glScalef]

                    push 0.0f
                    push 0.0f
                    push 1.0f
                    push 22.0f
                    call [opengl32!glRotatef]

                    push 0.0f
                    push 1.0f
                    push 0.0f
                    push [angleFloat]
                    call [opengl32!glRotatef]

                    push 4 ; GL_TRIANGLES
                    call [opengl32!glBegin]

                    ; Front Face (Cyan -> Emerald -> Violet)
                    push 0.93f
                    push 0.83f
                    push 0.13f
                    call [opengl32!glColor3f]
                    push 0.0f
                    push 0.78f
                    push 0.0f
                    call [opengl32!glVertex3f]

                    push 0.62f
                    push 0.96f
                    push 0.04f
                    call [opengl32!glColor3f]
                    push 0.65f
                    push -0.62f
                    push -0.65f
                    call [opengl32!glVertex3f]

                    push 0.97f
                    push 0.33f
                    push 0.66f
                    call [opengl32!glColor3f]
                    push 0.65f
                    push -0.62f
                    push 0.65f
                    call [opengl32!glVertex3f]

                    ; Right Face (Amber -> Gold -> Coral)
                    push 0.04f
                    push 0.62f
                    push 0.96f
                    call [opengl32!glColor3f]
                    push 0.0f
                    push 0.78f
                    push 0.0f
                    call [opengl32!glVertex3f]

                    push 0.60f
                    push 0.28f
                    push 0.96f
                    call [opengl32!glColor3f]
                    push 0.65f
                    push -0.62f
                    push 0.65f
                    call [opengl32!glVertex3f]

                    push 0.93f
                    push 0.83f
                    push 0.13f
                    call [opengl32!glColor3f]
                    push -0.65f
                    push -0.62f
                    push 0.65f
                    call [opengl32!glVertex3f]

                    ; Back Face (Sky -> Violet -> Cyan)
                    push 0.97f
                    push 0.33f
                    push 0.66f
                    call [opengl32!glColor3f]
                    push 0.0f
                    push 0.78f
                    push 0.0f
                    call [opengl32!glVertex3f]

                    push 0.93f
                    push 0.83f
                    push 0.13f
                    call [opengl32!glColor3f]
                    push -0.65f
                    push -0.62f
                    push 0.65f
                    call [opengl32!glVertex3f]

                    push 0.62f
                    push 0.96f
                    push 0.04f
                    call [opengl32!glColor3f]
                    push -0.65f
                    push -0.62f
                    push -0.65f
                    call [opengl32!glVertex3f]

                    ; Left Face (Emerald -> Cyan -> Gold)
                    push 0.62f
                    push 0.96f
                    push 0.04f
                    call [opengl32!glColor3f]
                    push 0.0f
                    push 0.78f
                    push 0.0f
                    call [opengl32!glVertex3f]

                    push 0.97f
                    push 0.33f
                    push 0.66f
                    call [opengl32!glColor3f]
                    push -0.65f
                    push -0.62f
                    push -0.65f
                    call [opengl32!glVertex3f]

                    push 0.04f
                    push 0.62f
                    push 0.96f
                    call [opengl32!glColor3f]
                    push 0.65f
                    push -0.62f
                    push -0.65f
                    call [opengl32!glVertex3f]

                    call [opengl32!glEnd]

                    ; Base Quad
                    push 7 ; GL_QUADS
                    call [opengl32!glBegin]
                    push 0.90f
                    push 0.25f
                    push 0.15f
                    call [opengl32!glColor3f]
                    push -0.65f
                    push -0.62f
                    push -0.65f
                    call [opengl32!glVertex3f]
                    push -0.65f
                    push -0.62f
                    push 0.65f
                    call [opengl32!glVertex3f]
                    push 0.65f
                    push -0.62f
                    push 0.65f
                    call [opengl32!glVertex3f]
                    push 0.65f
                    push -0.62f
                    push -0.65f
                    call [opengl32!glVertex3f]
                    call [opengl32!glEnd]

                    push ebx
                    call [gdi32!SwapBuffers]

                    push ps
                    push [ebp+8]
                    call [user32!EndPaint]
                    xor eax, eax
                    leave
                    ret 16

                on_close:
                    push 0
                    call [user32!PostQuitMessage]
                    xor eax, eax
                    leave
                    ret 16
            """.trimIndent()
        ),
        BuiltInProgram(
            id = "d3d9_gpu",
            fileName = "d3d9_gpu.exe",
            title = "Direct3D 9 COM GPU",
            subsystemLabel = "GUI • Direct3D 9",
            description = "Calls Direct3DCreate9 and dispatches IDirect3D9/IDirect3DDevice9 COM vtable GPU draws via DrawPrimitiveUP & Present.",
            asmSource = """
                .subsystem gui
                .data
                    clsName db "ExeCoreD3D9Cls", 0
                    winTitle db "Direct3D 9 COM Pipeline (GLES2 GPU)", 0
                    logInit db "[Direct3D 9] IDirect3D9=0x%08X  IDirect3DDevice9=0x%08X\n", 0
                    wndClass resb 48
                    msgBuf resb 32
                    ps resb 64
                    d3dpp resb 64
                    hwndMain dd 0
                    pD3D9 dd 0
                    pDevice dd 0
                    tickPhase dd 0
                    velStep dd 5.0f
                    verts:
                        dd 320.0f, 55.0f, 0.0f, 1.0f, 0xFF22D3EE
                        dd 550.0f, 360.0f, 0.0f, 1.0f, 0xFF0BF59E
                        dd 90.0f, 360.0f, 0.0f, 1.0f, 0xFFA855F7
                        dd 320.0f, 395.0f, 0.0f, 1.0f, 0xFFF59E0B
                        dd 110.0f, 120.0f, 0.0f, 1.0f, 0xFF38BDF8
                        dd 530.0f, 120.0f, 0.0f, 1.0f, 0xFFEC4899
                .code
                start:
                    mov eax, wndClass
                    mov [eax], 48
                    mov [eax+8], wnd_proc
                    mov [eax+40], clsName
                    push eax
                    call [user32!RegisterClassExA]

                    push 0
                    push 0
                    push 0
                    push 0
                    push 440
                    push 640
                    push 0
                    push 0
                    push 0x10CF0000
                    push winTitle
                    push clsName
                    push 0
                    call [user32!CreateWindowExA]
                    mov [hwndMain], eax

                    push 32 ; D3D_SDK_VERSION
                    call [d3d9!Direct3DCreate9]
                    mov [pD3D9], eax

                    ; COM IDirect3D9::CreateDevice(this, 0, 1, hwnd, 0x20, &d3dpp, &pDevice)
                    push pDevice
                    push d3dpp
                    push 0x20
                    push [hwndMain]
                    push 1
                    push 0
                    mov eax, [pD3D9]
                    push eax
                    mov ecx, [eax]
                    call [ecx+64]

                    push [pDevice]
                    push [pD3D9]
                    push logInit
                    call [msvcrt!printf]
                    add esp, 12

                    push 1
                    push [hwndMain]
                    call [user32!ShowWindow]

                    push 0
                    push 30
                    push 1
                    push [hwndMain]
                    call [user32!SetTimer]

                msg_loop:
                    push 0
                    push 0
                    push 0
                    push msgBuf
                    call [user32!GetMessageA]
                    cmp eax, 0
                    je exit_d3d
                    push msgBuf
                    call [user32!TranslateMessage]
                    push msgBuf
                    call [user32!DispatchMessageA]
                    jmp msg_loop

                exit_d3d:
                    push 0
                    call [kernel32!ExitProcess]

                wnd_proc:
                    push ebp
                    mov ebp, esp
                    mov eax, [ebp+12]
                    cmp eax, 0x0113 ; WM_TIMER
                    je on_timer
                    cmp eax, 0x000F ; WM_PAINT
                    je on_paint
                    cmp eax, 0x0010 ; WM_CLOSE
                    je on_close
                    push [ebp+20]
                    push [ebp+16]
                    push [ebp+12]
                    push [ebp+8]
                    call [user32!DefWindowProcA]
                    leave
                    ret 16

                on_timer:
                    mov eax, [tickPhase]
                    inc eax
                    cmp eax, 60
                    jl phase_ok
                    xor eax, eax
                phase_ok:
                    mov [tickPhase], eax
                    cmp eax, 30
                    jl move_right

                    mov eax, verts
                    movss xmm0, [eax]
                    subss xmm0, [velStep]
                    movss [eax], xmm0
                    movss xmm1, [eax+60]
                    addss xmm1, [velStep]
                    movss [eax+60], xmm1
                    jmp redraw

                move_right:
                    mov eax, verts
                    movss xmm0, [eax]
                    addss xmm0, [velStep]
                    movss [eax], xmm0
                    movss xmm1, [eax+60]
                    subss xmm1, [velStep]
                    movss [eax+60], xmm1

                redraw:
                    push 0
                    push 0
                    push [ebp+8]
                    call [user32!InvalidateRect]
                    xor eax, eax
                    leave
                    ret 16

                on_paint:
                    push ps
                    push [ebp+8]
                    call [user32!BeginPaint]

                    ; IDirect3DDevice9::Clear(this, 0, NULL, D3DCLEAR_TARGET, 0xFF0A0E1A, 1.0f, 0)
                    push 0
                    push 1.0f
                    push 0xFF0A0E1A
                    push 1
                    push 0
                    push 0
                    mov eax, [pDevice]
                    push eax
                    mov ecx, [eax]
                    call [ecx+172]

                    ; IDirect3DDevice9::BeginScene(this)
                    mov eax, [pDevice]
                    push eax
                    mov ecx, [eax]
                    call [ecx+164]

                    ; IDirect3DDevice9::SetFVF(this, D3DFVF_XYZRHW | D3DFVF_DIFFUSE)
                    push 0x104
                    mov eax, [pDevice]
                    push eax
                    mov ecx, [eax]
                    call [ecx+356]

                    ; IDirect3DDevice9::DrawPrimitiveUP(this, D3DPT_TRIANGLELIST=4, 2, verts, 20)
                    push 20
                    push verts
                    push 2
                    push 4
                    mov eax, [pDevice]
                    push eax
                    mov ecx, [eax]
                    call [ecx+332]

                    ; IDirect3DDevice9::EndScene(this)
                    mov eax, [pDevice]
                    push eax
                    mov ecx, [eax]
                    call [ecx+168]

                    ; IDirect3DDevice9::Present(this, 0, 0, 0, 0)
                    push 0
                    push 0
                    push 0
                    push 0
                    mov eax, [pDevice]
                    push eax
                    mov ecx, [eax]
                    call [ecx+68]

                    push ps
                    push [ebp+8]
                    call [user32!EndPaint]
                    xor eax, eax
                    leave
                    ret 16

                on_close:
                    push 0
                    call [user32!PostQuitMessage]
                    xor eax, eax
                    leave
                    ret 16
            """.trimIndent()
        )
    )
}
