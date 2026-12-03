package com.example.core.cpu

import com.example.core.memory.VirtualMemory

/**
 * Callback interface bridging the x86 CPU syscall/thunk trap zone (0x70000000+)
 * to the Win32 NT Kernel and DLL subsystems.
 */
interface SyscallDispatcher {
    fun dispatchApiStub(stubAddress: Long, cpu: CpuState, memory: VirtualMemory): Boolean
    fun dispatchInterrupt(vector: Int, cpu: CpuState, memory: VirtualMemory): Boolean
    fun resolveLabel(address: Long): String?
    fun lastSyscallSummary(): String? = null
    fun onProcessEntry(cpu: CpuState, memory: VirtualMemory) {}
}

/**
 * Full IA-32 (x86 32-bit) fetch-decode-execute CPU interpreter.
 *
 * Implements ModR/M + SIB addressing, operand-size/address-size/REP/segment prefixes,
 * full ALU + EFLAGS semantics, bit manipulation, string ops, branching/calls,
 * basic x87 FPU & SSE2 scalar ops, CPUID/RDTSC, and re-entrant Win32 WndProc invocation.
 */
class X86Cpu(
    val memory: VirtualMemory,
    val cpu: CpuState = CpuState(),
    private val syscallDispatcher: SyscallDispatcher
) {
    companion object {
        const val STUB_BASE = 0x70000000L
        const val STUB_END = 0x700FFFFFL
        const val CALLBACK_SENTINEL_RET = 0x7FFF0004L

        const val BATCH_OK = 0
        const val BATCH_HALTED = 1
        const val BATCH_YIELD = 2
        const val BATCH_BREAKPOINT = 3
    }

    private val parityTable = BooleanArray(256) { v ->
        Integer.bitCount(v and 0xFF) % 2 == 0
    }

    // Per-instruction decode state
    private var opSize = 4
    private var addrSize = 4
    private var repPrefix = 0 // 0=none, 0xF2=REPNE, 0xF3=REP/REPE
    private var segOverride = 0 // 0=default, 0x64=FS, 0x65=GS

    // Cached 4KB instruction-fetch page to avoid VirtualMemory dispatch on sequential fetches
    private var execPageIdx = -1
    private var execMemVer = -1
    private var execPageData: ByteArray? = null

    private class ModRmResult {
        var reg: Int = 0
        var isReg: Boolean = false
        var rmReg: Int = 0
        var effectiveAddress: Long = 0L
    }

    private val cachedModRm = ModRmResult()

    private var runningEntryHook = false

    fun step(): Boolean {
        if (cpu.halted) return false

        if (cpu.instructionsExecuted == 0L && !runningEntryHook && cpu.eip !in STUB_BASE..STUB_END) {
            runningEntryHook = true
            try {
                syscallDispatcher.onProcessEntry(cpu, memory)
            } finally {
                runningEntryHook = false
            }
            if (cpu.halted) return false
        }

        // Trap Win32 IAT thunk addresses directly into kernel subsystem
        if (cpu.eip in STUB_BASE..STUB_END) {
            cpu.syscallsDispatched++
            cpu.cycles += 12
            return try {
                val cont = syscallDispatcher.dispatchApiStub(cpu.eip, cpu, memory)
                if (!cont) cpu.halted = true
                cont
            } catch (e: VirtualMemory.MemoryFaultException) {
                cpu.halted = true
                val apiHint = syscallDispatcher.lastSyscallSummary()?.let { " [in API: $it]" } ?: ""
                cpu.faultMessage = "Memory Fault during syscall at EIP=0x${hex32(cpu.eip)}: ${e.message}$apiHint"
                false
            }
        }

        cpu.modifiedRegMask = 0
        try {
            executeOneInstruction()
            cpu.instructionsExecuted++
            cpu.cycles++
            return !cpu.halted
        } catch (e: VirtualMemory.MemoryFaultException) {
            cpu.halted = true
            val apiHint = syscallDispatcher.lastSyscallSummary()?.let { " [last API: $it]" } ?: ""
            cpu.faultMessage = "Memory Fault at EIP=0x${hex32(cpu.eip)}: ${e.message}$apiHint"
            return false
        } catch (e: UnsupportedOpcodeException) {
            cpu.halted = true
            val apiHint = syscallDispatcher.lastSyscallSummary()?.let { " [last API: $it]" } ?: ""
            cpu.faultMessage = "CPU Exception (#UD) at EIP=0x${hex32(cpu.eip)}: ${e.message}$apiHint"
            return false
        } catch (e: ArithmeticException) {
            cpu.halted = true
            val apiHint = syscallDispatcher.lastSyscallSummary()?.let { " [last API: $it]" } ?: ""
            cpu.faultMessage = "CPU Exception (#DE) at EIP=0x${hex32(cpu.eip)}: ${e.message}$apiHint"
            return false
        }
    }

    /**
     * High-throughput batch execution loop with a single outer exception boundary.
     * Returns BATCH_OK, BATCH_HALTED, BATCH_YIELD, or BATCH_BREAKPOINT.
     */
    fun stepBatchFast(
        maxSteps: Int,
        breakpoints: Set<Long> = emptySet(),
        shouldYieldAfterSyscall: () -> Boolean
    ): Int {
        if (cpu.halted) return BATCH_HALTED

        if (cpu.instructionsExecuted == 0L && !runningEntryHook && cpu.eip !in STUB_BASE..STUB_END) {
            runningEntryHook = true
            try {
                syscallDispatcher.onProcessEntry(cpu, memory)
            } finally {
                runningEntryHook = false
            }
            if (cpu.halted) return BATCH_HALTED
        }

        val hasBreakpoints = breakpoints.isNotEmpty()
        var steps = 0
        try {
            while (steps < maxSteps && !cpu.halted) {
                val eip = cpu.eip
                if (hasBreakpoints && steps > 0 && breakpoints.contains(eip)) {
                    return BATCH_BREAKPOINT
                }
                if (eip in STUB_BASE..STUB_END) {
                    cpu.syscallsDispatched++
                    cpu.cycles += 12
                    val cont = syscallDispatcher.dispatchApiStub(eip, cpu, memory)
                    if (!cont) {
                        cpu.halted = true
                        return BATCH_HALTED
                    }
                    steps++
                    if (shouldYieldAfterSyscall()) {
                        return BATCH_YIELD
                    }
                } else {
                    executeOneInstruction()
                    cpu.instructionsExecuted++
                    cpu.cycles++
                    steps++
                }
            }
        } catch (e: VirtualMemory.MemoryFaultException) {
            cpu.halted = true
            val apiHint = syscallDispatcher.lastSyscallSummary()?.let { " [last API: $it]" } ?: ""
            cpu.faultMessage = if (cpu.eip in STUB_BASE..STUB_END) {
                "Memory Fault during syscall at EIP=0x${hex32(cpu.eip)}: ${e.message}$apiHint"
            } else {
                "Memory Fault at EIP=0x${hex32(cpu.eip)}: ${e.message}$apiHint"
            }
            return BATCH_HALTED
        } catch (e: UnsupportedOpcodeException) {
            cpu.halted = true
            val apiHint = syscallDispatcher.lastSyscallSummary()?.let { " [last API: $it]" } ?: ""
            cpu.faultMessage = "CPU Exception (#UD) at EIP=0x${hex32(cpu.eip)}: ${e.message}$apiHint"
            return BATCH_HALTED
        } catch (e: ArithmeticException) {
            cpu.halted = true
            val apiHint = syscallDispatcher.lastSyscallSummary()?.let { " [last API: $it]" } ?: ""
            cpu.faultMessage = "CPU Exception (#DE) at EIP=0x${hex32(cpu.eip)}: ${e.message}$apiHint"
            return BATCH_HALTED
        }
        return if (cpu.halted) BATCH_HALTED else BATCH_OK
    }

    private fun runUntilSentinel(maxSteps: Int) {
        var steps = 0
        try {
            while (!cpu.halted && cpu.eip != CALLBACK_SENTINEL_RET && steps < maxSteps) {
                val eip = cpu.eip
                if (eip in STUB_BASE..STUB_END) {
                    cpu.syscallsDispatched++
                    cpu.cycles += 12
                    val cont = syscallDispatcher.dispatchApiStub(eip, cpu, memory)
                    if (!cont) cpu.halted = true
                } else {
                    executeOneInstruction()
                    cpu.instructionsExecuted++
                    cpu.cycles++
                }
                steps++
            }
        } catch (e: VirtualMemory.MemoryFaultException) {
            cpu.halted = true
            val apiHint = syscallDispatcher.lastSyscallSummary()?.let { " [last API: $it]" } ?: ""
            cpu.faultMessage = "Memory Fault at EIP=0x${hex32(cpu.eip)}: ${e.message}$apiHint"
        } catch (e: UnsupportedOpcodeException) {
            cpu.halted = true
            val apiHint = syscallDispatcher.lastSyscallSummary()?.let { " [last API: $it]" } ?: ""
            cpu.faultMessage = "CPU Exception (#UD) at EIP=0x${hex32(cpu.eip)}: ${e.message}$apiHint"
        } catch (e: ArithmeticException) {
            cpu.halted = true
            val apiHint = syscallDispatcher.lastSyscallSummary()?.let { " [last API: $it]" } ?: ""
            cpu.faultMessage = "CPU Exception (#DE) at EIP=0x${hex32(cpu.eip)}: ${e.message}$apiHint"
        }
    }

    /**
     * Re-entrantly invokes a guest x86 WndProc(hwnd, msg, wParam, lParam) callback
     * using stdcall calling convention and returns EAX once it returns to CALLBACK_SENTINEL_RET.
     */
    fun invokeWndProc(
        wndProcAddr: Long,
        hwnd: Int,
        msg: Int,
        wParam: Int,
        lParam: Int,
        maxSteps: Int = 50_000_000
    ): Int {
        if (wndProcAddr == 0L || cpu.halted) return 0
        val savedEip = cpu.eip
        val savedEsp = cpu.esp
        val savedEbp = cpu.ebp
        val savedEbx = cpu.ebx
        val savedEsi = cpu.esi
        val savedEdi = cpu.edi
        val savedFlags = cpu.eflags
        val savedHalted = cpu.halted

        // Push stdcall args right-to-left: lParam, wParam, msg, hwnd, then sentinel return addr
        push32(lParam)
        push32(wParam)
        push32(msg)
        push32(hwnd)
        push32(CALLBACK_SENTINEL_RET.toInt())

        cpu.eip = wndProcAddr and 0xFFFFFFFFL
        runUntilSentinel(maxSteps)
        val result = cpu.eax

        // Restore caller context if callback finished cleanly
        if (!cpu.halted) {
            cpu.eip = savedEip
            cpu.esp = savedEsp
            cpu.ebp = savedEbp
            cpu.ebx = savedEbx
            cpu.esi = savedEsi
            cpu.edi = savedEdi
            cpu.eflags = savedFlags
            cpu.halted = savedHalted
        }
        return result
    }

    /**
     * Re-entrantly invokes a zero-argument C/CRT callback (e.g. _initterm initializer)
     * and returns EAX once it returns to CALLBACK_SENTINEL_RET.
     */
    fun invokeCdecl0(funcAddr: Long, maxSteps: Int = 5_000_000): Int {
        if (funcAddr == 0L || cpu.halted) return 0
        val savedEip = cpu.eip
        val savedEsp = cpu.esp
        val savedEbp = cpu.ebp
        val savedEbx = cpu.ebx
        val savedEsi = cpu.esi
        val savedEdi = cpu.edi
        val savedFlags = cpu.eflags
        val savedHalted = cpu.halted

        push32(CALLBACK_SENTINEL_RET.toInt())
        cpu.eip = funcAddr and 0xFFFFFFFFL
        runUntilSentinel(maxSteps)
        val result = cpu.eax

        if (!cpu.halted) {
            cpu.eip = savedEip
            cpu.esp = savedEsp
            cpu.ebp = savedEbp
            cpu.ebx = savedEbx
            cpu.esi = savedEsi
            cpu.edi = savedEdi
            cpu.eflags = savedFlags
            cpu.halted = savedHalted
        }
        return result
    }

    fun invokeStdcall1(funcAddr: Long, arg0: Int, maxSteps: Int = 5_000_000): Int {
        if (funcAddr == 0L || cpu.halted) return 0
        val savedEip = cpu.eip
        val savedEsp = cpu.esp
        val savedEbp = cpu.ebp
        val savedEbx = cpu.ebx
        val savedEsi = cpu.esi
        val savedEdi = cpu.edi
        val savedFlags = cpu.eflags
        val savedHalted = cpu.halted

        push32(arg0)
        push32(CALLBACK_SENTINEL_RET.toInt())
        cpu.eip = funcAddr and 0xFFFFFFFFL
        runUntilSentinel(maxSteps)
        val result = cpu.eax

        if (!cpu.halted) {
            cpu.eip = savedEip
            cpu.esp = savedEsp
            cpu.ebp = savedEbp
            cpu.ebx = savedEbx
            cpu.esi = savedEsi
            cpu.edi = savedEdi
            cpu.eflags = savedFlags
            cpu.halted = savedHalted
        }
        return result
    }

    fun invokeStdcall2(funcAddr: Long, arg0: Int, arg1: Int, maxSteps: Int = 5_000_000): Int {
        if (funcAddr == 0L || cpu.halted) return 0
        val savedEip = cpu.eip
        val savedEsp = cpu.esp
        val savedEbp = cpu.ebp
        val savedEbx = cpu.ebx
        val savedEsi = cpu.esi
        val savedEdi = cpu.edi
        val savedFlags = cpu.eflags
        val savedHalted = cpu.halted

        push32(arg1)
        push32(arg0)
        push32(CALLBACK_SENTINEL_RET.toInt())
        cpu.eip = funcAddr and 0xFFFFFFFFL
        runUntilSentinel(maxSteps)
        val result = cpu.eax

        if (!cpu.halted) {
            cpu.eip = savedEip
            cpu.esp = savedEsp
            cpu.ebp = savedEbp
            cpu.ebx = savedEbx
            cpu.esi = savedEsi
            cpu.edi = savedEdi
            cpu.eflags = savedFlags
            cpu.halted = savedHalted
        }
        return result
    }

    fun invokeStdcall3(funcAddr: Long, arg0: Int, arg1: Int, arg2: Int, maxSteps: Int = 5_000_000): Int {
        if (funcAddr == 0L || cpu.halted) return 0
        val savedEip = cpu.eip
        val savedEsp = cpu.esp
        val savedEbp = cpu.ebp
        val savedEbx = cpu.ebx
        val savedEsi = cpu.esi
        val savedEdi = cpu.edi
        val savedFlags = cpu.eflags
        val savedHalted = cpu.halted

        push32(arg2)
        push32(arg1)
        push32(arg0)
        push32(CALLBACK_SENTINEL_RET.toInt())
        cpu.eip = funcAddr and 0xFFFFFFFFL
        runUntilSentinel(maxSteps)
        val result = cpu.eax

        if (!cpu.halted) {
            cpu.eip = savedEip
            cpu.esp = savedEsp
            cpu.ebp = savedEbp
            cpu.ebx = savedEbx
            cpu.esi = savedEsi
            cpu.edi = savedEdi
            cpu.eflags = savedFlags
            cpu.halted = savedHalted
        }
        return result
    }

    fun invokeStdcall4(
        funcAddr: Long,
        arg0: Int,
        arg1: Int,
        arg2: Int,
        arg3: Int,
        maxSteps: Int = 5_000_000
    ): Int {
        if (funcAddr == 0L || cpu.halted) return 0
        val savedEip = cpu.eip
        val savedEsp = cpu.esp
        val savedEbp = cpu.ebp
        val savedEbx = cpu.ebx
        val savedEsi = cpu.esi
        val savedEdi = cpu.edi
        val savedFlags = cpu.eflags
        val savedHalted = cpu.halted

        push32(arg3)
        push32(arg2)
        push32(arg1)
        push32(arg0)
        push32(CALLBACK_SENTINEL_RET.toInt())
        cpu.eip = funcAddr and 0xFFFFFFFFL
        runUntilSentinel(maxSteps)
        val result = cpu.eax

        if (!cpu.halted) {
            cpu.eip = savedEip
            cpu.esp = savedEsp
            cpu.ebp = savedEbp
            cpu.ebx = savedEbx
            cpu.esi = savedEsi
            cpu.edi = savedEdi
            cpu.eflags = savedFlags
            cpu.halted = savedHalted
        }
        return result
    }

    class UnsupportedOpcodeException(message: String) : RuntimeException(message)

    private fun getExecPageForEip(eip: Long): ByteArray {
        val pageIdx = eip.toInt() ushr 12
        val ver = memory.mappingVersion
        if (pageIdx == execPageIdx && ver == execMemVer) {
            execPageData?.let { return it }
        }
        val data = memory.getExecPageData(eip)
        execPageIdx = pageIdx
        execMemVer = ver
        execPageData = data
        return data
    }

    private fun fetchU8(): Int {
        val eip = cpu.eip
        val data = getExecPageForEip(eip)
        val b = data[eip.toInt() and 0xFFF].toInt() and 0xFF
        cpu.eip = (eip + 1L) and 0xFFFFFFFFL
        return b
    }

    private fun fetchS8(): Int {
        val eip = cpu.eip
        val data = getExecPageForEip(eip)
        val b = data[eip.toInt() and 0xFFF].toInt()
        cpu.eip = (eip + 1L) and 0xFFFFFFFFL
        return b
    }

    private fun fetchU16(): Int {
        val eip = cpu.eip
        val off = eip.toInt() and 0xFFF
        if (off <= 4094) {
            val d = getExecPageForEip(eip)
            cpu.eip = (eip + 2L) and 0xFFFFFFFFL
            return (d[off].toInt() and 0xFF) or ((d[off + 1].toInt() and 0xFF) shl 8)
        }
        return fetchU8() or (fetchU8() shl 8)
    }

    private fun fetchU32(): Int {
        val eip = cpu.eip
        val off = eip.toInt() and 0xFFF
        if (off <= 4092) {
            val d = getExecPageForEip(eip)
            cpu.eip = (eip + 4L) and 0xFFFFFFFFL
            return (d[off].toInt() and 0xFF) or
                ((d[off + 1].toInt() and 0xFF) shl 8) or
                ((d[off + 2].toInt() and 0xFF) shl 16) or
                ((d[off + 3].toInt() and 0xFF) shl 24)
        }
        return fetchU8() or (fetchU8() shl 8) or (fetchU8() shl 16) or (fetchU8() shl 24)
    }

    private fun fetchOpImm(): Int = if (opSize == 2) fetchU16() else fetchU32()

    private fun push32(v: Int) {
        val newEsp = cpu.esp - 4
        cpu.esp = newEsp
        memory.writeU32(newEsp.toLong() and 0xFFFFFFFFL, v)
    }

    private fun push16(v: Int) {
        val newEsp = cpu.esp - 2
        cpu.esp = newEsp
        memory.writeU16(newEsp.toLong() and 0xFFFFFFFFL, v)
    }

    private fun pop32(): Int {
        val addr = cpu.esp.toLong() and 0xFFFFFFFFL
        val v = memory.readU32(addr)
        cpu.esp = cpu.esp + 4
        return v
    }

    private fun pop16(): Int {
        val addr = cpu.esp.toLong() and 0xFFFFFFFFL
        val v = memory.readU16(addr)
        cpu.esp = cpu.esp + 2
        return v
    }

    private fun decodeModRm(): ModRmResult {
        val modrm = fetchU8()
        val mod = (modrm ushr 6) and 3
        val reg = (modrm ushr 3) and 7
        val rm = modrm and 7

        if (mod == 3) {
            val m = cachedModRm
            m.reg = reg
            m.isReg = true
            m.rmReg = rm
            m.effectiveAddress = 0L
            return m
        }

        var ea: Long = if (rm == 4) {
            val sib = fetchU8()
            val scale = 1 shl ((sib ushr 6) and 3)
            val index = (sib ushr 3) and 7
            val base = sib and 7

            var addr = if (base == 5 && mod == 0) {
                fetchU32().toLong() and 0xFFFFFFFFL
            } else {
                cpu.regs[base].toLong() and 0xFFFFFFFFL
            }

            if (index != 4) {
                addr += (cpu.regs[index].toLong() * scale)
            }
            addr
        } else if (rm == 5 && mod == 0) {
            fetchU32().toLong() and 0xFFFFFFFFL
        } else {
            cpu.regs[rm].toLong() and 0xFFFFFFFFL
        }

        when (mod) {
            1 -> ea += fetchS8().toLong()
            2 -> ea += fetchU32().toLong()
        }

        val segBase = when (segOverride) {
            0x64 -> cpu.fsBase
            0x65 -> cpu.gsBase
            else -> 0L
        }

        val m = cachedModRm
        m.reg = reg
        m.isReg = false
        m.rmReg = rm
        m.effectiveAddress = (ea + segBase) and 0xFFFFFFFFL
        return m
    }

    private fun readRm(m: ModRmResult, sizeBytes: Int): Int {
        return if (m.isReg) {
            cpu.getReg(m.rmReg, sizeBytes)
        } else {
            when (sizeBytes) {
                1 -> memory.readU8(m.effectiveAddress)
                2 -> memory.readU16(m.effectiveAddress)
                else -> memory.readU32(m.effectiveAddress)
            }
        }
    }

    private fun writeRm(m: ModRmResult, sizeBytes: Int, value: Int) {
        if (m.isReg) {
            cpu.setReg(m.rmReg, sizeBytes, value)
        } else {
            when (sizeBytes) {
                1 -> memory.writeU8(m.effectiveAddress, value)
                2 -> memory.writeU16(m.effectiveAddress, value)
                else -> memory.writeU32(m.effectiveAddress, value)
            }
        }
    }

    private fun executeOneInstruction() {
        opSize = 4
        addrSize = 4
        repPrefix = 0
        segOverride = 0

        var op = fetchU8()
        var prefixCount = 0
        while (prefixCount < 8) {
            when (op) {
                0x66 -> { opSize = 2; op = fetchU8(); prefixCount++ }
                0x67 -> { addrSize = 2; op = fetchU8(); prefixCount++ }
                0xF2, 0xF3 -> { repPrefix = op; op = fetchU8(); prefixCount++ }
                0x64, 0x65 -> { segOverride = op; op = fetchU8(); prefixCount++ }
                0x26, 0x2E, 0x36, 0x3E, 0xF0 -> { op = fetchU8(); prefixCount++ }
                else -> break
            }
        }

        when (op) {
            // 0x00..0x3F: Standard ALU group (ADD, OR, ADC, SBB, AND, SUB, XOR, CMP)
            in 0x00..0x05 -> execAluGroup(0, op and 7)
            in 0x08..0x0D -> execAluGroup(1, op and 7)
            in 0x10..0x15 -> execAluGroup(2, op and 7)
            in 0x18..0x1D -> execAluGroup(3, op and 7)
            in 0x20..0x25 -> execAluGroup(4, op and 7)
            in 0x28..0x2D -> execAluGroup(5, op and 7)
            in 0x30..0x35 -> execAluGroup(6, op and 7)
            in 0x38..0x3D -> execAluGroup(7, op and 7)

            0x0F -> executeTwoByteOpcode()

            // INC r32/16 (0x40..0x47)
            in 0x40..0x47 -> {
                val r = op and 7
                val v = cpu.getReg(r, opSize)
                val res = aluInc(v, opSize)
                cpu.setReg(r, opSize, res)
            }
            // DEC r32/16 (0x48..0x4F)
            in 0x48..0x4F -> {
                val r = op and 7
                val v = cpu.getReg(r, opSize)
                val res = aluDec(v, opSize)
                cpu.setReg(r, opSize, res)
            }
            // PUSH r32/16 (0x50..0x57)
            in 0x50..0x57 -> {
                val v = cpu.getReg(op and 7, opSize)
                if (opSize == 2) push16(v) else push32(v)
            }
            // POP r32/16 (0x58..0x5F)
            in 0x58..0x5F -> {
                val v = if (opSize == 2) pop16() else pop32()
                cpu.setReg(op and 7, opSize, v)
            }

            0x60 -> { // PUSHAD
                val origEsp = cpu.esp
                push32(cpu.eax); push32(cpu.ecx); push32(cpu.edx); push32(cpu.ebx)
                push32(origEsp); push32(cpu.ebp); push32(cpu.esi); push32(cpu.edi)
            }
            0x61 -> { // POPAD
                cpu.edi = pop32(); cpu.esi = pop32(); cpu.ebp = pop32()
                pop32() // discard ESP
                cpu.ebx = pop32(); cpu.edx = pop32(); cpu.ecx = pop32(); cpu.eax = pop32()
            }

            0x68 -> { // PUSH imm32/imm16
                val imm = fetchOpImm()
                if (opSize == 2) push16(imm) else push32(imm)
            }
            0x69 -> { // IMUL r, r/m, imm32
                val m = decodeModRm()
                val src = signExtend(readRm(m, opSize), opSize)
                val imm = signExtend(fetchOpImm(), opSize)
                val prod = src.toLong() * imm.toLong()
                cpu.setReg(m.reg, opSize, prod.toInt())
                val trunc = if (opSize == 2) prod.toShort().toLong() else prod.toInt().toLong()
                val ovf = prod != trunc
                cpu.setFlag(CpuState.FLAG_CF, ovf)
                cpu.setFlag(CpuState.FLAG_OF, ovf)
            }
            0x6A -> { // PUSH imm8 (sign-extended)
                val imm = fetchS8()
                if (opSize == 2) push16(imm) else push32(imm)
            }
            0x6B -> { // IMUL r, r/m, imm8
                val m = decodeModRm()
                val src = signExtend(readRm(m, opSize), opSize)
                val imm = fetchS8()
                val prod = src.toLong() * imm.toLong()
                cpu.setReg(m.reg, opSize, prod.toInt())
                val trunc = if (opSize == 2) prod.toShort().toLong() else prod.toInt().toLong()
                val ovf = prod != trunc
                cpu.setFlag(CpuState.FLAG_CF, ovf)
                cpu.setFlag(CpuState.FLAG_OF, ovf)
            }

            // Jcc rel8 (0x70..0x7F)
            in 0x70..0x7F -> {
                val rel = fetchS8()
                if (evalCondition(op and 0xF)) {
                    cpu.eip = (cpu.eip + rel) and 0xFFFFFFFFL
                }
            }

            // Grp 1 (0x80..0x83)
            0x80, 0x82 -> {
                val m = decodeModRm()
                val dst = readRm(m, 1)
                val imm = fetchU8()
                val res = execAluOp(m.reg, dst, imm, 1)
                if (m.reg != 7) writeRm(m, 1, res)
            }
            0x81 -> {
                val m = decodeModRm()
                val dst = readRm(m, opSize)
                val imm = fetchOpImm()
                val res = execAluOp(m.reg, dst, imm, opSize)
                if (m.reg != 7) writeRm(m, opSize, res)
            }
            0x83 -> {
                val m = decodeModRm()
                val dst = readRm(m, opSize)
                val imm = fetchS8()
                val res = execAluOp(m.reg, dst, imm, opSize)
                if (m.reg != 7) writeRm(m, opSize, res)
            }

            0x84 -> { // TEST r/m8, r8
                val m = decodeModRm()
                updateFlagsLogic(readRm(m, 1) and cpu.getReg(m.reg, 1), 1)
            }
            0x85 -> { // TEST r/m32, r32
                val m = decodeModRm()
                updateFlagsLogic(readRm(m, opSize) and cpu.getReg(m.reg, opSize), opSize)
            }
            0x86 -> { // XCHG r/m8, r8
                val m = decodeModRm()
                val a = readRm(m, 1)
                val b = cpu.getReg(m.reg, 1)
                writeRm(m, 1, b)
                cpu.setReg(m.reg, 1, a)
            }
            0x87 -> { // XCHG r/m32, r32
                val m = decodeModRm()
                val a = readRm(m, opSize)
                val b = cpu.getReg(m.reg, opSize)
                writeRm(m, opSize, b)
                cpu.setReg(m.reg, opSize, a)
            }
            0x88 -> { val m = decodeModRm(); writeRm(m, 1, cpu.getReg(m.reg, 1)) }
            0x89 -> { val m = decodeModRm(); writeRm(m, opSize, cpu.getReg(m.reg, opSize)) }
            0x8A -> { val m = decodeModRm(); cpu.setReg(m.reg, 1, readRm(m, 1)) }
            0x8B -> { val m = decodeModRm(); cpu.setReg(m.reg, opSize, readRm(m, opSize)) }
            0x8C -> { // MOV r/m16, Sreg
                val m = decodeModRm()
                val sreg = when (m.reg) { 0 -> cpu.es; 1 -> cpu.cs; 2 -> cpu.ss; 3 -> cpu.ds; 4 -> cpu.fs; else -> cpu.gs }
                writeRm(m, 2, sreg)
            }
            0x8D -> { // LEA r32, m
                val m = decodeModRm()
                cpu.setReg(m.reg, opSize, m.effectiveAddress.toInt())
            }
            0x8E -> { // MOV Sreg, r/m16
                val m = decodeModRm()
                val v = readRm(m, 2)
                when (m.reg) { 0 -> cpu.es = v; 1 -> cpu.cs = v; 2 -> cpu.ss = v; 3 -> cpu.ds = v; 4 -> cpu.fs = v; 5 -> cpu.gs = v }
            }
            0x8F -> { // POP r/m32 (pop first so [esp+disp] uses post-pop ESP)
                val v = if (opSize == 2) pop16() else pop32()
                val m = decodeModRm()
                writeRm(m, opSize, v)
            }

            0x90 -> { /* NOP / PAUSE */ }
            in 0x91..0x97 -> { // XCHG EAX, r32
                val r = op and 7
                val tmp = cpu.getReg(CpuState.EAX, opSize)
                cpu.setReg(CpuState.EAX, opSize, cpu.getReg(r, opSize))
                cpu.setReg(r, opSize, tmp)
            }
            0x98 -> { // CBW / CWDE
                if (opSize == 2) cpu.setReg(CpuState.EAX, 2, cpu.getReg(CpuState.EAX, 1).toByte().toInt())
                else cpu.eax = cpu.eax.toShort().toInt()
            }
            0x99 -> { // CWD / CDQ
                if (opSize == 2) cpu.setReg(CpuState.EDX, 2, if ((cpu.eax and 0x8000) != 0) 0xFFFF else 0)
                else cpu.edx = if (cpu.eax < 0) -1 else 0
            }
            0x9B -> { /* WAIT / FWAIT */ }
            0x9C -> { if (opSize == 2) push16(cpu.eflags) else push32(cpu.eflags) }
            0x9D -> { cpu.eflags = (if (opSize == 2) (cpu.eflags and 0xFFFF0000.toInt()) or pop16() else pop32()) or 0x202 }
            0x9E -> { // SAHF
                val ah = (cpu.eax ushr 8) and 0xFF
                cpu.eflags = (cpu.eflags and 0xFFFFFF00.toInt()) or (ah and 0xD5) or 0x02
            }
            0x9F -> { // LAHF
                val ah = cpu.eflags and 0xFF
                cpu.eax = (cpu.eax and 0xFFFF00FF.toInt()) or (ah shl 8)
            }

            0xA0 -> { val addr = (fetchU32().toLong() + segOffset()) and 0xFFFFFFFFL; cpu.setReg(CpuState.EAX, 1, memory.readU8(addr)) }
            0xA1 -> { val addr = (fetchU32().toLong() + segOffset()) and 0xFFFFFFFFL; cpu.setReg(CpuState.EAX, opSize, if (opSize == 2) memory.readU16(addr) else memory.readU32(addr)) }
            0xA2 -> { val addr = (fetchU32().toLong() + segOffset()) and 0xFFFFFFFFL; memory.writeU8(addr, cpu.getReg(CpuState.EAX, 1)) }
            0xA3 -> { val addr = (fetchU32().toLong() + segOffset()) and 0xFFFFFFFFL; val v = cpu.getReg(CpuState.EAX, opSize); if (opSize == 2) memory.writeU16(addr, v) else memory.writeU32(addr, v) }

            // String operations (MOVS, CMPS, STOS, LODS, SCAS)
            0xA4, 0xA5, 0xA6, 0xA7, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF -> execStringOp(op)

            0xA8 -> updateFlagsLogic(cpu.getReg(CpuState.EAX, 1) and fetchU8(), 1)
            0xA9 -> updateFlagsLogic(cpu.getReg(CpuState.EAX, opSize) and fetchOpImm(), opSize)

            // MOV r8, imm8 (0xB0..0xB7)
            in 0xB0..0xB7 -> cpu.setReg(op and 7, 1, fetchU8())
            // MOV r32, imm32 (0xB8..0xBF)
            in 0xB8..0xBF -> cpu.setReg(op and 7, opSize, fetchOpImm())

            // Grp 2 Shift/Rotate by imm8
            0xC0 -> { val m = decodeModRm(); val c = fetchU8() and 0x1F; writeRm(m, 1, execShiftOp(m.reg, readRm(m, 1), c, 1)) }
            0xC1 -> { val m = decodeModRm(); val c = fetchU8() and 0x1F; writeRm(m, opSize, execShiftOp(m.reg, readRm(m, opSize), c, opSize)) }

            0xC2 -> { // RET imm16
                val imm = fetchU16()
                val retAddr = pop32().toLong() and 0xFFFFFFFFL
                cpu.esp = cpu.esp + imm
                cpu.popCallFrame()
                cpu.eip = retAddr
            }
            0xC3 -> { // RET
                val retAddr = pop32().toLong() and 0xFFFFFFFFL
                cpu.popCallFrame()
                cpu.eip = retAddr
            }
            0xC6 -> { val m = decodeModRm(); writeRm(m, 1, fetchU8()) }
            0xC7 -> { val m = decodeModRm(); writeRm(m, opSize, fetchOpImm()) }
            0xC8 -> { // ENTER imm16, imm8
                val alloc = fetchU16()
                val level = fetchU8() and 0x1F
                push32(cpu.ebp)
                val framePtr = cpu.esp
                if (level > 0) {
                    var i = 1
                    while (i < level) {
                        cpu.ebp -= 4
                        push32(memory.readU32(cpu.ebp.toLong() and 0xFFFFFFFFL))
                        i++
                    }
                    push32(framePtr)
                }
                cpu.ebp = framePtr
                cpu.esp -= alloc
            }
            0xC9 -> { // LEAVE
                cpu.esp = cpu.ebp
                cpu.ebp = pop32()
            }

            // Grp 2 Shift/Rotate by 1 or CL
            0xD0 -> { val m = decodeModRm(); writeRm(m, 1, execShiftOp(m.reg, readRm(m, 1), 1, 1)) }
            0xD1 -> { val m = decodeModRm(); writeRm(m, opSize, execShiftOp(m.reg, readRm(m, opSize), 1, opSize)) }
            0xD2 -> { val m = decodeModRm(); val c = cpu.ecx and 0x1F; writeRm(m, 1, execShiftOp(m.reg, readRm(m, 1), c, 1)) }
            0xD3 -> { val m = decodeModRm(); val c = cpu.ecx and 0x1F; writeRm(m, opSize, execShiftOp(m.reg, readRm(m, opSize), c, opSize)) }

            0xD4 -> { // AAM imm8
                val base = fetchU8().coerceAtLeast(1)
                val al = cpu.getReg(CpuState.EAX, 1)
                cpu.setReg(CpuState.EAX + 4, 1, al / base)
                cpu.setReg(CpuState.EAX, 1, al % base)
                updateZSP(cpu.getReg(CpuState.EAX, 1), 1)
            }
            0xD5 -> { // AAD imm8
                val base = fetchU8()
                val al = cpu.getReg(CpuState.EAX, 1)
                val ah = cpu.getReg(CpuState.EAX + 4, 1)
                val res = (al + ah * base) and 0xFF
                cpu.setReg(CpuState.EAX, 2, res)
                updateZSP(res, 1)
            }
            0xD6 -> { // SALC (undocumented but used in compact MSVC/demos)
                cpu.setReg(CpuState.EAX, 1, if (cpu.getFlag(CpuState.FLAG_CF)) 0xFF else 0x00)
            }
            0xD7 -> { // XLAT / XLATB
                val base = if (addrSize == 2) (cpu.ebx and 0xFFFF).toLong() else (cpu.ebx.toLong() and 0xFFFFFFFFL)
                val al = cpu.getReg(CpuState.EAX, 1).toLong()
                val addr = (base + al + segOffset()) and 0xFFFFFFFFL
                cpu.setReg(CpuState.EAX, 1, memory.readU8(addr))
            }
            // x87 FPU opcodes
            in 0xD8..0xDF -> execFpu(op)

            0xE0 -> { // LOOPNE rel8
                val rel = fetchS8()
                cpu.ecx = cpu.ecx - 1
                if (cpu.ecx != 0 && !cpu.getFlag(CpuState.FLAG_ZF)) cpu.eip = (cpu.eip + rel) and 0xFFFFFFFFL
            }
            0xE1 -> { // LOOPE rel8
                val rel = fetchS8()
                cpu.ecx = cpu.ecx - 1
                if (cpu.ecx != 0 && cpu.getFlag(CpuState.FLAG_ZF)) cpu.eip = (cpu.eip + rel) and 0xFFFFFFFFL
            }
            0xE2 -> { // LOOP rel8
                val rel = fetchS8()
                cpu.ecx = cpu.ecx - 1
                if (cpu.ecx != 0) cpu.eip = (cpu.eip + rel) and 0xFFFFFFFFL
            }
            0xE3 -> { // JCXZ / JECXZ rel8
                val rel = fetchS8()
                val ecxVal = if (addrSize == 2) (cpu.ecx and 0xFFFF) else cpu.ecx
                if (ecxVal == 0) cpu.eip = (cpu.eip + rel) and 0xFFFFFFFFL
            }

            0xE8 -> { // CALL rel32
                val rel = fetchU32()
                val retAddr = cpu.eip
                val target = (retAddr + rel.toLong()) and 0xFFFFFFFFL
                push32(retAddr.toInt())
                recordCall(retAddr, target)
                cpu.eip = target
            }
            0xE9 -> { // JMP rel32
                val rel = fetchU32()
                cpu.eip = (cpu.eip + rel.toLong()) and 0xFFFFFFFFL
            }
            0xEB -> { // JMP rel8
                val rel = fetchS8()
                cpu.eip = (cpu.eip + rel.toLong()) and 0xFFFFFFFFL
            }

            0xCC -> { // INT 3 (software breakpoint / trap)
                if (!syscallDispatcher.dispatchInterrupt(3, cpu, memory)) {
                    cpu.halted = true
                }
            }
            0xCD -> { // INT imm8
                val vec = fetchU8()
                if (!syscallDispatcher.dispatchInterrupt(vec, cpu, memory)) {
                    cpu.halted = true
                }
            }

            0xF1 -> { /* ICEBP / INT1 */ }
            0xF4 -> { // HLT
                cpu.halted = true
                if (cpu.exitCode == null) cpu.exitCode = cpu.eax
            }
            0xF5 -> cpu.setFlag(CpuState.FLAG_CF, !cpu.getFlag(CpuState.FLAG_CF))
            0xF8 -> cpu.setFlag(CpuState.FLAG_CF, false)
            0xF9 -> cpu.setFlag(CpuState.FLAG_CF, true)
            0xFC -> cpu.setFlag(CpuState.FLAG_DF, false)
            0xFD -> cpu.setFlag(CpuState.FLAG_DF, true)

            // Grp 3 (TEST/NOT/NEG/MUL/IMUL/DIV/IDIV)
            0xF6 -> execGrp3(1)
            0xF7 -> execGrp3(opSize)

            // Grp 4 (INC/DEC r/m8)
            0xFE -> {
                val m = decodeModRm()
                val v = readRm(m, 1)
                when (m.reg) {
                    0 -> writeRm(m, 1, aluInc(v, 1))
                    1 -> writeRm(m, 1, aluDec(v, 1))
                    else -> throw UnsupportedOpcodeException("Unsupported FE /${m.reg}")
                }
            }
            // Grp 5 (INC/DEC/CALL/JMP/PUSH r/m32)
            0xFF -> execGrp5()

            else -> throw UnsupportedOpcodeException("Unsupported opcode 0x${op.toString(16).uppercase().padStart(2, '0')}")
        }
    }

    private fun executeTwoByteOpcode() {
        val op2 = fetchU8()
        when (op2) {
            0x01 -> { // XGETBV / SGDT / SIDT
                val m = decodeModRm()
                if (m.isReg && m.reg == 2 && m.rmReg == 0) { // XGETBV (0F 01 D0)
                    cpu.eax = 0x03 // x87 + SSE enabled
                    cpu.edx = 0
                }
            }
            0x0B -> throw UnsupportedOpcodeException("UD2 executed")
            0x10, 0x11, 0x28, 0x29 -> execSseMov(op2)
            0x12, 0x13, 0x14, 0x15, 0x16, 0x17 -> execSseUnpackHalf(op2)
            0x2A -> execSseCvtIntToFp()
            0x2B, 0xE7 -> { // MOVNTPS / MOVNTPD / MOVNTDQ m128, xmm
                val m = decodeModRm()
                if (!m.isReg) {
                    memory.writeU64(m.effectiveAddress, cpu.xmmLow[m.reg])
                    memory.writeU64(m.effectiveAddress + 8L, cpu.xmmHigh[m.reg])
                }
            }
            0x2C, 0x2D -> execSseCvtFpToInt()
            0x2E, 0x2F -> execSseCompare()
            in 0x18..0x1F -> decodeModRm() // multi-byte NOP / prefetch
            0x50 -> { // MOVMSKPS / MOVMSKPD r32, xmm
                val m = decodeModRm()
                val lo = cpu.xmmLow[m.rmReg]
                val hi = cpu.xmmHigh[m.rmReg]
                val maskBits = if (opSize == 2) {
                    (((lo ushr 63) and 1L) or (((hi ushr 63) and 1L) shl 1)).toInt()
                } else {
                    (((lo ushr 31) and 1L) or
                        (((lo ushr 63) and 1L) shl 1) or
                        (((hi ushr 31) and 1L) shl 2) or
                        (((hi ushr 63) and 1L) shl 3)).toInt()
                }
                cpu.setReg(m.reg, 4, maskBits)
            }
            0x54, 0x55, 0x56, 0x57, 0xDB, 0xDF, 0xEB -> execSseBitwise(op2)
            0x58, 0x59, 0x5C, 0x5D, 0x5E, 0x5F -> execSseArith(op2)
            0x5A -> execSseCvtFpToFp()
            0x5B -> execSseCvtPackedIntFp()
            0x51 -> execSseSqrt()
            0x60, 0x61, 0x62, 0x68, 0x69, 0x6A, 0x6C, 0x6D -> execSseUnpackInt(op2)
            0x64, 0x65, 0x66 -> execSsePcmpgt(op2)
            0x6E -> { // MOVD xmm, r/m32
                val m = decodeModRm()
                cpu.xmmLow[m.reg] = readRm(m, 4).toLong() and 0xFFFFFFFFL
                cpu.xmmHigh[m.reg] = 0L
            }
            0x6F -> { // MOVDQA / MOVDQU / MOVQ xmm, xmm/m128
                val m = decodeModRm()
                if (opSize == 2 || repPrefix == 0xF3) {
                    if (m.isReg) {
                        cpu.xmmLow[m.reg] = cpu.xmmLow[m.rmReg]
                        cpu.xmmHigh[m.reg] = cpu.xmmHigh[m.rmReg]
                    } else {
                        cpu.xmmLow[m.reg] = memory.readU64(m.effectiveAddress)
                        cpu.xmmHigh[m.reg] = memory.readU64(m.effectiveAddress + 8L)
                    }
                } else {
                    cpu.xmmLow[m.reg] = if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress)
                }
            }
            0x70 -> execSsePshuf()
            0x71, 0x72, 0x73 -> execSsePackedShift(op2)
            0x74, 0x75, 0x76 -> execSsePcmpeq(op2)
            0x7E -> { // MOVD r/m32, xmm (or F3 0F 7E MOVQ)
                val m = decodeModRm()
                if (repPrefix == 0xF3) {
                    if (m.isReg) cpu.xmmLow[m.reg] = cpu.xmmLow[m.rmReg]
                    else cpu.xmmLow[m.reg] = memory.readU64(m.effectiveAddress)
                } else {
                    writeRm(m, 4, cpu.xmmLow[m.reg].toInt())
                }
            }
            0x7F -> { // MOVDQA / MOVDQU / MOVQ xmm/m128, xmm
                val m = decodeModRm()
                if (opSize == 2 || repPrefix == 0xF3) {
                    if (m.isReg) {
                        cpu.xmmLow[m.rmReg] = cpu.xmmLow[m.reg]
                        cpu.xmmHigh[m.rmReg] = cpu.xmmHigh[m.reg]
                    } else {
                        memory.writeU64(m.effectiveAddress, cpu.xmmLow[m.reg])
                        memory.writeU64(m.effectiveAddress + 8L, cpu.xmmHigh[m.reg])
                    }
                } else {
                    if (m.isReg) cpu.xmmLow[m.rmReg] = cpu.xmmLow[m.reg]
                    else memory.writeU64(m.effectiveAddress, cpu.xmmLow[m.reg])
                }
            }
            0xAE -> { // LDMXCSR / STMXCSR / MFENCE / LFENCE / SFENCE
                val m = decodeModRm()
                if (!m.isReg && m.reg == 3) {
                    memory.writeU32(m.effectiveAddress, 0x1F80) // standard MXCSR
                }
            }
            0xD4, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE -> execSsePackedAddSub(op2)
            0xD5, 0xE4, 0xE5, 0xF4, 0xF5 -> execSsePackedMul(op2)
            0xDA, 0xDE, 0xEA, 0xEE -> execSsePackedMinMax(op2)
            0xD6 -> { // 66 0F D6 MOVQ xmm/m64, xmm
                val m = decodeModRm()
                if (m.isReg) cpu.xmmLow[m.rmReg] = cpu.xmmLow[m.reg]
                else memory.writeU64(m.effectiveAddress, cpu.xmmLow[m.reg])
            }
            0xD7 -> { // PMOVMSKB r32, xmm
                val m = decodeModRm()
                val lo = cpu.xmmLow[m.rmReg]
                val hi = cpu.xmmHigh[m.rmReg]
                var maskBits = 0
                for (b in 0 until 8) {
                    if (((lo ushr (b * 8 + 7)) and 1L) != 0L) maskBits = maskBits or (1 shl b)
                    if (((hi ushr (b * 8 + 7)) and 1L) != 0L) maskBits = maskBits or (1 shl (b + 8))
                }
                cpu.setReg(m.reg, 4, maskBits)
            }
            0xEF -> { // PXOR xmm, xmm/m128
                val m = decodeModRm()
                if (m.isReg) {
                    cpu.xmmLow[m.reg] = cpu.xmmLow[m.reg] xor cpu.xmmLow[m.rmReg]
                    cpu.xmmHigh[m.reg] = cpu.xmmHigh[m.reg] xor cpu.xmmHigh[m.rmReg]
                } else {
                    cpu.xmmLow[m.reg] = cpu.xmmLow[m.reg] xor memory.readU64(m.effectiveAddress)
                    cpu.xmmHigh[m.reg] = cpu.xmmHigh[m.reg] xor memory.readU64(m.effectiveAddress + 8L)
                }
            }
            0x31 -> { // RDTSC
                val tsc = cpu.cycles * 1000L + System.nanoTime() and 0xFFFFFFFFFFFFL
                cpu.eax = (tsc and 0xFFFFFFFFL).toInt()
                cpu.edx = ((tsc ushr 32) and 0xFFFFFFFFL).toInt()
            }
            in 0x40..0x4F -> { // CMOVcc
                val m = decodeModRm()
                val src = readRm(m, opSize)
                if (evalCondition(op2 and 0xF)) {
                    cpu.setReg(m.reg, opSize, src)
                }
            }
            in 0x80..0x8F -> { // Jcc rel32
                val rel = fetchU32()
                if (evalCondition(op2 and 0xF)) {
                    cpu.eip = (cpu.eip + rel.toLong()) and 0xFFFFFFFFL
                }
            }
            in 0x90..0x9F -> { // SETcc r/m8
                val m = decodeModRm()
                writeRm(m, 1, if (evalCondition(op2 and 0xF)) 1 else 0)
            }
            0xA2 -> { // CPUID
                when (cpu.eax) {
                    0 -> {
                        cpu.eax = 1
                        cpu.ebx = 0x756E6547 // "Genu"
                        cpu.edx = 0x49656E69 // "ineI"
                        cpu.ecx = 0x6C65746E // "ntel"
                    }
                    1 -> {
                        cpu.eax = 0x000306A9
                        cpu.ebx = 0x00010800
                        cpu.ecx = 0x00000001 // SSE3 only (no SSSE3/0F 38)
                        cpu.edx = 0x07808111 // FPU, TSC, CX8, CMOV, MMX, FXSR, SSE, SSE2
                    }
                    else -> { cpu.eax = 0; cpu.ebx = 0; cpu.ecx = 0; cpu.edx = 0 }
                }
            }
            0xA3 -> { // BT r/m, r
                val m = decodeModRm()
                val bit = cpu.getReg(m.reg, opSize) and (opSize * 8 - 1)
                val v = readRm(m, opSize)
                cpu.setFlag(CpuState.FLAG_CF, ((v ushr bit) and 1) != 0)
            }
            0xA4 -> { // SHLD r/m, r, imm8
                val m = decodeModRm()
                val cnt = fetchU8() and 0x1F
                execShld(m, cnt)
            }
            0xA5 -> { // SHLD r/m, r, CL
                val m = decodeModRm()
                execShld(m, cpu.ecx and 0x1F)
            }
            0xAB -> { // BTS r/m, r
                val m = decodeModRm()
                val bit = cpu.getReg(m.reg, opSize) and (opSize * 8 - 1)
                val v = readRm(m, opSize)
                cpu.setFlag(CpuState.FLAG_CF, ((v ushr bit) and 1) != 0)
                writeRm(m, opSize, v or (1 shl bit))
            }
            0xAC -> { // SHRD r/m, r, imm8
                val m = decodeModRm()
                val cnt = fetchU8() and 0x1F
                execShrd(m, cnt)
            }
            0xAD -> { // SHRD r/m, r, CL
                val m = decodeModRm()
                execShrd(m, cpu.ecx and 0x1F)
            }
            0xB0 -> { // CMPXCHG r/m8, r8
                val m = decodeModRm()
                val cur = readRm(m, 1)
                val acc = cpu.getReg(CpuState.EAX, 1)
                aluSub(acc, cur, 1)
                if (cur == acc) writeRm(m, 1, cpu.getReg(m.reg, 1))
                else cpu.setReg(CpuState.EAX, 1, cur)
            }
            0xB3 -> { // BTR r/m, r
                val m = decodeModRm()
                val bit = cpu.getReg(m.reg, opSize) and (opSize * 8 - 1)
                val v = readRm(m, opSize)
                cpu.setFlag(CpuState.FLAG_CF, ((v ushr bit) and 1) != 0)
                writeRm(m, opSize, v and (1 shl bit).inv())
            }
            0xBA -> { // Grp 8 BT/BTS/BTR/BTC r/m, imm8
                val m = decodeModRm()
                val bit = fetchU8() and (opSize * 8 - 1)
                val v = readRm(m, opSize)
                cpu.setFlag(CpuState.FLAG_CF, ((v ushr bit) and 1) != 0)
                when (m.reg) {
                    5 -> writeRm(m, opSize, v or (1 shl bit))
                    6 -> writeRm(m, opSize, v and (1 shl bit).inv())
                    7 -> writeRm(m, opSize, v xor (1 shl bit))
                }
            }
            0xBB -> { // BTC r/m, r
                val m = decodeModRm()
                val bit = cpu.getReg(m.reg, opSize) and (opSize * 8 - 1)
                val v = readRm(m, opSize)
                cpu.setFlag(CpuState.FLAG_CF, ((v ushr bit) and 1) != 0)
                writeRm(m, opSize, v xor (1 shl bit))
            }
            0xAF -> { // IMUL r, r/m
                val m = decodeModRm()
                val a = signExtend(cpu.getReg(m.reg, opSize), opSize)
                val b = signExtend(readRm(m, opSize), opSize)
                val prod = a.toLong() * b.toLong()
                cpu.setReg(m.reg, opSize, prod.toInt())
                val trunc = if (opSize == 2) prod.toShort().toLong() else prod.toInt().toLong()
                val ovf = prod != trunc
                cpu.setFlag(CpuState.FLAG_CF, ovf)
                cpu.setFlag(CpuState.FLAG_OF, ovf)
            }
            0xB1 -> { // CMPXCHG r/m32, r32
                val m = decodeModRm()
                val cur = readRm(m, opSize)
                val acc = cpu.getReg(CpuState.EAX, opSize)
                aluSub(acc, cur, opSize)
                if (cur == acc) {
                    writeRm(m, opSize, cpu.getReg(m.reg, opSize))
                } else {
                    cpu.setReg(CpuState.EAX, opSize, cur)
                }
            }
            0xB6 -> { // MOVZX r32, r/m8
                val m = decodeModRm()
                cpu.setReg(m.reg, opSize, readRm(m, 1) and 0xFF)
            }
            0xB7 -> { // MOVZX r32, r/m16
                val m = decodeModRm()
                cpu.setReg(m.reg, opSize, readRm(m, 2) and 0xFFFF)
            }
            0xBC -> { // BSF
                val m = decodeModRm()
                val src = readRm(m, opSize)
                if (src == 0) {
                    cpu.setFlag(CpuState.FLAG_ZF, true)
                } else {
                    cpu.setFlag(CpuState.FLAG_ZF, false)
                    cpu.setReg(m.reg, opSize, Integer.numberOfTrailingZeros(src))
                }
            }
            0xBD -> { // BSR
                val m = decodeModRm()
                val src = readRm(m, opSize)
                if (src == 0) {
                    cpu.setFlag(CpuState.FLAG_ZF, true)
                } else {
                    cpu.setFlag(CpuState.FLAG_ZF, false)
                    cpu.setReg(m.reg, opSize, 31 - Integer.numberOfLeadingZeros(src))
                }
            }
            0xBE -> { // MOVSX r32, r/m8
                val m = decodeModRm()
                cpu.setReg(m.reg, opSize, readRm(m, 1).toByte().toInt())
            }
            0xBF -> { // MOVSX r32, r/m16
                val m = decodeModRm()
                cpu.setReg(m.reg, opSize, readRm(m, 2).toShort().toInt())
            }
            0xC0 -> { // XADD r/m8, r8
                val m = decodeModRm()
                val dst = readRm(m, 1)
                val src = cpu.getReg(m.reg, 1)
                writeRm(m, 1, aluAdd(dst, src, 1))
                cpu.setReg(m.reg, 1, dst)
            }
            0xC1 -> { // XADD r/m32, r32
                val m = decodeModRm()
                val dst = readRm(m, opSize)
                val src = cpu.getReg(m.reg, opSize)
                val sum = aluAdd(dst, src, opSize)
                writeRm(m, opSize, sum)
                cpu.setReg(m.reg, opSize, dst)
            }
            0xC2 -> execSseCmpImm()
            0xC3 -> { // MOVNTI m32, r32
                val m = decodeModRm()
                writeRm(m, 4, cpu.getReg(m.reg, 4))
            }
            0xC4 -> { // PINSRW xmm, r32/m16, imm8
                val m = decodeModRm()
                val wordVal = (readRm(m, 2) and 0xFFFF).toLong()
                val imm = fetchU8() and 7
                if (imm < 4) {
                    val shift = imm * 16
                    cpu.xmmLow[m.reg] = (cpu.xmmLow[m.reg] and (0xFFFFL shl shift).inv()) or (wordVal shl shift)
                } else {
                    val shift = (imm - 4) * 16
                    cpu.xmmHigh[m.reg] = (cpu.xmmHigh[m.reg] and (0xFFFFL shl shift).inv()) or (wordVal shl shift)
                }
            }
            0xC5 -> { // PEXTRW r32, xmm, imm8
                val m = decodeModRm()
                val imm = fetchU8() and 7
                val srcWord = if (imm < 4) {
                    (cpu.xmmLow[m.rmReg] ushr (imm * 16)) and 0xFFFFL
                } else {
                    (cpu.xmmHigh[m.rmReg] ushr ((imm - 4) * 16)) and 0xFFFFL
                }
                cpu.setReg(m.reg, 4, srcWord.toInt())
            }
            0xC6 -> execSseShufFp()
            0xC7 -> { // CMPXCHG8B m64 / RDRAND
                val m = decodeModRm()
                if (!m.isReg && m.reg == 1) {
                    val curLo = memory.readU32(m.effectiveAddress)
                    val curHi = memory.readU32(m.effectiveAddress + 4L)
                    if (curLo == cpu.eax && curHi == cpu.edx) {
                        memory.writeU32(m.effectiveAddress, cpu.ebx)
                        memory.writeU32(m.effectiveAddress + 4L, cpu.ecx)
                        cpu.setFlag(CpuState.FLAG_ZF, true)
                    } else {
                        cpu.eax = curLo
                        cpu.edx = curHi
                        cpu.setFlag(CpuState.FLAG_ZF, false)
                    }
                } else if (m.isReg && m.reg == 6) {
                    cpu.setReg(m.rmReg, 4, (cpu.cycles xor System.nanoTime()).toInt())
                    cpu.setFlag(CpuState.FLAG_CF, true)
                }
            }
            in 0xC8..0xCF -> { // BSWAP r32
                val r = op2 and 7
                cpu.regs[r] = Integer.reverseBytes(cpu.regs[r])
                cpu.modifiedRegMask = cpu.modifiedRegMask or (1 shl r)
            }
            else -> throw UnsupportedOpcodeException("Unsupported 0F opcode 0x0F 0x${op2.toString(16).uppercase().padStart(2, '0')}")
        }
    }

    private fun execAluGroup(aluKind: Int, subOp: Int) {
        when (subOp) {
            0 -> { // op r/m8, r8
                val m = decodeModRm()
                val res = execAluOp(aluKind, readRm(m, 1), cpu.getReg(m.reg, 1), 1)
                if (aluKind != 7) writeRm(m, 1, res)
            }
            1 -> { // op r/m32, r32
                val m = decodeModRm()
                val res = execAluOp(aluKind, readRm(m, opSize), cpu.getReg(m.reg, opSize), opSize)
                if (aluKind != 7) writeRm(m, opSize, res)
            }
            2 -> { // op r8, r/m8
                val m = decodeModRm()
                val res = execAluOp(aluKind, cpu.getReg(m.reg, 1), readRm(m, 1), 1)
                if (aluKind != 7) cpu.setReg(m.reg, 1, res)
            }
            3 -> { // op r32, r/m32
                val m = decodeModRm()
                val res = execAluOp(aluKind, cpu.getReg(m.reg, opSize), readRm(m, opSize), opSize)
                if (aluKind != 7) cpu.setReg(m.reg, opSize, res)
            }
            4 -> { // op AL, imm8
                val res = execAluOp(aluKind, cpu.getReg(CpuState.EAX, 1), fetchU8(), 1)
                if (aluKind != 7) cpu.setReg(CpuState.EAX, 1, res)
            }
            5 -> { // op EAX, imm32
                val res = execAluOp(aluKind, cpu.getReg(CpuState.EAX, opSize), fetchOpImm(), opSize)
                if (aluKind != 7) cpu.setReg(CpuState.EAX, opSize, res)
            }
        }
    }

    private fun execAluOp(kind: Int, a: Int, b: Int, sizeBytes: Int): Int {
        return when (kind) {
            0 -> aluAdd(a, b, sizeBytes)
            1 -> updateFlagsLogic(a or b, sizeBytes)
            2 -> aluAdd(a, b, sizeBytes, carry = if (cpu.getFlag(CpuState.FLAG_CF)) 1 else 0)
            3 -> aluSub(a, b, sizeBytes, borrow = if (cpu.getFlag(CpuState.FLAG_CF)) 1 else 0)
            4 -> updateFlagsLogic(a and b, sizeBytes)
            5 -> aluSub(a, b, sizeBytes)
            6 -> updateFlagsLogic(a xor b, sizeBytes)
            7 -> aluSub(a, b, sizeBytes) // CMP
            else -> a
        }
    }

    private fun execGrp3(sizeBytes: Int) {
        val m = decodeModRm()
        val v = readRm(m, sizeBytes)
        when (m.reg) {
            0, 1 -> { // TEST r/m, imm
                val imm = if (sizeBytes == 1) fetchU8() else fetchOpImm()
                updateFlagsLogic(v and imm, sizeBytes)
            }
            2 -> writeRm(m, sizeBytes, v.inv()) // NOT
            3 -> { // NEG
                val res = aluSub(0, v, sizeBytes)
                cpu.setFlag(CpuState.FLAG_CF, (v and maskForSize(sizeBytes)) != 0)
                writeRm(m, sizeBytes, res)
            }
            4 -> { // MUL (unsigned)
                val mask = maskLongForSize(sizeBytes)
                val prod = (cpu.getReg(CpuState.EAX, sizeBytes).toLong() and mask) * (v.toLong() and mask)
                when (sizeBytes) {
                    1 -> {
                        cpu.setReg(CpuState.EAX, 2, prod.toInt())
                        val ovf = (prod ushr 8) != 0L
                        cpu.setFlag(CpuState.FLAG_CF, ovf); cpu.setFlag(CpuState.FLAG_OF, ovf)
                    }
                    2 -> {
                        cpu.setReg(CpuState.EAX, 2, prod.toInt())
                        cpu.setReg(CpuState.EDX, 2, (prod ushr 16).toInt())
                        val ovf = (prod ushr 16) != 0L
                        cpu.setFlag(CpuState.FLAG_CF, ovf); cpu.setFlag(CpuState.FLAG_OF, ovf)
                    }
                    else -> {
                        cpu.eax = prod.toInt()
                        cpu.edx = (prod ushr 32).toInt()
                        val ovf = cpu.edx != 0
                        cpu.setFlag(CpuState.FLAG_CF, ovf); cpu.setFlag(CpuState.FLAG_OF, ovf)
                    }
                }
            }
            5 -> { // IMUL (signed)
                val a = signExtend(cpu.getReg(CpuState.EAX, sizeBytes), sizeBytes).toLong()
                val b = signExtend(v, sizeBytes).toLong()
                val prod = a * b
                when (sizeBytes) {
                    1 -> {
                        cpu.setReg(CpuState.EAX, 2, prod.toInt())
                        val ovf = prod != prod.toByte().toLong()
                        cpu.setFlag(CpuState.FLAG_CF, ovf); cpu.setFlag(CpuState.FLAG_OF, ovf)
                    }
                    2 -> {
                        cpu.setReg(CpuState.EAX, 2, prod.toInt())
                        cpu.setReg(CpuState.EDX, 2, (prod ushr 16).toInt())
                        val ovf = prod != prod.toShort().toLong()
                        cpu.setFlag(CpuState.FLAG_CF, ovf); cpu.setFlag(CpuState.FLAG_OF, ovf)
                    }
                    else -> {
                        cpu.eax = prod.toInt()
                        cpu.edx = (prod ushr 32).toInt()
                        val ovf = prod != prod.toInt().toLong()
                        cpu.setFlag(CpuState.FLAG_CF, ovf); cpu.setFlag(CpuState.FLAG_OF, ovf)
                    }
                }
            }
            6 -> { // DIV (unsigned)
                val divisor = v.toLong() and maskLongForSize(sizeBytes)
                if (divisor == 0L) throw ArithmeticException("Integer division by zero")
                when (sizeBytes) {
                    1 -> {
                        val dividend = cpu.getReg(CpuState.EAX, 2).toLong() and 0xFFFFL
                        cpu.setReg(CpuState.EAX, 1, (dividend / divisor).toInt())
                        cpu.setReg(CpuState.EAX + 4, 1, (dividend % divisor).toInt()) // AH
                    }
                    2 -> {
                        val dividend = ((cpu.getReg(CpuState.EDX, 2).toLong() and 0xFFFFL) shl 16) or
                            (cpu.getReg(CpuState.EAX, 2).toLong() and 0xFFFFL)
                        cpu.setReg(CpuState.EAX, 2, (dividend / divisor).toInt())
                        cpu.setReg(CpuState.EDX, 2, (dividend % divisor).toInt())
                    }
                    else -> {
                        val hi = cpu.edx.toLong() and 0xFFFFFFFFL
                        val lo = cpu.eax.toLong() and 0xFFFFFFFFL
                        if (hi == 0L) {
                            cpu.eax = (lo / divisor).toInt()
                            cpu.edx = (lo % divisor).toInt()
                        } else if (hi < divisor) {
                            var rem = hi
                            var quot = 0L
                            for (bit in 31 downTo 0) {
                                rem = (rem shl 1) or ((lo ushr bit) and 1L)
                                if (rem >= divisor) {
                                    rem -= divisor
                                    quot = quot or (1L shl bit)
                                }
                            }
                            cpu.eax = quot.toInt()
                            cpu.edx = rem.toInt()
                        } else {
                            val bigDividend = java.math.BigInteger.valueOf(hi).shiftLeft(32)
                                .or(java.math.BigInteger.valueOf(lo))
                            val qr = bigDividend.divideAndRemainder(java.math.BigInteger.valueOf(divisor))
                            cpu.eax = qr[0].toInt()
                            cpu.edx = qr[1].toInt()
                        }
                    }
                }
            }
            7 -> { // IDIV (signed)
                val divisor = signExtend(v, sizeBytes).toLong()
                if (divisor == 0L) throw ArithmeticException("Signed integer division by zero")
                when (sizeBytes) {
                    1 -> {
                        val dividend = cpu.getReg(CpuState.EAX, 2).toShort().toLong()
                        cpu.setReg(CpuState.EAX, 1, (dividend / divisor).toInt())
                        cpu.setReg(CpuState.EAX + 4, 1, (dividend % divisor).toInt())
                    }
                    2 -> {
                        val dividend = ((cpu.getReg(CpuState.EDX, 2).toLong() and 0xFFFFL) shl 16 or
                            (cpu.getReg(CpuState.EAX, 2).toLong() and 0xFFFFL)).toInt().toLong()
                        cpu.setReg(CpuState.EAX, 2, (dividend / divisor).toInt())
                        cpu.setReg(CpuState.EDX, 2, (dividend % divisor).toInt())
                    }
                    else -> {
                        val dividend = (cpu.edx.toLong() shl 32) or (cpu.eax.toLong() and 0xFFFFFFFFL)
                        cpu.eax = (dividend / divisor).toInt()
                        cpu.edx = (dividend % divisor).toInt()
                    }
                }
            }
        }
    }

    private fun execGrp5() {
        val m = decodeModRm()
        when (m.reg) {
            0 -> writeRm(m, opSize, aluInc(readRm(m, opSize), opSize))
            1 -> writeRm(m, opSize, aluDec(readRm(m, opSize), opSize))
            2 -> { // CALL r/m32
                val target = readRm(m, 4).toLong() and 0xFFFFFFFFL
                val retAddr = cpu.eip
                push32(retAddr.toInt())
                recordCall(retAddr, target)
                cpu.eip = target
            }
            4 -> { // JMP r/m32
                val target = readRm(m, 4).toLong() and 0xFFFFFFFFL
                cpu.eip = target
            }
            6 -> { // PUSH r/m32
                val v = readRm(m, opSize)
                if (opSize == 2) push16(v) else push32(v)
            }
            else -> throw UnsupportedOpcodeException("Unsupported FF /${m.reg}")
        }
    }

    private fun execShiftOp(kind: Int, value: Int, countRaw: Int, sizeBytes: Int): Int {
        val count = countRaw and 0x1F
        if (count == 0) return value
        val bits = sizeBytes * 8
        val mask = maskForSize(sizeBytes)
        val v = value and mask

        var res = v
        when (kind) {
            0 -> { // ROL
                val c = count % bits
                if (c != 0) res = ((v shl c) or (v ushr (bits - c))) and mask
                cpu.setFlag(CpuState.FLAG_CF, (res and 1) != 0)
            }
            1 -> { // ROR
                val c = count % bits
                if (c != 0) res = ((v ushr c) or (v shl (bits - c))) and mask
                cpu.setFlag(CpuState.FLAG_CF, ((res ushr (bits - 1)) and 1) != 0)
            }
            4, 6 -> { // SHL / SAL
                val cf = ((v ushr (bits - count)) and 1) != 0
                res = (v shl count) and mask
                cpu.setFlag(CpuState.FLAG_CF, cf)
                cpu.setFlag(CpuState.FLAG_OF, (((res ushr (bits - 1)) and 1) != 0) xor cf)
                updateZSP(res, sizeBytes)
            }
            5 -> { // SHR
                val cf = ((v ushr (count - 1)) and 1) != 0
                res = (v ushr count) and mask
                cpu.setFlag(CpuState.FLAG_CF, cf)
                cpu.setFlag(CpuState.FLAG_OF, ((v ushr (bits - 1)) and 1) != 0)
                updateZSP(res, sizeBytes)
            }
            7 -> { // SAR
                val signed = signExtend(v, sizeBytes)
                val cf = ((signed shr (count - 1)) and 1) != 0
                res = (signed shr count) and mask
                cpu.setFlag(CpuState.FLAG_CF, cf)
                cpu.setFlag(CpuState.FLAG_OF, false)
                updateZSP(res, sizeBytes)
            }
            else -> throw UnsupportedOpcodeException("Shift kind $kind")
        }
        return res
    }

    private fun execStringOp(op: Int) {
        val sizeBytes = if ((op and 1) == 0) 1 else opSize
        val df = cpu.getFlag(CpuState.FLAG_DF)
        val delta = if (df) -sizeBytes else sizeBytes
        val count = if (repPrefix != 0) (cpu.ecx.toLong() and 0xFFFFFFFFL) else 1L
        if (count == 0L) return

        // Fast page-chunked bulk paths for forward REP MOVS / REP STOS
        if (repPrefix != 0 && !df && count <= 0x10000000L) {
            val esiAddr = cpu.esi.toLong() and 0xFFFFFFFFL
            val ediAddr = cpu.edi.toLong() and 0xFFFFFFFFL
            when (op) {
                0xA4, 0xA5 -> { // REP MOVSB / MOVSW / MOVSD
                    val totalBytes = count * sizeBytes.toLong()
                    if (totalBytes <= Int.MAX_VALUE.toLong() &&
                        (ediAddr <= esiAddr || ediAddr >= esiAddr + totalBytes)
                    ) {
                        val len = totalBytes.toInt()
                        memory.copyMemory(ediAddr, esiAddr, len)
                        cpu.esi += len
                        cpu.edi += len
                        cpu.ecx = 0
                        return
                    }
                }
                0xAA -> { // REP STOSB
                    val len = count.toInt()
                    memory.fillBytes(ediAddr, cpu.eax and 0xFF, len)
                    cpu.edi += len
                    cpu.ecx = 0
                    return
                }
                0xAB -> { // REP STOSD / STOSW
                    if (sizeBytes == 4) {
                        val dwCount = count.toInt()
                        memory.fillDwords(ediAddr, cpu.eax, dwCount)
                        cpu.edi += dwCount * 4
                        cpu.ecx = 0
                        return
                    }
                }
            }
        }

        val isScanOrCmp = op == 0xA6 || op == 0xA7 || op == 0xAE || op == 0xAF

        var i = 0L
        while (i < count) {
            val esiAddr = cpu.esi.toLong() and 0xFFFFFFFFL
            val ediAddr = cpu.edi.toLong() and 0xFFFFFFFFL

            when (op) {
                0xA4, 0xA5 -> { // MOVS
                    val v = readMem(esiAddr, sizeBytes)
                    writeMem(ediAddr, sizeBytes, v)
                    cpu.esi += delta; cpu.edi += delta
                }
                0xA6, 0xA7 -> { // CMPS
                    val a = readMem(esiAddr, sizeBytes)
                    val b = readMem(ediAddr, sizeBytes)
                    aluSub(a, b, sizeBytes)
                    cpu.esi += delta; cpu.edi += delta
                }
                0xAA, 0xAB -> { // STOS
                    writeMem(ediAddr, sizeBytes, cpu.getReg(CpuState.EAX, sizeBytes))
                    cpu.edi += delta
                }
                0xAC, 0xAD -> { // LODS
                    cpu.setReg(CpuState.EAX, sizeBytes, readMem(esiAddr, sizeBytes))
                    cpu.esi += delta
                }
                0xAE, 0xAF -> { // SCAS
                    val a = cpu.getReg(CpuState.EAX, sizeBytes)
                    val b = readMem(ediAddr, sizeBytes)
                    aluSub(a, b, sizeBytes)
                    cpu.edi += delta
                }
            }
            i++
            if (repPrefix != 0) {
                cpu.ecx -= 1
                if (isScanOrCmp) {
                    val zf = cpu.getFlag(CpuState.FLAG_ZF)
                    if (repPrefix == 0xF3 && !zf) break
                    if (repPrefix == 0xF2 && zf) break
                }
            }
        }
    }

    private fun execSseMov(op2: Int) {
        val m = decodeModRm()
        val isLoad = op2 == 0x10 || op2 == 0x28
        if (repPrefix == 0xF3) { // MOVSS (32-bit float)
            if (isLoad) {
                val bits = if (m.isReg) cpu.xmmLow[m.rmReg] and 0xFFFFFFFFL else memory.readU32(m.effectiveAddress).toLong() and 0xFFFFFFFFL
                cpu.xmmLow[m.reg] = bits
            } else {
                val bits = cpu.xmmLow[m.reg].toInt()
                if (m.isReg) cpu.xmmLow[m.rmReg] = (cpu.xmmLow[m.rmReg] and -0x100000000L) or (bits.toLong() and 0xFFFFFFFFL)
                else memory.writeU32(m.effectiveAddress, bits)
            }
        } else if (repPrefix == 0xF2) { // MOVSD (64-bit double)
            if (isLoad) {
                cpu.xmmLow[m.reg] = if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress)
            } else {
                if (m.isReg) cpu.xmmLow[m.rmReg] = cpu.xmmLow[m.reg]
                else memory.writeU64(m.effectiveAddress, cpu.xmmLow[m.reg])
            }
        } else { // MOVUPS / MOVAPS
            if (isLoad) {
                if (m.isReg) { cpu.xmmLow[m.reg] = cpu.xmmLow[m.rmReg]; cpu.xmmHigh[m.reg] = cpu.xmmHigh[m.rmReg] }
                else { cpu.xmmLow[m.reg] = memory.readU64(m.effectiveAddress); cpu.xmmHigh[m.reg] = memory.readU64(m.effectiveAddress + 8L) }
            } else {
                if (m.isReg) { cpu.xmmLow[m.rmReg] = cpu.xmmLow[m.reg]; cpu.xmmHigh[m.rmReg] = cpu.xmmHigh[m.reg] }
                else { memory.writeU64(m.effectiveAddress, cpu.xmmLow[m.reg]); memory.writeU64(m.effectiveAddress + 8L, cpu.xmmHigh[m.reg]) }
            }
        }
    }

    private fun execSseBitwise(op2: Int) {
        val m = decodeModRm()
        val srcLo = if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress)
        val srcHi = if (m.isReg) cpu.xmmHigh[m.rmReg] else memory.readU64(m.effectiveAddress + 8L)
        val dstLo = cpu.xmmLow[m.reg]
        val dstHi = cpu.xmmHigh[m.reg]
        when (op2) {
            0x54, 0xDB -> { // ANDPS / PAND
                cpu.xmmLow[m.reg] = dstLo and srcLo
                cpu.xmmHigh[m.reg] = dstHi and srcHi
            }
            0x55, 0xDF -> { // ANDNPS / PANDN
                cpu.xmmLow[m.reg] = dstLo.inv() and srcLo
                cpu.xmmHigh[m.reg] = dstHi.inv() and srcHi
            }
            0x56, 0xEB -> { // ORPS / POR
                cpu.xmmLow[m.reg] = dstLo or srcLo
                cpu.xmmHigh[m.reg] = dstHi or srcHi
            }
            0x57 -> { // XORPS / XORPD
                cpu.xmmLow[m.reg] = dstLo xor srcLo
                cpu.xmmHigh[m.reg] = dstHi xor srcHi
            }
        }
    }

    private fun execSsePcmpeq(op2: Int) {
        val m = decodeModRm()
        val srcLo = if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress)
        val srcHi = if (m.isReg) cpu.xmmHigh[m.rmReg] else memory.readU64(m.effectiveAddress + 8L)
        val dstLo = cpu.xmmLow[m.reg]
        val dstHi = cpu.xmmHigh[m.reg]
        val elemBits = when (op2) {
            0x74 -> 8
            0x75 -> 16
            else -> 32
        }
        val mask = (1L shl elemBits) - 1L
        fun cmpHalf(a: Long, b: Long): Long {
            var out = 0L
            var shift = 0
            while (shift < 64) {
                val ea = (a ushr shift) and mask
                val eb = (b ushr shift) and mask
                if (ea == eb) out = out or (mask shl shift)
                shift += elemBits
            }
            return out
        }
        cpu.xmmLow[m.reg] = cmpHalf(dstLo, srcLo)
        cpu.xmmHigh[m.reg] = cmpHalf(dstHi, srcHi)
    }

    private fun execSseArith(op2: Int) {
        val m = decodeModRm()
        if (repPrefix == 0xF2) { // SD (64-bit double scalar)
            val a = Double.fromBits(cpu.xmmLow[m.reg])
            val b = Double.fromBits(if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress))
            val res = when (op2) {
                0x58 -> a + b
                0x59 -> a * b
                0x5C -> a - b
                0x5D -> minOf(a, b)
                0x5F -> maxOf(a, b)
                else -> a / b
            }
            cpu.xmmLow[m.reg] = res.toRawBits()
        } else if (repPrefix == 0xF3) { // SS (32-bit float scalar)
            val a = Float.fromBits(cpu.xmmLow[m.reg].toInt())
            val b = Float.fromBits(if (m.isReg) cpu.xmmLow[m.rmReg].toInt() else memory.readU32(m.effectiveAddress))
            val res = when (op2) {
                0x58 -> a + b
                0x59 -> a * b
                0x5C -> a - b
                0x5D -> minOf(a, b)
                0x5F -> maxOf(a, b)
                else -> a / b
            }
            cpu.xmmLow[m.reg] = (cpu.xmmLow[m.reg] and -0x100000000L) or (res.toRawBits().toLong() and 0xFFFFFFFFL)
        } else if (opSize == 2) { // PD (2x64-bit packed doubles)
            val sLo = if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress)
            val sHi = if (m.isReg) cpu.xmmHigh[m.rmReg] else memory.readU64(m.effectiveAddress + 8L)
            fun opD(d1: Double, d2: Double): Double = when (op2) {
                0x58 -> d1 + d2; 0x59 -> d1 * d2; 0x5C -> d1 - d2; 0x5D -> minOf(d1, d2); 0x5F -> maxOf(d1, d2); else -> d1 / d2
            }
            cpu.xmmLow[m.reg] = opD(Double.fromBits(cpu.xmmLow[m.reg]), Double.fromBits(sLo)).toRawBits()
            cpu.xmmHigh[m.reg] = opD(Double.fromBits(cpu.xmmHigh[m.reg]), Double.fromBits(sHi)).toRawBits()
        } else { // PS (4x32-bit packed floats)
            val sLo = if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress)
            val sHi = if (m.isReg) cpu.xmmHigh[m.rmReg] else memory.readU64(m.effectiveAddress + 8L)
            fun opF(bits1: Int, bits2: Int): Long {
                val f1 = Float.fromBits(bits1); val f2 = Float.fromBits(bits2)
                val r = when (op2) {
                    0x58 -> f1 + f2; 0x59 -> f1 * f2; 0x5C -> f1 - f2; 0x5D -> minOf(f1, f2); 0x5F -> maxOf(f1, f2); else -> f1 / f2
                }
                return r.toRawBits().toLong() and 0xFFFFFFFFL
            }
            val dLo = cpu.xmmLow[m.reg]; val dHi = cpu.xmmHigh[m.reg]
            cpu.xmmLow[m.reg] = opF(dLo.toInt(), sLo.toInt()) or (opF((dLo ushr 32).toInt(), (sLo ushr 32).toInt()) shl 32)
            cpu.xmmHigh[m.reg] = opF(dHi.toInt(), sHi.toInt()) or (opF((dHi ushr 32).toInt(), (sHi ushr 32).toInt()) shl 32)
        }
    }

    private fun execSseSqrt() {
        val m = decodeModRm()
        if (repPrefix == 0xF2) {
            val b = Double.fromBits(if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress))
            cpu.xmmLow[m.reg] = kotlin.math.sqrt(b).toRawBits()
        } else {
            val b = Float.fromBits(if (m.isReg) cpu.xmmLow[m.rmReg].toInt() else memory.readU32(m.effectiveAddress))
            cpu.xmmLow[m.reg] = kotlin.math.sqrt(b).toRawBits().toLong() and 0xFFFFFFFFL
        }
    }

    private fun execSseCvtIntToFp() {
        val m = decodeModRm()
        val iv = readRm(m, 4)
        if (repPrefix == 0xF2) cpu.xmmLow[m.reg] = iv.toDouble().toRawBits()
        else cpu.xmmLow[m.reg] = iv.toFloat().toRawBits().toLong() and 0xFFFFFFFFL
    }

    private fun execSseCvtFpToInt() {
        val m = decodeModRm()
        val iv = if (repPrefix == 0xF2) {
            Double.fromBits(if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress)).toInt()
        } else {
            Float.fromBits(if (m.isReg) cpu.xmmLow[m.rmReg].toInt() else memory.readU32(m.effectiveAddress)).toInt()
        }
        cpu.setReg(m.reg, 4, iv)
    }

    private fun execSseCompare() {
        val m = decodeModRm()
        if (opSize == 2) {
            val a = Double.fromBits(cpu.xmmLow[m.reg])
            val b = Double.fromBits(if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress))
            if (a.isNaN() || b.isNaN()) {
                cpu.setFlag(CpuState.FLAG_ZF, true); cpu.setFlag(CpuState.FLAG_CF, true); cpu.setFlag(CpuState.FLAG_PF, true)
            } else {
                val cmp = a.compareTo(b)
                cpu.setFlag(CpuState.FLAG_ZF, cmp == 0); cpu.setFlag(CpuState.FLAG_CF, cmp < 0); cpu.setFlag(CpuState.FLAG_PF, false)
            }
        } else {
            val a = Float.fromBits(cpu.xmmLow[m.reg].toInt())
            val b = Float.fromBits(if (m.isReg) cpu.xmmLow[m.rmReg].toInt() else memory.readU32(m.effectiveAddress))
            if (a.isNaN() || b.isNaN()) {
                cpu.setFlag(CpuState.FLAG_ZF, true); cpu.setFlag(CpuState.FLAG_CF, true); cpu.setFlag(CpuState.FLAG_PF, true)
            } else {
                val cmp = a.compareTo(b)
                cpu.setFlag(CpuState.FLAG_ZF, cmp == 0); cpu.setFlag(CpuState.FLAG_CF, cmp < 0); cpu.setFlag(CpuState.FLAG_PF, false)
            }
        }
        cpu.setFlag(CpuState.FLAG_OF, false)
        cpu.setFlag(CpuState.FLAG_SF, false)
        cpu.setFlag(CpuState.FLAG_AF, false)
    }

    private fun execSseUnpackHalf(op2: Int) {
        val m = decodeModRm()
        val sLo = if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress)
        val sHi = if (m.isReg) cpu.xmmHigh[m.rmReg] else memory.readU64(m.effectiveAddress + 8L)
        val dLo = cpu.xmmLow[m.reg]
        val dHi = cpu.xmmHigh[m.reg]
        when (op2) {
            0x12 -> cpu.xmmLow[m.reg] = if (m.isReg) (sHi and 0xFFFFFFFFL) or (dLo and -0x100000000L) else sLo // MOVLPS / MOVHLPS / MOVLPD
            0x13 -> if (!m.isReg) memory.writeU64(m.effectiveAddress, dLo) // MOVLPS / MOVLPD m64, xmm
            0x14 -> { // UNPCKLPS / UNPCKLPD
                if (opSize == 2) {
                    cpu.xmmHigh[m.reg] = sLo
                } else {
                    cpu.xmmLow[m.reg] = (dLo and 0xFFFFFFFFL) or ((sLo and 0xFFFFFFFFL) shl 32)
                    cpu.xmmHigh[m.reg] = ((dLo ushr 32) and 0xFFFFFFFFL) or (((sLo ushr 32) and 0xFFFFFFFFL) shl 32)
                }
            }
            0x15 -> { // UNPCKHPS / UNPCKHPD
                if (opSize == 2) {
                    cpu.xmmLow[m.reg] = dHi
                    cpu.xmmHigh[m.reg] = sHi
                } else {
                    cpu.xmmLow[m.reg] = (dHi and 0xFFFFFFFFL) or ((sHi and 0xFFFFFFFFL) shl 32)
                    cpu.xmmHigh[m.reg] = ((dHi ushr 32) and 0xFFFFFFFFL) or (((sHi ushr 32) and 0xFFFFFFFFL) shl 32)
                }
            }
            0x16 -> cpu.xmmHigh[m.reg] = if (m.isReg) sLo else sLo // MOVHPS / MOVLHPS / MOVHPD
            0x17 -> if (!m.isReg) memory.writeU64(m.effectiveAddress, dHi) // MOVHPS / MOVHPD m64, xmm
        }
    }

    private fun execSseCvtFpToFp() {
        val m = decodeModRm()
        val sLo = if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress)
        val sHi = if (m.isReg) cpu.xmmHigh[m.rmReg] else memory.readU64(m.effectiveAddress + 8L)
        when {
            repPrefix == 0xF3 -> { // CVTSS2SD
                val f = Float.fromBits(sLo.toInt())
                cpu.xmmLow[m.reg] = f.toDouble().toRawBits()
            }
            repPrefix == 0xF2 -> { // CVTSD2SS
                val d = Double.fromBits(sLo)
                cpu.xmmLow[m.reg] = (cpu.xmmLow[m.reg] and -0x100000000L) or (d.toFloat().toRawBits().toLong() and 0xFFFFFFFFL)
            }
            opSize == 2 -> { // CVTPD2PS
                val f0 = Double.fromBits(sLo).toFloat().toRawBits().toLong() and 0xFFFFFFFFL
                val f1 = Double.fromBits(sHi).toFloat().toRawBits().toLong() and 0xFFFFFFFFL
                cpu.xmmLow[m.reg] = f0 or (f1 shl 32)
                cpu.xmmHigh[m.reg] = 0L
            }
            else -> { // CVTPS2PD
                val d0 = Float.fromBits(sLo.toInt()).toDouble().toRawBits()
                val d1 = Float.fromBits((sLo ushr 32).toInt()).toDouble().toRawBits()
                cpu.xmmLow[m.reg] = d0
                cpu.xmmHigh[m.reg] = d1
            }
        }
    }

    private fun execSseCvtPackedIntFp() {
        val m = decodeModRm()
        val sLo = if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress)
        val sHi = if (m.isReg) cpu.xmmHigh[m.rmReg] else memory.readU64(m.effectiveAddress + 8L)
        fun lane32(lo: Long, hi: Long, idx: Int): Int = when (idx) {
            0 -> lo.toInt(); 1 -> (lo ushr 32).toInt(); 2 -> hi.toInt(); else -> (hi ushr 32).toInt()
        }
        val out = IntArray(4)
        for (i in 0 until 4) {
            val v = lane32(sLo, sHi, i)
            out[i] = when {
                opSize == 2 -> kotlin.math.round(Float.fromBits(v).toDouble()).toInt()
                repPrefix == 0xF3 -> Float.fromBits(v).toInt()
                else -> v.toFloat().toRawBits()
            }
        }
        cpu.xmmLow[m.reg] = (out[0].toLong() and 0xFFFFFFFFL) or ((out[1].toLong() and 0xFFFFFFFFL) shl 32)
        cpu.xmmHigh[m.reg] = (out[2].toLong() and 0xFFFFFFFFL) or ((out[3].toLong() and 0xFFFFFFFFL) shl 32)
    }

    private fun execSsePshuf() {
        val m = decodeModRm()
        val sLo = if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress)
        val sHi = if (m.isReg) cpu.xmmHigh[m.rmReg] else memory.readU64(m.effectiveAddress + 8L)
        val order = fetchU8()
        if (opSize == 2) { // PSHUFD
            fun d(idx: Int): Long = when (idx and 3) {
                0 -> sLo and 0xFFFFFFFFL; 1 -> (sLo ushr 32) and 0xFFFFFFFFL
                2 -> sHi and 0xFFFFFFFFL; else -> (sHi ushr 32) and 0xFFFFFFFFL
            }
            cpu.xmmLow[m.reg] = d(order) or (d(order ushr 2) shl 32)
            cpu.xmmHigh[m.reg] = d(order ushr 4) or (d(order ushr 6) shl 32)
        } else if (repPrefix == 0xF2) { // PSHUFLW
            fun w(idx: Int): Long = (sLo ushr ((idx and 3) * 16)) and 0xFFFFL
            cpu.xmmLow[m.reg] = w(order) or (w(order ushr 2) shl 16) or (w(order ushr 4) shl 32) or (w(order ushr 6) shl 48)
            cpu.xmmHigh[m.reg] = sHi
        } else { // PSHUFHW (F3)
            fun w(idx: Int): Long = (sHi ushr ((idx and 3) * 16)) and 0xFFFFL
            cpu.xmmLow[m.reg] = sLo
            cpu.xmmHigh[m.reg] = w(order) or (w(order ushr 2) shl 16) or (w(order ushr 4) shl 32) or (w(order ushr 6) shl 48)
        }
    }

    private fun execSsePackedShift(op2: Int) {
        val m = decodeModRm()
        val cnt = fetchU8()
        val dst = m.rmReg
        var lo = cpu.xmmLow[dst]
        var hi = cpu.xmmHigh[dst]
        when {
            op2 == 0x73 && (m.reg == 3 || m.reg == 7) -> { // PSRLDQ / PSLLDQ (byte shift across 128-bit)
                val bytes = cnt.coerceAtMost(16)
                if (bytes >= 16) { lo = 0L; hi = 0L }
                else if (bytes > 0) {
                    val bits = bytes * 8
                    if (m.reg == 3) { // PSRLDQ
                        if (bytes >= 8) { lo = hi ushr (bits - 64); hi = 0L }
                        else { lo = (lo ushr bits) or (hi shl (64 - bits)); hi = hi ushr bits }
                    } else { // PSLLDQ
                        if (bytes >= 8) { hi = lo shl (bits - 64); lo = 0L }
                        else { hi = (hi shl bits) or (lo ushr (64 - bits)); lo = lo shl bits }
                    }
                }
            }
            op2 == 0x73 -> { // PSRLQ (/2) / PSLLQ (/6)
                val s = cnt.coerceIn(0, 64)
                if (s >= 64) { lo = 0L; hi = 0L }
                else if (m.reg == 2) { lo = lo ushr s; hi = hi ushr s }
                else if (m.reg == 6) { lo = lo shl s; hi = hi shl s }
            }
            op2 == 0x72 -> { // PSRLD (/2), PSRAD (/4), PSLLD (/6)
                fun sh32(half: Long): Long {
                    if (cnt >= 32) {
                        if (m.reg != 4) return 0L
                        val s0 = if (half.toInt() < 0) 0xFFFFFFFFL else 0L
                        val s1 = if ((half ushr 32).toInt() < 0) 0xFFFFFFFFL else 0L
                        return s0 or (s1 shl 32)
                    }
                    val a = half.toInt(); val b = (half ushr 32).toInt()
                    val r0 = when (m.reg) { 2 -> a ushr cnt; 4 -> a shr cnt; else -> a shl cnt }.toLong() and 0xFFFFFFFFL
                    val r1 = when (m.reg) { 2 -> b ushr cnt; 4 -> b shr cnt; else -> b shl cnt }.toLong() and 0xFFFFFFFFL
                    return r0 or (r1 shl 32)
                }
                lo = sh32(lo); hi = sh32(hi)
            }
            else -> { // 0x71: PSRLW (/2), PSRAW (/4), PSLLW (/6)
                fun sh16(half: Long): Long {
                    var res = 0L
                    for (i in 0 until 4) {
                        val w = ((half ushr (i * 16)) and 0xFFFFL).toInt()
                        val rw = when {
                            cnt >= 16 -> if (m.reg == 4 && (w and 0x8000) != 0) 0xFFFF else 0
                            m.reg == 2 -> w ushr cnt
                            m.reg == 4 -> (w.toShort().toInt() shr cnt) and 0xFFFF
                            else -> (w shl cnt) and 0xFFFF
                        }
                        res = res or (rw.toLong() shl (i * 16))
                    }
                    return res
                }
                lo = sh16(lo); hi = sh16(hi)
            }
        }
        cpu.xmmLow[dst] = lo
        cpu.xmmHigh[dst] = hi
    }

    private fun execSsePackedAddSub(op2: Int) {
        val m = decodeModRm()
        val sLo = if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress)
        val sHi = if (m.isReg) cpu.xmmHigh[m.rmReg] else memory.readU64(m.effectiveAddress + 8L)
        val dLo = cpu.xmmLow[m.reg]
        val dHi = cpu.xmmHigh[m.reg]
        when (op2) {
            0xD4 -> { cpu.xmmLow[m.reg] = dLo + sLo; cpu.xmmHigh[m.reg] = dHi + sHi }
            0xFB -> { cpu.xmmLow[m.reg] = dLo - sLo; cpu.xmmHigh[m.reg] = dHi - sHi }
            0xFE, 0xFA -> {
                val add = op2 == 0xFE
                fun op32(a: Long, b: Long): Long {
                    val r0 = (if (add) a.toInt() + b.toInt() else a.toInt() - b.toInt()).toLong() and 0xFFFFFFFFL
                    val r1 = (if (add) (a ushr 32).toInt() + (b ushr 32).toInt() else (a ushr 32).toInt() - (b ushr 32).toInt()).toLong() and 0xFFFFFFFFL
                    return r0 or (r1 shl 32)
                }
                cpu.xmmLow[m.reg] = op32(dLo, sLo); cpu.xmmHigh[m.reg] = op32(dHi, sHi)
            }
            else -> {
                val bits = if (op2 == 0xFC || op2 == 0xF8) 8 else 16
                val add = op2 == 0xFC || op2 == 0xFD
                val mask = (1L shl bits) - 1L
                fun opLanes(a: Long, b: Long): Long {
                    var out = 0L; var sh = 0
                    while (sh < 64) {
                        val va = (a ushr sh) and mask; val vb = (b ushr sh) and mask
                        out = out or (((if (add) va + vb else va - vb) and mask) shl sh)
                        sh += bits
                    }
                    return out
                }
                cpu.xmmLow[m.reg] = opLanes(dLo, sLo); cpu.xmmHigh[m.reg] = opLanes(dHi, sHi)
            }
        }
    }

    private fun execSseCmpImm() {
        val m = decodeModRm()
        val pred = fetchU8() and 7
        fun cmpF(a: Float, b: Float): Boolean = when (pred) {
            0 -> a == b; 1 -> a < b; 2 -> a <= b; 3 -> a.isNaN() || b.isNaN()
            4 -> !(a == b); 5 -> !(a < b); 6 -> !(a <= b); else -> !a.isNaN() && !b.isNaN()
        }
        fun cmpD(a: Double, b: Double): Boolean = when (pred) {
            0 -> a == b; 1 -> a < b; 2 -> a <= b; 3 -> a.isNaN() || b.isNaN()
            4 -> !(a == b); 5 -> !(a < b); 6 -> !(a <= b); else -> !a.isNaN() && !b.isNaN()
        }
        if (repPrefix == 0xF2) {
            val res = cmpD(Double.fromBits(cpu.xmmLow[m.reg]), Double.fromBits(if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress)))
            cpu.xmmLow[m.reg] = if (res) -1L else 0L
        } else if (repPrefix == 0xF3) {
            val res = cmpF(Float.fromBits(cpu.xmmLow[m.reg].toInt()), Float.fromBits(if (m.isReg) cpu.xmmLow[m.rmReg].toInt() else memory.readU32(m.effectiveAddress)))
            val bits = if (res) 0xFFFFFFFFL else 0L
            cpu.xmmLow[m.reg] = (cpu.xmmLow[m.reg] and -0x100000000L) or bits
        } else if (opSize == 2) {
            val sLo = if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress)
            val sHi = if (m.isReg) cpu.xmmHigh[m.rmReg] else memory.readU64(m.effectiveAddress + 8L)
            cpu.xmmLow[m.reg] = if (cmpD(Double.fromBits(cpu.xmmLow[m.reg]), Double.fromBits(sLo))) -1L else 0L
            cpu.xmmHigh[m.reg] = if (cmpD(Double.fromBits(cpu.xmmHigh[m.reg]), Double.fromBits(sHi))) -1L else 0L
        } else {
            val sLo = if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress)
            val sHi = if (m.isReg) cpu.xmmHigh[m.rmReg] else memory.readU64(m.effectiveAddress + 8L)
            val dLo = cpu.xmmLow[m.reg]; val dHi = cpu.xmmHigh[m.reg]
            val r0 = if (cmpF(Float.fromBits(dLo.toInt()), Float.fromBits(sLo.toInt()))) 0xFFFFFFFFL else 0L
            val r1 = if (cmpF(Float.fromBits((dLo ushr 32).toInt()), Float.fromBits((sLo ushr 32).toInt()))) 0xFFFFFFFFL else 0L
            val r2 = if (cmpF(Float.fromBits(dHi.toInt()), Float.fromBits(sHi.toInt()))) 0xFFFFFFFFL else 0L
            val r3 = if (cmpF(Float.fromBits((dHi ushr 32).toInt()), Float.fromBits((sHi ushr 32).toInt()))) 0xFFFFFFFFL else 0L
            cpu.xmmLow[m.reg] = r0 or (r1 shl 32)
            cpu.xmmHigh[m.reg] = r2 or (r3 shl 32)
        }
    }

    private fun execSseShufFp() {
        val m = decodeModRm()
        val sLo = if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress)
        val sHi = if (m.isReg) cpu.xmmHigh[m.rmReg] else memory.readU64(m.effectiveAddress + 8L)
        val dLo = cpu.xmmLow[m.reg]; val dHi = cpu.xmmHigh[m.reg]
        val imm = fetchU8()
        if (opSize == 2) { // SHUFPD
            cpu.xmmLow[m.reg] = if ((imm and 1) == 0) dLo else dHi
            cpu.xmmHigh[m.reg] = if ((imm and 2) == 0) sLo else sHi
        } else { // SHUFPS
            fun f(lo: Long, hi: Long, idx: Int): Long = when (idx and 3) {
                0 -> lo and 0xFFFFFFFFL; 1 -> (lo ushr 32) and 0xFFFFFFFFL
                2 -> hi and 0xFFFFFFFFL; else -> (hi ushr 32) and 0xFFFFFFFFL
            }
            cpu.xmmLow[m.reg] = f(dLo, dHi, imm) or (f(dLo, dHi, imm ushr 2) shl 32)
            cpu.xmmHigh[m.reg] = f(sLo, sHi, imm ushr 4) or (f(sLo, sHi, imm ushr 6) shl 32)
        }
    }

    private fun execShld(m: ModRmResult, cntRaw: Int) {
        val cnt = cntRaw and 0x1F
        if (cnt == 0) return
        val dst = readRm(m, 4).toLong() and 0xFFFFFFFFL
        val src = cpu.getReg(m.reg, 4).toLong() and 0xFFFFFFFFL
        val res = ((dst shl cnt) or (src ushr (32 - cnt))) and 0xFFFFFFFFL
        cpu.setFlag(CpuState.FLAG_CF, ((dst ushr (32 - cnt)) and 1L) != 0L)
        writeRm(m, 4, res.toInt())
        updateZSP(res.toInt(), 4)
    }

    private fun execShrd(m: ModRmResult, cntRaw: Int) {
        val cnt = cntRaw and 0x1F
        if (cnt == 0) return
        val dst = readRm(m, 4).toLong() and 0xFFFFFFFFL
        val src = cpu.getReg(m.reg, 4).toLong() and 0xFFFFFFFFL
        val res = ((dst ushr cnt) or (src shl (32 - cnt))) and 0xFFFFFFFFL
        cpu.setFlag(CpuState.FLAG_CF, ((dst ushr (cnt - 1)) and 1L) != 0L)
        writeRm(m, 4, res.toInt())
        updateZSP(res.toInt(), 4)
    }

    private fun fpuCompareStatus(a: Double, b: Double): Int = when {
        a.isNaN() || b.isNaN() -> 0x4500
        a > b -> 0x0000
        a < b -> 0x0100
        else -> 0x4000
    }

    private fun fpuCompareEflags(a: Double, b: Double) {
        if (a.isNaN() || b.isNaN()) {
            cpu.setFlag(CpuState.FLAG_ZF, true)
            cpu.setFlag(CpuState.FLAG_CF, true)
            cpu.setFlag(CpuState.FLAG_PF, true)
        } else {
            val c = a.compareTo(b)
            cpu.setFlag(CpuState.FLAG_ZF, c == 0)
            cpu.setFlag(CpuState.FLAG_CF, c < 0)
            cpu.setFlag(CpuState.FLAG_PF, false)
        }
        cpu.setFlag(CpuState.FLAG_OF, false)
        cpu.setFlag(CpuState.FLAG_SF, false)
        cpu.setFlag(CpuState.FLAG_AF, false)
    }

    private fun readF80AsDouble(addr: Long): Double {
        val sig = memory.readU64(addr)
        val signExp = memory.readU16(addr + 8L)
        val sign = (signExp ushr 15) and 1
        val exp = signExp and 0x7FFF
        if (exp == 0 && sig == 0L) return if (sign == 1) -0.0 else 0.0
        if (exp == 0x7FFF) {
            return if ((sig and 0x7FFFFFFFFFFFFFFFL) == 0L) {
                if (sign == 1) Double.NEGATIVE_INFINITY else Double.POSITIVE_INFINITY
            } else {
                Double.NaN
            }
        }
        val unsignedSig = ((sig ushr 1) and 0x7FFFFFFFFFFFFFFFL).toDouble() * 2.0 + (sig and 1L).toDouble()
        val mag = Math.scalb(unsignedSig, exp - 16383 - 63)
        return if (sign == 1) -mag else mag
    }

    private fun writeDoubleAsF80(addr: Long, value: Double) {
        val bits = value.toRawBits()
        val sign = ((bits ushr 63) and 1L).toInt()
        val exp64 = ((bits ushr 52) and 0x7FFL).toInt()
        val frac52 = bits and 0xFFFFFFFFFFFFFL
        when {
            exp64 == 0 && frac52 == 0L -> {
                memory.writeU64(addr, 0L)
                memory.writeU16(addr + 8L, sign shl 15)
            }
            exp64 == 0x7FF -> {
                val sig = Long.MIN_VALUE or (if (frac52 != 0L) 0x4000000000000000L else 0L)
                memory.writeU64(addr, sig)
                memory.writeU16(addr + 8L, (sign shl 15) or 0x7FFF)
            }
            exp64 == 0 -> {
                val e = Math.getExponent(value)
                val exp80 = (e + 16383).coerceIn(1, 0x7FFE)
                val scaled = Math.scalb(kotlin.math.abs(value), 63 - e).toLong()
                val sig = scaled or Long.MIN_VALUE
                memory.writeU64(addr, sig)
                memory.writeU16(addr + 8L, (sign shl 15) or (exp80 and 0x7FFF))
            }
            else -> {
                val exp80 = (exp64 - 1023) + 16383
                val sig = Long.MIN_VALUE or (frac52 shl 11)
                memory.writeU64(addr, sig)
                memory.writeU16(addr + 8L, (sign shl 15) or (exp80 and 0x7FFF))
            }
        }
    }

    private fun execSseUnpackInt(op2: Int) {
        val m = decodeModRm()
        val sLo = if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress)
        val sHi = if (m.isReg) cpu.xmmHigh[m.rmReg] else memory.readU64(m.effectiveAddress + 8L)
        val dLo = cpu.xmmLow[m.reg]
        val dHi = cpu.xmmHigh[m.reg]
        when (op2) {
            0x60, 0x68 -> { // PUNPCKLBW / PUNPCKHBW
                val srcHalf = if (op2 == 0x60) sLo else sHi
                val dstHalf = if (op2 == 0x60) dLo else dHi
                var outLo = 0L; var outHi = 0L
                for (i in 0 until 4) {
                    val db = (dstHalf ushr (i * 8)) and 0xFFL
                    val sb = (srcHalf ushr (i * 8)) and 0xFFL
                    outLo = outLo or (db shl (i * 16)) or (sb shl (i * 16 + 8))
                    val db2 = (dstHalf ushr ((i + 4) * 8)) and 0xFFL
                    val sb2 = (srcHalf ushr ((i + 4) * 8)) and 0xFFL
                    outHi = outHi or (db2 shl (i * 16)) or (sb2 shl (i * 16 + 8))
                }
                cpu.xmmLow[m.reg] = outLo; cpu.xmmHigh[m.reg] = outHi
            }
            0x61, 0x69 -> { // PUNPCKLWD / PUNPCKHWD
                val srcHalf = if (op2 == 0x61) sLo else sHi
                val dstHalf = if (op2 == 0x61) dLo else dHi
                val w0 = dstHalf and 0xFFFFL; val w1 = srcHalf and 0xFFFFL
                val w2 = (dstHalf ushr 16) and 0xFFFFL; val w3 = (srcHalf ushr 16) and 0xFFFFL
                val w4 = (dstHalf ushr 32) and 0xFFFFL; val w5 = (srcHalf ushr 32) and 0xFFFFL
                val w6 = (dstHalf ushr 48) and 0xFFFFL; val w7 = (srcHalf ushr 48) and 0xFFFFL
                cpu.xmmLow[m.reg] = w0 or (w1 shl 16) or (w2 shl 32) or (w3 shl 48)
                cpu.xmmHigh[m.reg] = w4 or (w5 shl 16) or (w6 shl 32) or (w7 shl 48)
            }
            0x62, 0x6A -> { // PUNPCKLDQ / PUNPCKHDQ
                val srcHalf = if (op2 == 0x62) sLo else sHi
                val dstHalf = if (op2 == 0x62) dLo else dHi
                cpu.xmmLow[m.reg] = (dstHalf and 0xFFFFFFFFL) or ((srcHalf and 0xFFFFFFFFL) shl 32)
                cpu.xmmHigh[m.reg] = ((dstHalf ushr 32) and 0xFFFFFFFFL) or (((srcHalf ushr 32) and 0xFFFFFFFFL) shl 32)
            }
            0x6C -> { // PUNPCKLQDQ
                cpu.xmmHigh[m.reg] = sLo
            }
            0x6D -> { // PUNPCKHQDQ
                cpu.xmmLow[m.reg] = dHi
                cpu.xmmHigh[m.reg] = sHi
            }
        }
    }

    private fun execSsePcmpgt(op2: Int) {
        val m = decodeModRm()
        val sLo = if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress)
        val sHi = if (m.isReg) cpu.xmmHigh[m.rmReg] else memory.readU64(m.effectiveAddress + 8L)
        val dLo = cpu.xmmLow[m.reg]; val dHi = cpu.xmmHigh[m.reg]
        val bits = when (op2) { 0x64 -> 8; 0x65 -> 16; else -> 32 }
        val mask = (1L shl bits) - 1L
        fun gt(a: Long, b: Long): Long {
            var out = 0L; var sh = 0
            while (sh < 64) {
                val va = (a ushr sh) and mask
                val vb = (b ushr sh) and mask
                val cmp = when (bits) {
                    8 -> va.toByte() > vb.toByte()
                    16 -> va.toShort() > vb.toShort()
                    else -> va.toInt() > vb.toInt()
                }
                if (cmp) out = out or (mask shl sh)
                sh += bits
            }
            return out
        }
        cpu.xmmLow[m.reg] = gt(dLo, sLo)
        cpu.xmmHigh[m.reg] = gt(dHi, sHi)
    }

    private fun execSsePackedMul(op2: Int) {
        val m = decodeModRm()
        val sLo = if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress)
        val sHi = if (m.isReg) cpu.xmmHigh[m.rmReg] else memory.readU64(m.effectiveAddress + 8L)
        val dLo = cpu.xmmLow[m.reg]; val dHi = cpu.xmmHigh[m.reg]
        when (op2) {
            0xF4 -> { // PMULUDQ
                cpu.xmmLow[m.reg] = (dLo and 0xFFFFFFFFL) * (sLo and 0xFFFFFFFFL)
                cpu.xmmHigh[m.reg] = (dHi and 0xFFFFFFFFL) * (sHi and 0xFFFFFFFFL)
            }
            0xF5 -> { // PMADDWD
                fun madd(a: Long, b: Long): Long {
                    val p0 = ((a ushr 0).toShort().toInt() * (b ushr 0).toShort().toInt()) +
                        ((a ushr 16).toShort().toInt() * (b ushr 16).toShort().toInt())
                    val p1 = ((a ushr 32).toShort().toInt() * (b ushr 32).toShort().toInt()) +
                        ((a ushr 48).toShort().toInt() * (b ushr 48).toShort().toInt())
                    return (p0.toLong() and 0xFFFFFFFFL) or ((p1.toLong() and 0xFFFFFFFFL) shl 32)
                }
                cpu.xmmLow[m.reg] = madd(dLo, sLo)
                cpu.xmmHigh[m.reg] = madd(dHi, sHi)
            }
            else -> { // PMULLW (D5), PMULHUW (E4), PMULHW (E5)
                fun mul16(a: Long, b: Long): Long {
                    var out = 0L
                    for (i in 0 until 4) {
                        val va = ((a ushr (i * 16)) and 0xFFFFL).toInt()
                        val vb = ((b ushr (i * 16)) and 0xFFFFL).toInt()
                        val r = when (op2) {
                            0xE4 -> ((va * vb) ushr 16) and 0xFFFF
                            0xE5 -> ((va.toShort().toInt() * vb.toShort().toInt()) shr 16) and 0xFFFF
                            else -> (va.toShort().toInt() * vb.toShort().toInt()) and 0xFFFF
                        }
                        out = out or (r.toLong() shl (i * 16))
                    }
                    return out
                }
                cpu.xmmLow[m.reg] = mul16(dLo, sLo)
                cpu.xmmHigh[m.reg] = mul16(dHi, sHi)
            }
        }
    }

    private fun execSsePackedMinMax(op2: Int) {
        val m = decodeModRm()
        val sLo = if (m.isReg) cpu.xmmLow[m.rmReg] else memory.readU64(m.effectiveAddress)
        val sHi = if (m.isReg) cpu.xmmHigh[m.rmReg] else memory.readU64(m.effectiveAddress + 8L)
        val dLo = cpu.xmmLow[m.reg]; val dHi = cpu.xmmHigh[m.reg]
        val isByte = op2 == 0xDA || op2 == 0xDE
        val isMax = op2 == 0xDE || op2 == 0xEE
        val bits = if (isByte) 8 else 16
        val mask = (1L shl bits) - 1L
        fun mm(a: Long, b: Long): Long {
            var out = 0L; var sh = 0
            while (sh < 64) {
                val va = ((a ushr sh) and mask).toInt()
                val vb = ((b ushr sh) and mask).toInt()
                val res = if (isByte) {
                    if (isMax) maxOf(va, vb) else minOf(va, vb)
                } else {
                    val sa = va.toShort().toInt(); val sb = vb.toShort().toInt()
                    (if (isMax) maxOf(sa, sb) else minOf(sa, sb)) and 0xFFFF
                }
                out = out or ((res.toLong() and mask) shl sh)
                sh += bits
            }
            return out
        }
        cpu.xmmLow[m.reg] = mm(dLo, sLo)
        cpu.xmmHigh[m.reg] = mm(dHi, sHi)
    }

    private fun execFpu(op: Int) {
        val m = decodeModRm()
        if (m.isReg) {
            val st0 = cpu.st(0)
            val sti = cpu.st(m.rmReg)
            when (op) {
                0xD8 -> when (m.reg) {
                    0 -> cpu.setSt(0, st0 + sti)
                    1 -> cpu.setSt(0, st0 * sti)
                    2, 3 -> {
                        cpu.fpuStatus = fpuCompareStatus(st0, sti)
                        if (m.reg == 3) cpu.popFpu()
                    }
                    4 -> cpu.setSt(0, st0 - sti)
                    5 -> cpu.setSt(0, sti - st0)
                    6 -> cpu.setSt(0, st0 / sti)
                    7 -> cpu.setSt(0, sti / st0)
                }
                0xD9 -> when (m.reg) {
                    0 -> cpu.pushFpu(sti) // FLD ST(i)
                    1 -> { cpu.setSt(0, sti); cpu.setSt(m.rmReg, st0) } // FXCH
                    2 -> {} // FNOP (D9 D0)
                    4 -> when (m.rmReg) {
                        0 -> cpu.setSt(0, -st0) // FCHS
                        1 -> cpu.setSt(0, kotlin.math.abs(st0)) // FABS
                        4 -> cpu.fpuStatus = fpuCompareStatus(st0, 0.0) // FTST (D9 E4)
                        5 -> { // FXAM (D9 E5)
                            val negBit = if ((st0.toRawBits() ushr 63) != 0L) 0x0200 else 0
                            cpu.fpuStatus = negBit or when {
                                st0.isNaN() -> 0x0100
                                st0.isInfinite() -> 0x0500
                                st0 == 0.0 -> 0x4000
                                else -> 0x0400
                            }
                        }
                    }
                    5 -> when (m.rmReg) {
                        0 -> cpu.pushFpu(1.0) // FLD1
                        1 -> cpu.pushFpu(kotlin.math.log2(10.0)) // FLDL2T
                        2 -> cpu.pushFpu(kotlin.math.log2(Math.E)) // FLDL2E
                        3 -> cpu.pushFpu(Math.PI) // FLDPI (D9 EB)
                        4 -> cpu.pushFpu(kotlin.math.log10(2.0)) // FLDLG2
                        5 -> cpu.pushFpu(kotlin.math.ln(2.0)) // FLDLN2
                        6 -> cpu.pushFpu(0.0) // FLDZ (D9 EE)
                    }
                    6 -> when (m.rmReg) {
                        0 -> cpu.setSt(0, Math.pow(2.0, st0) - 1.0) // F2XM1
                        1 -> { cpu.setSt(1, cpu.st(1) * kotlin.math.log2(st0)); cpu.popFpu() } // FYL2X
                        2 -> { cpu.setSt(0, kotlin.math.tan(st0)); cpu.pushFpu(1.0) } // FPTAN
                        3 -> { cpu.setSt(1, kotlin.math.atan2(cpu.st(1), st0)); cpu.popFpu() } // FPATAN
                        4 -> { // FXTRACT
                            val exp = if (st0 == 0.0) Double.NEGATIVE_INFINITY else Math.getExponent(st0).toDouble()
                            val sig = if (st0 == 0.0) st0 else Math.scalb(st0, -Math.getExponent(st0))
                            cpu.setSt(0, exp)
                            cpu.pushFpu(sig)
                        }
                        5 -> { val d = cpu.st(1); cpu.setSt(0, if (d != 0.0) Math.IEEEremainder(st0, d) else st0) } // FPREM1
                        6 -> cpu.fpuTop = (cpu.fpuTop - 1) and 7 // FDECSTP
                        7 -> cpu.fpuTop = (cpu.fpuTop + 1) and 7 // FINCSTP
                    }
                    7 -> when (m.rmReg) {
                        0 -> { val d = cpu.st(1); cpu.setSt(0, if (d != 0.0) st0 % d else st0) } // FPREM
                        1 -> { cpu.setSt(1, cpu.st(1) * kotlin.math.log2(1.0 + st0)); cpu.popFpu() } // FYL2XP1
                        2 -> cpu.setSt(0, kotlin.math.sqrt(st0)) // FSQRT
                        3 -> { // FSINCOS
                            cpu.setSt(0, kotlin.math.sin(st0))
                            cpu.pushFpu(kotlin.math.cos(st0))
                        }
                        4 -> cpu.setSt(0, kotlin.math.round(st0)) // FRNDINT
                        5 -> cpu.setSt(0, Math.scalb(st0, cpu.st(1).toInt())) // FSCALE
                        6 -> cpu.setSt(0, kotlin.math.sin(st0))  // FSIN
                        7 -> cpu.setSt(0, kotlin.math.cos(st0))  // FCOS
                    }
                }
                0xDA -> when {
                    m.reg == 0 -> if (cpu.getFlag(CpuState.FLAG_CF)) cpu.setSt(0, sti) // FCMOVB
                    m.reg == 1 -> if (cpu.getFlag(CpuState.FLAG_ZF)) cpu.setSt(0, sti) // FCMOVE
                    m.reg == 2 -> if (cpu.getFlag(CpuState.FLAG_CF) || cpu.getFlag(CpuState.FLAG_ZF)) cpu.setSt(0, sti) // FCMOVBE
                    m.reg == 3 -> if (cpu.getFlag(CpuState.FLAG_PF)) cpu.setSt(0, sti) // FCMOVU
                    m.reg == 5 && m.rmReg == 1 -> { // FUCOMPP
                        cpu.fpuStatus = fpuCompareStatus(st0, cpu.st(1))
                        cpu.popFpu(); cpu.popFpu()
                    }
                }
                0xDB -> when {
                    m.reg == 0 -> if (!cpu.getFlag(CpuState.FLAG_CF)) cpu.setSt(0, sti) // FCMOVNB
                    m.reg == 1 -> if (!cpu.getFlag(CpuState.FLAG_ZF)) cpu.setSt(0, sti) // FCMOVNE
                    m.reg == 2 -> if (!cpu.getFlag(CpuState.FLAG_CF) && !cpu.getFlag(CpuState.FLAG_ZF)) cpu.setSt(0, sti) // FCMOVNBE
                    m.reg == 3 -> if (!cpu.getFlag(CpuState.FLAG_PF)) cpu.setSt(0, sti) // FCMOVNU
                    m.reg == 4 && m.rmReg == 2 -> { // FNCLEX
                        cpu.fpuStatus = cpu.fpuStatus and 0x7F00
                    }
                    m.reg == 4 && m.rmReg == 3 -> { // FNINIT
                        cpu.fpuTop = 0
                        cpu.fpuStatus = 0
                        cpu.fpuControl = 0x037F
                    }
                    m.reg == 5 || m.reg == 6 -> { // FUCOMI / FCOMI
                        fpuCompareEflags(st0, sti)
                    }
                }
                0xDC -> when (m.reg) {
                    0 -> cpu.setSt(m.rmReg, sti + st0)
                    1 -> cpu.setSt(m.rmReg, sti * st0)
                    2 -> cpu.fpuStatus = fpuCompareStatus(st0, sti)
                    3 -> { cpu.fpuStatus = fpuCompareStatus(st0, sti); cpu.popFpu() }
                    4 -> cpu.setSt(m.rmReg, sti - st0)
                    5 -> cpu.setSt(m.rmReg, st0 - sti)
                    6 -> cpu.setSt(m.rmReg, sti / st0)
                    7 -> cpu.setSt(m.rmReg, st0 / sti)
                }
                0xDD -> when (m.reg) {
                    0 -> {} // FFREE ST(i)
                    2, 3 -> { // FST / FSTP ST(i)
                        cpu.setSt(m.rmReg, st0)
                        if (m.reg == 3) cpu.popFpu()
                    }
                    4, 5 -> { // FUCOM / FUCOMP ST(i)
                        cpu.fpuStatus = fpuCompareStatus(st0, sti)
                        if (m.reg == 5) cpu.popFpu()
                    }
                }
                0xDE -> {
                    when (m.reg) {
                        0 -> { cpu.setSt(m.rmReg, sti + st0); cpu.popFpu() } // FADDP
                        1 -> { cpu.setSt(m.rmReg, sti * st0); cpu.popFpu() } // FMULP
                        2 -> { cpu.fpuStatus = fpuCompareStatus(st0, sti); cpu.popFpu() } // FCOMP
                        3 -> { cpu.fpuStatus = fpuCompareStatus(st0, cpu.st(1)); cpu.popFpu(); cpu.popFpu() } // FCOMPP
                        4 -> { cpu.setSt(m.rmReg, st0 - sti); cpu.popFpu() } // FSUBRP
                        5 -> { cpu.setSt(m.rmReg, sti - st0); cpu.popFpu() } // FSUBP
                        6 -> { cpu.setSt(m.rmReg, st0 / sti); cpu.popFpu() } // FDIVRP
                        7 -> { cpu.setSt(m.rmReg, sti / st0); cpu.popFpu() } // FDIVP
                    }
                }
                0xDF -> {
                    if (m.reg == 4 && m.rmReg == 0) { // FNSTSW AX
                        cpu.setReg(CpuState.EAX, 2, cpu.fpuStatus)
                    } else if (m.reg == 5 || m.reg == 6) { // FUCOMIP / FCOMIP
                        fpuCompareEflags(st0, sti)
                        cpu.popFpu()
                    }
                }
            }
            return
        }

        // Memory FPU ops
        when (op) {
            0xD8 -> {
                val f32 = Float.fromBits(memory.readU32(m.effectiveAddress)).toDouble()
                when (m.reg) {
                    0 -> cpu.setSt(0, cpu.st(0) + f32)
                    1 -> cpu.setSt(0, cpu.st(0) * f32)
                    2, 3 -> {
                        cpu.fpuStatus = fpuCompareStatus(cpu.st(0), f32)
                        if (m.reg == 3) cpu.popFpu()
                    }
                    4 -> cpu.setSt(0, cpu.st(0) - f32)
                    5 -> cpu.setSt(0, f32 - cpu.st(0))
                    6 -> cpu.setSt(0, cpu.st(0) / f32)
                    7 -> cpu.setSt(0, f32 / cpu.st(0))
                }
            }
            0xD9 -> when (m.reg) {
                0 -> cpu.pushFpu(Float.fromBits(memory.readU32(m.effectiveAddress)).toDouble()) // FLD m32
                2 -> memory.writeU32(m.effectiveAddress, cpu.st(0).toFloat().toRawBits())
                3 -> memory.writeU32(m.effectiveAddress, cpu.popFpu().toFloat().toRawBits())
                5 -> cpu.fpuControl = memory.readU16(m.effectiveAddress) // FLDCW
                7 -> memory.writeU16(m.effectiveAddress, cpu.fpuControl) // FNSTCW
            }
            0xDA, 0xDE -> {
                val iv = (if (op == 0xDA) memory.readU32(m.effectiveAddress) else memory.readU16(m.effectiveAddress).toShort().toInt()).toDouble()
                when (m.reg) {
                    0 -> cpu.setSt(0, cpu.st(0) + iv)
                    1 -> cpu.setSt(0, cpu.st(0) * iv)
                    2, 3 -> {
                        cpu.fpuStatus = fpuCompareStatus(cpu.st(0), iv)
                        if (m.reg == 3) cpu.popFpu()
                    }
                    4 -> cpu.setSt(0, cpu.st(0) - iv)
                    5 -> cpu.setSt(0, iv - cpu.st(0))
                    6 -> cpu.setSt(0, cpu.st(0) / iv)
                    7 -> cpu.setSt(0, iv / cpu.st(0))
                }
            }
            0xDB -> when (m.reg) {
                0 -> cpu.pushFpu(memory.readU32(m.effectiveAddress).toDouble()) // FILD m32
                1 -> memory.writeU32(m.effectiveAddress, cpu.popFpu().toInt())   // FISTTP m32
                2 -> memory.writeU32(m.effectiveAddress, kotlin.math.round(cpu.st(0)).toInt())
                3 -> memory.writeU32(m.effectiveAddress, kotlin.math.round(cpu.popFpu()).toInt())
                5 -> cpu.pushFpu(readF80AsDouble(m.effectiveAddress))            // FLD m80
                7 -> writeDoubleAsF80(m.effectiveAddress, cpu.popFpu())          // FSTP m80
            }
            0xDC -> {
                val f64 = Double.fromBits(memory.readU64(m.effectiveAddress))
                when (m.reg) {
                    0 -> cpu.setSt(0, cpu.st(0) + f64)
                    1 -> cpu.setSt(0, cpu.st(0) * f64)
                    2, 3 -> {
                        cpu.fpuStatus = fpuCompareStatus(cpu.st(0), f64)
                        if (m.reg == 3) cpu.popFpu()
                    }
                    4 -> cpu.setSt(0, cpu.st(0) - f64)
                    5 -> cpu.setSt(0, f64 - cpu.st(0))
                    6 -> cpu.setSt(0, cpu.st(0) / f64)
                    7 -> cpu.setSt(0, f64 / cpu.st(0))
                }
            }
            0xDD -> when (m.reg) {
                0 -> cpu.pushFpu(Double.fromBits(memory.readU64(m.effectiveAddress))) // FLD m64
                1 -> memory.writeU64(m.effectiveAddress, cpu.popFpu().toLong())       // FISTTP m64
                2 -> memory.writeU64(m.effectiveAddress, cpu.st(0).toRawBits())
                3 -> memory.writeU64(m.effectiveAddress, cpu.popFpu().toRawBits())
                7 -> memory.writeU16(m.effectiveAddress, cpu.fpuStatus) // FNSTSW m16
            }
            0xDF -> when (m.reg) {
                0 -> cpu.pushFpu(memory.readU16(m.effectiveAddress).toShort().toDouble()) // FILD m16
                1 -> memory.writeU16(m.effectiveAddress, cpu.popFpu().toInt())            // FISTTP m16
                2 -> memory.writeU16(m.effectiveAddress, kotlin.math.round(cpu.st(0)).toInt())
                3 -> memory.writeU16(m.effectiveAddress, kotlin.math.round(cpu.popFpu()).toInt())
                5 -> cpu.pushFpu(memory.readU64(m.effectiveAddress).toDouble()) // FILD m64
                7 -> memory.writeU64(m.effectiveAddress, kotlin.math.round(cpu.popFpu()).toLong()) // FISTP m64
            }
        }
    }

    private fun readMem(addr: Long, sizeBytes: Int): Int = when (sizeBytes) {
        1 -> memory.readU8(addr)
        2 -> memory.readU16(addr)
        else -> memory.readU32(addr)
    }

    private fun writeMem(addr: Long, sizeBytes: Int, value: Int) {
        when (sizeBytes) {
            1 -> memory.writeU8(addr, value)
            2 -> memory.writeU16(addr, value)
            else -> memory.writeU32(addr, value)
        }
    }

    private fun aluAdd(a: Int, b: Int, sizeBytes: Int, carry: Int = 0): Int {
        val mask = maskLongForSize(sizeBytes)
        val ua = a.toLong() and mask
        val ub = b.toLong() and mask
        val sum = ua + ub + carry.toLong()
        val res = (sum and mask).toInt()
        val bits = sizeBytes * 8
        val signBit = 1L shl (bits - 1)
        val cf = (sum ushr bits) != 0L
        val of = (((ua xor sum) and (ub xor sum)) and signBit) != 0L
        val af = (((ua xor ub xor sum) and 0x10L) != 0L)
        cpu.setFlag(CpuState.FLAG_CF, cf)
        cpu.setFlag(CpuState.FLAG_OF, of)
        cpu.setFlag(CpuState.FLAG_AF, af)
        updateZSP(res, sizeBytes)
        return res
    }

    private fun aluSub(a: Int, b: Int, sizeBytes: Int, borrow: Int = 0): Int {
        val mask = maskLongForSize(sizeBytes)
        val ua = a.toLong() and mask
        val ub = b.toLong() and mask
        val diff = ua - ub - borrow.toLong()
        val res = (diff and mask).toInt()
        val bits = sizeBytes * 8
        val signBit = 1L shl (bits - 1)
        val cf = ua < (ub + borrow.toLong())
        val of = (((ua xor ub) and (ua xor diff)) and signBit) != 0L
        val af = (((ua xor ub xor diff) and 0x10L) != 0L)
        cpu.setFlag(CpuState.FLAG_CF, cf)
        cpu.setFlag(CpuState.FLAG_OF, of)
        cpu.setFlag(CpuState.FLAG_AF, af)
        updateZSP(res, sizeBytes)
        return res
    }

    private fun aluInc(a: Int, sizeBytes: Int): Int {
        val prevCf = cpu.getFlag(CpuState.FLAG_CF)
        val res = aluAdd(a, 1, sizeBytes)
        cpu.setFlag(CpuState.FLAG_CF, prevCf)
        return res
    }

    private fun aluDec(a: Int, sizeBytes: Int): Int {
        val prevCf = cpu.getFlag(CpuState.FLAG_CF)
        val res = aluSub(a, 1, sizeBytes)
        cpu.setFlag(CpuState.FLAG_CF, prevCf)
        return res
    }

    private fun updateFlagsLogic(res: Int, sizeBytes: Int): Int {
        val masked = res and maskForSize(sizeBytes)
        cpu.setFlag(CpuState.FLAG_CF, false)
        cpu.setFlag(CpuState.FLAG_OF, false)
        cpu.setFlag(CpuState.FLAG_AF, false)
        updateZSP(masked, sizeBytes)
        return masked
    }

    private fun updateZSP(res: Int, sizeBytes: Int) {
        val masked = res and maskForSize(sizeBytes)
        val signShift = sizeBytes * 8 - 1
        cpu.setFlag(CpuState.FLAG_ZF, masked == 0)
        cpu.setFlag(CpuState.FLAG_SF, ((masked ushr signShift) and 1) != 0)
        cpu.setFlag(CpuState.FLAG_PF, parityTable[masked and 0xFF])
    }

    private fun evalCondition(cc: Int): Boolean {
        val cf = cpu.getFlag(CpuState.FLAG_CF)
        val zf = cpu.getFlag(CpuState.FLAG_ZF)
        val sf = cpu.getFlag(CpuState.FLAG_SF)
        val of = cpu.getFlag(CpuState.FLAG_OF)
        val pf = cpu.getFlag(CpuState.FLAG_PF)
        return when (cc and 0xF) {
            0x0 -> of
            0x1 -> !of
            0x2 -> cf
            0x3 -> !cf
            0x4 -> zf
            0x5 -> !zf
            0x6 -> cf || zf
            0x7 -> !cf && !zf
            0x8 -> sf
            0x9 -> !sf
            0xA -> pf
            0xB -> !pf
            0xC -> sf != of
            0xD -> sf == of
            0xE -> zf || (sf != of)
            0xF -> !zf && (sf == of)
            else -> false
        }
    }

    private fun recordCall(retAddr: Long, target: Long) {
        cpu.pushCallFrame(retAddr, target, cpu.esp.toLong() and 0xFFFFFFFFL)
    }

    private fun maskForSize(sizeBytes: Int): Int = when (sizeBytes) {
        1 -> 0xFF
        2 -> 0xFFFF
        else -> -1
    }

    private fun maskLongForSize(sizeBytes: Int): Long = when (sizeBytes) {
        1 -> 0xFFL
        2 -> 0xFFFFL
        else -> 0xFFFFFFFFL
    }

    private fun signExtend(v: Int, sizeBytes: Int): Int = when (sizeBytes) {
        1 -> v.toByte().toInt()
        2 -> v.toShort().toInt()
        else -> v
    }

    private fun segOffset(): Long = when (segOverride) {
        0x64 -> cpu.fsBase
        0x65 -> cpu.gsBase
        else -> 0L
    }

    private fun hex32(v: Long): String = (v and 0xFFFFFFFFL).toString(16).uppercase().padStart(8, '0')
}
