package com.example.core.cpu

/**
 * IA-32 CPU architectural state: General Purpose Registers, EIP, EFLAGS,
 * Segment registers/bases (including FS -> TEB), x87 FPU stack, SSE XMM slots,
 * and execution telemetry.
 */
class CpuState {
    companion object {
        const val EAX = 0
        const val ECX = 1
        const val EDX = 2
        const val EBX = 3
        const val ESP = 4
        const val EBP = 5
        const val ESI = 6
        const val EDI = 7

        val REG32_NAMES = arrayOf("EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI")
        val REG16_NAMES = arrayOf("AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI")
        val REG8_NAMES = arrayOf("AL", "CL", "DL", "BL", "AH", "CH", "DH", "BH")

        const val FLAG_CF = 1 shl 0
        const val FLAG_PF = 1 shl 2
        const val FLAG_AF = 1 shl 4
        const val FLAG_ZF = 1 shl 6
        const val FLAG_SF = 1 shl 7
        const val FLAG_TF = 1 shl 8
        const val FLAG_IF = 1 shl 9
        const val FLAG_DF = 1 shl 10
        const val FLAG_OF = 1 shl 11
    }

    val regs = IntArray(8)
    var eip: Long = 0L
    var eflags: Int = 0x00000202 // IF=1, reserved bit 1=1

    // Segment selectors and base addresses
    var cs: Int = 0x001B
    var ds: Int = 0x0023
    var es: Int = 0x0023
    var ss: Int = 0x0023
    var fs: Int = 0x003B
    var gs: Int = 0x0000
    var fsBase: Long = 0x7FFDE000L
    var gsBase: Long = 0L

    // x87 FPU
    val fpuStack = DoubleArray(8)
    var fpuTop: Int = 0
    var fpuStatus: Int = 0
    var fpuControl: Int = 0x037F

    // SSE2 scalar/packed registers (2 doubles / 4 floats)
    val xmmLow = LongArray(8)
    val xmmHigh = LongArray(8)

    // Telemetry & Debug
    var cycles: Long = 0L
    var instructionsExecuted: Long = 0L
    var syscallsDispatched: Long = 0L
    var halted: Boolean = false
    var exitCode: Int? = null
    var faultMessage: String? = null
    var modifiedRegMask: Int = 0

    private val callRingRet = LongArray(64)
    private val callRingTarget = LongArray(64)
    private val callRingEsp = LongArray(64)
    private var callRingWriteIdx = 0
    private var callRingCount = 0

    data class CallFrame(
        val returnAddress: Long,
        val targetAddress: Long,
        val espAtCall: Long,
        val label: String
    )

    fun pushCallFrame(returnAddress: Long, targetAddress: Long, espAtCall: Long) {
        val idx = callRingWriteIdx
        callRingRet[idx] = returnAddress
        callRingTarget[idx] = targetAddress
        callRingEsp[idx] = espAtCall
        callRingWriteIdx = (idx + 1) and 63
        if (callRingCount < 64) callRingCount++
    }

    fun popCallFrame() {
        if (callRingCount > 0) {
            callRingWriteIdx = (callRingWriteIdx - 1) and 63
            callRingCount--
        }
    }

    var eax: Int
        get() = regs[EAX]
        set(value) { regs[EAX] = value; modifiedRegMask = modifiedRegMask or (1 shl EAX) }

    var ecx: Int
        get() = regs[ECX]
        set(value) { regs[ECX] = value; modifiedRegMask = modifiedRegMask or (1 shl ECX) }

    var edx: Int
        get() = regs[EDX]
        set(value) { regs[EDX] = value; modifiedRegMask = modifiedRegMask or (1 shl EDX) }

    var ebx: Int
        get() = regs[EBX]
        set(value) { regs[EBX] = value; modifiedRegMask = modifiedRegMask or (1 shl EBX) }

    var esp: Int
        get() = regs[ESP]
        set(value) { regs[ESP] = value; modifiedRegMask = modifiedRegMask or (1 shl ESP) }

    var ebp: Int
        get() = regs[EBP]
        set(value) { regs[EBP] = value; modifiedRegMask = modifiedRegMask or (1 shl EBP) }

    var esi: Int
        get() = regs[ESI]
        set(value) { regs[ESI] = value; modifiedRegMask = modifiedRegMask or (1 shl ESI) }

    var edi: Int
        get() = regs[EDI]
        set(value) { regs[EDI] = value; modifiedRegMask = modifiedRegMask or (1 shl EDI) }

    fun getReg(index: Int, sizeBytes: Int): Int = when (sizeBytes) {
        1 -> {
            if (index < 4) regs[index] and 0xFF
            else (regs[index - 4] ushr 8) and 0xFF
        }
        2 -> regs[index and 7] and 0xFFFF
        else -> regs[index and 7]
    }

    fun setReg(index: Int, sizeBytes: Int, value: Int) {
        when (sizeBytes) {
            1 -> {
                val baseIdx = index and 3
                if (index < 4) {
                    regs[baseIdx] = (regs[baseIdx] and 0xFFFFFF00.toInt()) or (value and 0xFF)
                } else {
                    regs[baseIdx] = (regs[baseIdx] and 0xFFFF00FF.toInt()) or ((value and 0xFF) shl 8)
                }
                modifiedRegMask = modifiedRegMask or (1 shl baseIdx)
            }
            2 -> {
                val idx = index and 7
                regs[idx] = (regs[idx] and 0xFFFF0000.toInt()) or (value and 0xFFFF)
                modifiedRegMask = modifiedRegMask or (1 shl idx)
            }
            else -> {
                val idx = index and 7
                regs[idx] = value
                modifiedRegMask = modifiedRegMask or (1 shl idx)
            }
        }
    }

    fun getFlag(flag: Int): Boolean = (eflags and flag) != 0

    fun setFlag(flag: Int, value: Boolean) {
        eflags = if (value) (eflags or flag) else (eflags and flag.inv())
    }

    fun pushFpu(v: Double) {
        fpuTop = (fpuTop - 1) and 7
        fpuStack[fpuTop] = v
    }

    fun popFpu(): Double {
        val v = fpuStack[fpuTop]
        fpuTop = (fpuTop + 1) and 7
        return v
    }

    fun st(i: Int): Double = fpuStack[(fpuTop + i) and 7]
    fun setSt(i: Int, v: Double) { fpuStack[(fpuTop + i) and 7] = v }

    fun reset(entryPoint: Long, stackTop: Long, tebAddress: Long) {
        regs.fill(0)
        regs[ESP] = stackTop.toInt()
        regs[EBP] = stackTop.toInt()
        eip = entryPoint and 0xFFFFFFFFL
        eflags = 0x00000202
        fsBase = tebAddress
        fpuStack.fill(0.0)
        fpuTop = 0
        fpuStatus = 0
        fpuControl = 0x037F
        xmmLow.fill(0L)
        xmmHigh.fill(0L)
        cycles = 0L
        instructionsExecuted = 0L
        syscallsDispatched = 0L
        halted = false
        exitCode = null
        faultMessage = null
        modifiedRegMask = 0
        callRingWriteIdx = 0
        callRingCount = 0
    }

    fun buildCallStackFrames(labelResolver: ((Long) -> String?)? = null): List<CallFrame> {
        val count = callRingCount
        if (count == 0) return emptyList()
        val list = ArrayList<CallFrame>(count)
        val start = (callRingWriteIdx - count) and 63
        for (i in 0 until count) {
            val idx = (start + i) and 63
            val target = callRingTarget[idx]
            val label = labelResolver?.invoke(target)
                ?: "sub_${(target and 0xFFFFFFFFL).toString(16).uppercase().padStart(8, '0')}"
            list.add(
                CallFrame(
                    returnAddress = callRingRet[idx],
                    targetAddress = target,
                    espAtCall = callRingEsp[idx],
                    label = label
                )
            )
        }
        return list
    }

    fun snapshot(
        includeCallStack: Boolean = true,
        labelResolver: ((Long) -> String?)? = null
    ): CpuSnapshot = CpuSnapshot(
        regs = regs.copyOf(),
        eip = eip,
        eflags = eflags,
        fsBase = fsBase,
        cycles = cycles,
        instructionsExecuted = instructionsExecuted,
        syscallsDispatched = syscallsDispatched,
        halted = halted,
        exitCode = exitCode,
        faultMessage = faultMessage,
        modifiedRegMask = modifiedRegMask,
        callStack = if (includeCallStack) buildCallStackFrames(labelResolver) else emptyList()
    )
}

data class CpuSnapshot(
    val regs: IntArray = IntArray(8),
    val eip: Long = 0L,
    val eflags: Int = 0x202,
    val fsBase: Long = 0x7FFDE000L,
    val cycles: Long = 0L,
    val instructionsExecuted: Long = 0L,
    val syscallsDispatched: Long = 0L,
    val halted: Boolean = false,
    val exitCode: Int? = null,
    val faultMessage: String? = null,
    val modifiedRegMask: Int = 0,
    val callStack: List<CpuState.CallFrame> = emptyList()
) {
    fun flag(mask: Int): Boolean = (eflags and mask) != 0

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is CpuSnapshot) return false
        return eip == other.eip &&
            eflags == other.eflags &&
            cycles == other.cycles &&
            instructionsExecuted == other.instructionsExecuted &&
            halted == other.halted &&
            exitCode == other.exitCode &&
            faultMessage == other.faultMessage &&
            regs.contentEquals(other.regs)
    }

    override fun hashCode(): Int {
        var result = regs.contentHashCode()
        result = 31 * result + eip.hashCode()
        result = 31 * result + eflags
        result = 31 * result + cycles.hashCode()
        return result
    }
}
