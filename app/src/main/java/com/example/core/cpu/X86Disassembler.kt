package com.example.core.cpu

import com.example.core.memory.VirtualMemory

data class DisasmInstruction(
    val address: Long,
    val byteLength: Int,
    val bytesHex: String,
    val mnemonic: String,
    val operands: String,
    val comment: String? = null
)

/**
 * Live IA-32 x86 Disassembler for the Debugger view.
 * Decodes instructions directly from VirtualMemory and annotates Win32 IAT calls.
 */
object X86Disassembler {

    private val CC_NAMES = arrayOf(
        "o", "no", "b", "ae", "e", "ne", "be", "a",
        "s", "ns", "p", "np", "l", "ge", "le", "g"
    )

    private val ALU_NAMES = arrayOf("add", "or", "adc", "sbb", "and", "sub", "xor", "cmp")
    private val SHIFT_NAMES = arrayOf("rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar")

    fun disassembleRange(
        memory: VirtualMemory,
        startAddress: Long,
        count: Int,
        resolveLabel: (Long) -> String?
    ): List<DisasmInstruction> {
        val out = ArrayList<DisasmInstruction>(count)
        var cursor = startAddress and 0xFFFFFFFFL
        for (i in 0 until count) {
            if (!memory.isMapped(cursor)) break
            val ins = decodeAt(memory, cursor, resolveLabel)
            out.add(ins)
            cursor = (cursor + ins.byteLength) and 0xFFFFFFFFL
        }
        return out
    }

    fun decodeAt(
        memory: VirtualMemory,
        address: Long,
        resolveLabel: (Long) -> String?
    ): DisasmInstruction {
        var pos = address and 0xFFFFFFFFL
        fun u8(): Int {
            val b = memory.readU8Safe(pos) ?: 0
            pos = (pos + 1) and 0xFFFFFFFFL
            return b
        }
        fun s8(): Int = u8().toByte().toInt()
        fun u16(): Int = u8() or (u8() shl 8)
        fun u32(): Int = u8() or (u8() shl 8) or (u8() shl 16) or (u8() shl 24)

        var opSize = 4
        var segPrefix = ""
        var repPrefix = ""
        var op = u8()
        var prefixes = 0
        while (prefixes < 4) {
            when (op) {
                0x66 -> { opSize = 2; op = u8(); prefixes++ }
                0x64 -> { segPrefix = "fs:"; op = u8(); prefixes++ }
                0x65 -> { segPrefix = "gs:"; op = u8(); prefixes++ }
                0xF2 -> { repPrefix = "repne "; op = u8(); prefixes++ }
                0xF3 -> { repPrefix = "rep "; op = u8(); prefixes++ }
                else -> break
            }
        }

        fun regName(r: Int, sz: Int = opSize): String = when (sz) {
            1 -> CpuState.REG8_NAMES[r and 7].lowercase()
            2 -> CpuState.REG16_NAMES[r and 7].lowercase()
            else -> CpuState.REG32_NAMES[r and 7].lowercase()
        }

        fun decodeRm(sz: Int = opSize): Pair<Int, String> {
            val modrm = u8()
            val mod = (modrm ushr 6) and 3
            val reg = (modrm ushr 3) and 7
            val rm = modrm and 7
            if (mod == 3) return reg to regName(rm, sz)

            val ptrPrefix = when (sz) {
                1 -> "byte ptr "
                2 -> "word ptr "
                else -> "dword ptr "
            }

            val expr = if (rm == 4) {
                val sib = u8()
                val scale = 1 shl ((sib ushr 6) and 3)
                val index = (sib ushr 3) and 7
                val base = sib and 7
                val sb = StringBuilder()
                if (base == 5 && mod == 0) {
                    sb.append(hex32(u32().toLong()))
                } else {
                    sb.append(regName(base, 4))
                }
                if (index != 4) {
                    sb.append("+").append(regName(index, 4))
                    if (scale > 1) sb.append("*$scale")
                }
                when (mod) {
                    1 -> sb.append(signedHex(s8()))
                    2 -> sb.append(signedHex(u32()))
                }
                sb.toString()
            } else if (rm == 5 && mod == 0) {
                hex32(u32().toLong())
            } else {
                val base = regName(rm, 4)
                when (mod) {
                    1 -> "$base${signedHex(s8())}"
                    2 -> "$base${signedHex(u32())}"
                    else -> base
                }
            }
            return reg to "$ptrPrefix$segPrefix[$expr]"
        }

        var mnemonic = "db"
        var operands = hex8(op)
        var comment: String? = null

        when (op) {
            in 0x00..0x3D -> {
                val kind = (op ushr 3) and 7
                val sub = op and 7
                if (sub <= 5) {
                    mnemonic = ALU_NAMES[kind]
                    when (sub) {
                        0 -> { val (r, rm) = decodeRm(1); operands = "$rm, ${regName(r, 1)}" }
                        1 -> { val (r, rm) = decodeRm(opSize); operands = "$rm, ${regName(r)}" }
                        2 -> { val (r, rm) = decodeRm(1); operands = "${regName(r, 1)}, $rm" }
                        3 -> { val (r, rm) = decodeRm(opSize); operands = "${regName(r)}, $rm" }
                        4 -> operands = "al, ${hex8(u8())}"
                        5 -> operands = "${regName(0)}, ${hex32((if (opSize == 2) u16() else u32()).toLong())}"
                    }
                }
            }
            0x0F -> {
                val op2 = u8()
                when (op2) {
                    0x31 -> { mnemonic = "rdtsc"; operands = "" }
                    0xA2 -> { mnemonic = "cpuid"; operands = "" }
                    in 0x40..0x4F -> { val (r, rm) = decodeRm(); mnemonic = "cmov${CC_NAMES[op2 and 0xF]}"; operands = "${regName(r)}, $rm" }
                    in 0x80..0x8F -> {
                        val rel = u32()
                        val tgt = (pos + rel.toLong()) and 0xFFFFFFFFL
                        mnemonic = "j${CC_NAMES[op2 and 0xF]}"
                        operands = hex32(tgt)
                        comment = resolveLabel(tgt)
                    }
                    in 0x90..0x9F -> { val (_, rm) = decodeRm(1); mnemonic = "set${CC_NAMES[op2 and 0xF]}"; operands = rm }
                    0xAF -> { val (r, rm) = decodeRm(); mnemonic = "imul"; operands = "${regName(r)}, $rm" }
                    0xB6 -> { val (r, rm) = decodeRm(1); mnemonic = "movzx"; operands = "${regName(r)}, $rm" }
                    0xB7 -> { val (r, rm) = decodeRm(2); mnemonic = "movzx"; operands = "${regName(r)}, $rm" }
                    0xBE -> { val (r, rm) = decodeRm(1); mnemonic = "movsx"; operands = "${regName(r)}, $rm" }
                    0xBF -> { val (r, rm) = decodeRm(2); mnemonic = "movsx"; operands = "${regName(r)}, $rm" }
                    in 0xC8..0xCF -> { mnemonic = "bswap"; operands = regName(op2 and 7, 4) }
                    else -> { mnemonic = "op0f"; operands = hex8(op2) }
                }
            }
            in 0x40..0x47 -> { mnemonic = "inc"; operands = regName(op and 7) }
            in 0x48..0x4F -> { mnemonic = "dec"; operands = regName(op and 7) }
            in 0x50..0x57 -> { mnemonic = "push"; operands = regName(op and 7) }
            in 0x58..0x5F -> { mnemonic = "pop"; operands = regName(op and 7) }
            0x60 -> { mnemonic = "pushad"; operands = "" }
            0x61 -> { mnemonic = "popad"; operands = "" }
            0x68 -> {
                val imm = (if (opSize == 2) u16() else u32()).toLong() and 0xFFFFFFFFL
                mnemonic = "push"
                operands = hex32(imm)
                val maybeStr = memory.readCString(imm, 32)
                if (maybeStr.length >= 2 && maybeStr.all { it.code in 32..126 }) {
                    comment = "\"$maybeStr\""
                }
            }
            0x6A -> { mnemonic = "push"; operands = hex8(s8() and 0xFF) }
            in 0x70..0x7F -> {
                val tgt = (pos + s8().toLong()) and 0xFFFFFFFFL
                mnemonic = "j${CC_NAMES[op and 0xF]}"
                operands = hex32(tgt)
            }
            0x80, 0x82 -> { val (g, rm) = decodeRm(1); mnemonic = ALU_NAMES[g]; operands = "$rm, ${hex8(u8())}" }
            0x81 -> { val (g, rm) = decodeRm(opSize); mnemonic = ALU_NAMES[g]; operands = "$rm, ${hex32((if (opSize == 2) u16() else u32()).toLong())}" }
            0x83 -> { val (g, rm) = decodeRm(opSize); mnemonic = ALU_NAMES[g]; operands = "$rm, ${signedValHex(s8())}" }
            0x84 -> { val (r, rm) = decodeRm(1); mnemonic = "test"; operands = "$rm, ${regName(r, 1)}" }
            0x85 -> { val (r, rm) = decodeRm(opSize); mnemonic = "test"; operands = "$rm, ${regName(r)}" }
            0x88 -> { val (r, rm) = decodeRm(1); mnemonic = "mov"; operands = "$rm, ${regName(r, 1)}" }
            0x89 -> { val (r, rm) = decodeRm(opSize); mnemonic = "mov"; operands = "$rm, ${regName(r)}" }
            0x8A -> { val (r, rm) = decodeRm(1); mnemonic = "mov"; operands = "${regName(r, 1)}, $rm" }
            0x8B -> { val (r, rm) = decodeRm(opSize); mnemonic = "mov"; operands = "${regName(r)}, $rm" }
            0x8D -> { val (r, rm) = decodeRm(opSize); mnemonic = "lea"; operands = "${regName(r)}, $rm" }
            0x90 -> { mnemonic = "nop"; operands = "" }
            0x99 -> { mnemonic = "cdq"; operands = "" }
            0xA4, 0xA5 -> { mnemonic = "${repPrefix}movs${if (op == 0xA4) "b" else "d"}"; operands = "" }
            0xAA, 0xAB -> { mnemonic = "${repPrefix}stos${if (op == 0xAA) "b" else "d"}"; operands = "" }
            in 0xB0..0xB7 -> { mnemonic = "mov"; operands = "${regName(op and 7, 1)}, ${hex8(u8())}" }
            in 0xB8..0xBF -> { mnemonic = "mov"; operands = "${regName(op and 7)}, ${hex32((if (opSize == 2) u16() else u32()).toLong())}" }
            0xC0, 0xC1 -> { val sz = if (op == 0xC0) 1 else opSize; val (g, rm) = decodeRm(sz); mnemonic = SHIFT_NAMES[g]; operands = "$rm, ${u8()}" }
            0xC2 -> { mnemonic = "ret"; operands = "${u16()}" }
            0xC3 -> { mnemonic = "ret"; operands = "" }
            0xC6 -> { val (_, rm) = decodeRm(1); mnemonic = "mov"; operands = "$rm, ${hex8(u8())}" }
            0xC7 -> { val (_, rm) = decodeRm(opSize); mnemonic = "mov"; operands = "$rm, ${hex32((if (opSize == 2) u16() else u32()).toLong())}" }
            0xC9 -> { mnemonic = "leave"; operands = "" }
            0xCC -> { mnemonic = "int3"; operands = "" }
            0xCD -> { mnemonic = "int"; operands = hex8(u8()) }
            0xE2 -> { val tgt = (pos + s8().toLong()) and 0xFFFFFFFFL; mnemonic = "loop"; operands = hex32(tgt) }
            0xE8 -> {
                val tgt = (pos + u32().toLong()) and 0xFFFFFFFFL
                mnemonic = "call"
                operands = hex32(tgt)
                comment = resolveLabel(tgt)
            }
            0xE9 -> {
                val tgt = (pos + u32().toLong()) and 0xFFFFFFFFL
                mnemonic = "jmp"
                operands = hex32(tgt)
                comment = resolveLabel(tgt)
            }
            0xEB -> {
                val tgt = (pos + s8().toLong()) and 0xFFFFFFFFL
                mnemonic = "jmp"
                operands = hex32(tgt)
            }
            0xF4 -> { mnemonic = "hlt"; operands = "" }
            0xF6, 0xF7 -> {
                val sz = if (op == 0xF6) 1 else opSize
                val (g, rm) = decodeRm(sz)
                mnemonic = when (g) { 0, 1 -> "test"; 2 -> "not"; 3 -> "neg"; 4 -> "mul"; 5 -> "imul"; 6 -> "div"; else -> "idiv" }
                operands = if (g <= 1) "$rm, ${hex32((if (sz == 1) u8() else u32()).toLong())}" else rm
            }
            0xFF -> {
                val (g, rm) = decodeRm(opSize)
                mnemonic = when (g) { 0 -> "inc"; 1 -> "dec"; 2 -> "call"; 4 -> "jmp"; 6 -> "push"; else -> "grp5" }
                operands = rm
                if ((g == 2 || g == 4) && rm.contains("[0x")) {
                    val hexPart = rm.substringAfter("[0x").substringBefore("]")
                    val ptrAddr = hexPart.toLongOrNull(16)
                    if (ptrAddr != null) {
                        val target = memory.readU32(ptrAddr).toLong() and 0xFFFFFFFFL
                        comment = resolveLabel(target)
                    }
                }
            }
        }

        val len = ((pos - address) and 0xFFFFFFFFL).toInt().coerceIn(1, 15)
        val raw = memory.dumpBytesSafe(address, len)
        val bytesHex = raw.joinToString(" ") { "%02X".format(it.toInt() and 0xFF) }

        return DisasmInstruction(
            address = address,
            byteLength = len,
            bytesHex = bytesHex,
            mnemonic = mnemonic,
            operands = operands,
            comment = comment
        )
    }

    private fun hex8(v: Int): String = "0x%02X".format(v and 0xFF)
    private fun hex32(v: Long): String = "0x%08X".format(v and 0xFFFFFFFFL)
    private fun signedHex(v: Int): String = if (v < 0) "-0x%X".format(-v) else "+0x%X".format(v)
    private fun signedValHex(v: Int): String = if (v < 0) "-0x%X".format(-v) else "0x%X".format(v)
}
