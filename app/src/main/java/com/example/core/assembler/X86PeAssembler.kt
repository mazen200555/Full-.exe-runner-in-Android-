package com.example.core.assembler

import java.io.ByteArrayOutputStream

/**
 * From-scratch two-pass IA-32 Assembler + Windows PE32 (.exe) Binary Emitter.
 *
 * Produces real, specification-compliant PE32 executables with:
 * - DOS MZ Header + Stub
 * - NT PE\0\0 + COFF + Optional Header (ImageBase 0x00400000)
 * - .text (0x1000) executable machine code
 * - .data (0x2000) initialized/zero data variables & strings
 * - .idata (0x3000) Import Directory Table, ILT, Hint/Names, and IAT
 */
object X86PeAssembler {

    data class AssembleResult(
        val peBytes: ByteArray,
        val codeSize: Int,
        val dataSize: Int,
        val importCount: Int,
        val listing: List<String>
    )

    class AssemblerException(message: String) : RuntimeException(message)

    private val REG32 = mapOf(
        "eax" to 0, "ecx" to 1, "edx" to 2, "ebx" to 3,
        "esp" to 4, "ebp" to 5, "esi" to 6, "edi" to 7
    )

    private val JCC_OP2 = mapOf(
        "jo" to 0x80, "jno" to 0x81, "jb" to 0x82, "jc" to 0x82, "jae" to 0x83, "jnc" to 0x83,
        "je" to 0x84, "jz" to 0x84, "jne" to 0x85, "jnz" to 0x85,
        "jbe" to 0x86, "jna" to 0x86, "ja" to 0x87, "jnbe" to 0x87,
        "js" to 0x88, "jns" to 0x89, "jp" to 0x8A, "jnp" to 0x8B,
        "jl" to 0x8C, "jnge" to 0x8C, "jge" to 0x8D, "jnl" to 0x8D,
        "jle" to 0x8E, "jng" to 0x8E, "jg" to 0x8F, "jnle" to 0x8F
    )

    private data class Fixup(
        val codeOffset: Int,
        val kind: FixupKind,
        val target: String,
        val dispAdd: Int = 0
    )

    private data class DataFixup(
        val dataOffset: Int,
        val target: String
    )

    private enum class FixupKind { REL32, ABS32, IAT32 }

    private val XMM_REG = mapOf(
        "xmm0" to 0, "xmm1" to 1, "xmm2" to 2, "xmm3" to 3,
        "xmm4" to 4, "xmm5" to 5, "xmm6" to 6, "xmm7" to 7
    )

    fun assembleToPe(source: String): AssembleResult {
        var subsystem = 3 // Console default (3), GUI (2)
        var inData = false
        val dataBuf = ByteArrayOutputStream()
        val dataLabels = LinkedHashMap<String, Int>()
        val dataFixups = mutableListOf<DataFixup>()
        val codeLines = mutableListOf<Pair<Int, String>>()

        val rawLines = source.lines()
        for ((idx, rawLine) in rawLines.withIndex()) {
            val line = stripComment(rawLine).trim()
            if (line.isEmpty()) continue

            val lower = line.lowercase()
            when {
                lower.startsWith(".subsystem") -> {
                    val arg = lower.removePrefix(".subsystem").trim()
                    subsystem = if (arg == "gui" || arg == "2") 2 else 3
                }
                lower == ".data" -> inData = true
                lower == ".code" || lower == ".text" -> inData = false
                inData -> parseDataLine(line, dataBuf, dataLabels, dataFixups, idx + 1)
                else -> codeLines.add((idx + 1) to line)
            }
        }

        // First collect all referenced Win32 imports across code lines
        val importsByDll = LinkedHashMap<String, LinkedHashSet<String>>()
        for ((_, line) in codeLines) {
            val regex = Regex("""\[([a-zA-Z0-9_.]+)!([a-zA-Z0-9_@]+)]""")
            for (m in regex.findAll(line)) {
                val dll = ensureDllExt(m.groupValues[1])
                val fn = m.groupValues[2]
                importsByDll.getOrPut(dll) { LinkedHashSet() }.add(fn)
            }
        }

        fun alignSec(v: Long): Long = ((v + 0xFFFL) / 0x1000L) * 0x1000L

        val imageBase = 0x00400000L
        val textRva = 0x1000L
        val estTextAlign = maxOf(0x1000L, alignSec(codeLines.size * 8L + 64L))
        val dataRva = textRva + estTextAlign
        val dataAlign = maxOf(0x1000L, alignSec(maxOf(1L, dataBuf.size().toLong())))
        val idataRva = dataRva + dataAlign

        // Build .idata section first so exact IAT VAs are known!
        val (idataBytes, iatVaMap) = buildImportSection(imageBase, idataRva, importsByDll)

        // Assemble .text section (Pass 1 + Fixups)
        val codeBuf = ByteArrayOutputStream()
        val codeLabels = LinkedHashMap<String, Int>()
        val fixups = mutableListOf<Fixup>()
        val listing = mutableListOf<String>()

        for ((lineNo, raw) in codeLines) {
            var line = raw
            while (true) {
                val colonIdx = findLabelColon(line)
                if (colonIdx < 0) break
                val lbl = line.substring(0, colonIdx).trim()
                if (lbl.isEmpty() || lbl.contains(' ') || lbl.contains('[')) break
                codeLabels[lbl] = codeBuf.size()
                line = line.substring(colonIdx + 1).trim()
                if (line.isEmpty()) break
            }
            if (line.isEmpty()) continue

            val startOff = codeBuf.size()
            encodeInstruction(lineNo, line, codeBuf, fixups)
            val endOff = codeBuf.size()
            val bytesStr = codeBuf.toByteArray().copyOfRange(startOff, endOff)
                .joinToString(" ") { "%02X".format(it.toInt() and 0xFF) }
            listing.add("0x%08X  %-20s  %s".format(imageBase + textRva + startOff, bytesStr, line))
        }

        val codeBytes = codeBuf.toByteArray()
        for (fx in fixups) {
            when (fx.kind) {
                FixupKind.REL32 -> {
                    val targetOff = codeLabels[fx.target]
                        ?: throw AssemblerException("Unknown branch target label '${fx.target}'")
                    val rel = targetOff - (fx.codeOffset + 4)
                    writeInt32Le(codeBytes, fx.codeOffset, rel)
                }
                FixupKind.ABS32 -> {
                    val va = when {
                        dataLabels.containsKey(fx.target) ->
                            (imageBase + dataRva + dataLabels[fx.target]!! + fx.dispAdd).toInt()
                        codeLabels.containsKey(fx.target) ->
                            (imageBase + textRva + codeLabels[fx.target]!! + fx.dispAdd).toInt()
                        else -> throw AssemblerException("Unknown symbol '${fx.target}'")
                    }
                    writeInt32Le(codeBytes, fx.codeOffset, va)
                }
                FixupKind.IAT32 -> {
                    val va = iatVaMap[fx.target]
                        ?: throw AssemblerException("Unknown import '${fx.target}'")
                    writeInt32Le(codeBytes, fx.codeOffset, va.toInt())
                }
            }
        }

        val dataBytes = dataBuf.toByteArray()
        for (df in dataFixups) {
            val va = when {
                dataLabels.containsKey(df.target) -> (imageBase + dataRva + dataLabels[df.target]!!).toInt()
                codeLabels.containsKey(df.target) -> (imageBase + textRva + codeLabels[df.target]!!).toInt()
                else -> throw AssemblerException("Unknown .data symbol '${df.target}'")
            }
            writeInt32Le(dataBytes, df.dataOffset, va)
        }

        val peBytes = packagePe32(
            imageBase = imageBase,
            subsystem = subsystem,
            textRva = textRva.toInt(),
            dataRva = dataRva.toInt(),
            idataRva = idataRva.toInt(),
            textBytes = codeBytes,
            dataBytes = dataBytes,
            idataBytes = idataBytes
        )

        return AssembleResult(
            peBytes = peBytes,
            codeSize = codeBytes.size,
            dataSize = dataBytes.size,
            importCount = iatVaMap.size,
            listing = listing
        )
    }

    private fun parseDataLine(
        line: String,
        out: ByteArrayOutputStream,
        labels: MutableMap<String, Int>,
        dataFixups: MutableList<DataFixup>,
        lineNo: Int
    ) {
        val trimmed = line.trim()
        if (trimmed.endsWith(":") && !trimmed.contains(' ') && !trimmed.contains('\t')) {
            labels[trimmed.dropLast(1)] = out.size()
            return
        }
        val parts = trimmed.split(Regex("\\s+"), limit = 2)
        if (parts.size < 2) throw AssemblerException("Line $lineNo: invalid .data directive '$line'")
        var first = parts[0]
        var rest = parts[1].trim()
        if (first.endsWith(":")) {
            first = first.dropLast(1)
            labels[first] = out.size()
        } else if (!setOf("db", "dw", "dd", "dq", "resb").contains(first.lowercase())) {
            labels[first] = out.size()
        } else {
            rest = line
        }

        val tokens = rest.split(Regex("\\s+"), limit = 2)
        if (tokens.size < 2) throw AssemblerException("Line $lineNo: expected data directive in '$line'")
        val kind = tokens[0].lowercase()
        val expr = tokens[1].trim()

        when (kind) {
            "db" -> {
                for (item in splitCommaRespectQuotes(expr)) {
                    val t = item.trim()
                    if (t.startsWith("\"") && t.endsWith("\"") && t.length >= 2) {
                        val unesc = unescapeString(t.substring(1, t.length - 1))
                        out.write(unesc.toByteArray(Charsets.UTF_8))
                    } else {
                        out.write(parseNum(t) and 0xFF)
                    }
                }
            }
            "dw" -> {
                for (item in splitCommaRespectQuotes(expr)) {
                    val v = parseNum(item.trim())
                    out.write(v and 0xFF)
                    out.write((v ushr 8) and 0xFF)
                }
            }
            "dd" -> {
                for (item in splitCommaRespectQuotes(expr)) {
                    val t = item.trim()
                    if (isNumberLiteral(t)) {
                        val v = parseNum(t)
                        out.write(v and 0xFF)
                        out.write((v ushr 8) and 0xFF)
                        out.write((v ushr 16) and 0xFF)
                        out.write((v ushr 24) and 0xFF)
                    } else {
                        dataFixups.add(DataFixup(out.size(), t))
                        repeat(4) { out.write(0) }
                    }
                }
            }
            "dq" -> {
                for (item in splitCommaRespectQuotes(expr)) {
                    val t = item.trim()
                    val bits = if (t.contains('.')) {
                        t.removeSuffix("f").removeSuffix("F").toDouble().toRawBits()
                    } else {
                        parseNum64(t)
                    }
                    for (b in 0 until 8) {
                        out.write(((bits ushr (b * 8)) and 0xFFL).toInt())
                    }
                }
            }
            "resb" -> {
                val n = parseNum(expr).coerceIn(0, 65536)
                repeat(n) { out.write(0) }
            }
            else -> throw AssemblerException("Line $lineNo: unsupported .data directive '$kind'")
        }
    }

    private fun encodeInstruction(
        lineNo: Int,
        line: String,
        out: ByteArrayOutputStream,
        fixups: MutableList<Fixup>
    ) {
        val spaceIdx = line.indexOfFirst { it.isWhitespace() }
        val mnemonic = (if (spaceIdx < 0) line else line.substring(0, spaceIdx)).lowercase()
        val opStr = if (spaceIdx < 0) "" else line.substring(spaceIdx + 1).trim()
        val ops = if (opStr.isEmpty()) emptyList() else splitOperands(opStr)

        fun emit8(v: Int) = out.write(v and 0xFF)
        fun emit32(v: Int) {
            out.write(v and 0xFF)
            out.write((v ushr 8) and 0xFF)
            out.write((v ushr 16) and 0xFF)
            out.write((v ushr 24) and 0xFF)
        }
        fun emitFixup32(kind: FixupKind, target: String, disp: Int = 0) {
            fixups.add(Fixup(out.size(), kind, target, disp))
            emit32(0)
        }

        when (mnemonic) {
            "nop" -> emit8(0x90)
            "ret" -> {
                if (ops.isEmpty()) emit8(0xC3)
                else {
                    val imm = parseNum(ops[0])
                    emit8(0xC2); emit8(imm and 0xFF); emit8((imm ushr 8) and 0xFF)
                }
            }
            "leave" -> emit8(0xC9)
            "cdq" -> emit8(0x99)
            "pushad" -> emit8(0x60)
            "popad" -> emit8(0x61)
            "int3" -> emit8(0xCC)
            "hlt" -> emit8(0xF4)
            "cpuid" -> { emit8(0x0F); emit8(0xA2) }
            "rdtsc" -> { emit8(0x0F); emit8(0x31) }

            "push" -> {
                val op = ops.singleOrNull() ?: throw AssemblerException("Line $lineNo: push expects 1 operand")
                val r = REG32[op.lowercase()]
                if (r != null) {
                    emit8(0x50 + r)
                } else if (op.startsWith("[") && op.endsWith("]")) {
                    emitModRmMem(0xFF, 6, op, out, fixups, lineNo)
                } else if (isNumberLiteral(op)) {
                    val v = parseNum(op)
                    if (v in -128..127) { emit8(0x6A); emit8(v) }
                    else { emit8(0x68); emit32(v) }
                } else {
                    emit8(0x68); emitFixup32(FixupKind.ABS32, op)
                }
            }
            "pop" -> {
                val op = ops.singleOrNull() ?: throw AssemblerException("Line $lineNo: pop expects 1 operand")
                val r = REG32[op.lowercase()]
                if (r != null) emit8(0x58 + r)
                else if (op.startsWith("[") && op.endsWith("]")) emitModRmMem(0x8F, 0, op, out, fixups, lineNo)
                else throw AssemblerException("Line $lineNo: invalid pop operand '$op'")
            }

            "inc" -> {
                val op = ops.single()
                val r = REG32[op.lowercase()]
                if (r != null) emit8(0x40 + r)
                else if (op.startsWith("[") && op.endsWith("]")) emitModRmMem(0xFF, 0, op, out, fixups, lineNo)
                else throw AssemblerException("Line $lineNo: inc expects register or [mem]")
            }
            "dec" -> {
                val op = ops.single()
                val r = REG32[op.lowercase()]
                if (r != null) emit8(0x48 + r)
                else if (op.startsWith("[") && op.endsWith("]")) emitModRmMem(0xFF, 1, op, out, fixups, lineNo)
                else throw AssemblerException("Line $lineNo: dec expects register or [mem]")
            }
            "not" -> emitGrp3(2, ops.single(), out, fixups, lineNo)
            "neg" -> emitGrp3(3, ops.single(), out, fixups, lineNo)
            "mul" -> emitGrp3(4, ops.single(), out, fixups, lineNo)
            "imul" -> {
                if (ops.size == 1) emitGrp3(5, ops[0], out, fixups, lineNo)
                else if (ops.size == 2) {
                    val dst = REG32[ops[0].lowercase()] ?: throw AssemblerException("Line $lineNo: imul dst must be reg")
                    val srcReg = REG32[ops[1].lowercase()]
                    emit8(0x0F); emit8(0xAF)
                    if (srcReg != null) emit8(0xC0 or (dst shl 3) or srcReg)
                    else emitModRmBody(dst, ops[1], out, fixups, lineNo)
                } else throw AssemblerException("Line $lineNo: unsupported imul form")
            }
            "div" -> emitGrp3(6, ops.single(), out, fixups, lineNo)
            "idiv" -> emitGrp3(7, ops.single(), out, fixups, lineNo)

            "call" -> {
                val target = ops.single()
                if (target.startsWith("[") && target.endsWith("]")) {
                    val inner = target.substring(1, target.length - 1).trim()
                    if (inner.contains('!')) {
                        val normImp = normalizeImportRef(inner)
                        emit8(0xFF); emit8(0x15)
                        emitFixup32(FixupKind.IAT32, normImp)
                    } else {
                        emitModRmMem(0xFF, 2, target, out, fixups, lineNo)
                    }
                } else {
                    val r = REG32[target.lowercase()]
                    if (r != null) {
                        emit8(0xFF); emit8(0xD0 or r)
                    } else {
                        emit8(0xE8)
                        emitFixup32(FixupKind.REL32, target)
                    }
                }
            }

            "jmp" -> {
                val target = ops.single()
                val r = REG32[target.lowercase()]
                if (r != null) {
                    emit8(0xFF); emit8(0xE0 or r)
                } else {
                    emit8(0xE9)
                    emitFixup32(FixupKind.REL32, target)
                }
            }

            in JCC_OP2 -> {
                val cc = JCC_OP2[mnemonic]!!
                emit8(0x0F); emit8(cc)
                emitFixup32(FixupKind.REL32, ops.single())
            }

            "lea" -> {
                if (ops.size != 2) throw AssemblerException("Line $lineNo: lea expects 2 operands")
                val dst = REG32[ops[0].lowercase()] ?: throw AssemblerException("Line $lineNo: lea dst must be reg")
                emitModRmMem(0x8D, dst, ops[1], out, fixups, lineNo)
            }

            "mov" -> {
                if (ops.size != 2) throw AssemblerException("Line $lineNo: mov expects 2 operands")
                val dst = ops[0].trim(); val src = ops[1].trim()
                val dstReg = REG32[dst.lowercase()]
                val srcReg = REG32[src.lowercase()]
                when {
                    dstReg != null && srcReg != null -> {
                        emit8(0x89); emit8(0xC0 or (srcReg shl 3) or dstReg)
                    }
                    dstReg != null && src.startsWith("[") && src.endsWith("]") -> {
                        emitModRmMem(0x8B, dstReg, src, out, fixups, lineNo)
                    }
                    dst.startsWith("[") && dst.endsWith("]") && srcReg != null -> {
                        emitModRmMem(0x89, srcReg, dst, out, fixups, lineNo)
                    }
                    dstReg != null -> {
                        emit8(0xB8 + dstReg)
                        if (isNumberLiteral(src)) emit32(parseNum(src))
                        else emitFixup32(FixupKind.ABS32, src)
                    }
                    dst.startsWith("[") && dst.endsWith("]") -> {
                        emitModRmMem(0xC7, 0, dst, out, fixups, lineNo)
                        if (isNumberLiteral(src)) emit32(parseNum(src))
                        else emitFixup32(FixupKind.ABS32, src)
                    }
                    else -> throw AssemblerException("Line $lineNo: unsupported mov '$line'")
                }
            }

            "add", "or", "adc", "sbb", "and", "sub", "xor", "cmp" -> {
                val aluKind = when (mnemonic) {
                    "add" -> 0; "or" -> 1; "adc" -> 2; "sbb" -> 3
                    "and" -> 4; "sub" -> 5; "xor" -> 6; else -> 7
                }
                if (ops.size != 2) throw AssemblerException("Line $lineNo: $mnemonic expects 2 operands")
                val dst = ops[0].trim(); val src = ops[1].trim()
                val dstReg = REG32[dst.lowercase()]
                val srcReg = REG32[src.lowercase()]
                when {
                    dstReg != null && srcReg != null -> {
                        emit8(aluKind * 8 + 1)
                        emit8(0xC0 or (srcReg shl 3) or dstReg)
                    }
                    dstReg != null && src.startsWith("[") && src.endsWith("]") -> {
                        emitModRmMem(aluKind * 8 + 3, dstReg, src, out, fixups, lineNo)
                    }
                    dst.startsWith("[") && dst.endsWith("]") && srcReg != null -> {
                        emitModRmMem(aluKind * 8 + 1, srcReg, dst, out, fixups, lineNo)
                    }
                    dstReg != null && isNumberLiteral(src) -> {
                        val imm = parseNum(src)
                        if (imm in -128..127) {
                            emit8(0x83); emit8(0xC0 or (aluKind shl 3) or dstReg); emit8(imm)
                        } else {
                            emit8(0x81); emit8(0xC0 or (aluKind shl 3) or dstReg); emit32(imm)
                        }
                    }
                    dst.startsWith("[") && dst.endsWith("]") && isNumberLiteral(src) -> {
                        val imm = parseNum(src)
                        if (imm in -128..127) {
                            emitModRmMem(0x83, aluKind, dst, out, fixups, lineNo)
                            emit8(imm)
                        } else {
                            emitModRmMem(0x81, aluKind, dst, out, fixups, lineNo)
                            emit32(imm)
                        }
                    }
                    else -> throw AssemblerException("Line $lineNo: unsupported $mnemonic '$line'")
                }
            }

            "test" -> {
                if (ops.size != 2) throw AssemblerException("Line $lineNo: test expects 2 operands")
                val d = REG32[ops[0].lowercase()]
                val s = REG32[ops[1].lowercase()]
                if (d != null && s != null) {
                    emit8(0x85); emit8(0xC0 or (s shl 3) or d)
                } else if (d != null && isNumberLiteral(ops[1])) {
                    emit8(0xF7); emit8(0xC0 or d); emit32(parseNum(ops[1]))
                } else throw AssemblerException("Line $lineNo: unsupported test '$line'")
            }

            "shl", "sal", "shr", "sar", "rol", "ror" -> {
                val kind = when (mnemonic) {
                    "rol" -> 0; "ror" -> 1; "shl", "sal" -> 4; "shr" -> 5; else -> 7
                }
                val dstReg = REG32[ops[0].lowercase()] ?: throw AssemblerException("Line $lineNo: shift dst must be reg")
                val cnt = ops[1].lowercase()
                if (cnt == "cl") {
                    emit8(0xD3); emit8(0xC0 or (kind shl 3) or dstReg)
                } else {
                    emit8(0xC1); emit8(0xC0 or (kind shl 3) or dstReg); emit8(parseNum(cnt))
                }
            }

            "movss" -> {
                if (ops.size != 2) throw AssemblerException("Line $lineNo: movss expects 2 operands")
                val dstX = XMM_REG[ops[0].lowercase()]
                val srcX = XMM_REG[ops[1].lowercase()]
                emit8(0xF3); emit8(0x0F)
                when {
                    dstX != null && srcX != null -> { emit8(0x10); emit8(0xC0 or (dstX shl 3) or srcX) }
                    dstX != null -> emitModRmMem(0x10, dstX, ops[1], out, fixups, lineNo)
                    srcX != null -> emitModRmMem(0x11, srcX, ops[0], out, fixups, lineNo)
                    else -> throw AssemblerException("Line $lineNo: invalid movss operands")
                }
            }

            "addss", "mulss", "subss", "divss" -> {
                if (ops.size != 2) throw AssemblerException("Line $lineNo: $mnemonic expects 2 operands")
                val dstX = XMM_REG[ops[0].lowercase()] ?: throw AssemblerException("Line $lineNo: $mnemonic dst must be xmm")
                val srcX = XMM_REG[ops[1].lowercase()]
                val op2 = when (mnemonic) { "addss" -> 0x58; "mulss" -> 0x59; "subss" -> 0x5C; else -> 0x5E }
                emit8(0xF3); emit8(0x0F); emit8(op2)
                if (srcX != null) emit8(0xC0 or (dstX shl 3) or srcX)
                else emitModRmBody(dstX, ops[1], out, fixups, lineNo)
            }

            "cvtsi2ss" -> {
                if (ops.size != 2) throw AssemblerException("Line $lineNo: cvtsi2ss expects 2 operands")
                val dstX = XMM_REG[ops[0].lowercase()] ?: throw AssemblerException("Line $lineNo: cvtsi2ss dst must be xmm")
                val srcR = REG32[ops[1].lowercase()]
                emit8(0xF3); emit8(0x0F); emit8(0x2A)
                if (srcR != null) emit8(0xC0 or (dstX shl 3) or srcR)
                else emitModRmBody(dstX, ops[1], out, fixups, lineNo)
            }

            "cvttss2si" -> {
                if (ops.size != 2) throw AssemblerException("Line $lineNo: cvttss2si expects 2 operands")
                val dstR = REG32[ops[0].lowercase()] ?: throw AssemblerException("Line $lineNo: cvttss2si dst must be reg32")
                val srcX = XMM_REG[ops[1].lowercase()]
                emit8(0xF3); emit8(0x0F); emit8(0x2C)
                if (srcX != null) emit8(0xC0 or (dstR shl 3) or srcX)
                else emitModRmBody(dstR, ops[1], out, fixups, lineNo)
            }

            else -> throw AssemblerException("Line $lineNo: unknown instruction '$mnemonic'")
        }
    }

    private fun emitGrp3(
        subOp: Int,
        operand: String,
        out: ByteArrayOutputStream,
        fixups: MutableList<Fixup>,
        lineNo: Int
    ) {
        val r = REG32[operand.lowercase()]
        if (r != null) {
            out.write(0xF7)
            out.write(0xC0 or (subOp shl 3) or r)
        } else {
            emitModRmMem(0xF7, subOp, operand, out, fixups, lineNo)
        }
    }

    private fun emitModRmMem(
        opcode: Int,
        regField: Int,
        memOperand: String,
        out: ByteArrayOutputStream,
        fixups: MutableList<Fixup>,
        lineNo: Int
    ) {
        out.write(opcode)
        emitModRmBody(regField, memOperand, out, fixups, lineNo)
    }

    private fun emitModRmBody(
        regField: Int,
        memOperand: String,
        out: ByteArrayOutputStream,
        fixups: MutableList<Fixup>,
        lineNo: Int
    ) {
        val trimmed = memOperand.trim()
        if (!trimmed.startsWith("[") || !trimmed.endsWith("]")) {
            throw AssemblerException("Line $lineNo: expected memory operand '[...]', got '$memOperand'")
        }
        val inner = trimmed.substring(1, trimmed.length - 1).trim()
        if (inner.contains('!')) {
            out.write((0 shl 6) or (regField shl 3) or 5)
            fixups.add(Fixup(out.size(), FixupKind.IAT32, normalizeImportRef(inner)))
            repeat(4) { out.write(0) }
            return
        }

        // Check if pure register or register + disp
        val plusParts = inner.replace("-", "+-").split("+").map { it.trim() }.filter { it.isNotEmpty() }
        val baseReg = REG32[plusParts[0].lowercase()]
        if (baseReg == null) {
            // [label] or [label+offset] or [0x1234]
            out.write((0 shl 6) or (regField shl 3) or 5)
            val disp = if (plusParts.size > 1) parseNum(plusParts[1]) else 0
            if (isNumberLiteral(plusParts[0])) {
                val addr = parseNum(plusParts[0]) + disp
                out.write(addr and 0xFF); out.write((addr ushr 8) and 0xFF)
                out.write((addr ushr 16) and 0xFF); out.write((addr ushr 24) and 0xFF)
            } else {
                fixups.add(Fixup(out.size(), FixupKind.ABS32, plusParts[0], disp))
                repeat(4) { out.write(0) }
            }
            return
        }

        val disp = if (plusParts.size > 1) parseNum(plusParts[1]) else 0
        if (disp == 0 && baseReg != 5) {
            if (baseReg == 4) { // ESP needs SIB
                out.write((0 shl 6) or (regField shl 3) or 4)
                out.write(0x24)
            } else {
                out.write((0 shl 6) or (regField shl 3) or baseReg)
            }
        } else if (disp in -128..127) {
            if (baseReg == 4) {
                out.write((1 shl 6) or (regField shl 3) or 4)
                out.write(0x24)
            } else {
                out.write((1 shl 6) or (regField shl 3) or baseReg)
            }
            out.write(disp and 0xFF)
        } else {
            if (baseReg == 4) {
                out.write((2 shl 6) or (regField shl 3) or 4)
                out.write(0x24)
            } else {
                out.write((2 shl 6) or (regField shl 3) or baseReg)
            }
            out.write(disp and 0xFF); out.write((disp ushr 8) and 0xFF)
            out.write((disp ushr 16) and 0xFF); out.write((disp ushr 24) and 0xFF)
        }
    }

    private fun buildImportSection(
        imageBase: Long,
        idataRva: Long,
        importsByDll: Map<String, Set<String>>
    ): Pair<ByteArray, Map<String, Long>> {
        if (importsByDll.isEmpty()) return ByteArray(16) to emptyMap()

        val idata = ByteArrayOutputStream()
        val dllCount = importsByDll.size
        val dirSize = (dllCount + 1) * 20
        // Reserve space for Import Directory Table
        repeat(dirSize) { idata.write(0) }

        val dirEntries = ByteArray(dirSize)
        val iatVaMap = LinkedHashMap<String, Long>()
        var dllIdx = 0

        for ((dll, funcs) in importsByDll) {
            val iltOffset = idata.size()
            val iltSize = (funcs.size + 1) * 4
            repeat(iltSize) { idata.write(0) }

            val iatOffset = idata.size()
            repeat(iltSize) { idata.write(0) }

            val dllNameOffset = idata.size()
            idata.write(dll.toByteArray(Charsets.US_ASCII))
            idata.write(0)

            val funcRvas = ArrayList<Int>(funcs.size)
            for ((fIdx, fn) in funcs.withIndex()) {
                val hintOffset = idata.size()
                idata.write(0); idata.write(0) // Hint u16
                idata.write(fn.toByteArray(Charsets.US_ASCII))
                idata.write(0)
                if (idata.size() % 2 != 0) idata.write(0)

                val hintRva = (idataRva + hintOffset).toInt()
                funcRvas.add(hintRva)
                val iatVa = imageBase + idataRva + iatOffset + fIdx * 4L
                iatVaMap["$dll!$fn"] = iatVa
            }

            // Write Directory Entry
            val dOff = dllIdx * 20
            writeInt32Le(dirEntries, dOff + 0, (idataRva + iltOffset).toInt())
            writeInt32Le(dirEntries, dOff + 12, (idataRva + dllNameOffset).toInt())
            writeInt32Le(dirEntries, dOff + 16, (idataRva + iatOffset).toInt())

            // Patch ILT and IAT bytes after accumulating
            val cur = idata.toByteArray()
            for ((fIdx, rva) in funcRvas.withIndex()) {
                writeInt32Le(cur, iltOffset + fIdx * 4, rva)
                writeInt32Le(cur, iatOffset + fIdx * 4, rva)
            }
            idata.reset()
            idata.write(cur)
            dllIdx++
        }

        val finalBytes = idata.toByteArray()
        System.arraycopy(dirEntries, 0, finalBytes, 0, dirSize)
        return finalBytes to iatVaMap
    }

    private fun packagePe32(
        imageBase: Long,
        subsystem: Int,
        textRva: Int,
        dataRva: Int,
        idataRva: Int,
        textBytes: ByteArray,
        dataBytes: ByteArray,
        idataBytes: ByteArray
    ): ByteArray {
        val fileAlign = 0x200
        val secAlign = 0x1000
        val headerSize = 0x200

        fun alignUp(v: Int, align: Int): Int = ((v + align - 1) / align) * align

        val textRawSize = alignUp(maxOf(1, textBytes.size), fileAlign)
        val dataRawSize = alignUp(maxOf(1, dataBytes.size), fileAlign)
        val idataRawSize = alignUp(maxOf(1, idataBytes.size), fileAlign)
        val sizeOfImage = alignUp(idataRva + maxOf(1, idataBytes.size), secAlign)

        val textFileOff = headerSize
        val dataFileOff = textFileOff + textRawSize
        val idataFileOff = dataFileOff + dataRawSize
        val totalFileSize = idataFileOff + idataRawSize

        val pe = ByteArray(totalFileSize)

        // DOS Header
        pe[0] = 'M'.code.toByte(); pe[1] = 'Z'.code.toByte()
        writeInt32Le(pe, 0x3C, 0x80) // e_lfanew

        // DOS Stub message
        val dosMsg = "This program requires Win32 (ExeCore x86).\r\n$"
        System.arraycopy(dosMsg.toByteArray(Charsets.US_ASCII), 0, pe, 0x40, dosMsg.length)

        // NT Signature
        val nt = 0x80
        pe[nt] = 'P'.code.toByte(); pe[nt + 1] = 'E'.code.toByte()

        // COFF Header (20 bytes at nt + 4)
        val coff = nt + 4
        writeU16Le(pe, coff + 0, 0x014C) // IMAGE_FILE_MACHINE_I386
        writeU16Le(pe, coff + 2, 3)      // 3 sections
        writeInt32Le(pe, coff + 4, (System.currentTimeMillis() / 1000L).toInt())
        writeU16Le(pe, coff + 16, 0xE0)  // SizeOfOptionalHeader (224 bytes)
        writeU16Le(pe, coff + 18, 0x0103) // EXECUTABLE_IMAGE | 32BIT_MACHINE

        // Optional Header PE32 (at coff + 20)
        val opt = coff + 20
        writeU16Le(pe, opt + 0, 0x010B) // PE32
        pe[opt + 2] = 14; pe[opt + 3] = 0
        writeInt32Le(pe, opt + 4, textRawSize)
        writeInt32Le(pe, opt + 8, dataRawSize + idataRawSize)
        writeInt32Le(pe, opt + 16, textRva) // AddressOfEntryPoint
        writeInt32Le(pe, opt + 20, textRva) // BaseOfCode
        writeInt32Le(pe, opt + 24, dataRva) // BaseOfData
        writeInt32Le(pe, opt + 28, imageBase.toInt())
        writeInt32Le(pe, opt + 32, secAlign)
        writeInt32Le(pe, opt + 36, fileAlign)
        writeU16Le(pe, opt + 40, 6); writeU16Le(pe, opt + 48, 6)
        writeInt32Le(pe, opt + 56, sizeOfImage) // SizeOfImage
        writeInt32Le(pe, opt + 60, headerSize)
        writeU16Le(pe, opt + 68, subsystem)
        writeInt32Le(pe, opt + 72, 0x100000) // StackReserve
        writeInt32Le(pe, opt + 76, 0x10000)  // StackCommit
        writeInt32Le(pe, opt + 80, 0x100000)
        writeInt32Le(pe, opt + 84, 0x10000)
        writeInt32Le(pe, opt + 92, 16)       // NumberOfRvaAndSizes

        // DataDirectory[1] = Import Table at opt + 96 + 8
        writeInt32Le(pe, opt + 104, idataRva)
        writeInt32Le(pe, opt + 108, idataBytes.size)

        // Section Headers (at opt + 224)
        val secBase = opt + 224
        writeSectionHeader(pe, secBase + 0, ".text", maxOf(1, textBytes.size), textRva, textRawSize, textFileOff, 0x60000020)
        writeSectionHeader(pe, secBase + 40, ".data", maxOf(1, dataBytes.size), dataRva, dataRawSize, dataFileOff, 0xC0000040.toInt())
        writeSectionHeader(pe, secBase + 80, ".idata", maxOf(1, idataBytes.size), idataRva, idataRawSize, idataFileOff, 0xC0000040.toInt())

        // Copy section payloads
        System.arraycopy(textBytes, 0, pe, textFileOff, textBytes.size)
        System.arraycopy(dataBytes, 0, pe, dataFileOff, dataBytes.size)
        System.arraycopy(idataBytes, 0, pe, idataFileOff, idataBytes.size)
        return pe
    }

    private fun writeSectionHeader(
        pe: ByteArray, off: Int, name: String,
        vSize: Int, vAddr: Int, rawSize: Int, rawPtr: Int, chars: Int
    ) {
        val nb = name.toByteArray(Charsets.US_ASCII)
        System.arraycopy(nb, 0, pe, off, minOf(8, nb.size))
        writeInt32Le(pe, off + 8, vSize)
        writeInt32Le(pe, off + 12, vAddr)
        writeInt32Le(pe, off + 16, rawSize)
        writeInt32Le(pe, off + 20, rawPtr)
        writeInt32Le(pe, off + 36, chars)
    }

    private fun ensureDllExt(name: String): String {
        val l = name.lowercase()
        return if (l.endsWith(".dll")) l else "$l.dll"
    }

    private fun normalizeImportRef(inner: String): String {
        val parts = inner.split('!', limit = 2)
        return "${ensureDllExt(parts[0])}!${parts[1]}"
    }

    private fun stripComment(line: String): String {
        var inQuotes = false
        for (i in line.indices) {
            val c = line[i]
            if (c == '"' && (i == 0 || line[i - 1] != '\\')) inQuotes = !inQuotes
            else if (c == ';' && !inQuotes) return line.substring(0, i)
        }
        return line
    }

    private fun findLabelColon(line: String): Int {
        var inQuotes = false
        for (i in line.indices) {
            val c = line[i]
            if (c == '"') inQuotes = !inQuotes
            else if (c == ':' && !inQuotes) return i
        }
        return -1
    }

    private fun splitOperands(s: String): List<String> = splitCommaRespectQuotes(s).map { it.trim() }

    private fun splitCommaRespectQuotes(s: String): List<String> {
        val out = mutableListOf<String>()
        var inQuotes = false
        var start = 0
        for (i in s.indices) {
            val c = s[i]
            if (c == '"' && (i == 0 || s[i - 1] != '\\')) inQuotes = !inQuotes
            else if (c == ',' && !inQuotes) {
                out.add(s.substring(start, i))
                start = i + 1
            }
        }
        out.add(s.substring(start))
        return out
    }

    private fun unescapeString(s: String): String {
        val sb = StringBuilder()
        var i = 0
        while (i < s.length) {
            if (s[i] == '\\' && i + 1 < s.length) {
                when (s[i + 1]) {
                    'n' -> sb.append('\n')
                    'r' -> sb.append('\r')
                    't' -> sb.append('\t')
                    '0' -> sb.append('\u0000')
                    '\\' -> sb.append('\\')
                    '"' -> sb.append('"')
                    else -> sb.append(s[i + 1])
                }
                i += 2
            } else {
                sb.append(s[i++])
            }
        }
        return sb.toString()
    }

    private fun isNumberLiteral(s: String): Boolean {
        val t = s.trim().lowercase()
        if (t.isEmpty()) return false
        return t.startsWith("0x") ||
            t.startsWith("-0x") ||
            t[0].isDigit() ||
            (t[0] == '-' && t.length > 1 && t[1].isDigit())
    }

    private fun parseNum(s: String): Int {
        val t = s.trim().lowercase()
        return when {
            t.startsWith("0x") -> t.substring(2).toLong(16).toInt()
            t.startsWith("-0x") -> -t.substring(3).toLong(16).toInt()
            t.endsWith("f") && (t.contains('.') || (t.length > 1 && t[0].isDigit()) || t.startsWith("-")) ->
                t.dropLast(1).toFloat().toRawBits()
            t.contains('.') -> t.toFloat().toRawBits()
            t.endsWith("h") -> t.dropLast(1).toLong(16).toInt()
            else -> t.toLong().toInt()
        }
    }

    private fun parseNum64(s: String): Long {
        val t = s.trim().lowercase()
        return when {
            t.startsWith("0x") -> t.substring(2).toLong(16)
            t.startsWith("-0x") -> -t.substring(3).toLong(16)
            t.endsWith("h") -> t.dropLast(1).toLong(16)
            else -> t.toLong()
        }
    }

    private fun writeU16Le(b: ByteArray, off: Int, v: Int) {
        b[off] = (v and 0xFF).toByte()
        b[off + 1] = ((v ushr 8) and 0xFF).toByte()
    }

    private fun writeInt32Le(b: ByteArray, off: Int, v: Int) {
        b[off] = (v and 0xFF).toByte()
        b[off + 1] = ((v ushr 8) and 0xFF).toByte()
        b[off + 2] = ((v ushr 16) and 0xFF).toByte()
        b[off + 3] = ((v ushr 24) and 0xFF).toByte()
    }
}
