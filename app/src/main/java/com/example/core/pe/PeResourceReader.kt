package com.example.core.pe

import com.example.core.memory.VirtualMemory

/**
 * Portable Executable (.rsrc / DataDirectory[2]) parser for Windows GUI resources:
 * - RT_STRING (6) string tables (LoadStringA/W)
 * - RT_DIALOG (5) DLGTEMPLATE & DLGTEMPLATEEX (DialogBoxParam / CreateDialogParam)
 * - Generic resource lookup (FindResource / FindResourceEx / LoadResource / LockResource)
 */
object PeResourceReader {

    const val RT_CURSOR = 1
    const val RT_BITMAP = 2
    const val RT_ICON = 3
    const val RT_MENU = 4
    const val RT_DIALOG = 5
    const val RT_STRING = 6
    const val RT_RCDATA = 10
    const val RT_VERSION = 16
    const val RT_MANIFEST = 24

    data class ResourceData(
        val dataVa: Long,
        val size: Int,
        val codePage: Int
    )

    data class DialogItem(
        val id: Int,
        val className: String,
        val title: String,
        val style: Int,
        val exStyle: Int,
        val x: Int,
        val y: Int,
        val w: Int,
        val h: Int
    )

    data class ParsedDialog(
        val title: String,
        val style: Int,
        val exStyle: Int,
        val x: Int,
        val y: Int,
        val w: Int,
        val h: Int,
        val items: List<DialogItem>
    )

    sealed class ResourceKey {
        data class Id(val id: Int) : ResourceKey()
        data class Name(val name: String) : ResourceKey()

        companion object {
            fun fromWin32Param(memory: VirtualMemory, param: Long): ResourceKey {
                val u = param and 0xFFFFFFFFL
                return if (u < 0x10000L) {
                    Id(u.toInt())
                } else {
                    val str = memory.readWString(u)
                    if (str.startsWith("#")) {
                        val parsed = str.substring(1).toIntOrNull()
                        if (parsed != null) return Id(parsed)
                    }
                    Name(str.uppercase())
                }
            }

            fun fromWin32ParamAnsi(memory: VirtualMemory, param: Long): ResourceKey {
                val u = param and 0xFFFFFFFFL
                return if (u < 0x10000L) {
                    Id(u.toInt())
                } else {
                    val str = memory.readCString(u)
                    if (str.startsWith("#")) {
                        val parsed = str.substring(1).toIntOrNull()
                        if (parsed != null) return Id(parsed)
                    }
                    Name(str.uppercase())
                }
            }
        }
    }

    fun getResourceDirectoryVa(image: LoadedPeImage): Long? {
        val dir = image.parsed.optionalHeader.dataDirectories.getOrNull(2) ?: return null
        if (dir.virtualAddress == 0L || dir.size == 0L) return null
        val va = image.actualImageBase + dir.virtualAddress
        return if (memoryMappedCheck(image, dir.virtualAddress)) va else null
    }

    private fun memoryMappedCheck(image: LoadedPeImage, rva: Long): Boolean {
        return rva > 0L && rva < image.parsed.optionalHeader.sizeOfImage
    }

    fun findResource(
        memory: VirtualMemory,
        image: LoadedPeImage,
        type: ResourceKey,
        name: ResourceKey,
        langId: Int = 0
    ): ResourceData? {
        val rsrcBase = getResourceDirectoryVa(image) ?: return null
        if (!memory.isMapped(rsrcBase)) return null

        val typeEntryOffset = findChildOffset(memory, rsrcBase, rsrcBase, type) ?: return null
        if ((typeEntryOffset and 0x80000000L) == 0L) return null
        val nameDirVa = rsrcBase + (typeEntryOffset and 0x7FFFFFFFL)

        val nameEntryOffset = findChildOffset(memory, rsrcBase, nameDirVa, name) ?: return null
        if ((nameEntryOffset and 0x80000000L) == 0L) return null
        val langDirVa = rsrcBase + (nameEntryOffset and 0x7FFFFFFFL)

        val dataEntryOffset = if (langId != 0) {
            findChildOffset(memory, rsrcBase, langDirVa, ResourceKey.Id(langId))
                ?: findChildOffset(memory, rsrcBase, langDirVa, ResourceKey.Id(0x0409))
                ?: findChildOffset(memory, rsrcBase, langDirVa, ResourceKey.Id(0x0009))
                ?: findChildOffset(memory, rsrcBase, langDirVa, ResourceKey.Id(0x0000))
                ?: firstChildOffset(memory, langDirVa)
        } else {
            findChildOffset(memory, rsrcBase, langDirVa, ResourceKey.Id(0x0409))
                ?: findChildOffset(memory, rsrcBase, langDirVa, ResourceKey.Id(0x0009))
                ?: findChildOffset(memory, rsrcBase, langDirVa, ResourceKey.Id(0x0000))
                ?: firstChildOffset(memory, langDirVa)
        } ?: return null

        val leafVa = if ((dataEntryOffset and 0x80000000L) != 0L) {
            // Unexpected extra directory level
            val subDir = rsrcBase + (dataEntryOffset and 0x7FFFFFFFL)
            val sub = firstChildOffset(memory, subDir) ?: return null
            if ((sub and 0x80000000L) != 0L) return null
            rsrcBase + (sub and 0x7FFFFFFFL)
        } else {
            rsrcBase + (dataEntryOffset and 0x7FFFFFFFL)
        }

        if (!memory.isMapped(leafVa + 12)) return null
        val dataRva = memory.readU32(leafVa).toLong() and 0xFFFFFFFFL
        val dataSize = memory.readU32(leafVa + 4)
        val codePage = memory.readU32(leafVa + 8)
        val dataVa = image.actualImageBase + dataRva
        if (dataRva == 0L || dataSize <= 0 || !memory.isMapped(dataVa)) return null
        return ResourceData(dataVa = dataVa, size = dataSize, codePage = codePage)
    }

    fun readStringResource(
        memory: VirtualMemory,
        image: LoadedPeImage,
        stringId: Int
    ): String? {
        val blockId = (stringId ushr 4) + 1
        val slot = stringId and 0xF
        val res = findResource(
            memory,
            image,
            ResourceKey.Id(RT_STRING),
            ResourceKey.Id(blockId)
        ) ?: return null

        var cursor = res.dataVa
        val end = res.dataVa + res.size.toLong()
        for (i in 0..slot) {
            if (cursor + 2L > end || !memory.isMapped(cursor)) return null
            val charLen = memory.readU16(cursor)
            cursor += 2L
            if (cursor + charLen * 2L > end) return null
            if (i == slot) {
                if (charLen == 0) return null
                val sb = StringBuilder(charLen)
                for (c in 0 until charLen) {
                    sb.append(memory.readU16(cursor + c * 2L).toChar())
                }
                return sb.toString()
            }
            cursor += charLen * 2L
        }
        return null
    }

    fun parseDialogTemplate(memory: VirtualMemory, dataVa: Long): ParsedDialog? {
        if (dataVa == 0L || !memory.isMapped(dataVa + 18)) return null

        val firstWord = memory.readU16(dataVa)
        val secondWord = memory.readU16(dataVa + 2)
        val isEx = (firstWord == 1 && secondWord == 0xFFFF)

        var cursor = dataVa
        val style: Int
        val exStyle: Int
        val itemCount: Int
        val dx: Int
        val dy: Int
        val dcx: Int
        val dcy: Int

        if (isEx) {
            // DLGTEMPLATEEX
            exStyle = memory.readU32(cursor + 8)
            style = memory.readU32(cursor + 12)
            itemCount = memory.readU16(cursor + 16)
            dx = memory.readU16(cursor + 18).toShort().toInt()
            dy = memory.readU16(cursor + 20).toShort().toInt()
            dcx = memory.readU16(cursor + 22).toShort().toInt()
            dcy = memory.readU16(cursor + 24).toShort().toInt()
            cursor += 26L
        } else {
            // DLGTEMPLATE
            style = memory.readU32(cursor + 0)
            exStyle = memory.readU32(cursor + 4)
            itemCount = memory.readU16(cursor + 8)
            dx = memory.readU16(cursor + 10).toShort().toInt()
            dy = memory.readU16(cursor + 12).toShort().toInt()
            dcx = memory.readU16(cursor + 14).toShort().toInt()
            dcy = memory.readU16(cursor + 16).toShort().toInt()
            cursor += 18L
        }

        val (_, afterMenu) = readSzOrOrd(memory, cursor)
        val (_, afterClass) = readSzOrOrd(memory, afterMenu)
        val (title, afterTitle) = readWStringZ(memory, afterClass)
        cursor = afterTitle

        // DS_SETFONT = 0x40
        if ((style and 0x40) != 0) {
            cursor += if (isEx) 6L else 2L
            val (_, afterFont) = readWStringZ(memory, cursor)
            cursor = afterFont
        }

        val items = ArrayList<DialogItem>(itemCount.coerceIn(0, 256))
        for (i in 0 until itemCount.coerceIn(0, 256)) {
            // Each item starts DWORD-aligned relative to dataVa
            val rel = cursor - dataVa
            val alignedRel = (rel + 3L) and 3L.inv()
            cursor = dataVa + alignedRel
            if (!memory.isMapped(cursor + 18)) break

            val itemStyle: Int
            val itemExStyle: Int
            val ix: Int
            val iy: Int
            val icx: Int
            val icy: Int
            val id: Int

            if (isEx) {
                itemExStyle = memory.readU32(cursor + 4)
                itemStyle = memory.readU32(cursor + 8)
                ix = memory.readU16(cursor + 12).toShort().toInt()
                iy = memory.readU16(cursor + 14).toShort().toInt()
                icx = memory.readU16(cursor + 16).toShort().toInt()
                icy = memory.readU16(cursor + 18).toShort().toInt()
                id = memory.readU32(cursor + 20)
                cursor += 24L
            } else {
                itemStyle = memory.readU32(cursor + 0)
                itemExStyle = memory.readU32(cursor + 4)
                ix = memory.readU16(cursor + 8).toShort().toInt()
                iy = memory.readU16(cursor + 10).toShort().toInt()
                icx = memory.readU16(cursor + 12).toShort().toInt()
                icy = memory.readU16(cursor + 14).toShort().toInt()
                id = memory.readU16(cursor + 16).toShort().toInt()
                cursor += 18L
            }

            val (clsRaw, afterItemCls) = readSzOrOrd(memory, cursor)
            val (itemTitle, afterItemTitle) = readSzOrOrd(memory, afterItemCls)
            cursor = afterItemTitle

            val extraCount = if (memory.isMapped(cursor)) memory.readU16(cursor) else 0
            cursor += 2L + extraCount.toLong()

            val mappedClass = when (clsRaw) {
                "#128", "#0080", "#80", "128" -> "BUTTON"
                "#129", "#0081", "#81", "129" -> "EDIT"
                "#130", "#0082", "#82", "130" -> "STATIC"
                "#131", "#0083", "#83", "131" -> "LISTBOX"
                "#132", "#0084", "#84", "132" -> "SCROLLBAR"
                "#133", "#0085", "#85", "133" -> "COMBOBOX"
                else -> clsRaw.uppercase()
            }

            items.add(
                DialogItem(
                    id = id,
                    className = mappedClass,
                    title = itemTitle,
                    style = itemStyle,
                    exStyle = itemExStyle,
                    x = ix,
                    y = iy,
                    w = icx,
                    h = icy
                )
            )
        }

        return ParsedDialog(
            title = title,
            style = style,
            exStyle = exStyle,
            x = dx,
            y = dy,
            w = dcx,
            h = dcy,
            items = items
        )
    }

    private fun findChildOffset(
        memory: VirtualMemory,
        rsrcBase: Long,
        dirVa: Long,
        key: ResourceKey
    ): Long? {
        if (!memory.isMapped(dirVa + 16)) return null
        val namedCount = memory.readU16(dirVa + 12)
        val idCount = memory.readU16(dirVa + 14)
        val total = (namedCount + idCount).coerceIn(0, 512)
        for (i in 0 until total) {
            val entryVa = dirVa + 16L + i * 8L
            if (!memory.isMapped(entryVa + 8)) break
            val nameField = memory.readU32(entryVa).toLong() and 0xFFFFFFFFL
            val offsetField = memory.readU32(entryVa + 4).toLong() and 0xFFFFFFFFL
            val isNamed = (nameField and 0x80000000L) != 0L
            when (key) {
                is ResourceKey.Id -> {
                    if (!isNamed && (nameField and 0xFFFFL).toInt() == (key.id and 0xFFFF)) {
                        return offsetField
                    }
                }
                is ResourceKey.Name -> {
                    if (isNamed) {
                        val strVa = rsrcBase + (nameField and 0x7FFFFFFFL)
                        val entryName = readDirStringU(memory, strVa)
                        if (entryName.equals(key.name, ignoreCase = true)) {
                            return offsetField
                        }
                    }
                }
            }
        }
        return null
    }

    private fun firstChildOffset(memory: VirtualMemory, dirVa: Long): Long? {
        if (!memory.isMapped(dirVa + 16)) return null
        val namedCount = memory.readU16(dirVa + 12)
        val idCount = memory.readU16(dirVa + 14)
        if (namedCount + idCount <= 0) return null
        return memory.readU32(dirVa + 20L).toLong() and 0xFFFFFFFFL
    }

    private fun readDirStringU(memory: VirtualMemory, va: Long): String {
        if (!memory.isMapped(va + 2)) return ""
        val len = memory.readU16(va).coerceIn(0, 256)
        val sb = StringBuilder(len)
        for (i in 0 until len) {
            sb.append(memory.readU16(va + 2L + i * 2L).toChar())
        }
        return sb.toString()
    }

    private fun readSzOrOrd(memory: VirtualMemory, va: Long): Pair<String, Long> {
        if (!memory.isMapped(va)) return "" to va
        val w0 = memory.readU16(va)
        return when (w0) {
            0x0000 -> "" to (va + 2L)
            0xFFFF -> {
                val ord = memory.readU16(va + 2L)
                "#${ord}" to (va + 4L)
            }
            else -> readWStringZ(memory, va)
        }
    }

    private fun readWStringZ(memory: VirtualMemory, va: Long): Pair<String, Long> {
        val sb = StringBuilder()
        var cur = va
        var count = 0
        while (count < 512 && memory.isMapped(cur)) {
            val ch = memory.readU16(cur)
            cur += 2L
            if (ch == 0) break
            sb.append(ch.toChar())
            count++
        }
        return sb.toString() to cur
    }
}
