package com.example.core.memory

import java.nio.charset.Charset

/**
 * 32-bit Paged Virtual Memory Management Unit (MMU).
 *
 * Uses a sparse 4KB page table so full 4GB Win32 virtual address spaces
 * (e.g. ImageBase 0x00400000, Stack 0x001F0000, Heap 0x20000000,
 * Syscall Thunks 0x70000000, PEB 0x7FFDF000, TEB 0x7FFDE000) can be mapped
 * with O(1) page lookup and exact page-level protection enforcement.
 */
class VirtualMemory(
    val enforcePermissions: Boolean = false
) {
    companion object {
        const val PAGE_SIZE = 4096
        const val PAGE_SHIFT = 12
        const val PAGE_MASK = PAGE_SIZE - 1

        const val PROT_NONE = 0x00
        const val PROT_READ = 0x01
        const val PROT_WRITE = 0x02
        const val PROT_EXEC = 0x04
        const val PROT_RW = PROT_READ or PROT_WRITE
        const val PROT_RX = PROT_READ or PROT_EXEC
        const val PROT_RWX = PROT_READ or PROT_WRITE or PROT_EXEC
        const val PROT_GUARD = 0x100
    }

    class Page(
        val pageIndex: Long,
        var protection: Int = PROT_RW,
        var tag: String = "anon",
        val data: ByteArray = ByteArray(PAGE_SIZE)
    )

    data class MemoryRegion(
        val baseAddress: Long,
        val size: Long,
        val protection: Int,
        val state: RegionState,
        val tag: String
    )

    enum class RegionState {
        COMMITTED,
        RESERVED
    }

    class MemoryFaultException(
        val address: Long,
        val accessType: String,
        message: String
    ) : RuntimeException(message)

    private val pageDir = arrayOfNulls<Array<Page?>>(1024)
    private var mappedPageCount = 0
    private val regions = mutableListOf<MemoryRegion>()
    private var nextDynamicAllocBase = 0x20000000L

    private var lastExecPageIdx = -1
    private var lastExecPage: Page? = null
    private var lastReadPageIdx = -1
    private var lastReadPage: Page? = null
    private var lastWritePageIdx = -1
    private var lastWritePage: Page? = null

    @Volatile
    var mappingVersion: Int = 0
        private set

    var pageFaultCount: Long = 0L
        private set
    var totalBytesAllocated: Long = 0L
        private set
    var lastWriteAddress: Long = -1L
        private set

    fun reset() {
        pageDir.fill(null)
        mappedPageCount = 0
        lastExecPageIdx = -1
        lastExecPage = null
        lastReadPageIdx = -1
        lastReadPage = null
        lastWritePageIdx = -1
        lastWritePage = null
        regions.clear()
        nextDynamicAllocBase = 0x20000000L
        mappingVersion++
        pageFaultCount = 0L
        totalBytesAllocated = 0L
        lastWriteAddress = -1L
    }

    fun getRegionsSnapshot(): List<MemoryRegion> = regions.sortedBy { it.baseAddress }

    fun getMappedPageCount(): Int = mappedPageCount

    fun getExecPageData(addr: Long): ByteArray = getPageForRead(addr, isExec = true).data

    private fun getPageRaw(pageIdx: Int): Page? {
        val dirIdx = pageIdx ushr 10
        val pt = pageDir[dirIdx] ?: return null
        return pt[pageIdx and 0x3FF]
    }

    private fun putPageRaw(pageIdx: Int, page: Page) {
        val dirIdx = pageIdx ushr 10
        var pt = pageDir[dirIdx]
        if (pt == null) {
            pt = arrayOfNulls(1024)
            pageDir[dirIdx] = pt
        }
        if (pt[pageIdx and 0x3FF] == null) mappedPageCount++
        pt[pageIdx and 0x3FF] = page
    }

    private fun removePageRaw(pageIdx: Int): Page? {
        val pt = pageDir[pageIdx ushr 10] ?: return null
        val slot = pageIdx and 0x3FF
        val old = pt[slot] ?: return null
        pt[slot] = null
        mappedPageCount--
        if (pageIdx == lastExecPageIdx) { lastExecPageIdx = -1; lastExecPage = null }
        if (pageIdx == lastReadPageIdx) { lastReadPageIdx = -1; lastReadPage = null }
        if (pageIdx == lastWritePageIdx) { lastWritePageIdx = -1; lastWritePage = null }
        return old
    }

    /**
     * Maps and commits a contiguous virtual memory region, aligned to 4KB pages.
     */
    fun mapRegion(
        baseAddress: Long,
        size: Long,
        protection: Int = PROT_RWX,
        tag: String = "region"
    ): Long {
        val alignedBase = baseAddress and 0xFFFFF000L
        val endAddr = ((baseAddress + maxOf(1L, size) + PAGE_MASK) and 0xFFFFF000L)
        val totalSize = endAddr - alignedBase

        var cursor = alignedBase
        while (cursor < endAddr) {
            val pageIdx = (cursor ushr PAGE_SHIFT).toInt() and 0xFFFFF
            val existing = getPageRaw(pageIdx)
            if (existing == null) {
                putPageRaw(pageIdx, Page(pageIdx.toLong(), protection, tag))
                totalBytesAllocated += PAGE_SIZE
            } else {
                existing.protection = existing.protection or protection
                if (existing.tag == "anon") existing.tag = tag
            }
            cursor += PAGE_SIZE
        }

        // Merge or insert region descriptor
        regions.removeAll { it.baseAddress >= alignedBase && (it.baseAddress + it.size) <= endAddr }
        regions.add(
            MemoryRegion(
                baseAddress = alignedBase,
                size = totalSize,
                protection = protection,
                state = RegionState.COMMITTED,
                tag = tag
            )
        )
        return alignedBase
    }

    /**
     * Dynamically allocates a new page-aligned virtual memory block (used by VirtualAlloc).
     */
    fun allocateDynamic(
        preferredAddress: Long,
        size: Long,
        protection: Int = PROT_RWX,
        tag: String = "VirtualAlloc"
    ): Long {
        val safeSize = maxOf(PAGE_SIZE.toLong(), size)
        val alignedSize = (safeSize + PAGE_MASK) and 0xFFFFF000L

        val targetBase = if (preferredAddress != 0L) {
            val candidate = preferredAddress and 0xFFFFF000L
            if (!isRangeMapped(candidate, alignedSize)) candidate else findFreeRange(alignedSize)
        } else {
            findFreeRange(alignedSize)
        }

        return mapRegion(targetBase, alignedSize, protection, tag)
    }

    fun freeRegion(baseAddress: Long): Boolean {
        val alignedBase = baseAddress and 0xFFFFF000L
        val region = regions.firstOrNull { it.baseAddress == alignedBase } ?: return false
        regions.remove(region)
        var cursor = region.baseAddress
        val end = region.baseAddress + region.size
        while (cursor < end) {
            val pageIdx = (cursor ushr PAGE_SHIFT).toInt() and 0xFFFFF
            if (removePageRaw(pageIdx) != null) {
                totalBytesAllocated = maxOf(0L, totalBytesAllocated - PAGE_SIZE)
            }
            cursor += PAGE_SIZE
        }
        mappingVersion++
        return true
    }

    fun protectRegion(baseAddress: Long, size: Long, newProtection: Int): Int {
        val alignedBase = baseAddress and 0xFFFFF000L
        val end = ((baseAddress + maxOf(1L, size) + PAGE_MASK) and 0xFFFFF000L)
        var oldProt = PROT_RWX
        var cursor = alignedBase
        while (cursor < end) {
            val pageIdx = (cursor ushr PAGE_SHIFT).toInt() and 0xFFFFF
            val page = getPageRaw(pageIdx)
            if (page != null) {
                oldProt = page.protection
                page.protection = newProtection
            }
            cursor += PAGE_SIZE
        }
        lastExecPageIdx = -1; lastExecPage = null
        lastReadPageIdx = -1; lastReadPage = null
        lastWritePageIdx = -1; lastWritePage = null
        mappingVersion++
        return oldProt
    }

    fun queryRegion(address: Long): MemoryRegion? {
        val uAddr = address and 0xFFFFFFFFL
        return regions.firstOrNull { uAddr >= it.baseAddress && uAddr < (it.baseAddress + it.size) }
            ?: getPageRaw((uAddr ushr PAGE_SHIFT).toInt() and 0xFFFFF)?.let { page ->
                MemoryRegion(
                    baseAddress = page.pageIndex shl PAGE_SHIFT,
                    size = PAGE_SIZE.toLong(),
                    protection = page.protection,
                    state = RegionState.COMMITTED,
                    tag = page.tag
                )
            }
    }

    private fun isRangeMapped(base: Long, size: Long): Boolean {
        var cursor = base
        val end = base + size
        while (cursor < end) {
            val pageIdx = (cursor ushr PAGE_SHIFT).toInt() and 0xFFFFF
            if (getPageRaw(pageIdx) != null) return true
            cursor += PAGE_SIZE
        }
        return false
    }

    private fun lastMappedPageInRange(base: Long, size: Long): Long {
        var cursor = base + size - PAGE_SIZE
        while (cursor >= base) {
            val pageIdx = (cursor ushr PAGE_SHIFT).toInt() and 0xFFFFF
            if (getPageRaw(pageIdx) != null) return cursor
            cursor -= PAGE_SIZE
        }
        return -1L
    }

    private fun findFreeRange(alignedSize: Long): Long {
        var candidate = nextDynamicAllocBase
        while (candidate < 0x6F000000L) {
            val collision = lastMappedPageInRange(candidate, alignedSize)
            if (collision < 0L) {
                nextDynamicAllocBase = candidate + alignedSize + PAGE_SIZE
                return candidate
            }
            candidate = collision + PAGE_SIZE
        }
        // Wrap around search from 0x12000000
        candidate = 0x12000000L
        while (candidate < 0x6F000000L) {
            val collision = lastMappedPageInRange(candidate, alignedSize)
            if (collision < 0L) {
                nextDynamicAllocBase = candidate + alignedSize + PAGE_SIZE
                return candidate
            }
            candidate = collision + PAGE_SIZE
        }
        throw MemoryFaultException(0L, "ALLOC", "Virtual address space exhausted")
    }

    private fun getPageForRead(addr: Long, isExec: Boolean = false): Page {
        val pageIdx = (addr.toInt() ushr PAGE_SHIFT)
        if (isExec) {
            if (pageIdx == lastExecPageIdx) {
                lastExecPage?.let { return it }
            }
        } else {
            if (pageIdx == lastReadPageIdx) {
                lastReadPage?.let { return it }
            }
        }
        val page = getPageRaw(pageIdx)
        if (page == null) {
            val uAddr = addr and 0xFFFFFFFFL
            pageFaultCount++
            throw MemoryFaultException(
                uAddr,
                if (isExec) "EXEC" else "READ",
                "Access violation ${if (isExec) "executing" else "reading"} unmapped address 0x${uAddr.toString(16).uppercase().padStart(8, '0')}"
            )
        }
        if (enforcePermissions) {
            val uAddr = addr and 0xFFFFFFFFL
            if (isExec && (page.protection and PROT_EXEC) == 0) {
                pageFaultCount++
                throw MemoryFaultException(uAddr, "DEP_EXEC", "NX/DEP violation at 0x${uAddr.toString(16).uppercase()}")
            }
            if (!isExec && (page.protection and PROT_READ) == 0) {
                pageFaultCount++
                throw MemoryFaultException(uAddr, "READ_PROT", "Read protection fault at 0x${uAddr.toString(16).uppercase()}")
            }
        }
        if (isExec) {
            lastExecPageIdx = pageIdx
            lastExecPage = page
        } else {
            lastReadPageIdx = pageIdx
            lastReadPage = page
        }
        return page
    }

    private fun getPageForWrite(addr: Long): Page {
        val pageIdx = (addr.toInt() ushr PAGE_SHIFT)
        if (pageIdx == lastWritePageIdx) {
            val cached = lastWritePage
            if (cached != null) {
                lastWriteAddress = addr and 0xFFFFFFFFL
                return cached
            }
        }
        val page = getPageRaw(pageIdx)
        val uAddr = addr and 0xFFFFFFFFL
        if (page == null) {
            pageFaultCount++
            throw MemoryFaultException(
                uAddr,
                "WRITE",
                "Access violation writing unmapped address 0x${uAddr.toString(16).uppercase().padStart(8, '0')}"
            )
        }
        if (enforcePermissions && (page.protection and PROT_WRITE) == 0) {
            pageFaultCount++
            throw MemoryFaultException(uAddr, "WRITE_PROT", "Write protection fault at 0x${uAddr.toString(16).uppercase()}")
        }
        lastWriteAddress = uAddr
        lastWritePageIdx = pageIdx
        lastWritePage = page
        return page
    }

    fun isMapped(addr: Long): Boolean {
        val pageIdx = (addr.toInt() ushr PAGE_SHIFT)
        return getPageRaw(pageIdx) != null
    }

    fun readU8(addr: Long, isExec: Boolean = false): Int {
        val page = getPageForRead(addr, isExec)
        return page.data[addr.toInt() and PAGE_MASK].toInt() and 0xFF
    }

    fun readU8Safe(addr: Long): Int? {
        val page = getPageRaw(addr.toInt() ushr PAGE_SHIFT) ?: return null
        return page.data[addr.toInt() and PAGE_MASK].toInt() and 0xFF
    }

    fun writeU8(addr: Long, value: Int) {
        val page = getPageForWrite(addr)
        page.data[addr.toInt() and PAGE_MASK] = (value and 0xFF).toByte()
    }

    fun readU16(addr: Long): Int {
        val uAddr = addr and 0xFFFFFFFFL
        val off = (uAddr and PAGE_MASK.toLong()).toInt()
        if (off <= PAGE_SIZE - 2) {
            val page = getPageForRead(uAddr)
            val b0 = page.data[off].toInt() and 0xFF
            val b1 = page.data[off + 1].toInt() and 0xFF
            return b0 or (b1 shl 8)
        }
        return readU8(uAddr) or (readU8(uAddr + 1) shl 8)
    }

    fun writeU16(addr: Long, value: Int) {
        val uAddr = addr and 0xFFFFFFFFL
        val off = (uAddr and PAGE_MASK.toLong()).toInt()
        if (off <= PAGE_SIZE - 2) {
            val page = getPageForWrite(uAddr)
            page.data[off] = (value and 0xFF).toByte()
            page.data[off + 1] = ((value ushr 8) and 0xFF).toByte()
        } else {
            writeU8(uAddr, value)
            writeU8(uAddr + 1, value ushr 8)
        }
    }

    fun readU32(addr: Long): Int {
        val uAddr = addr and 0xFFFFFFFFL
        val off = (uAddr and PAGE_MASK.toLong()).toInt()
        if (off <= PAGE_SIZE - 4) {
            val page = getPageForRead(uAddr)
            val d = page.data
            return (d[off].toInt() and 0xFF) or
                ((d[off + 1].toInt() and 0xFF) shl 8) or
                ((d[off + 2].toInt() and 0xFF) shl 16) or
                ((d[off + 3].toInt() and 0xFF) shl 24)
        }
        return readU8(uAddr) or
            (readU8(uAddr + 1) shl 8) or
            (readU8(uAddr + 2) shl 16) or
            (readU8(uAddr + 3) shl 24)
    }

    fun writeU32(addr: Long, value: Int) {
        val uAddr = addr and 0xFFFFFFFFL
        val off = (uAddr and PAGE_MASK.toLong()).toInt()
        if (off <= PAGE_SIZE - 4) {
            val page = getPageForWrite(uAddr)
            val d = page.data
            d[off] = (value and 0xFF).toByte()
            d[off + 1] = ((value ushr 8) and 0xFF).toByte()
            d[off + 2] = ((value ushr 16) and 0xFF).toByte()
            d[off + 3] = ((value ushr 24) and 0xFF).toByte()
        } else {
            writeU8(uAddr, value)
            writeU8(uAddr + 1, value ushr 8)
            writeU8(uAddr + 2, value ushr 16)
            writeU8(uAddr + 3, value ushr 24)
        }
    }

    fun readU64(addr: Long): Long {
        val lo = readU32(addr).toLong() and 0xFFFFFFFFL
        val hi = readU32(addr + 4).toLong() and 0xFFFFFFFFL
        return lo or (hi shl 32)
    }

    fun writeU64(addr: Long, value: Long) {
        writeU32(addr, (value and 0xFFFFFFFFL).toInt())
        writeU32(addr + 4, ((value ushr 32) and 0xFFFFFFFFL).toInt())
    }

    fun readBytes(addr: Long, length: Int): ByteArray {
        val out = ByteArray(length)
        var done = 0
        var cur = addr and 0xFFFFFFFFL
        while (done < length) {
            val page = getPageForRead(cur)
            val off = (cur and PAGE_MASK.toLong()).toInt()
            val chunk = minOf(length - done, PAGE_SIZE - off)
            System.arraycopy(page.data, off, out, done, chunk)
            done += chunk
            cur = (cur + chunk) and 0xFFFFFFFFL
        }
        return out
    }

    fun writeBytes(addr: Long, data: ByteArray, offset: Int = 0, length: Int = data.size - offset) {
        var done = 0
        var cur = addr and 0xFFFFFFFFL
        while (done < length) {
            val page = getPageForWrite(cur)
            val off = (cur and PAGE_MASK.toLong()).toInt()
            val chunk = minOf(length - done, PAGE_SIZE - off)
            System.arraycopy(data, offset + done, page.data, off, chunk)
            done += chunk
            cur = (cur + chunk) and 0xFFFFFFFFL
        }
    }

    fun zeroMemory(addr: Long, length: Int) {
        fillBytes(addr, 0, length)
    }

    fun fillBytes(addr: Long, byteValue: Int, length: Int) {
        if (length <= 0) return
        val b = (byteValue and 0xFF).toByte()
        var done = 0
        var cur = addr and 0xFFFFFFFFL
        while (done < length) {
            val page = getPageForWrite(cur)
            val off = cur.toInt() and PAGE_MASK
            val chunk = minOf(length - done, PAGE_SIZE - off)
            page.data.fill(b, off, off + chunk)
            done += chunk
            cur = (cur + chunk) and 0xFFFFFFFFL
        }
        lastWriteAddress = (addr + length - 1L) and 0xFFFFFFFFL
    }

    fun fillDwords(addr: Long, dwordValue: Int, dwordCount: Int) {
        if (dwordCount <= 0) return
        val b0 = (dwordValue and 0xFF).toByte()
        val b1 = ((dwordValue ushr 8) and 0xFF).toByte()
        val b2 = ((dwordValue ushr 16) and 0xFF).toByte()
        val b3 = ((dwordValue ushr 24) and 0xFF).toByte()
        if (b0 == b1 && b0 == b2 && b0 == b3) {
            fillBytes(addr, dwordValue and 0xFF, dwordCount * 4)
            return
        }
        var cur = addr and 0xFFFFFFFFL
        if ((cur.toInt() and 3) != 0) {
            var i = 0
            while (i < dwordCount) {
                writeU32(cur, dwordValue)
                cur = (cur + 4L) and 0xFFFFFFFFL
                i++
            }
            return
        }
        var remDwords = dwordCount
        while (remDwords > 0) {
            val page = getPageForWrite(cur)
            val off = cur.toInt() and PAGE_MASK
            val pageDwords = minOf(remDwords, (PAGE_SIZE - off) ushr 2)
            val d = page.data
            var p = off
            val end = off + pageDwords * 4
            while (p < end) {
                d[p] = b0
                d[p + 1] = b1
                d[p + 2] = b2
                d[p + 3] = b3
                p += 4
            }
            remDwords -= pageDwords
            cur = (cur + pageDwords * 4L) and 0xFFFFFFFFL
        }
        lastWriteAddress = (addr + (dwordCount.toLong() * 4L) - 4L) and 0xFFFFFFFFL
    }

    fun copyMemory(dstAddr: Long, srcAddr: Long, byteLength: Int) {
        if (byteLength <= 0) return
        val uDst = dstAddr and 0xFFFFFFFFL
        val uSrc = srcAddr and 0xFFFFFFFFL
        if (uDst == uSrc) return
        var done = 0
        var curDst = uDst
        var curSrc = uSrc
        if (uDst < uSrc || uDst >= uSrc + byteLength.toLong()) {
            while (done < byteLength) {
                val srcPage = getPageForRead(curSrc)
                val dstPage = getPageForWrite(curDst)
                val srcOff = curSrc.toInt() and PAGE_MASK
                val dstOff = curDst.toInt() and PAGE_MASK
                val chunk = minOf(byteLength - done, minOf(PAGE_SIZE - srcOff, PAGE_SIZE - dstOff))
                System.arraycopy(srcPage.data, srcOff, dstPage.data, dstOff, chunk)
                done += chunk
                curSrc = (curSrc + chunk) and 0xFFFFFFFFL
                curDst = (curDst + chunk) and 0xFFFFFFFFL
            }
            lastWriteAddress = (uDst + byteLength - 1L) and 0xFFFFFFFFL
        } else {
            val buf = readBytes(uSrc, byteLength)
            writeBytes(uDst, buf)
        }
    }

    fun readCString(addr: Long, maxLen: Int = 4096): String {
        if (addr == 0L || maxLen <= 0) return ""
        var buf = ByteArray(minOf(maxLen, 128))
        var len = 0
        var cur = addr and 0xFFFFFFFFL
        while (len < maxLen) {
            val page = getPageRaw((cur ushr PAGE_SHIFT).toInt() and 0xFFFFF) ?: break
            val data = page.data
            var off = cur.toInt() and PAGE_MASK
            val limit = minOf(PAGE_SIZE, off + (maxLen - len))
            var hitNull = false
            while (off < limit) {
                val b = data[off]
                if (b.toInt() == 0) {
                    hitNull = true
                    break
                }
                if (len == buf.size) {
                    buf = buf.copyOf(minOf(maxLen, buf.size * 2))
                }
                buf[len++] = b
                off++
            }
            if (hitNull) break
            cur = (cur + (limit - (cur.toInt() and PAGE_MASK))) and 0xFFFFFFFFL
        }
        return if (len == 0) "" else String(buf, 0, len, Charsets.UTF_8)
    }

    fun writeCString(addr: Long, text: String, charset: Charset = Charsets.UTF_8) {
        val bytes = text.toByteArray(charset)
        writeBytes(addr, bytes)
        writeU8(addr + bytes.size, 0)
    }

    fun readWString(addr: Long, maxChars: Int = 2048): String {
        if (addr == 0L || maxChars <= 0) return ""
        val sb = StringBuilder(minOf(maxChars, 64))
        var i = 0
        var cur = addr and 0xFFFFFFFFL
        while (i < maxChars) {
            val off = cur.toInt() and PAGE_MASK
            if (off <= PAGE_SIZE - 2 && (off and 1) == 0) {
                val page = getPageForRead(cur)
                val d = page.data
                var p = off
                val maxEnd = minOf(PAGE_SIZE - 1, off + (maxChars - i) * 2)
                var hitNull = false
                while (p < maxEnd) {
                    val ch = (d[p].toInt() and 0xFF) or ((d[p + 1].toInt() and 0xFF) shl 8)
                    if (ch == 0) {
                        hitNull = true
                        break
                    }
                    sb.append(ch.toChar())
                    p += 2
                    i++
                }
                if (hitNull) break
                cur = (cur + (p - off)) and 0xFFFFFFFFL
            } else {
                val ch = readU16(cur)
                if (ch == 0) break
                sb.append(ch.toChar())
                i++
                cur = (cur + 2L) and 0xFFFFFFFFL
            }
        }
        return sb.toString()
    }

    fun writeWString(addr: Long, text: String) {
        for (i in text.indices) {
            writeU16(addr + i * 2L, text[i].code)
        }
        writeU16(addr + text.length * 2L, 0)
    }

    fun dumpBytesSafe(startAddr: Long, length: Int): ByteArray {
        val out = ByteArray(length)
        var done = 0
        var cur = startAddr and 0xFFFFFFFFL
        while (done < length) {
            val off = cur.toInt() and PAGE_MASK
            val chunk = minOf(length - done, PAGE_SIZE - off)
            val page = getPageRaw((cur ushr PAGE_SHIFT).toInt() and 0xFFFFF)
            if (page != null) {
                System.arraycopy(page.data, off, out, done, chunk)
            }
            done += chunk
            cur = (cur + chunk) and 0xFFFFFFFFL
        }
        return out
    }
}
