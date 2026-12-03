package com.example.core.kernel

import com.example.core.memory.VirtualMemory

/**
 * MSVCRT / UCRT buffered FILE* stdio & low-level POSIX file descriptor layer backed by VirtualFileSystem.
 */
class Win32MsvcrtStdio(
    private val memory: VirtualMemory,
    private val vfs: VirtualFileSystem,
    private val heap: VirtualHeap,
    private val appendConsole: (String) -> Unit
) {
    companion object {
        const val EOF = -1
        const val SEEK_SET = 0
        const val SEEK_CUR = 1
        const val SEEK_END = 2

        const val O_RDONLY = 0x0000
        const val O_WRONLY = 0x0001
        const val O_RDWR = 0x0002
        const val O_APPEND = 0x0008
        const val O_CREAT = 0x0100
        const val O_TRUNC = 0x0200
        const val O_EXCL = 0x0400
    }

    private data class FdEntry(
        val fd: Int,
        var vfsHandle: Int, // -10 stdin, -11 stdout, -12 stderr, or >= 0x100 VFS handle
        val path: String,
        val canRead: Boolean,
        val canWrite: Boolean,
        val append: Boolean,
        val binary: Boolean
    )

    private data class StreamEntry(
        val structPtr: Long,
        var fd: Int,
        var eof: Boolean = false,
        var error: Boolean = false,
        var pushedChar: Int = -1
    )

    private var iobBaseAddr: Long = 0L
    private var errnoAddr: Long = 0L
    private val fdTable = HashMap<Int, FdEntry>()
    private val streamTable = HashMap<Long, StreamEntry>()
    private var nextFd = 3

    fun reset(iobAddr: Long, errnoPtr: Long) {
        iobBaseAddr = iobAddr
        errnoAddr = errnoPtr
        fdTable.clear()
        streamTable.clear()
        nextFd = 3

        // Populate _iob[0..2] (stdin, stdout, stderr) — 32-byte MSVC FILE structs
        for (i in 0..2) {
            val ptr = iobAddr + i * 32L
            if (ptr != 0L && memory.isMapped(ptr)) {
                memory.zeroMemory(ptr, 32)
                memory.writeU32(ptr + 16L, i) // _file (fd) at offset 16
                memory.writeU32(ptr + 12L, if (i == 0) 0x01 else 0x02) // _flag
            }
            val stdVfsHandle = when (i) {
                0 -> Win32Kernel.STD_INPUT_HANDLE
                1 -> Win32Kernel.STD_OUTPUT_HANDLE
                else -> Win32Kernel.STD_ERROR_HANDLE
            }
            fdTable[i] = FdEntry(
                fd = i,
                vfsHandle = stdVfsHandle,
                path = "CON$i",
                canRead = (i == 0),
                canWrite = (i != 0),
                append = false,
                binary = false
            )
            if (ptr != 0L) {
                streamTable[ptr] = StreamEntry(structPtr = ptr, fd = i)
            }
        }
    }

    private fun setErrno(code: Int) {
        if (errnoAddr != 0L && memory.isMapped(errnoAddr)) {
            memory.writeU32(errnoAddr, code)
        }
    }

    private fun isStdOutErr(streamPtr: Long): Boolean {
        if (streamPtr == 0L || iobBaseAddr == 0L) return false
        return streamPtr == iobBaseAddr + 32L || streamPtr == iobBaseAddr + 64L
    }

    private fun resolveStream(streamPtr: Long): StreamEntry? {
        if (streamPtr == 0L) return null
        streamTable[streamPtr]?.let { return it }
        if (iobBaseAddr != 0L) {
            for (i in 0..2) {
                if (streamPtr == iobBaseAddr + i * 32L) {
                    return StreamEntry(streamPtr, i).also { streamTable[streamPtr] = it }
                }
            }
        }
        return null
    }

    // --- Mode parsing helpers ---

    private fun parseFopenMode(modeRaw: String): Triple<Int, Boolean, Boolean>? {
        val m = modeRaw.trim()
        if (m.isEmpty()) return null
        val plus = m.contains('+')
        val bin = m.contains('b')
        return when (m[0]) {
            'r' -> {
                val flags = if (plus) O_RDWR else O_RDONLY
                Triple(flags, false, bin)
            }
            'w' -> {
                val flags = (if (plus) O_RDWR else O_WRONLY) or O_CREAT or O_TRUNC
                Triple(flags, false, bin)
            }
            'a' -> {
                val flags = (if (plus) O_RDWR else O_WRONLY) or O_CREAT or O_APPEND
                Triple(flags, true, bin)
            }
            else -> null
        }
    }

    // --- Low-level POSIX fd operations ---

    fun open(path: String, oflag: Int): Int {
        val clean = path.trim()
        if (clean.isEmpty()) {
            setErrno(2)
            return -1
        }
        val modeBits = oflag and 0x03
        val canRead = modeBits == O_RDONLY || modeBits == O_RDWR
        val canWrite = modeBits == O_WRONLY || modeBits == O_RDWR || (oflag and O_APPEND) != 0
        val access = (if (canRead) 0x80000000.toInt() else 0) or (if (canWrite) 0x40000000 else 0)
        val disp = when {
            (oflag and (O_CREAT or O_EXCL)) == (O_CREAT or O_EXCL) -> 1 // CREATE_NEW
            (oflag and (O_CREAT or O_TRUNC)) == (O_CREAT or O_TRUNC) -> 2 // CREATE_ALWAYS
            (oflag and O_CREAT) != 0 -> 4 // OPEN_ALWAYS
            (oflag and O_TRUNC) != 0 -> 5 // TRUNCATE_EXISTING
            else -> 3 // OPEN_EXISTING
        }
        val vfsH = vfs.openOrCreateFile(clean, disp, access)
        if (vfsH < 0) {
            setErrno(if ((oflag and O_EXCL) != 0 && vfs.fileExists(clean)) 17 else 2)
            return -1
        }
        val append = (oflag and O_APPEND) != 0
        if (append) {
            vfs.setFilePointer(vfsH, 0, SEEK_END)
        }
        val fd = nextFd++
        fdTable[fd] = FdEntry(
            fd = fd,
            vfsHandle = vfsH,
            path = vfs.getHandlePath(vfsH) ?: vfs.normalizePath(clean),
            canRead = canRead,
            canWrite = canWrite,
            append = append,
            binary = (oflag and 0x8000) != 0
        )
        return fd
    }

    fun close(fd: Int): Int {
        if (fd in 0..2) return 0
        val entry = fdTable.remove(fd) ?: run {
            setErrno(9)
            return -1
        }
        if (entry.vfsHandle >= 0) {
            vfs.closeHandle(entry.vfsHandle)
        }
        return 0
    }

    fun read(fd: Int, dstVa: Long, count: Int): Int {
        if (count <= 0) return 0
        val entry = fdTable[fd] ?: run {
            setErrno(9)
            return -1
        }
        if (!entry.canRead || entry.vfsHandle < 0) {
            setErrno(9)
            return -1
        }
        val bytes = vfs.readFile(entry.vfsHandle, count) ?: run {
            setErrno(9)
            return -1
        }
        if (bytes.isNotEmpty() && dstVa != 0L) {
            memory.writeBytes(dstVa, bytes)
        }
        return bytes.size
    }

    fun write(fd: Int, srcVa: Long, count: Int): Int {
        if (count <= 0) return 0
        val entry = fdTable[fd] ?: run {
            setErrno(9)
            return -1
        }
        if (!entry.canWrite) {
            setErrno(9)
            return -1
        }
        val bytes = if (srcVa != 0L) memory.readBytes(srcVa, count) else ByteArray(count)
        if (entry.vfsHandle == Win32Kernel.STD_OUTPUT_HANDLE || entry.vfsHandle == Win32Kernel.STD_ERROR_HANDLE) {
            appendConsole(String(bytes, Charsets.UTF_8))
            return bytes.size
        }
        if (entry.append) {
            vfs.setFilePointer(entry.vfsHandle, 0, SEEK_END)
        }
        val written = vfs.writeFile(entry.vfsHandle, bytes)
        if (written < 0) {
            setErrno(9)
            return -1
        }
        return written
    }

    fun lseek(fd: Int, offset: Int, origin: Int): Long {
        val entry = fdTable[fd] ?: run {
            setErrno(9)
            return -1L
        }
        if (entry.vfsHandle < 0) return 0L
        val pos = vfs.setFilePointer(entry.vfsHandle, offset, origin) ?: run {
            setErrno(22)
            return -1L
        }
        return pos.toLong()
    }

    fun tell(fd: Int): Long = lseek(fd, 0, SEEK_CUR)

    fun eofFd(fd: Int): Int {
        val entry = fdTable[fd] ?: return -1
        if (entry.vfsHandle < 0) return 0
        val cur = vfs.setFilePointer(entry.vfsHandle, 0, SEEK_CUR) ?: return -1
        val sz = vfs.getFileSize(entry.vfsHandle) ?: return -1
        return if (cur >= sz) 1 else 0
    }

    fun fileLength(fd: Int): Long {
        val entry = fdTable[fd] ?: run {
            setErrno(9)
            return -1L
        }
        if (entry.vfsHandle < 0) return 0L
        return (vfs.getFileSize(entry.vfsHandle) ?: -1).toLong()
    }

    fun commit(fd: Int): Int {
        val entry = fdTable[fd] ?: return -1
        if (entry.vfsHandle < 0) return 0
        return if (vfs.flushFile(entry.vfsHandle)) 0 else -1
    }

    // --- Buffered FILE* operations ---

    fun fopen(path: String, mode: String): Long {
        val parsed = parseFopenMode(mode) ?: run {
            setErrno(22)
            return 0L
        }
        val fd = open(path, parsed.first or if (parsed.third) 0x8000 else 0)
        if (fd < 0) return 0L
        return fdopen(fd)
    }

    fun fdopen(fd: Int): Long {
        if (!fdTable.containsKey(fd)) {
            setErrno(9)
            return 0L
        }
        val structPtr = heap.alloc(heap.processHeapHandle, 32, zeroMemory = true)
        if (structPtr == 0L) {
            setErrno(12)
            return 0L
        }
        memory.writeU32(structPtr + 16L, fd)
        streamTable[structPtr] = StreamEntry(structPtr = structPtr, fd = fd)
        return structPtr
    }

    fun freopen(path: String, mode: String, oldStreamPtr: Long): Long {
        val parsed = parseFopenMode(mode) ?: run {
            setErrno(22)
            return 0L
        }
        val stream = resolveStream(oldStreamPtr)
        if (stream != null && stream.fd >= 3) {
            close(stream.fd)
        }
        val newFd = open(path, parsed.first)
        if (newFd < 0) return 0L
        if (stream == null) return fdopen(newFd)
        stream.fd = newFd
        stream.eof = false
        stream.error = false
        stream.pushedChar = -1
        if (memory.isMapped(stream.structPtr)) {
            memory.writeU32(stream.structPtr + 16L, newFd)
        }
        return stream.structPtr
    }

    fun fclose(streamPtr: Long): Int {
        val stream = resolveStream(streamPtr) ?: return EOF
        val fd = stream.fd
        if (fd >= 3) {
            close(fd)
            streamTable.remove(streamPtr)
            heap.free(heap.processHeapHandle, streamPtr)
        }
        return 0
    }

    fun fread(dstVa: Long, elemSize: Int, count: Int, streamPtr: Long): Int {
        if (elemSize <= 0 || count <= 0) return 0
        val stream = resolveStream(streamPtr) ?: return 0
        val total = (elemSize.toLong() * count.toLong()).coerceIn(0L, 16_777_216L).toInt()
        if (total == 0) return 0

        var copied = 0
        if (stream.pushedChar >= 0 && dstVa != 0L) {
            memory.writeU8(dstVa, stream.pushedChar and 0xFF)
            stream.pushedChar = -1
            copied = 1
        }
        val remaining = total - copied
        if (remaining > 0) {
            val n = read(stream.fd, if (dstVa != 0L) dstVa + copied.toLong() else 0L, remaining)
            if (n < 0) {
                stream.error = true
                return copied / elemSize
            }
            if (n < remaining) stream.eof = true
            copied += n
        }
        return copied / elemSize
    }

    fun fwrite(srcVa: Long, elemSize: Int, count: Int, streamPtr: Long): Int {
        if (elemSize <= 0 || count <= 0) return 0
        if (isStdOutErr(streamPtr)) {
            val total = (elemSize.toLong() * count.toLong()).coerceIn(0L, 16_777_216L).toInt()
            val bytes = if (srcVa != 0L) memory.readBytes(srcVa, total) else ByteArray(0)
            appendConsole(String(bytes, Charsets.UTF_8))
            return count
        }
        val stream = resolveStream(streamPtr) ?: return 0
        val total = (elemSize.toLong() * count.toLong()).coerceIn(0L, 16_777_216L).toInt()
        val n = write(stream.fd, srcVa, total)
        if (n < 0) {
            stream.error = true
            return 0
        }
        return n / elemSize
    }

    fun writeFormatted(streamPtr: Long, text: String): Int {
        if (isStdOutErr(streamPtr) || streamPtr == 0L) {
            appendConsole(text)
            return text.length
        }
        val stream = resolveStream(streamPtr) ?: run {
            appendConsole(text)
            return text.length
        }
        val entry = fdTable[stream.fd] ?: return -1
        if (entry.vfsHandle < 0) {
            appendConsole(text)
            return text.length
        }
        val bytes = text.toByteArray(Charsets.UTF_8)
        if (entry.append) vfs.setFilePointer(entry.vfsHandle, 0, SEEK_END)
        val n = vfs.writeFile(entry.vfsHandle, bytes)
        return if (n >= 0) n else -1
    }

    fun fseek(streamPtr: Long, offset: Long, origin: Int): Int {
        val stream = resolveStream(streamPtr) ?: return -1
        stream.eof = false
        stream.pushedChar = -1
        val pos = lseek(stream.fd, offset.toInt(), origin)
        return if (pos >= 0L) 0 else -1
    }

    fun ftell(streamPtr: Long): Long {
        val stream = resolveStream(streamPtr) ?: return -1L
        val pos = tell(stream.fd)
        return if (pos > 0L && stream.pushedChar >= 0) pos - 1L else pos
    }

    fun feof(streamPtr: Long): Int = if (resolveStream(streamPtr)?.eof == true) 1 else 0

    fun ferror(streamPtr: Long): Int = if (resolveStream(streamPtr)?.error == true) 1 else 0

    fun clearerr(streamPtr: Long) {
        resolveStream(streamPtr)?.let {
            it.eof = false
            it.error = false
        }
    }

    fun fflush(streamPtr: Long): Int {
        if (streamPtr == 0L) {
            for (s in streamTable.values) {
                if (s.fd >= 3) commit(s.fd)
            }
            return 0
        }
        val stream = resolveStream(streamPtr) ?: return 0
        return if (stream.fd >= 3) commit(stream.fd) else 0
    }

    fun rewind(streamPtr: Long) {
        fseek(streamPtr, 0L, SEEK_SET)
        clearerr(streamPtr)
    }

    fun fgetc(streamPtr: Long): Int {
        val stream = resolveStream(streamPtr) ?: return EOF
        if (stream.pushedChar >= 0) {
            val ch = stream.pushedChar
            stream.pushedChar = -1
            return ch
        }
        val entry = fdTable[stream.fd] ?: return EOF
        if (entry.vfsHandle < 0) return EOF
        val b = vfs.readFile(entry.vfsHandle, 1) ?: return EOF
        if (b.isEmpty()) {
            stream.eof = true
            return EOF
        }
        return b[0].toInt() and 0xFF
    }

    fun ungetc(ch: Int, streamPtr: Long): Int {
        if (ch == EOF) return EOF
        val stream = resolveStream(streamPtr) ?: return EOF
        stream.pushedChar = ch and 0xFF
        stream.eof = false
        return stream.pushedChar
    }

    fun fgets(dstVa: Long, maxChars: Int, streamPtr: Long): Long {
        if (dstVa == 0L || maxChars <= 0) return 0L
        if (maxChars == 1) {
            memory.writeU8(dstVa, 0)
            return dstVa
        }
        var count = 0
        while (count < maxChars - 1) {
            val ch = fgetc(streamPtr)
            if (ch == EOF) {
                if (count == 0) return 0L
                break
            }
            memory.writeU8(dstVa + count.toLong(), ch)
            count++
            if (ch == '\n'.code) break
        }
        memory.writeU8(dstVa + count.toLong(), 0)
        return dstVa
    }

    fun fputc(ch: Int, streamPtr: Long): Int {
        val byteVal = ch and 0xFF
        if (isStdOutErr(streamPtr)) {
            appendConsole(byteVal.toChar().toString())
            return byteVal
        }
        val stream = resolveStream(streamPtr) ?: return EOF
        val entry = fdTable[stream.fd] ?: return EOF
        if (entry.vfsHandle < 0) {
            appendConsole(byteVal.toChar().toString())
            return byteVal
        }
        if (entry.append) vfs.setFilePointer(entry.vfsHandle, 0, SEEK_END)
        val n = vfs.writeFile(entry.vfsHandle, byteArrayOf(byteVal.toByte()))
        return if (n == 1) byteVal else EOF
    }

    fun fputs(strPtr: Long, streamPtr: Long): Int {
        if (strPtr == 0L) return EOF
        val s = memory.readCString(strPtr)
        return if (writeFormatted(streamPtr, s) >= 0) s.length else EOF
    }

    fun fileno(streamPtr: Long): Int = resolveStream(streamPtr)?.fd ?: -1

    // --- _stat / _fstat / _access helpers ---

    fun writeStatStruct(statPtr: Long, entry: VirtualFileSystem.VfsFile?, explicitSize: Int? = null, is64BitTime: Boolean = false): Int {
        if (statPtr == 0L || !memory.isMapped(statPtr)) {
            setErrno(22)
            return -1
        }
        if (entry == null) {
            setErrno(2)
            return -1
        }
        val structSize = if (is64BitTime) 48 else 36
        memory.zeroMemory(statPtr, structSize)
        val mode = if (entry.isDirectory) (0x4000 or 0x1FF) else (0x8000 or 0x1B6) // _S_IFDIR / _S_IFREG + rwx
        val sz = explicitSize ?: entry.data.size
        val mtimeSec = entry.modifiedTimeMs / 1000L
        val atimeSec = entry.accessedTimeMs / 1000L
        val ctimeSec = entry.createdTimeMs / 1000L

        memory.writeU32(statPtr + 0L, 2)        // st_dev (drive C:)
        memory.writeU16(statPtr + 4L, 1)        // st_ino
        memory.writeU16(statPtr + 6L, mode)     // st_mode
        memory.writeU16(statPtr + 8L, 1)        // st_nlink
        memory.writeU32(statPtr + 16L, 2)       // st_rdev
        if (is64BitTime) {
            memory.writeU32(statPtr + 20L, sz)
            memory.writeU64(statPtr + 24L, atimeSec)
            memory.writeU64(statPtr + 32L, mtimeSec)
            memory.writeU64(statPtr + 40L, ctimeSec)
        } else {
            memory.writeU32(statPtr + 20L, sz)
            memory.writeU32(statPtr + 24L, atimeSec.toInt())
            memory.writeU32(statPtr + 28L, mtimeSec.toInt())
            memory.writeU32(statPtr + 32L, ctimeSec.toInt())
        }
        return 0
    }

    fun fstat(fd: Int, statPtr: Long, is64BitTime: Boolean = false): Int {
        val entry = fdTable[fd] ?: run {
            setErrno(9)
            return -1
        }
        if (entry.vfsHandle < 0) {
            if (statPtr != 0L && memory.isMapped(statPtr)) {
                memory.zeroMemory(statPtr, if (is64BitTime) 48 else 36)
                memory.writeU16(statPtr + 6L, 0x2000 or 0x1B6) // _S_IFCHR
            }
            return 0
        }
        val vfsEntry = vfs.getEntry(entry.path)
        val liveSz = vfs.getFileSize(entry.vfsHandle) ?: vfsEntry?.data?.size ?: 0
        return writeStatStruct(statPtr, vfsEntry, explicitSize = liveSz, is64BitTime = is64BitTime)
    }

    fun splitPath(fullPath: String): Array<String> {
        val norm = fullPath.replace('/', '\\')
        val drive = if (norm.length >= 2 && norm[1] == ':') norm.substring(0, 2) else ""
        val afterDrive = if (drive.isNotEmpty()) norm.substring(2) else norm
        val lastSlash = afterDrive.lastIndexOf('\\')
        val dir = if (lastSlash >= 0) afterDrive.substring(0, lastSlash + 1) else ""
        val file = if (lastSlash >= 0) afterDrive.substring(lastSlash + 1) else afterDrive
        val dot = file.lastIndexOf('.')
        val fname = if (dot >= 0) file.substring(0, dot) else file
        val ext = if (dot >= 0) file.substring(dot) else ""
        return arrayOf(drive, dir, fname, ext)
    }
}
