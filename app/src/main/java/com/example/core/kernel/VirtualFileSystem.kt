package com.example.core.kernel

import java.io.File

/**
 * Virtual Windows C:\ Filesystem with pre-populated System32 stubs,
 * user Documents, Temp workspace, and optional host-disk persistence.
 */
class VirtualFileSystem(private val backingRoot: File? = null) {

    companion object {
        const val FILE_ATTRIBUTE_READONLY = 0x00000001
        const val FILE_ATTRIBUTE_HIDDEN = 0x00000002
        const val FILE_ATTRIBUTE_SYSTEM = 0x00000004
        const val FILE_ATTRIBUTE_DIRECTORY = 0x00000010
        const val FILE_ATTRIBUTE_ARCHIVE = 0x00000020
        const val FILE_ATTRIBUTE_NORMAL = 0x00000080
        const val FILE_ATTRIBUTE_TEMPORARY = 0x00000100
    }

    data class VfsFile(
        val path: String, // Normalized uppercase-drive Windows path e.g. C:\TEMP\LOG.TXT
        val displayName: String,
        val isDirectory: Boolean,
        var data: ByteArray = ByteArray(0),
        var modifiedTimeMs: Long = System.currentTimeMillis(),
        var createdTimeMs: Long = modifiedTimeMs,
        var accessedTimeMs: Long = modifiedTimeMs,
        var attributes: Int = if (isDirectory) FILE_ATTRIBUTE_DIRECTORY else FILE_ATTRIBUTE_ARCHIVE
    )

    data class OpenFileHandle(
        val handleId: Int,
        val path: String,
        var cursor: Int = 0,
        val canRead: Boolean = true,
        val canWrite: Boolean = true,
        val deleteOnClose: Boolean = false,
        var handleFlags: Int = 0
    )

    data class FindHandle(
        val handleId: Int,
        val pattern: String,
        val matches: List<VfsFile>,
        var index: Int = 0
    )

    data class FileLockRange(
        val handleId: Int,
        val pathKey: String,
        val offset: Long,
        val length: Long,
        val exclusive: Boolean
    )

    private class WriteBuffer(
        var buffer: ByteArray,
        var length: Int
    ) {
        fun ensureCapacity(minCap: Int) {
            if (minCap <= buffer.size) return
            val grown = maxOf(minCap, maxOf(4096, buffer.size * 2))
            buffer = buffer.copyOf(grown)
        }
    }

    private val files = LinkedHashMap<String, VfsFile>()
    private val openHandles = HashMap<Int, OpenFileHandle>()
    private val findHandles = HashMap<Int, FindHandle>()
    private val writeBuffers = HashMap<String, WriteBuffer>()
    private val fileLocks = ArrayList<FileLockRange>()
    private var nextHandle = 0x100
    var currentDirectory: String = "C:\\Users\\ExeCore\\Documents"
        private set

    init {
        seedDefaults()
    }

    fun reset() {
        openHandles.clear()
        findHandles.clear()
        writeBuffers.clear()
        fileLocks.clear()
        files.clear()
        nextHandle = 0x100
        currentDirectory = "C:\\Users\\ExeCore\\Documents"
        seedDefaults()
    }

    private fun seedDefaults() {
        val dirs = listOf(
            "C:",
            "C:\\Windows",
            "C:\\Windows\\System32",
            "C:\\Windows\\System32\\drivers",
            "C:\\Windows\\Temp",
            "C:\\Program Files",
            "C:\\Program Files\\Common Files",
            "C:\\ProgramData",
            "C:\\Users",
            "C:\\Users\\ExeCore",
            "C:\\Users\\ExeCore\\Documents",
            "C:\\Users\\ExeCore\\Desktop",
            "C:\\Users\\ExeCore\\AppData",
            "C:\\Users\\ExeCore\\AppData\\Local",
            "C:\\Users\\ExeCore\\AppData\\Local\\Temp",
            "C:\\Users\\ExeCore\\AppData\\Roaming",
            "C:\\Temp"
        )
        dirs.forEach { d ->
            files[normKey(d)] = VfsFile(
                path = d,
                displayName = d.substringAfterLast('\\').ifEmpty { d },
                isDirectory = true,
                attributes = FILE_ATTRIBUTE_DIRECTORY
            )
        }

        val welcomeText = buildString {
            appendLine("ExeCore Virtual Windows Environment (NT 10.0 x86)")
            appendLine("==================================================")
            appendLine("Drive C:\\ is mounted and writable via Win32 CreateFileA / WriteFile.")
            appendLine("Try running vfs_explorer.exe or writing your own x86 program in Studio.")
        }
        putFile("C:\\Users\\ExeCore\\Documents\\readme.txt", welcomeText.toByteArray())
        val systemStubs = listOf(
            "kernel32.dll", "user32.dll", "gdi32.dll", "msvcrt.dll",
            "advapi32.dll", "shell32.dll", "ole32.dll", "comctl32.dll",
            "comdlg32.dll", "version.dll", "ws2_32.dll", "winmm.dll",
            "ddraw.dll", "opengl32.dll"
        )
        for (dll in systemStubs) {
            putFile("C:\\Windows\\System32\\$dll", "PE-STUB-${dll.uppercase()}".toByteArray(), persist = false)
        }
        putFile("C:\\Windows\\win.ini", "[ExeCore]\r\narch=x86\r\nos=Win32\r\n".toByteArray())

        // Load persisted files if available
        backingRoot?.let { root ->
            if (root.exists() && root.isDirectory) {
                root.walkTopDown().filter { it.isFile }.forEach { f ->
                    val rel = f.relativeTo(root).path.replace('/', '\\')
                    val winPath = "C:\\$rel"
                    putFile(winPath, f.readBytes())
                }
            }
        }
    }

    fun normalizePath(rawPath: String): String {
        var p = rawPath.trim().replace('/', '\\')
        if (p.startsWith("\\\\?\\") || p.startsWith("\\\\.\\")) {
            p = p.substring(4)
        } else if (p.startsWith("\\??\\")) {
            p = p.substring(4)
        }
        if (p.isEmpty()) return currentDirectory
        if (p.length >= 2 && p[1] == ':' && p[0].isLetter() && p.length == 2) {
            return "${p[0].uppercaseChar()}:\\"
        }
        if (!p.contains(':')) {
            p = if (p.startsWith("\\")) "C:$p" else "$currentDirectory\\$p"
        }
        val parts = p.split('\\').filter { it.isNotEmpty() && it != "." }
        val stack = ArrayList<String>()
        for (part in parts) {
            if (part == "..") {
                if (stack.size > 1) stack.removeAt(stack.lastIndex)
            } else {
                stack.add(part)
            }
        }
        if (stack.isEmpty()) return "C:\\"
        if (stack.size == 1 && stack[0].endsWith(':')) return "${stack[0].uppercase()}\\"
        stack[0] = stack[0].uppercase()
        return stack.joinToString("\\")
    }

    private fun normKey(path: String): String = normalizePath(path).trimEnd('\\').uppercase()

    fun fileExists(rawPath: String): Boolean = files.containsKey(normKey(rawPath))

    fun isDirectory(rawPath: String): Boolean = files[normKey(rawPath)]?.isDirectory == true

    fun putFile(
        rawPath: String,
        content: ByteArray,
        copy: Boolean = true,
        persist: Boolean = true,
        attributes: Int = FILE_ATTRIBUTE_ARCHIVE
    ): VfsFile {
        val norm = normalizePath(rawPath)
        val key = normKey(norm)
        writeBuffers.remove(key)
        ensureParentDirs(norm)
        val now = System.currentTimeMillis()
        val entry = VfsFile(
            path = norm,
            displayName = norm.substringAfterLast('\\'),
            isDirectory = false,
            data = if (copy) content.copyOf() else content,
            modifiedTimeMs = now,
            createdTimeMs = files[key]?.createdTimeMs ?: now,
            accessedTimeMs = now,
            attributes = attributes and FILE_ATTRIBUTE_DIRECTORY.inv()
        )
        files[key] = entry
        if (persist) persistToHost(norm, entry.data)
        return entry
    }

    private fun ensureParentDirs(normPath: String) {
        val parts = normPath.split('\\')
        if (parts.size <= 2) return
        val acc = StringBuilder(parts[0])
        for (i in 1 until parts.lastIndex) {
            acc.append('\\').append(parts[i])
            val dirPath = acc.toString()
            val k = normKey(dirPath)
            if (!files.containsKey(k)) {
                files[k] = VfsFile(dirPath, parts[i], isDirectory = true, attributes = FILE_ATTRIBUTE_DIRECTORY)
            }
        }
    }

    private fun persistToHost(normWinPath: String, bytes: ByteArray) {
        val root = backingRoot ?: return
        if (normWinPath.uppercase().startsWith("C:\\WINDOWS\\SYSTEM32")) return
        val rel = normWinPath.removePrefix("C:\\").removePrefix("c:\\").replace('\\', File.separatorChar)
        if (rel.isBlank()) return
        runCatching {
            val target = File(root, rel)
            target.parentFile?.mkdirs()
            target.writeBytes(bytes)
        }
    }

    fun setCurrentDirectory(path: String): Boolean {
        val key = normKey(path)
        val entry = files[key] ?: return false
        if (!entry.isDirectory) return false
        currentDirectory = entry.path
        return true
    }

    fun openOrCreateFile(
        rawPath: String,
        createDisposition: Int,
        desiredAccess: Int,
        attributes: Int = FILE_ATTRIBUTE_ARCHIVE,
        deleteOnClose: Boolean = false
    ): Int {
        val norm = normalizePath(rawPath)
        val key = normKey(norm)
        val existing = files[key]
        if (existing?.isDirectory == true) return -1

        val canRead = (desiredAccess and 0x80000000.toInt()) != 0 ||
            (desiredAccess and 0x10000000) != 0 ||
            desiredAccess == 0
        val canWrite = (desiredAccess and 0x40000000) != 0 ||
            (desiredAccess and 0x10000000) != 0 ||
            (desiredAccess and 0x00000002) != 0
        val normalizedAttrs = if (attributes == 0) FILE_ATTRIBUTE_ARCHIVE else attributes

        // CREATE_NEW=1, CREATE_ALWAYS=2, OPEN_EXISTING=3, OPEN_ALWAYS=4, TRUNCATE_EXISTING=5
        when (createDisposition) {
            1 -> { // CREATE_NEW
                if (existing != null) return -1
                putFile(norm, ByteArray(0), copy = false, persist = false, attributes = normalizedAttrs)
            }
            2 -> { // CREATE_ALWAYS
                putFile(norm, ByteArray(0), copy = false, persist = false, attributes = normalizedAttrs)
            }
            3 -> { // OPEN_EXISTING
                if (existing == null) return -1
                existing.accessedTimeMs = System.currentTimeMillis()
            }
            4 -> { // OPEN_ALWAYS
                if (existing == null) {
                    putFile(norm, ByteArray(0), copy = false, persist = false, attributes = normalizedAttrs)
                } else {
                    existing.accessedTimeMs = System.currentTimeMillis()
                }
            }
            5 -> { // TRUNCATE_EXISTING
                if (existing == null) return -1
                writeBuffers.remove(key)
                existing.data = ByteArray(0)
                existing.modifiedTimeMs = System.currentTimeMillis()
            }
            else -> {
                if (existing == null && canWrite) {
                    putFile(norm, ByteArray(0), copy = false, persist = false, attributes = normalizedAttrs)
                } else if (existing == null) {
                    return -1
                }
            }
        }

        val id = nextHandle++
        openHandles[id] = OpenFileHandle(
            handleId = id,
            path = norm,
            cursor = 0,
            canRead = canRead,
            canWrite = canWrite,
            deleteOnClose = deleteOnClose
        )
        return id
    }

    fun isOpenFileHandle(handle: Int): Boolean = openHandles.containsKey(handle)

    fun getHandlePath(handle: Int): String? = openHandles[handle]?.path

    fun duplicateHandle(srcHandle: Int): Int {
        val h = openHandles[srcHandle] ?: return 0
        val newId = nextHandle++
        openHandles[newId] = h.copy(handleId = newId)
        return newId
    }

    fun getHandleInfo(handle: Int): Int? = openHandles[handle]?.handleFlags

    fun setHandleInfo(handle: Int, mask: Int, flags: Int): Boolean {
        val h = openHandles[handle] ?: return false
        h.handleFlags = (h.handleFlags and mask.inv()) or (flags and mask)
        return true
    }

    fun lockRange(handle: Int, offset: Long, length: Long, exclusive: Boolean): Boolean {
        val h = openHandles[handle] ?: return false
        if (length <= 0L) return true
        val key = normKey(h.path)
        val end = offset + length
        val conflict = fileLocks.any { lock ->
            lock.pathKey == key && lock.handleId != handle &&
                (exclusive || lock.exclusive) &&
                offset < (lock.offset + lock.length) && end > lock.offset
        }
        if (conflict) return false
        fileLocks.add(FileLockRange(handle, key, offset, length, exclusive))
        return true
    }

    fun unlockRange(handle: Int, offset: Long, length: Long): Boolean {
        val h = openHandles[handle] ?: return false
        val key = normKey(h.path)
        val idx = fileLocks.indexOfFirst {
            it.handleId == handle && it.pathKey == key && it.offset == offset && it.length == length
        }
        if (idx >= 0) {
            fileLocks.removeAt(idx)
            return true
        }
        return false
    }

    fun setAttributes(rawPath: String, attrs: Int): Boolean {
        val entry = files[normKey(rawPath)] ?: return false
        entry.attributes = if (entry.isDirectory) (attrs or FILE_ATTRIBUTE_DIRECTORY) else (attrs and FILE_ATTRIBUTE_DIRECTORY.inv())
        return true
    }

    fun getFileTimes(rawPath: String): Triple<Long, Long, Long>? {
        val entry = files[normKey(rawPath)] ?: return null
        return Triple(entry.createdTimeMs, entry.accessedTimeMs, entry.modifiedTimeMs)
    }

    fun setFileTimes(handleOrPath: String, createdMs: Long?, accessedMs: Long?, modifiedMs: Long?): Boolean {
        val entry = files[normKey(handleOrPath)] ?: return false
        createdMs?.let { entry.createdTimeMs = it }
        accessedMs?.let { entry.accessedTimeMs = it }
        modifiedMs?.let { entry.modifiedTimeMs = it }
        return true
    }

    private fun effectiveSize(key: String): Int {
        writeBuffers[key]?.let { return it.length }
        return files[key]?.data?.size ?: 0
    }

    private fun commitWriteBuffer(key: String, persist: Boolean = true) {
        val wb = writeBuffers.remove(key) ?: return
        val file = files[key] ?: return
        file.data = if (wb.buffer.size == wb.length) wb.buffer else wb.buffer.copyOf(wb.length)
        if (persist) persistToHost(file.path, file.data)
    }

    private fun commitAllWriteBuffers(persist: Boolean = false) {
        if (writeBuffers.isEmpty()) return
        for (k in writeBuffers.keys.toList()) {
            commitWriteBuffer(k, persist)
        }
    }

    fun writeFile(handle: Int, bytes: ByteArray): Int {
        val h = openHandles[handle] ?: return -1
        val key = normKey(h.path)
        val file = files[key] ?: return -1
        val needed = h.cursor + bytes.size
        var wb = writeBuffers[key]
        if (wb == null) {
            val initCap = maxOf(needed, maxOf(4096, file.data.size * 2))
            wb = WriteBuffer(file.data.copyOf(initCap), file.data.size)
            writeBuffers[key] = wb
        } else {
            wb.ensureCapacity(needed)
        }
        if (bytes.isNotEmpty()) {
            System.arraycopy(bytes, 0, wb.buffer, h.cursor, bytes.size)
            h.cursor += bytes.size
            if (needed > wb.length) wb.length = needed
        }
        val now = System.currentTimeMillis()
        file.modifiedTimeMs = now
        file.accessedTimeMs = now
        return bytes.size
    }

    fun readFile(handle: Int, count: Int): ByteArray? {
        val h = openHandles[handle] ?: return null
        val key = normKey(h.path)
        files[key]?.let { it.accessedTimeMs = System.currentTimeMillis() }
        val wb = writeBuffers[key]
        if (wb != null) {
            if (h.cursor >= wb.length || count <= 0) return ByteArray(0)
            val avail = minOf(count, wb.length - h.cursor)
            val out = wb.buffer.copyOfRange(h.cursor, h.cursor + avail)
            h.cursor += avail
            return out
        }
        val file = files[key] ?: return null
        if (h.cursor >= file.data.size || count <= 0) return ByteArray(0)
        val avail = minOf(count, file.data.size - h.cursor)
        val out = file.data.copyOfRange(h.cursor, h.cursor + avail)
        h.cursor += avail
        return out
    }

    fun getFileSize(handle: Int): Int? {
        val h = openHandles[handle] ?: return null
        val key = normKey(h.path)
        if (!files.containsKey(key)) return null
        return effectiveSize(key)
    }

    fun setFilePointer(handle: Int, distance: Int, moveMethod: Int): Int? {
        val h = openHandles[handle] ?: return null
        val key = normKey(h.path)
        if (!files.containsKey(key)) return null
        val size = effectiveSize(key)
        val newPos = when (moveMethod) {
            0 -> distance // FILE_BEGIN
            1 -> h.cursor + distance // FILE_CURRENT
            2 -> size + distance // FILE_END
            else -> h.cursor
        }.coerceAtLeast(0)
        h.cursor = newPos
        return newPos
    }

    fun setEndOfFile(handle: Int): Boolean {
        val h = openHandles[handle] ?: return false
        val key = normKey(h.path)
        val file = files[key] ?: return false
        val targetLen = h.cursor.coerceAtLeast(0)
        val wb = writeBuffers[key]
        if (wb != null) {
            wb.ensureCapacity(targetLen)
            if (targetLen > wb.length) wb.buffer.fill(0, wb.length, targetLen)
            wb.length = targetLen
        } else {
            file.data = file.data.copyOf(targetLen)
        }
        file.modifiedTimeMs = System.currentTimeMillis()
        return true
    }

    fun flushFile(handle: Int): Boolean {
        val h = openHandles[handle] ?: return false
        commitWriteBuffer(normKey(h.path), persist = true)
        return true
    }

    fun closeHandle(handle: Int): Boolean {
        val closed = openHandles.remove(handle)
        if (closed != null) {
            fileLocks.removeAll { it.handleId == handle }
            val key = normKey(closed.path)
            val stillOpen = openHandles.values.any { normKey(it.path) == key }
            if (!stillOpen) {
                commitWriteBuffer(key, persist = !closed.deleteOnClose)
                if (closed.deleteOnClose) {
                    deleteFile(closed.path)
                }
            }
            return true
        }
        if (findHandles.remove(handle) != null) return true
        return false
    }

    fun deleteFile(rawPath: String): Boolean {
        val key = normKey(rawPath)
        val existing = files[key] ?: return false
        if (existing.isDirectory) return false
        writeBuffers.remove(key)
        val removed = files.remove(key) ?: return false
        backingRoot?.let { root ->
            val rel = removed.path.removePrefix("C:\\").replace('\\', File.separatorChar)
            runCatching { File(root, rel).delete() }
        }
        return true
    }

    fun removeDirectory(rawPath: String): Boolean {
        val key = normKey(rawPath)
        if (key == "C:" || key.endsWith(":")) return false
        val entry = files[key] ?: return false
        if (!entry.isDirectory) return false
        val prefix = "$key\\"
        val hasChildren = files.keys.any { it.startsWith(prefix) }
        if (hasChildren) return false
        files.remove(key)
        backingRoot?.let { root ->
            val rel = entry.path.removePrefix("C:\\").replace('\\', File.separatorChar)
            runCatching { File(root, rel).delete() }
        }
        return true
    }

    fun copyFile(srcRaw: String, dstRaw: String, failIfExists: Boolean = false): Boolean {
        val srcKey = normKey(srcRaw)
        commitWriteBuffer(srcKey, persist = false)
        val src = files[srcKey] ?: return false
        if (src.isDirectory) return false
        val dstNorm = normalizePath(dstRaw)
        val dstKey = normKey(dstNorm)
        if (srcKey == dstKey) return true
        val existingDst = files[dstKey]
        if (existingDst != null) {
            if (failIfExists || existingDst.isDirectory) return false
        }
        putFile(dstNorm, src.data, copy = true, persist = true, attributes = src.attributes)
        return true
    }

    fun moveFile(srcRaw: String, dstRaw: String, replaceExisting: Boolean = true): Boolean {
        val srcNorm = normalizePath(srcRaw)
        val srcKey = normKey(srcNorm)
        commitWriteBuffer(srcKey, persist = false)
        val src = files[srcKey] ?: return false
        val dstNorm = normalizePath(dstRaw)
        val dstKey = normKey(dstNorm)
        if (srcKey == dstKey) return true
        val existingDst = files[dstKey]
        if (existingDst != null) {
            if (!replaceExisting || existingDst.isDirectory != src.isDirectory) return false
        }
        if (src.isDirectory) {
            ensureParentDirs(dstNorm)
            val prefix = "$srcKey\\"
            val toMove = files.entries.filter { it.key == srcKey || it.key.startsWith(prefix) }.toList()
            for ((k, entry) in toMove) {
                files.remove(k)
                val suffix = entry.path.substring(srcNorm.length)
                val newPath = dstNorm + suffix
                files[normKey(newPath)] = entry.copy(
                    path = newPath,
                    displayName = newPath.substringAfterLast('\\').ifEmpty { newPath }
                )
            }
            return true
        }
        putFile(dstNorm, src.data, copy = true, persist = true, attributes = src.attributes)
        deleteFile(srcNorm)
        return true
    }

    fun findFirst(rawPattern: String): Pair<Int, VfsFile>? {
        commitAllWriteBuffers(persist = false)
        val normPattern = normalizePath(rawPattern)
        val dirPrefix = normPattern.substringBeforeLast('\\').uppercase()
        val glob = normPattern.substringAfterLast('\\')
        val regex = globToRegex(glob)

        val matches = files.values.filter { f ->
            val fDir = f.path.substringBeforeLast('\\', "").uppercase()
            fDir == dirPrefix && f.displayName != f.path && regex.matches(f.displayName)
        }.sortedBy { it.displayName }

        if (matches.isEmpty()) return null
        val id = nextHandle++
        findHandles[id] = FindHandle(id, normPattern, matches, index = 1)
        return id to matches[0]
    }

    fun findNext(handle: Int): VfsFile? {
        val fh = findHandles[handle] ?: return null
        if (fh.index >= fh.matches.size) return null
        return fh.matches[fh.index++]
    }

    fun getAllEntries(): List<VfsFile> {
        commitAllWriteBuffers(persist = false)
        return files.values.sortedBy { it.path }
    }

    fun getEntry(rawPath: String): VfsFile? {
        val key = normKey(rawPath)
        commitWriteBuffer(key, persist = false)
        return files[key]
    }

    fun createDirectory(rawPath: String): Boolean {
        val norm = normalizePath(rawPath)
        val key = normKey(norm)
        if (files.containsKey(key)) return false
        ensureParentDirs(norm)
        files[key] = VfsFile(
            path = norm,
            displayName = norm.substringAfterLast('\\').ifEmpty { norm },
            isDirectory = true,
            attributes = FILE_ATTRIBUTE_DIRECTORY
        )
        return true
    }

    fun createDirectoryRecursive(rawPath: String): Boolean {
        val norm = normalizePath(rawPath)
        val key = normKey(norm)
        files[key]?.let { return it.isDirectory }
        ensureParentDirs(norm)
        files[key] = VfsFile(
            path = norm,
            displayName = norm.substringAfterLast('\\').ifEmpty { norm },
            isDirectory = true,
            attributes = FILE_ATTRIBUTE_DIRECTORY
        )
        return true
    }

    fun searchPath(searchDirs: List<String>, fileName: String): String? {
        if (fileName.isBlank()) return null
        if (fileName.contains(':') || fileName.contains('\\') || fileName.contains('/')) {
            val e = getEntry(fileName)
            return if (e != null && !e.isDirectory) e.path else null
        }
        val candidates = ArrayList<String>()
        searchDirs.forEach { d ->
            if (d.isNotBlank()) candidates.add("${d.trimEnd('\\', '/')}\\$fileName")
        }
        candidates.add("$currentDirectory\\$fileName")
        candidates.add("C:\\Windows\\System32\\$fileName")
        candidates.add("C:\\Windows\\$fileName")
        for (cand in candidates) {
            val e = getEntry(cand)
            if (e != null && !e.isDirectory) return e.path
        }
        return null
    }

    fun getFileBytes(rawPath: String): ByteArray? {
        val key = normKey(rawPath)
        commitWriteBuffer(key, persist = false)
        return files[key]?.data
    }

    private fun globToRegex(glob: String): Regex {
        val sb = StringBuilder("^")
        for (c in glob) {
            when (c) {
                '*' -> sb.append(".*")
                '?' -> sb.append('.')
                '.', '(', ')', '+', '|', '^', '$', '@', '%', '[', ']', '{', '}', '\\' ->
                    sb.append('\\').append(c)
                else -> sb.append(c)
            }
        }
        sb.append('$')
        return Regex(sb.toString(), RegexOption.IGNORE_CASE)
    }
}
