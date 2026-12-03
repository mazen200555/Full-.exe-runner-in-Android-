package com.example.core.kernel

import com.example.core.memory.VirtualMemory

/**
 * Real Win32 Heap Allocator backed by paged VirtualMemory.
 * Uses O(1) address-to-block HashMap indexing, segregated free-block reuse with
 * splitting, zero-copy realloc where possible, and HEAP_ZERO_MEMORY support.
 */
class VirtualHeap(private val memory: VirtualMemory) {

    data class HeapBlock(
        val address: Long,
        var size: Int,
        var inUse: Boolean
    )

    class HeapInstance(
        val handle: Long,
        var nextAddress: Long,
        val limitAddress: Long
    ) {
        val blocksByAddr = HashMap<Long, HeapBlock>(128)
        val freeBlocks = ArrayList<HeapBlock>(32)
        var inUseCount: Int = 0
        var inUseBytes: Int = 0
    }

    private val heaps = LinkedHashMap<Long, HeapInstance>()
    private var nextHeapBase = 0x30000000L

    var processHeapHandle: Long = 0L
        private set

    fun initProcessHeap() {
        heaps.clear()
        nextHeapBase = 0x30000000L
        processHeapHandle = createHeap(initialSize = 0x40000)
    }

    fun createHeap(initialSize: Int = 0x10000): Long {
        val base = memory.allocateDynamic(nextHeapBase, maxOf(0x10000L, initialSize.toLong()), VirtualMemory.PROT_RW, "Heap")
        nextHeapBase = base + 0x10000000L
        heaps[base] = HeapInstance(handle = base, nextAddress = base, limitAddress = base + 0x0FF00000L)
        return base
    }

    fun destroyHeap(handle: Long): Boolean {
        if (handle == processHeapHandle) return false
        return heaps.remove(handle) != null
    }

    fun alloc(heapHandle: Long, sizeBytes: Int, zeroMemory: Boolean): Long {
        val heap = heaps[heapHandle] ?: heaps[processHeapHandle] ?: return 0L
        if (sizeBytes < 0) return 0L
        val alignedSize = ((maxOf(8, sizeBytes) + 7) and 7.inv())

        // First-fit free block reuse from segregated free list
        val freeList = heap.freeBlocks
        var matchIdx = -1
        for (i in 0 until freeList.size) {
            if (freeList[i].size >= alignedSize) {
                matchIdx = i
                break
            }
        }
        if (matchIdx >= 0) {
            val reusable = freeList[matchIdx]
            val leftover = reusable.size - alignedSize
            if (leftover >= 16) {
                // Split remainder in-place at matchIdx to avoid ArrayList shift & preserve address locality
                val splitAddr = reusable.address + alignedSize.toLong()
                val tail = HeapBlock(splitAddr, leftover, inUse = false)
                reusable.size = alignedSize
                heap.blocksByAddr[splitAddr] = tail
                freeList[matchIdx] = tail
            } else {
                freeList.removeAt(matchIdx)
            }
            reusable.inUse = true
            heap.inUseCount++
            heap.inUseBytes += reusable.size
            if (zeroMemory) memory.zeroMemory(reusable.address, reusable.size)
            return reusable.address
        }

        // Grow heap region in VirtualMemory as needed, or allocate an overflow chunk
        val addr = heap.nextAddress
        val end = addr + alignedSize.toLong()
        val allocatedAddr = if (end < heap.limitAddress) {
            if (!memory.isMapped(addr) || !memory.isMapped(end - 1)) {
                memory.mapRegion(addr, alignedSize.toLong(), VirtualMemory.PROT_RW, "HeapBlock")
            }
            heap.nextAddress = end
            addr
        } else {
            runCatching {
                memory.allocateDynamic(0L, alignedSize.toLong(), VirtualMemory.PROT_RW, "HeapOverflow")
            }.getOrElse { return 0L }
        }
        val block = HeapBlock(allocatedAddr, alignedSize, inUse = true)
        heap.blocksByAddr[allocatedAddr] = block
        heap.inUseCount++
        heap.inUseBytes += alignedSize
        if (zeroMemory) memory.zeroMemory(allocatedAddr, alignedSize)
        return allocatedAddr
    }

    fun realloc(heapHandle: Long, ptr: Long, newSizeBytes: Int, zeroMemory: Boolean): Long {
        if (ptr == 0L) return alloc(heapHandle, newSizeBytes, zeroMemory)
        val heap = heaps[heapHandle] ?: heaps[processHeapHandle] ?: return 0L
        val existing = heap.blocksByAddr[ptr]
        if (existing == null || !existing.inUse) return 0L
        if (newSizeBytes <= existing.size) {
            return ptr
        }
        val newPtr = alloc(heapHandle, newSizeBytes, zeroMemory)
        if (newPtr == 0L) return 0L
        memory.copyMemory(newPtr, ptr, existing.size)
        existing.inUse = false
        heap.inUseCount = maxOf(0, heap.inUseCount - 1)
        heap.inUseBytes = maxOf(0, heap.inUseBytes - existing.size)
        heap.freeBlocks.add(existing)
        return newPtr
    }

    fun free(heapHandle: Long, ptr: Long): Boolean {
        if (ptr == 0L) return true
        val heap = heaps[heapHandle] ?: heaps[processHeapHandle] ?: return false
        val block = heap.blocksByAddr[ptr] ?: return false
        if (block.inUse) {
            block.inUse = false
            heap.inUseCount = maxOf(0, heap.inUseCount - 1)
            heap.inUseBytes = maxOf(0, heap.inUseBytes - block.size)
            heap.freeBlocks.add(block)
        }
        return true
    }

    fun sizeOf(heapHandle: Long, ptr: Long): Int {
        val heap = heaps[heapHandle] ?: heaps[processHeapHandle] ?: return -1
        val block = heap.blocksByAddr[ptr]
        return if (block != null && block.inUse) block.size else -1
    }

    fun stats(): Pair<Int, Int> {
        var used = 0
        var count = 0
        for (h in heaps.values) {
            count += h.inUseCount
            used += h.inUseBytes
        }
        return count to used
    }
}
