package com.example.core.kernel

import com.example.core.cpu.CpuState
import com.example.core.cpu.X86Cpu
import com.example.core.memory.VirtualMemory

/**
 * Cooperative Win32 thread & synchronization object scheduler for 32-bit x86 guests.
 *
 * Supports CreateThread / _beginthread / _beginthreadex, SuspendThread / ResumeThread,
 * ExitThread / _endthreadex, GetExitCodeThread, plus Event, Mutex, and Semaphore objects
 * wired to WaitForSingleObject / WaitForMultipleObjects / MsgWaitForMultipleObjects.
 */
class Win32ThreadScheduler(
    private val memory: VirtualMemory
) {
    companion object {
        const val MAIN_TID = 1008
        const val THREAD_EXIT_SENTINEL = 0x7000FFE0L
        const val WAIT_OBJECT_0 = 0
        const val WAIT_TIMEOUT = 0x00000102
        const val WAIT_FAILED = -1
        const val STILL_ACTIVE = 259
        const val CREATE_SUSPENDED = 0x00000004
    }

    sealed class SyncObject(val handle: Int, val name: String?)

    class EventObject(
        handle: Int,
        name: String?,
        val manualReset: Boolean,
        var signaled: Boolean
    ) : SyncObject(handle, name)

    class MutexObject(
        handle: Int,
        name: String?,
        var ownerTid: Int = 0,
        var lockCount: Int = 0
    ) : SyncObject(handle, name)

    class SemaphoreObject(
        handle: Int,
        name: String?,
        var count: Int,
        val maxCount: Int
    ) : SyncObject(handle, name)

    class SavedContext {
        val regs = IntArray(8)
        var eip: Long = 0L
        var eflags: Int = 0x00000202
        var fsBase: Long = 0x7FFDE000L
        val fpuStack = DoubleArray(8)
        var fpuTop: Int = 0
        var fpuStatus: Int = 0
        var fpuControl: Int = 0x037F
        val xmmLow = LongArray(8)
        val xmmHigh = LongArray(8)

        fun capture(cpu: CpuState) {
            System.arraycopy(cpu.regs, 0, regs, 0, 8)
            eip = cpu.eip
            eflags = cpu.eflags
            fsBase = cpu.fsBase
            System.arraycopy(cpu.fpuStack, 0, fpuStack, 0, 8)
            fpuTop = cpu.fpuTop
            fpuStatus = cpu.fpuStatus
            fpuControl = cpu.fpuControl
            System.arraycopy(cpu.xmmLow, 0, xmmLow, 0, 8)
            System.arraycopy(cpu.xmmHigh, 0, xmmHigh, 0, 8)
        }

        fun restore(cpu: CpuState) {
            System.arraycopy(regs, 0, cpu.regs, 0, 8)
            cpu.eip = eip
            cpu.eflags = eflags
            cpu.fsBase = fsBase
            System.arraycopy(fpuStack, 0, cpu.fpuStack, 0, 8)
            cpu.fpuTop = fpuTop
            cpu.fpuStatus = fpuStatus
            cpu.fpuControl = fpuControl
            System.arraycopy(xmmLow, 0, cpu.xmmLow, 0, 8)
            System.arraycopy(xmmHigh, 0, cpu.xmmHigh, 0, 8)
        }
    }

    class WorkerThread(
        val handle: Int,
        val tid: Int,
        val tebVa: Long,
        val stackBaseVa: Long,
        val stackSize: Int,
        var suspendCount: Int = 0
    ) {
        val ctx = SavedContext()
        var terminated: Boolean = false
        var exitCode: Int = 0
        var waitingForHandle: Int = 0
        var waitDeadlineMs: Long = 0L
        var yieldSlice: Boolean = false
    }

    private val syncObjects = HashMap<Int, SyncObject>()
    private val namedSyncObjects = HashMap<String, SyncObject>()
    private val threads = LinkedHashMap<Int, WorkerThread>()
    private val threadsByTid = HashMap<Int, WorkerThread>()

    private var nextSyncHandle = 0x55000010
    private var nextThreadHandle = 0x55100001
    private var nextTid = 1012
    private var roundRobinIdx = 0

    var activeTid: Int = MAIN_TID
        private set
    var activeWorker: WorkerThread? = null
        private set
    private val primarySavedCtx = SavedContext()

    fun reset() {
        syncObjects.clear()
        namedSyncObjects.clear()
        threads.clear()
        threadsByTid.clear()
        nextSyncHandle = 0x55000010
        nextThreadHandle = 0x55100001
        nextTid = 1012
        roundRobinIdx = 0
        activeTid = MAIN_TID
        activeWorker = null
    }

    fun hasWorkerThreads(): Boolean = threads.values.any { !it.terminated }

    fun hasRunnableWorkerThreads(): Boolean {
        val now = System.currentTimeMillis()
        for (w in threads.values) {
            if (w.terminated || w.suspendCount > 0) continue
            if (w.waitingForHandle == 0 || isSignaled(w.waitingForHandle, w.tid) || now >= w.waitDeadlineMs) {
                return true
            }
        }
        return false
    }

    // --- Event / Mutex / Semaphore APIs ---

    fun createEvent(manualReset: Boolean, initialState: Boolean, name: String?): Pair<Int, Boolean> {
        val cleanName = name?.takeIf { it.isNotEmpty() }
        if (cleanName != null) {
            namedSyncObjects[cleanName.lowercase()]?.let { existing ->
                return existing.handle to true
            }
        }
        val h = nextSyncHandle++
        val ev = EventObject(h, cleanName, manualReset, initialState)
        syncObjects[h] = ev
        if (cleanName != null) namedSyncObjects[cleanName.lowercase()] = ev
        return h to false
    }

    fun openEvent(name: String?): Int {
        val clean = name?.takeIf { it.isNotEmpty() } ?: return 0
        val obj = namedSyncObjects[clean.lowercase()] as? EventObject ?: return 0
        return obj.handle
    }

    fun setEvent(handle: Int): Boolean {
        val ev = syncObjects[handle] as? EventObject ?: return false
        ev.signaled = true
        return true
    }

    fun resetEvent(handle: Int): Boolean {
        val ev = syncObjects[handle] as? EventObject ?: return false
        ev.signaled = false
        return true
    }

    fun pulseEvent(handle: Int): Boolean {
        val ev = syncObjects[handle] as? EventObject ?: return false
        ev.signaled = true
        return true
    }

    fun createMutex(initialOwner: Boolean, name: String?): Pair<Int, Boolean> {
        val cleanName = name?.takeIf { it.isNotEmpty() }
        if (cleanName != null) {
            namedSyncObjects[cleanName.lowercase()]?.let { existing ->
                return existing.handle to true
            }
        }
        val h = nextSyncHandle++
        val mx = MutexObject(
            handle = h,
            name = cleanName,
            ownerTid = if (initialOwner) activeTid else 0,
            lockCount = if (initialOwner) 1 else 0
        )
        syncObjects[h] = mx
        if (cleanName != null) namedSyncObjects[cleanName.lowercase()] = mx
        return h to false
    }

    fun openMutex(name: String?): Int {
        val clean = name?.takeIf { it.isNotEmpty() } ?: return 0
        val obj = namedSyncObjects[clean.lowercase()] as? MutexObject ?: return 0
        return obj.handle
    }

    fun releaseMutex(handle: Int): Boolean {
        val mx = syncObjects[handle] as? MutexObject ?: return false
        if (mx.ownerTid == 0 || mx.ownerTid == activeTid) {
            if (mx.lockCount > 1) {
                mx.lockCount--
            } else {
                mx.lockCount = 0
                mx.ownerTid = 0
            }
            return true
        }
        return false
    }

    fun createSemaphore(initialCount: Int, maxCount: Int, name: String?): Pair<Int, Boolean> {
        val cleanName = name?.takeIf { it.isNotEmpty() }
        if (cleanName != null) {
            namedSyncObjects[cleanName.lowercase()]?.let { existing ->
                return existing.handle to true
            }
        }
        val h = nextSyncHandle++
        val maxC = maxOf(1, maxCount)
        val sem = SemaphoreObject(h, cleanName, initialCount.coerceIn(0, maxC), maxC)
        syncObjects[h] = sem
        if (cleanName != null) namedSyncObjects[cleanName.lowercase()] = sem
        return h to false
    }

    fun openSemaphore(name: String?): Int {
        val clean = name?.takeIf { it.isNotEmpty() } ?: return 0
        val obj = namedSyncObjects[clean.lowercase()] as? SemaphoreObject ?: return 0
        return obj.handle
    }

    fun releaseSemaphore(handle: Int, releaseCount: Int): Int? {
        val sem = syncObjects[handle] as? SemaphoreObject ?: return null
        val prev = sem.count
        sem.count = (sem.count + maxOf(0, releaseCount)).coerceAtMost(sem.maxCount)
        return prev
    }

    fun isKnownSyncOrThreadHandle(handle: Int): Boolean =
        syncObjects.containsKey(handle) || threads.containsKey(handle)

    fun closeHandle(handle: Int): Boolean {
        syncObjects.remove(handle)?.let { obj ->
            obj.name?.let { namedSyncObjects.remove(it.lowercase()) }
            return true
        }
        threads[handle]?.let {
            // Keep exited thread info reachable if still running, or remove if terminated
            if (it.terminated) {
                threads.remove(handle)
                threadsByTid.remove(it.tid)
            }
            return true
        }
        return false
    }

    // --- Thread lifecycle ---

    fun createThread(
        startAddr: Long,
        param: Int,
        stackSizeReq: Int,
        creationFlags: Int,
        mainTebBase: Long
    ): WorkerThread? {
        if (startAddr == 0L || !memory.isMapped(startAddr)) return null
        val stackSz = stackSizeReq.coerceIn(65_536, 512 * 1024)
        val stackBase = memory.allocateDynamic(0L, stackSz.toLong(), VirtualMemory.PROT_RW, "Win32ThreadStack")
        val stackTop = stackBase + stackSz.toLong() - 16L

        val tebVa = memory.allocateDynamic(0L, 4096L, VirtualMemory.PROT_RW, "Win32ThreadTEB")
        if (mainTebBase != 0L && memory.isMapped(mainTebBase)) {
            memory.writeBytes(tebVa, memory.readBytes(mainTebBase, 256))
        } else {
            memory.zeroMemory(tebVa, 256)
        }
        val tid = nextTid
        nextTid += 4
        val handle = nextThreadHandle++

        // Update TEB self pointer, stack bounds, and TID fields
        memory.writeU32(tebVa + 0x04L, (stackBase + stackSz).toInt())
        memory.writeU32(tebVa + 0x08L, stackBase.toInt())
        memory.writeU32(tebVa + 0x18L, tebVa.toInt())
        memory.writeU32(tebVa + 0x20L, 1004) // PID
        memory.writeU32(tebVa + 0x24L, tid)  // TID

        // Set up initial stack frame: [ESP]=THREAD_EXIT_SENTINEL, [ESP+4]=lpParameter
        val initEsp = stackTop - 8L
        memory.writeU32(initEsp, THREAD_EXIT_SENTINEL.toInt())
        memory.writeU32(initEsp + 4L, param)

        val worker = WorkerThread(
            handle = handle,
            tid = tid,
            tebVa = tebVa,
            stackBaseVa = stackBase,
            stackSize = stackSz,
            suspendCount = if ((creationFlags and CREATE_SUSPENDED) != 0) 1 else 0
        )
        worker.ctx.regs[CpuState.ESP] = initEsp.toInt()
        worker.ctx.regs[CpuState.EBP] = stackTop.toInt()
        worker.ctx.eip = startAddr and 0xFFFFFFFFL
        worker.ctx.eflags = 0x00000202
        worker.ctx.fsBase = tebVa

        threads[handle] = worker
        threadsByTid[tid] = worker
        return worker
    }

    fun openThreadById(tid: Int): Int = threadsByTid[tid]?.handle ?: if (tid == MAIN_TID) -2 else 0

    fun suspendThread(handle: Int): Int {
        val w = threads[handle] ?: return -1
        val prev = w.suspendCount
        w.suspendCount++
        return prev
    }

    fun resumeThread(handle: Int): Int {
        val w = threads[handle] ?: return -1
        val prev = w.suspendCount
        if (w.suspendCount > 0) w.suspendCount--
        return prev
    }

    fun exitActiveWorkerThread(code: Int): Boolean {
        val w = activeWorker ?: return false
        w.exitCode = code
        w.terminated = true
        w.yieldSlice = true
        return true
    }

    fun getExitCodeThread(handle: Int): Int? {
        if (handle == -2) return STILL_ACTIVE
        val w = threads[handle] ?: return null
        return if (w.terminated) w.exitCode else STILL_ACTIVE
    }

    fun terminateThread(handle: Int, code: Int): Boolean {
        val w = threads[handle] ?: return false
        w.exitCode = code
        w.terminated = true
        w.yieldSlice = true
        return true
    }

    // --- Wait logic ---

    fun isSignaled(handle: Int, callerTid: Int = activeTid): Boolean {
        threads[handle]?.let { return it.terminated }
        return when (val obj = syncObjects[handle]) {
            is EventObject -> obj.signaled
            is MutexObject -> obj.ownerTid == 0 || obj.ownerTid == callerTid
            is SemaphoreObject -> obj.count > 0
            null -> true // Unrecognized external/legacy handle defaults to signaled
        }
    }

    fun acquireObject(handle: Int, callerTid: Int = activeTid) {
        when (val obj = syncObjects[handle]) {
            is EventObject -> if (!obj.manualReset) obj.signaled = false
            is MutexObject -> {
                if (obj.ownerTid == callerTid) {
                    obj.lockCount++
                } else {
                    obj.ownerTid = callerTid
                    obj.lockCount = 1
                }
            }
            is SemaphoreObject -> if (obj.count > 0) obj.count--
            null -> Unit
        }
    }

    /**
     * Waits cooperatively for [handle].
     * Returns null if called from inside a worker thread that must yield until signaled/timeout.
     */
    fun waitForSingleObject(handle: Int, timeoutMs: Int, cpuRunner: X86Cpu?): Int? {
        if (isSignaled(handle, activeTid)) {
            acquireObject(handle, activeTid)
            return WAIT_OBJECT_0
        }
        val activeW = activeWorker
        if (activeW != null) {
            if (timeoutMs == 0) return WAIT_TIMEOUT
            val now = System.currentTimeMillis()
            val maxWait = if (timeoutMs < 0) 2000L else timeoutMs.coerceIn(1, 2000).toLong()
            activeW.waitingForHandle = handle
            activeW.waitDeadlineMs = now + maxWait
            activeW.yieldSlice = true
            return null
        }

        if (timeoutMs == 0) return WAIT_TIMEOUT

        // Primary thread waiting: pump worker threads cooperatively without stalling UI forever
        if (cpuRunner != null && hasRunnableWorkerThreads()) {
            val maxRounds = if (timeoutMs < 0) 16 else (timeoutMs / 4).coerceIn(1, 16)
            for (r in 0 until maxRounds) {
                pumpWorkerThreads(cpuRunner, maxSlices = 2, stepsPerSlice = 24_000)
                if (isSignaled(handle, activeTid)) {
                    acquireObject(handle, activeTid)
                    return WAIT_OBJECT_0
                }
                if (!hasRunnableWorkerThreads()) break
            }
        }

        // If signaled now return 0; otherwise avoid hanging primary UI thread on infinite waits with no worker left
        return if (isSignaled(handle, activeTid)) {
            acquireObject(handle, activeTid)
            WAIT_OBJECT_0
        } else {
            WAIT_TIMEOUT
        }
    }

    fun waitForMultipleObjects(
        handles: IntArray,
        waitAll: Boolean,
        timeoutMs: Int,
        cpuRunner: X86Cpu?
    ): Int {
        if (handles.isEmpty()) return WAIT_FAILED
        fun checkAll(): Int? {
            if (waitAll) {
                if (handles.all { isSignaled(it, activeTid) }) {
                    handles.forEach { acquireObject(it, activeTid) }
                    return WAIT_OBJECT_0
                }
            } else {
                for (i in handles.indices) {
                    if (isSignaled(handles[i], activeTid)) {
                        acquireObject(handles[i], activeTid)
                        return WAIT_OBJECT_0 + i
                    }
                }
            }
            return null
        }

        checkAll()?.let { return it }
        if (timeoutMs == 0) return WAIT_TIMEOUT
        if (activeWorker == null && cpuRunner != null && hasRunnableWorkerThreads()) {
            val rounds = if (timeoutMs < 0) 16 else (timeoutMs / 4).coerceIn(1, 16)
            for (r in 0 until rounds) {
                pumpWorkerThreads(cpuRunner, maxSlices = 2, stepsPerSlice = 24_000)
                checkAll()?.let { return it }
                if (!hasRunnableWorkerThreads()) break
            }
        }
        return checkAll() ?: WAIT_TIMEOUT
    }

    fun pumpWorkerThreads(
        cpuRunner: X86Cpu,
        maxSlices: Int = 2,
        stepsPerSlice: Int = 18_000
    ): Int {
        if (activeWorker != null) return 0
        val all = threads.values.filter { !it.terminated && it.suspendCount == 0 }
        if (all.isEmpty()) return 0

        val cpu = cpuRunner.cpu
        if (cpu.halted) return 0

        var ranTotal = 0
        var slicesDone = 0
        var checked = 0
        while (slicesDone < maxSlices && checked < all.size && !cpu.halted) {
            val idx = roundRobinIdx % all.size
            roundRobinIdx++
            checked++
            val w = all[idx]
            val now = System.currentTimeMillis()
            if (w.waitingForHandle != 0) {
                if (isSignaled(w.waitingForHandle, w.tid)) {
                    acquireObject(w.waitingForHandle, w.tid)
                    w.ctx.regs[CpuState.EAX] = WAIT_OBJECT_0
                    w.waitingForHandle = 0
                } else if (now >= w.waitDeadlineMs) {
                    w.ctx.regs[CpuState.EAX] = WAIT_TIMEOUT
                    w.waitingForHandle = 0
                } else {
                    continue
                }
            }

            primarySavedCtx.capture(cpu)
            val savedFault = cpu.faultMessage
            val savedExit = cpu.exitCode
            val beforeInsns = cpu.instructionsExecuted

            w.yieldSlice = false
            w.ctx.restore(cpu)
            cpu.halted = false
            cpu.faultMessage = null
            activeWorker = w
            activeTid = w.tid

            try {
                cpuRunner.stepBatchFast(stepsPerSlice) {
                    w.terminated || w.waitingForHandle != 0 || w.yieldSlice || cpu.halted
                }
            } finally {
                if (cpu.faultMessage != null) {
                    // Fault inside worker thread terminates worker without killing UI message loop unless fatal
                    w.terminated = true
                    w.exitCode = -1
                }
                w.ctx.capture(cpu)
                activeWorker = null
                activeTid = MAIN_TID
                primarySavedCtx.restore(cpu)
                cpu.halted = false
                cpu.faultMessage = savedFault
                cpu.exitCode = savedExit
            }

            ranTotal += (cpu.instructionsExecuted - beforeInsns).toInt().coerceAtLeast(0)
            slicesDone++
        }
        return ranTotal
    }
}
