package com.example.core.kernel

import java.util.concurrent.ConcurrentLinkedQueue
import kotlin.math.abs

/**
 * Virtual Win32 Window Manager, Message Queue, and Software GDI Rasterizer.
 *
 * Supports top-level HWND creation, child Win32 controls (BUTTON, STATIC, EDIT),
 * full 32-bit ARGB pixel framebuffer, GDI primitives (Rectangle, Ellipse, LineTo,
 * FillRect, SetPixel, TextOutA, DrawTextA with an embedded 5x7 bitmap font),
 * hardware-free timers, and interactive MessageBoxA/W modal prompts.
 */
class VirtualDisplayServer(
    val width: Int = 640,
    val height: Int = 440
) {
    companion object {
        // Win32 Window Messages
        const val WM_NULL = 0x0000
        const val WM_CREATE = 0x0001
        const val WM_DESTROY = 0x0002
        const val WM_SIZE = 0x0005
        const val WM_PAINT = 0x000F
        const val WM_CLOSE = 0x0010
        const val WM_QUIT = 0x0012
        const val WM_KEYDOWN = 0x0100
        const val WM_KEYUP = 0x0101
        const val WM_CHAR = 0x0102
        const val WM_COMMAND = 0x0111
        const val WM_TIMER = 0x0113
        const val WM_MOUSEMOVE = 0x0200
        const val WM_LBUTTONDOWN = 0x0201
        const val WM_LBUTTONUP = 0x0202
        const val WM_RBUTTONDOWN = 0x0204
        const val WM_RBUTTONUP = 0x0205

        // MessageBox return values
        const val IDOK = 1
        const val IDCANCEL = 2
        const val IDYES = 6
        const val IDNO = 7

        // Stock objects
        const val WHITE_BRUSH = 0
        const val LTGRAY_BRUSH = 1
        const val GRAY_BRUSH = 2
        const val DKGRAY_BRUSH = 3
        const val BLACK_BRUSH = 4
        const val NULL_BRUSH = 5
        const val WHITE_PEN = 6
        const val BLACK_PEN = 7
        const val NULL_PEN = 8
    }

    data class WndClass(
        val className: String,
        val wndProc: Long,
        val hBackgroundBrush: Int
    )

    data class WinWindow(
        val hwnd: Int,
        val className: String,
        var title: String,
        val style: Int,
        var x: Int,
        var y: Int,
        var w: Int,
        var h: Int,
        val parentHwnd: Int,
        val controlId: Int,
        var wndProc: Long,
        var visible: Boolean = true,
        var enabled: Boolean = true,
        var needsPaint: Boolean = true,
        var pressed: Boolean = false,
        var isDialog: Boolean = false,
        var userData: Int = 0,
        var exStyle: Int = 0,
        val windowLongs: HashMap<Int, Int> = HashMap(),
        var preservedTitle: String = title,
        var staticBgBackup: IntArray? = null,
        var staticBgBx: Int = 0,
        var staticBgBy: Int = 0,
        var staticBgBw: Int = 0,
        var staticBgBh: Int = 0,
        var scrollToEnd: Boolean = false,
        var progressMin: Int = 0,
        var progressMax: Int = 100,
        var progressPos: Int = 0,
        var progressStep: Int = 10,
        var checkState: Int = 0,
        val listItems: MutableList<String> = mutableListOf(),
        var selectedIndex: Int = -1,
        var iconOrBitmapHandle: Int = 0
    )

    data class GdiObject(
        val handle: Int,
        val kind: GdiKind,
        val colorArgb: Int,
        val penWidth: Int = 1,
        val isNull: Boolean = false,
        val bmpWidth: Int = 0,
        val bmpHeight: Int = 0,
        val bmpPixels: IntArray? = null,
        val fontHeight: Int = 0
    )

    enum class GdiKind { BRUSH, PEN, FONT, BITMAP }

    data class DeviceContext(
        val hdc: Int,
        val hwnd: Int,
        var currentBrush: GdiObject,
        var currentPen: GdiObject,
        var textColor: Int = 0xFFEFF4FF.toInt(),
        var bkColor: Int = 0xFF101624.toInt(),
        var bkModeTransparent: Boolean = false,
        var textAlign: Int = 0,
        var penX: Int = 0,
        var penY: Int = 0,
        val isMemoryDc: Boolean = false,
        var selectedBitmap: GdiObject? = null,
        var selectedFont: GdiObject? = null
    )

    data class WinMessage(
        val hwnd: Int,
        val msg: Int,
        val wParam: Int,
        val lParam: Int,
        val timeMs: Int = (System.currentTimeMillis() and 0x7FFFFFFFL).toInt()
    )

    data class WinTimer(
        val hwnd: Int,
        val timerId: Int,
        val intervalMs: Int,
        var lastFireMs: Long = System.currentTimeMillis()
    )

    data class ActiveMessageBox(
        val title: String,
        val text: String,
        val flags: Int
    )

    val framebuffer = IntArray(width * height) { 0xFF0C121E.toInt() }
    @Volatile
    var frameRevision: Long = 0L
        private set
    var hasGuiWindow: Boolean = false
        private set
    var activeWindowTitle: String = "ExeCore Win32 Display"
        private set

    private val stateLock = Any()
    private val classes = HashMap<String, WndClass>()
    private val atomToClass = HashMap<Int, String>()
    private val classToAtom = HashMap<String, Int>()
    private val windows = LinkedHashMap<Int, WinWindow>()
    private val gdiObjects = HashMap<Int, GdiObject>()
    private val dcs = HashMap<Int, DeviceContext>()
    private val msgQueue = ConcurrentLinkedQueue<WinMessage>()
    private val timers = mutableListOf<WinTimer>()
    private val dialogResults = HashMap<Int, Int>()

    private var nextAtom = 0xC001
    private var nextHwnd = 0x00010010
    private var nextHdc = 0x00020010
    private var nextGdi = 0x00030010
    var mainHwnd: Int = 0
        private set
    var quitPosted: Boolean = false
    var quitCode: Int = 0
    @Volatile
    private var hasCustomGdiDraws: Boolean = false

    @Volatile
    var pendingMessageBox: ActiveMessageBox? = null
    @Volatile
    var messageBoxResult: Int? = null

    private val CONTROL_CLASSES = setOf(
        "BUTTON", "EDIT", "STATIC", "LISTBOX", "COMBOBOX", "SCROLLBAR",
        "MSCTLS_PROGRESS32", "PROGRESS_CLASS", "MSCTLS_TRACKBAR32",
        "MSCTLS_STATUSBAR32", "SYSTABCONTROL32", "SYSLISTVIEW32", "SYSTREEVIEW32",
        "RICHEDIT20A", "RICHEDIT20W", "RICHEDIT"
    )

    private val keyStates = ByteArray(256)
    private val asyncKeyLatch = BooleanArray(256)
    var cursorX: Int = width / 2
        private set
    var cursorY: Int = height / 2
        private set
    private var cursorShowCount: Int = 0
    private var clipLeft: Int = 0
    private var clipTop: Int = 0
    private var clipRight: Int = width
    private var clipBottom: Int = height

    init {
        initStockObjects()
    }

    fun reset() {
        framebuffer.fill(0xFF0C121E.toInt())
        frameRevision++
        hasGuiWindow = false
        hasCustomGdiDraws = false
        activeWindowTitle = "ExeCore Win32 Display"
        classes.clear()
        atomToClass.clear()
        classToAtom.clear()
        windows.clear()
        gdiObjects.clear()
        dcs.clear()
        msgQueue.clear()
        timers.clear()
        dialogResults.clear()
        keyStates.fill(0)
        asyncKeyLatch.fill(false)
        cursorX = width / 2
        cursorY = height / 2
        cursorShowCount = 0
        clipLeft = 0
        clipTop = 0
        clipRight = width
        clipBottom = height
        nextAtom = 0xC001
        nextHwnd = 0x00010010
        nextHdc = 0x00020010
        nextGdi = 0x00030010
        mainHwnd = 0
        quitPosted = false
        quitCode = 0
        pendingMessageBox = null
        messageBoxResult = null
        initStockObjects()
    }

    fun findWindow(className: String?, title: String?): Int = synchronized(stateLock) {
        val cls = className?.trim()?.uppercase()?.takeIf { it.isNotEmpty() }
        val tit = title?.trim()?.takeIf { it.isNotEmpty() }
        if (cls == null && tit == null) return 0
        windows.values.firstOrNull { w ->
            val clsMatch = cls == null || w.className.equals(cls, ignoreCase = true)
            val titMatch = tit == null || w.title.equals(tit, ignoreCase = true)
            clsMatch && titMatch
        }?.hwnd ?: 0
    }

    private fun initStockObjects() {
        gdiObjects[0x80000000.toInt() + WHITE_BRUSH] = GdiObject(0x80000000.toInt(), GdiKind.BRUSH, 0xFFFFFFFF.toInt())
        gdiObjects[0x80000000.toInt() + LTGRAY_BRUSH] = GdiObject(0x80000001.toInt(), GdiKind.BRUSH, 0xFFD0D7E2.toInt())
        gdiObjects[0x80000000.toInt() + GRAY_BRUSH] = GdiObject(0x80000002.toInt(), GdiKind.BRUSH, 0xFF64748B.toInt())
        gdiObjects[0x80000000.toInt() + DKGRAY_BRUSH] = GdiObject(0x80000003.toInt(), GdiKind.BRUSH, 0xFF172033.toInt())
        gdiObjects[0x80000000.toInt() + BLACK_BRUSH] = GdiObject(0x80000004.toInt(), GdiKind.BRUSH, 0xFF090D16.toInt())
        gdiObjects[0x80000000.toInt() + NULL_BRUSH] = GdiObject(0x80000005.toInt(), GdiKind.BRUSH, 0, isNull = true)
        gdiObjects[0x80000000.toInt() + WHITE_PEN] = GdiObject(0x80000006.toInt(), GdiKind.PEN, 0xFFFFFFFF.toInt())
        gdiObjects[0x80000000.toInt() + BLACK_PEN] = GdiObject(0x80000007.toInt(), GdiKind.PEN, 0xFF000000.toInt())
        gdiObjects[0x80000000.toInt() + NULL_PEN] = GdiObject(0x80000008.toInt(), GdiKind.PEN, 0, isNull = true)
        gdiObjects[0x80000000.toInt() + 10] = GdiObject(0x8000000A.toInt(), GdiKind.FONT, 0, fontHeight = 14)
        gdiObjects[0x80000000.toInt() + 11] = GdiObject(0x8000000B.toInt(), GdiKind.FONT, 0, fontHeight = 14)
        gdiObjects[0x80000000.toInt() + 12] = GdiObject(0x8000000C.toInt(), GdiKind.FONT, 0, fontHeight = 14)
        gdiObjects[0x80000000.toInt() + 13] = GdiObject(0x8000000D.toInt(), GdiKind.FONT, 0, fontHeight = 14)
        gdiObjects[0x80000000.toInt() + 14] = GdiObject(0x8000000E.toInt(), GdiKind.FONT, 0, fontHeight = 14)
        gdiObjects[0x80000000.toInt() + 16] = GdiObject(0x80000010.toInt(), GdiKind.FONT, 0, fontHeight = 14)
        gdiObjects[0x80000000.toInt() + 17] = GdiObject(0x80000011.toInt(), GdiKind.FONT, 0, fontHeight = 14)
        gdiObjects[0x80000000.toInt() + 21] = GdiObject(
            0x80000015.toInt(), GdiKind.BITMAP, 0,
            bmpWidth = 1, bmpHeight = 1, bmpPixels = intArrayOf(0xFF000000.toInt())
        )
    }

    fun getStockObject(idx: Int): Int {
        val h = 0x80000000.toInt() + idx
        return if (gdiObjects.containsKey(h)) h else 0x80000000.toInt()
    }

    fun registerClass(className: String, wndProc: Long, hBrush: Int): Int {
        val key = className.uppercase()
        classes[key] = WndClass(className, wndProc, hBrush)
        return classToAtom.getOrPut(key) {
            val atom = nextAtom++
            atomToClass[atom] = key
            atom
        }
    }

    fun resolveClassAtom(atom: Int): String? = atomToClass[atom]

    fun createWindow(
        className: String,
        title: String,
        style: Int,
        x: Int,
        y: Int,
        w: Int,
        h: Int,
        parentHwnd: Int,
        controlId: Int,
        wndProcOverride: Long = 0L,
        isDialog: Boolean = false
    ): Int {
        val normCls = className.uppercase()
        val cls = classes[normCls]
        val hwnd = nextHwnd++
        val isChild = parentHwnd != 0 && windows.containsKey(parentHwnd)
        val cwDefault = 0x80000000.toInt()
        val finalW = if (w == cwDefault || w <= 0) {
            if (isChild) 16 else width
        } else {
            w.coerceIn(1, 4000)
        }
        val finalH = if (h == cwDefault || h <= 0) {
            if (isChild) 16 else height
        } else {
            h.coerceIn(1, 4000)
        }
        val finalX = if (isChild) (if (x == cwDefault) 0 else x.coerceIn(-2000, 4000)) else 0
        val finalY = if (isChild) (if (y == cwDefault) 0 else y.coerceIn(-2000, 4000)) else 0
        val effectiveWndProc = if (wndProcOverride != 0L) wndProcOverride else (cls?.wndProc ?: 0L)

        val hasWsVisible = (style and 0x10000000) != 0
        val win = WinWindow(
            hwnd = hwnd,
            className = normCls,
            title = title,
            style = style,
            x = finalX,
            y = finalY,
            w = finalW,
            h = finalH,
            parentHwnd = parentHwnd,
            controlId = controlId,
            wndProc = effectiveWndProc,
            visible = hasWsVisible,
            needsPaint = true,
            isDialog = isDialog,
            preservedTitle = title
        )
        synchronized(stateLock) {
            windows[hwnd] = win

            if (!isChild) {
                val curMain = windows[mainHwnd]
                val isUtilityControl = normCls in CONTROL_CLASSES || normCls == "IME" || normCls == "MSCTFIME UI"
                val curIsUtility = curMain != null && curMain.className in CONTROL_CLASSES
                val shouldPromote = mainHwnd == 0 ||
                    (!isUtilityControl && (curIsUtility || (hasWsVisible && curMain?.visible != true)))
                if (shouldPromote) {
                    mainHwnd = hwnd
                    activeWindowTitle = title.ifBlank { "Win32 Application" }
                    if (!hasCustomGdiDraws) {
                        clearFramebuffer(0xFF101624.toInt())
                    }
                }
                hasGuiWindow = true
            } else {
                win.visible = (style == 0) || hasWsVisible
                if (win.visible) repaintNativeTreeOrControl(win)
            }

            if (win.wndProc != 0L) {
                msgQueue.add(WinMessage(hwnd, WM_PAINT, 0, 0))
            }
            return hwnd
        }
    }

    fun getWindow(hwnd: Int): WinWindow? = synchronized(stateLock) { windows[hwnd] }

    fun getWindowProc(hwnd: Int): Long = synchronized(stateLock) { windows[hwnd]?.wndProc ?: 0L }

    fun setWindowProc(hwnd: Int, proc: Long): Long = synchronized(stateLock) {
        val w = windows[hwnd] ?: return 0L
        val old = w.wndProc
        w.wndProc = proc
        return old
    }

    fun getAllChildControls(): List<WinWindow> = synchronized(stateLock) {
        windows.values.filter { it.parentHwnd != 0 }
    }

    fun hasVisibleChildControls(): Boolean = synchronized(stateLock) {
        windows.values.any { it.parentHwnd != 0 && it.visible && (windows[it.parentHwnd]?.visible == true) }
    }

    fun getControlEffectiveTitle(ctrl: WinWindow): String {
        val raw = if (ctrl.className == "BUTTON") ctrl.title.ifBlank { ctrl.preservedTitle } else ctrl.title
        return raw.replace("&", "")
    }

    fun getControlScreenBounds(ctrl: WinWindow): IntArray = synchronized(stateLock) {
        val vp = computeViewportTransformLocked()
        return logicalToScreenBoundsLocked(ctrl, vp)
    }

    fun getDlgItem(parentHwnd: Int, controlId: Int): Int = synchronized(stateLock) {
        val targetParent = if (parentHwnd != 0) parentHwnd else mainHwnd
        windows.values.firstOrNull {
            it.parentHwnd == targetParent && it.controlId == controlId
        }?.let { return it.hwnd }
        // Fallback: search all child windows if hosted inside a child dialog container
        return windows.values.firstOrNull {
            it.parentHwnd != 0 && it.controlId == controlId
        }?.hwnd ?: 0
    }

    fun getWindowText(hwnd: Int): String = synchronized(stateLock) { windows[hwnd]?.title ?: "" }

    fun setWindowText(hwnd: Int, text: String) {
        synchronized(stateLock) {
            val w = windows[hwnd] ?: return
            w.title = text
            if (text.isNotBlank()) w.preservedTitle = text
            if (hwnd == mainHwnd) activeWindowTitle = text.ifBlank { activeWindowTitle }
            if (w.parentHwnd != 0) repaintNativeTreeOrControl(w)
            frameRevision++
        }
    }

    fun setWindowRect(hwnd: Int, x: Int, y: Int, w: Int, h: Int) {
        synchronized(stateLock) {
            val win = windows[hwnd] ?: return
            if (win.parentHwnd != 0) {
                win.x = x.coerceIn(-2000, 4000)
                win.y = y.coerceIn(-2000, 4000)
                if (w > 0) win.w = w.coerceIn(1, 4000)
                if (h > 0) win.h = h.coerceIn(1, 4000)
                repaintNativeTreeOrControl(win)
            } else {
                if (w > 0) win.w = w.coerceIn(32, 4000)
                if (h > 0) win.h = h.coerceIn(32, 4000)
                win.needsPaint = true
                enqueuePaintIfNeeded(hwnd)
            }
            frameRevision++
        }
    }

    fun enableWindow(hwnd: Int, enable: Boolean): Int {
        synchronized(stateLock) {
            val win = windows[hwnd] ?: return 0
            val wasDisabled = if (win.enabled) 0 else 1
            win.enabled = enable
            if (win.parentHwnd != 0) repaintNativeTreeOrControl(win)
            frameRevision++
            return wasDisabled
        }
    }

    fun destroyWindow(hwnd: Int): Boolean {
        synchronized(stateLock) {
            windows.remove(hwnd) ?: return false
            windows.entries.removeAll { it.value.parentHwnd == hwnd }
            if (hwnd == mainHwnd) {
                val replacement = windows.values.firstOrNull { it.parentHwnd == 0 && it.className !in CONTROL_CLASSES }
                    ?: windows.values.firstOrNull { it.parentHwnd == 0 }
                if (replacement != null) {
                    mainHwnd = replacement.hwnd
                    activeWindowTitle = replacement.title.ifBlank { "Win32 Application" }
                } else {
                    mainHwnd = 0
                    hasGuiWindow = false
                }
            }
            repaintNativeTreeLocked()
            frameRevision++
            return true
        }
    }

    fun endDialog(hwnd: Int, result: Int): Boolean {
        synchronized(stateLock) {
            dialogResults[hwnd] = result
            val w = windows[hwnd]
            if (w != null) {
                w.visible = false
            }
            repaintNativeTreeLocked()
            frameRevision++
            return true
        }
    }

    fun destroyHiddenDialogs(excludeHwnd: Int = 0) {
        synchronized(stateLock) {
            val staleIds = windows.values
                .filter { it.isDialog && !it.visible && it.hwnd != excludeHwnd && !dialogResults.containsKey(it.hwnd) }
                .map { it.hwnd }
            if (staleIds.isNotEmpty()) {
                val staleSet = staleIds.toHashSet()
                windows.entries.removeAll { it.key in staleSet || it.value.parentHwnd in staleSet }
                repaintNativeTreeLocked()
                frameRevision++
            }
        }
    }

    fun isDialogEnded(hwnd: Int): Boolean = dialogResults.containsKey(hwnd)
    fun consumeDialogResult(hwnd: Int): Int? = dialogResults.remove(hwnd)

    fun showWindow(hwnd: Int, cmdShow: Int = 5): Int {
        synchronized(stateLock) {
            val w = windows[hwnd] ?: return 0
            val wasVisible = if (w.visible) 1 else 0
            w.visible = (cmdShow != 0)
            w.needsPaint = w.visible
            if (w.parentHwnd == 0) {
                if (w.visible) {
                    val curMain = windows[mainHwnd]
                    val isUtility = w.className in CONTROL_CLASSES
                    val curIsUtility = curMain != null && curMain.className in CONTROL_CLASSES
                    if (mainHwnd == 0 || (!isUtility && (curIsUtility || (hwnd != mainHwnd && curMain?.visible != true)))) {
                        mainHwnd = hwnd
                        activeWindowTitle = w.title.ifBlank { "Win32 Application" }
                    }
                    hasGuiWindow = true
                    repaintNativeTreeLocked()
                    enqueuePaintIfNeeded(hwnd)
                }
            } else {
                repaintNativeTreeOrControl(w)
            }
            frameRevision++
            return wasVisible
        }
    }

    fun invalidateRect(hwnd: Int) {
        val target = if (hwnd == 0) mainHwnd else hwnd
        windows[target]?.needsPaint = true
        if (target != 0) {
            enqueuePaintIfNeeded(target)
        }
    }

    private fun enqueuePaintIfNeeded(hwnd: Int) {
        if (msgQueue.none { it.hwnd == hwnd && it.msg == WM_PAINT }) {
            msgQueue.add(WinMessage(hwnd, WM_PAINT, 0, 0))
        }
    }

    fun postMessage(hwnd: Int, msg: Int, wParam: Int, lParam: Int) {
        val target = if (hwnd == 0) mainHwnd else hwnd
        msgQueue.add(WinMessage(target, msg, wParam, lParam))
    }

    fun postQuitMessage(exitCode: Int) {
        quitPosted = true
        quitCode = exitCode
        msgQueue.add(WinMessage(mainHwnd, WM_QUIT, exitCode, 0))
    }

    fun setTimer(hwnd: Int, timerId: Int, intervalMs: Int): Int {
        val target = if (hwnd == 0) mainHwnd else hwnd
        synchronized(stateLock) {
            timers.removeAll { it.hwnd == target && it.timerId == timerId }
            timers.add(WinTimer(target, timerId, intervalMs.coerceAtLeast(1)))
        }
        return timerId
    }

    fun killTimer(hwnd: Int, timerId: Int): Boolean = synchronized(stateLock) {
        timers.removeAll { it.hwnd == hwnd && it.timerId == timerId }
    }

    fun nextTimerWaitMs(): Long = synchronized(stateLock) {
        if (timers.isEmpty()) return 8L
        val now = System.currentTimeMillis()
        var minWait = 8L
        for (t in timers) {
            val rem = (t.lastFireMs + t.intervalMs) - now
            if (rem <= 0L) return 0L
            if (rem < minWait) minWait = rem
        }
        minWait.coerceIn(1L, 8L)
    }

    fun pumpTimers() {
        val now = System.currentTimeMillis()
        synchronized(stateLock) {
            for (t in timers) {
                if (now - t.lastFireMs >= t.intervalMs) {
                    t.lastFireMs = now
                    // Avoid flooding queue if app is slower than timer
                    if (msgQueue.size < 16) {
                        msgQueue.add(WinMessage(t.hwnd, WM_TIMER, t.timerId, 0))
                    }
                }
            }
        }
    }

    fun pollMessage(remove: Boolean): WinMessage? {
        pumpTimers()
        val msg = if (remove) msgQueue.poll() else msgQueue.peek()
        if (msg == null && remove) {
            synchronized(stateLock) {
                val dirty = windows.values.firstOrNull { it.needsPaint && it.wndProc != 0L }
                if (dirty != null) {
                    dirty.needsPaint = false
                    return WinMessage(dirty.hwnd, WM_PAINT, 0, 0)
                }
            }
        }
        return msg
    }

    fun hasPendingMessagesOrPaint(): Boolean {
        pumpTimers()
        if (msgQueue.isNotEmpty()) return true
        return synchronized(stateLock) {
            windows.values.any { it.needsPaint && it.wndProc != 0L }
        }
    }

    fun injectPointerEvent(x: Int, y: Int, action: Int) {
        val px = x.coerceIn(clipLeft, (clipRight - 1).coerceAtLeast(clipLeft)).coerceIn(0, width - 1)
        val py = y.coerceIn(clipTop, (clipBottom - 1).coerceAtLeast(clipTop)).coerceIn(0, height - 1)
        val lParam = ((py and 0xFFFF) shl 16) or (px and 0xFFFF)
        synchronized(stateLock) {
            cursorX = px
            cursorY = py
            when (action) {
                WM_LBUTTONDOWN -> {
                    keyStates[0x01] = (keyStates[0x01].toInt() or 0x80).toByte()
                    asyncKeyLatch[0x01] = true
                }
                WM_LBUTTONUP -> {
                    keyStates[0x01] = (keyStates[0x01].toInt() and 0x7F).toByte()
                }
                WM_RBUTTONDOWN -> {
                    keyStates[0x02] = (keyStates[0x02].toInt() or 0x80).toByte()
                    asyncKeyLatch[0x02] = true
                }
                WM_RBUTTONUP -> {
                    keyStates[0x02] = (keyStates[0x02].toInt() and 0x7F).toByte()
                }
            }
        }

        // Hit test enabled non-groupbox child BUTTON controls first (topmost first) using screen-mapped bounds
        if (action == WM_LBUTTONDOWN || action == WM_LBUTTONUP) {
            synchronized(stateLock) {
                val vp = computeViewportTransformLocked()
                for (ctrl in windows.values.toList().asReversed()) {
                    if (isDrawableControlLocked(ctrl) && ctrl.enabled &&
                        ctrl.className == "BUTTON" &&
                        (ctrl.style and 0x0F) != 0x07
                    ) {
                        val b = logicalToScreenBoundsLocked(ctrl, vp)
                        if (px in b[0] until (b[0] + b[2]) && py in b[1] until (b[1] + b[3])) {
                            if (action == WM_LBUTTONDOWN) {
                                ctrl.pressed = true
                                drawChildControl(ctrl, vp)
                                frameRevision++
                            } else {
                                val wasPressed = ctrl.pressed
                                ctrl.pressed = false
                                drawChildControl(ctrl, vp)
                                frameRevision++
                                if (wasPressed) {
                                    val parent = ctrl.parentHwnd
                                    msgQueue.add(WinMessage(parent, WM_COMMAND, ctrl.controlId and 0xFFFF, ctrl.hwnd))
                                }
                            }
                            return
                        }
                    }
                }
            }
        }

        if (mainHwnd != 0) {
            val wParam = when (action) {
                WM_LBUTTONDOWN -> 1
                WM_RBUTTONDOWN -> 2
                else -> 0
            }
            msgQueue.add(WinMessage(mainHwnd, action, wParam, lParam))
        }
    }

    fun injectKeyDown(vkCode: Int, charCode: Int? = null) {
        val vk = vkCode and 0xFF
        val scan = mapVirtualKey(vk, 0) and 0xFF
        val lParam = 1 or (scan shl 16)
        synchronized(stateLock) {
            val prev = keyStates[vk].toInt() and 0xFF
            val toggled = if ((prev and 0x80) == 0) (prev xor 0x01) else prev
            keyStates[vk] = (toggled or 0x80).toByte()
            asyncKeyLatch[vk] = true
            when (vk) {
                0xA0, 0xA1 -> { keyStates[0x10] = (keyStates[0x10].toInt() or 0x80).toByte(); asyncKeyLatch[0x10] = true }
                0xA2, 0xA3 -> { keyStates[0x11] = (keyStates[0x11].toInt() or 0x80).toByte(); asyncKeyLatch[0x11] = true }
                0xA4, 0xA5 -> { keyStates[0x12] = (keyStates[0x12].toInt() or 0x80).toByte(); asyncKeyLatch[0x12] = true }
            }
        }
        if (mainHwnd != 0) {
            msgQueue.add(WinMessage(mainHwnd, WM_KEYDOWN, vk, lParam))
            if (charCode != null) {
                msgQueue.add(WinMessage(mainHwnd, WM_CHAR, charCode, lParam))
            }
        }
    }

    fun injectKeyUp(vkCode: Int) {
        val vk = vkCode and 0xFF
        val scan = mapVirtualKey(vk, 0) and 0xFF
        val lParam = 1 or (scan shl 16) or (0xC0 shl 24)
        synchronized(stateLock) {
            keyStates[vk] = (keyStates[vk].toInt() and 0x7F).toByte()
            when (vk) {
                0xA0, 0xA1 -> keyStates[0x10] = (keyStates[0x10].toInt() and 0x7F).toByte()
                0xA2, 0xA3 -> keyStates[0x11] = (keyStates[0x11].toInt() and 0x7F).toByte()
                0xA4, 0xA5 -> keyStates[0x12] = (keyStates[0x12].toInt() and 0x7F).toByte()
            }
        }
        if (mainHwnd != 0) {
            msgQueue.add(WinMessage(mainHwnd, WM_KEYUP, vk, lParam))
        }
    }

    fun injectKeyEvent(vkCode: Int, charCode: Int? = null) {
        injectKeyDown(vkCode, charCode)
        injectKeyUp(vkCode)
    }

    fun injectTextString(text: String) {
        for (ch in text) {
            val upper = ch.uppercaseChar()
            val vk = when {
                upper in 'A'..'Z' -> upper.code
                ch in '0'..'9' -> ch.code
                ch == ' ' -> 0x20
                ch == '\n' || ch == '\r' -> 0x0D
                ch == '\t' -> 0x09
                ch == '.' -> 0xBE
                ch == ',' -> 0xBC
                ch == '-' -> 0xBD
                ch == '/' -> 0xBF
                ch == '`' || ch == '~' -> 0xC0
                else -> upper.code and 0xFF
            }
            val code = if (ch == '\n') 13 else ch.code
            injectKeyEvent(vk, code)
        }
    }

    fun getKeyState(vkCode: Int): Short = synchronized(stateLock) {
        val vk = vkCode and 0xFF
        val b = keyStates[vk].toInt() and 0xFF
        val res = (if ((b and 0x80) != 0) 0x8000 else 0) or (b and 0x01)
        res.toShort()
    }

    fun getAsyncKeyState(vkCode: Int): Short = synchronized(stateLock) {
        val vk = vkCode and 0xFF
        val down = (keyStates[vk].toInt() and 0x80) != 0
        val latched = asyncKeyLatch[vk]
        asyncKeyLatch[vk] = false
        val res = (if (down) 0x8000 else 0) or (if (latched) 0x0001 else 0)
        res.toShort()
    }

    fun copyKeyboardState(out256: ByteArray) = synchronized(stateLock) {
        System.arraycopy(keyStates, 0, out256, 0, minOf(256, out256.size))
    }

    fun setKeyboardState(in256: ByteArray) = synchronized(stateLock) {
        System.arraycopy(in256, 0, keyStates, 0, minOf(256, in256.size))
    }

    fun setCursorPos(x: Int, y: Int): Boolean = synchronized(stateLock) {
        cursorX = x.coerceIn(clipLeft, (clipRight - 1).coerceAtLeast(clipLeft)).coerceIn(0, width - 1)
        cursorY = y.coerceIn(clipTop, (clipBottom - 1).coerceAtLeast(clipTop)).coerceIn(0, height - 1)
        true
    }

    fun getCursorPos(): Pair<Int, Int> = synchronized(stateLock) { cursorX to cursorY }

    fun showCursor(show: Boolean): Int = synchronized(stateLock) {
        if (show) ++cursorShowCount else --cursorShowCount
    }

    fun setClipCursor(left: Int?, top: Int?, right: Int?, bottom: Int?) = synchronized(stateLock) {
        if (left == null || top == null || right == null || bottom == null) {
            clipLeft = 0
            clipTop = 0
            clipRight = width
            clipBottom = height
        } else {
            clipLeft = left.coerceIn(0, width - 1)
            clipTop = top.coerceIn(0, height - 1)
            clipRight = right.coerceIn(clipLeft + 1, width)
            clipBottom = bottom.coerceIn(clipTop + 1, height)
            cursorX = cursorX.coerceIn(clipLeft, clipRight - 1)
            cursorY = cursorY.coerceIn(clipTop, clipBottom - 1)
        }
    }

    fun getClipCursor(): IntArray = synchronized(stateLock) {
        intArrayOf(clipLeft, clipTop, clipRight, clipBottom)
    }

    fun mapVirtualKey(code: Int, mapType: Int): Int {
        return when (mapType) {
            0 -> when (code) { // VK -> scan code
                0x1B -> 0x01 // ESC
                0x31 -> 0x02; 0x32 -> 0x03; 0x33 -> 0x04; 0x34 -> 0x05; 0x35 -> 0x06
                0x36 -> 0x07; 0x37 -> 0x08; 0x38 -> 0x09; 0x39 -> 0x0A; 0x30 -> 0x0B
                0x08 -> 0x0E; 0x09 -> 0x0F
                0x51 -> 0x10; 0x57 -> 0x11; 0x45 -> 0x12; 0x52 -> 0x13; 0x54 -> 0x14
                0x59 -> 0x15; 0x55 -> 0x16; 0x49 -> 0x17; 0x4F -> 0x18; 0x50 -> 0x19
                0x0D -> 0x1C; 0x11 -> 0x1D
                0x41 -> 0x1E; 0x53 -> 0x1F; 0x44 -> 0x20; 0x46 -> 0x21; 0x47 -> 0x22
                0x48 -> 0x23; 0x4A -> 0x24; 0x4B -> 0x25; 0x4C -> 0x26
                0xC0 -> 0x29; 0x10 -> 0x2A
                0x5A -> 0x2C; 0x58 -> 0x2D; 0x43 -> 0x2E; 0x56 -> 0x2F; 0x42 -> 0x30
                0x4E -> 0x31; 0x4D -> 0x32
                0x20 -> 0x39
                0x26 -> 0x48; 0x25 -> 0x4B; 0x27 -> 0x4D; 0x28 -> 0x50
                else -> code and 0xFF
            }
            2 -> when (code) { // VK -> char
                in 0x30..0x39, in 0x41..0x5A, 0x20, 0x0D, 0x09, 0x08 -> code
                0xC0 -> '`'.code
                else -> 0
            }
            else -> code and 0xFF
        }
    }

    fun toAsciiChar(vkCode: Int, keyStatePtr: ByteArray? = null): Int? {
        val vk = vkCode and 0xFF
        val shift = if (keyStatePtr != null && keyStatePtr.size > 0x10) {
            (keyStatePtr[0x10].toInt() and 0x80) != 0
        } else {
            (getKeyState(0x10).toInt() and 0x8000) != 0
        }
        return when (vk) {
            in 0x41..0x5A -> if (shift) vk else (vk + 32)
            in 0x30..0x39 -> vk
            0x20, 0x0D, 0x09, 0x08, 0x1B -> vk
            0xC0 -> if (shift) '~'.code else '`'.code
            0xBE -> if (shift) '>'.code else '.'.code
            0xBC -> if (shift) '<'.code else ','.code
            0xBD -> if (shift) '_'.code else '-'.code
            0xBF -> if (shift) '?'.code else '/'.code
            else -> null
        }
    }

    fun setProgressRange(hwnd: Int, minVal: Int, maxVal: Int): Int = synchronized(stateLock) {
        val w = windows[hwnd] ?: return 0
        val old = ((w.progressMax and 0xFFFF) shl 16) or (w.progressMin and 0xFFFF)
        w.progressMin = minVal
        w.progressMax = maxOf(minVal + 1, maxVal)
        w.progressPos = w.progressPos.coerceIn(w.progressMin, w.progressMax)
        repaintNativeTreeOrControl(w)
        frameRevision++
        old
    }

    fun setProgressPos(hwnd: Int, pos: Int): Int = synchronized(stateLock) {
        val w = windows[hwnd] ?: return 0
        val old = w.progressPos
        w.progressPos = pos.coerceIn(w.progressMin, w.progressMax)
        repaintNativeTreeOrControl(w)
        frameRevision++
        old
    }

    fun deltaProgressPos(hwnd: Int, delta: Int): Int = synchronized(stateLock) {
        val w = windows[hwnd] ?: return 0
        val old = w.progressPos
        w.progressPos = (w.progressPos + delta).coerceIn(w.progressMin, w.progressMax)
        repaintNativeTreeOrControl(w)
        frameRevision++
        old
    }

    fun setProgressStep(hwnd: Int, step: Int): Int = synchronized(stateLock) {
        val w = windows[hwnd] ?: return 10
        val old = w.progressStep
        w.progressStep = step
        old
    }

    fun stepProgress(hwnd: Int): Int = synchronized(stateLock) {
        val w = windows[hwnd] ?: return 0
        val old = w.progressPos
        val next = w.progressPos + w.progressStep
        w.progressPos = if (next > w.progressMax) w.progressMin else next.coerceIn(w.progressMin, w.progressMax)
        repaintNativeTreeOrControl(w)
        frameRevision++
        old
    }

    fun getProgressPos(hwnd: Int): Int = synchronized(stateLock) {
        windows[hwnd]?.progressPos ?: 0
    }

    fun setButtonCheck(hwnd: Int, state: Int): Unit = synchronized(stateLock) {
        val w = windows[hwnd] ?: return@synchronized
        w.checkState = state
        repaintNativeTreeOrControl(w)
        frameRevision++
    }

    fun getButtonCheck(hwnd: Int): Int = synchronized(stateLock) {
        windows[hwnd]?.checkState ?: 0
    }

    fun addListItem(hwnd: Int, text: String, insertAt: Int = -1): Int = synchronized(stateLock) {
        val w = windows[hwnd] ?: return -1
        if (w.listItems.size >= 512) w.listItems.removeAt(0)
        val idx = if (insertAt in 0..w.listItems.size) {
            w.listItems.add(insertAt, text)
            insertAt
        } else {
            w.listItems.add(text)
            w.listItems.lastIndex
        }
        repaintNativeTreeOrControl(w)
        frameRevision++
        idx
    }

    fun resetListItems(hwnd: Int): Unit = synchronized(stateLock) {
        val w = windows[hwnd] ?: return@synchronized
        w.listItems.clear()
        w.selectedIndex = -1
        repaintNativeTreeOrControl(w)
        frameRevision++
    }

    fun setListCurSel(hwnd: Int, idx: Int): Int = synchronized(stateLock) {
        val w = windows[hwnd] ?: return -1
        w.selectedIndex = if (idx in w.listItems.indices) idx else -1
        repaintNativeTreeOrControl(w)
        frameRevision++
        w.selectedIndex
    }

    fun getListCurSel(hwnd: Int): Int = synchronized(stateLock) {
        windows[hwnd]?.selectedIndex ?: -1
    }

    fun getListCount(hwnd: Int): Int = synchronized(stateLock) {
        windows[hwnd]?.listItems?.size ?: 0
    }

    fun getListItemText(hwnd: Int, idx: Int): String? = synchronized(stateLock) {
        windows[hwnd]?.listItems?.getOrNull(idx)
    }

    fun setStaticImage(hwnd: Int, hImg: Int): Int = synchronized(stateLock) {
        val w = windows[hwnd] ?: return 0
        val old = w.iconOrBitmapHandle
        w.iconOrBitmapHandle = hImg
        repaintNativeTreeOrControl(w)
        frameRevision++
        old
    }

    fun beginPaint(hwnd: Int): Int {
        windows[hwnd]?.needsPaint = false
        return getDC(hwnd)
    }

    fun getDC(hwnd: Int): Int = synchronized(stateLock) {
        val hdc = nextHdc++
        dcs[hdc] = DeviceContext(
            hdc = hdc,
            hwnd = hwnd,
            currentBrush = gdiObjects[getStockObject(DKGRAY_BRUSH)]!!,
            currentPen = gdiObjects[getStockObject(WHITE_PEN)]!!
        )
        return hdc
    }

    fun createCompatibleDC(hdcRef: Int): Int = synchronized(stateLock) {
        val hdc = nextHdc++
        val stockMono = gdiObjects[getStockObject(21)]
        dcs[hdc] = DeviceContext(
            hdc = hdc,
            hwnd = dcs[hdcRef]?.hwnd ?: 0,
            currentBrush = gdiObjects[getStockObject(DKGRAY_BRUSH)]!!,
            currentPen = gdiObjects[getStockObject(WHITE_PEN)]!!,
            isMemoryDc = true,
            selectedBitmap = stockMono
        )
        return hdc
    }

    fun releaseDC(hdc: Int): Int {
        val dc = synchronized(stateLock) { dcs.remove(hdc) } ?: return 0
        if (!dc.isMemoryDc) {
            synchronized(stateLock) {
                if (!hasCustomGdiDraws) {
                    repaintNativeTreeLocked()
                } else {
                    val vp = computeViewportTransformLocked()
                    for (ctrl in windows.values) {
                        if (isDrawableControlLocked(ctrl)) drawChildControl(ctrl, vp)
                    }
                }
            }
            frameRevision++
        }
        return 1
    }

    fun createSolidBrush(colorRef: Int): Int = synchronized(stateLock) {
        val h = nextGdi++
        gdiObjects[h] = GdiObject(h, GdiKind.BRUSH, colorRefToArgb(colorRef))
        return h
    }

    fun createPatternBrush(colorRef: Int = 0x334155): Int = createSolidBrush(colorRef)

    fun createPen(style: Int, width: Int, colorRef: Int): Int = synchronized(stateLock) {
        val h = nextGdi++
        val isNull = style == 5 // PS_NULL
        gdiObjects[h] = GdiObject(h, GdiKind.PEN, colorRefToArgb(colorRef), maxOf(1, width), isNull)
        return h
    }

    fun createFont(height: Int): Int = synchronized(stateLock) {
        val h = nextGdi++
        gdiObjects[h] = GdiObject(h, GdiKind.FONT, 0, fontHeight = kotlin.math.abs(height).coerceIn(6, 96))
        return h
    }

    fun createBitmapObject(w: Int, h: Int, fillArgb: Int = 0xFF101624.toInt(), srcPixels: IntArray? = null): Int = synchronized(stateLock) {
        val bw = w.coerceIn(1, 2048)
        val bh = h.coerceIn(1, 2048)
        val pixels = if (srcPixels != null && srcPixels.size >= bw * bh) {
            srcPixels.copyOf(bw * bh)
        } else {
            IntArray(bw * bh) { fillArgb }
        }
        val handle = nextGdi++
        gdiObjects[handle] = GdiObject(handle, GdiKind.BITMAP, 0, bmpWidth = bw, bmpHeight = bh, bmpPixels = pixels)
        return handle
    }

    fun getBitmapInfo(hObj: Int): Pair<Int, Int>? = synchronized(stateLock) {
        val obj = gdiObjects[hObj] ?: return null
        if (obj.kind != GdiKind.BITMAP) return null
        obj.bmpWidth to obj.bmpHeight
    }

    fun getBitmapPixelsCopy(hObj: Int): Triple<Int, Int, IntArray>? = synchronized(stateLock) {
        val obj = gdiObjects[hObj] ?: return null
        val pix = obj.bmpPixels ?: return null
        if (obj.kind != GdiKind.BITMAP) return null
        Triple(obj.bmpWidth, obj.bmpHeight, pix.copyOf())
    }

    fun setBitmapPixels(hObj: Int, w: Int, h: Int, srcPixels: IntArray): Boolean = synchronized(stateLock) {
        val obj = gdiObjects[hObj] ?: return false
        if (obj.kind != GdiKind.BITMAP || w <= 0 || h <= 0) return false
        val needed = w * h
        if (srcPixels.size < needed) return false
        val pix = obj.bmpPixels
        if (pix != null && obj.bmpWidth == w && obj.bmpHeight == h && pix.size >= needed) {
            System.arraycopy(srcPixels, 0, pix, 0, needed)
            return true
        }
        gdiObjects[hObj] = obj.copy(bmpWidth = w, bmpHeight = h, bmpPixels = srcPixels.copyOf(needed))
        // Rebind any DC that had the old GdiObject instance selected
        for (dc in dcs.values) {
            if (dc.selectedBitmap?.handle == hObj) {
                dc.selectedBitmap = gdiObjects[hObj]
            }
        }
        return true
    }

    fun getSelectedBitmapHandle(hdc: Int): Int = synchronized(stateLock) {
        dcs[hdc]?.selectedBitmap?.handle ?: 0
    }

    fun selectObject(hdc: Int, hObj: Int): Int = synchronized(stateLock) {
        val dc = dcs[hdc] ?: return 0
        val obj = gdiObjects[hObj] ?: return 0
        return when (obj.kind) {
            GdiKind.BRUSH -> {
                val prev = dc.currentBrush.handle
                dc.currentBrush = obj
                prev
            }
            GdiKind.PEN -> {
                val prev = dc.currentPen.handle
                dc.currentPen = obj
                prev
            }
            GdiKind.BITMAP -> {
                val prev = dc.selectedBitmap?.handle ?: getStockObject(21)
                if (dc.isMemoryDc) {
                    dc.selectedBitmap = obj
                }
                prev
            }
            GdiKind.FONT -> {
                val prev = dc.selectedFont?.handle ?: getStockObject(13)
                dc.selectedFont = obj
                prev
            }
        }
    }

    fun deleteObject(hObj: Int): Int = synchronized(stateLock) {
        if ((hObj and 0x80000000.toInt()) != 0) return 1
        return if (gdiObjects.remove(hObj) != null) 1 else 0
    }

    fun setTextColor(hdc: Int, colorRef: Int): Int {
        val dc = dcs[hdc] ?: return 0
        val old = dc.textColor
        dc.textColor = colorRefToArgb(colorRef)
        return old
    }

    fun setBkColor(hdc: Int, colorRef: Int): Int {
        val dc = dcs[hdc] ?: return 0
        val old = dc.bkColor
        dc.bkColor = colorRefToArgb(colorRef)
        return old
    }

    fun setBkMode(hdc: Int, mode: Int): Int {
        val dc = dcs[hdc] ?: return 0
        val old = if (dc.bkModeTransparent) 1 else 2
        dc.bkModeTransparent = (mode == 1)
        return old
    }

    fun setTextAlign(hdc: Int, align: Int): Int {
        val dc = dcs[hdc] ?: return 0
        val old = dc.textAlign
        dc.textAlign = align
        return old
    }

    fun getTextAlign(hdc: Int): Int = dcs[hdc]?.textAlign ?: 0
    fun getBkMode(hdc: Int): Int = if (dcs[hdc]?.bkModeTransparent == true) 1 else 2
    fun getTextColorRef(hdc: Int): Int {
        val c = dcs[hdc]?.textColor ?: return 0
        return ((c and 0xFF) shl 16) or (c and 0xFF00) or ((c ushr 16) and 0xFF)
    }
    fun getBkColorRef(hdc: Int): Int {
        val c = dcs[hdc]?.bkColor ?: return 0
        return ((c and 0xFF) shl 16) or (c and 0xFF00) or ((c ushr 16) and 0xFF)
    }

    private data class RasterTarget(
        val pixels: IntArray,
        val w: Int,
        val h: Int,
        val ox: Int,
        val oy: Int,
        val clipL: Int,
        val clipT: Int,
        val clipR: Int,
        val clipB: Int,
        val isScreen: Boolean
    )

    private fun resolveTargetLocked(dc: DeviceContext): RasterTarget {
        if (dc.isMemoryDc) {
            val bmp = dc.selectedBitmap
            if (bmp != null && bmp.bmpPixels != null && bmp.bmpWidth > 0 && bmp.bmpHeight > 0) {
                return RasterTarget(bmp.bmpPixels, bmp.bmpWidth, bmp.bmpHeight, 0, 0, 0, 0, bmp.bmpWidth, bmp.bmpHeight, false)
            }
            return RasterTarget(IntArray(1), 1, 1, 0, 0, 0, 0, 1, 1, false)
        }
        val win = windows[dc.hwnd]
        if (win != null && win.parentHwnd != 0) {
            val vp = computeViewportTransformLocked()
            val b = logicalToScreenBoundsLocked(win, vp)
            val cl = b[0].coerceIn(0, width)
            val ct = b[1].coerceIn(0, height)
            val cr = (b[0] + b[2]).coerceIn(0, width)
            val cb = (b[1] + b[3]).coerceIn(0, height)
            return RasterTarget(framebuffer, width, height, b[0], b[1], cl, ct, cr, cb, true)
        }
        return RasterTarget(framebuffer, width, height, 0, 0, 0, 0, width, height, true)
    }

    private fun fillRectTarget(t: RasterTarget, l: Int, top: Int, r: Int, b: Int, argb: Int) {
        val x0 = (t.ox + l).coerceIn(t.clipL, t.clipR)
        val x1 = (t.ox + r).coerceIn(t.clipL, t.clipR)
        if (x0 >= x1) return
        val y0 = (t.oy + top).coerceIn(t.clipT, t.clipB)
        val y1 = (t.oy + b).coerceIn(t.clipT, t.clipB)
        for (py in y0 until y1) {
            val rowOff = py * t.w
            t.pixels.fill(argb, rowOff + x0, rowOff + x1)
        }
    }

    private fun strokeRectTarget(t: RasterTarget, l: Int, top: Int, r: Int, b: Int, argb: Int, thickness: Int) {
        drawLineTarget(t, l, top, r - 1, top, argb, thickness)
        drawLineTarget(t, l, b - 1, r - 1, b - 1, argb, thickness)
        drawLineTarget(t, l, top, l, b - 1, argb, thickness)
        drawLineTarget(t, r - 1, top, r - 1, b - 1, argb, thickness)
    }

    private fun drawLineTarget(t: RasterTarget, x0i: Int, y0i: Int, x1i: Int, y1i: Int, argb: Int, thickness: Int) {
        var x0 = t.ox + x0i
        var y0 = t.oy + y0i
        val x1 = t.ox + x1i
        val y1 = t.oy + y1i
        val dx = abs(x1 - x0)
        val sx = if (x0 < x1) 1 else -1
        val dy = -abs(y1 - y0)
        val sy = if (y0 < y1) 1 else -1
        var err = dx + dy
        val r = maxOf(0, thickness / 2)
        while (true) {
            for (oy in -r..r) {
                for (ox in -r..r) {
                    val px = x0 + ox
                    val py = y0 + oy
                    if (px in t.clipL until t.clipR && py in t.clipT until t.clipB) {
                        t.pixels[py * t.w + px] = argb
                    }
                }
            }
            if (x0 == x1 && y0 == y1) break
            val e2 = 2 * err
            if (e2 >= dy) { err += dy; x0 += sx }
            if (e2 <= dx) { err += dx; y0 += sy }
        }
    }

    private fun markCustomScreenDrawLocked() {
        hasCustomGdiDraws = true
        for (w in windows.values) {
            w.staticBgBackup = null
        }
        frameRevision++
    }

    fun fillOpaqueRect(hdc: Int, left: Int, top: Int, right: Int, bottom: Int) {
        synchronized(stateLock) {
            val dc = dcs[hdc] ?: return
            val target = resolveTargetLocked(dc)
            fillRectTarget(target, left, top, right, bottom, dc.bkColor)
            if (target.isScreen) markCustomScreenDrawLocked()
        }
    }

    fun fillRect(hdc: Int, left: Int, top: Int, right: Int, bottom: Int, hBrush: Int) {
        synchronized(stateLock) {
            val dc = dcs[hdc]
            val brush = gdiObjects[hBrush] ?: dc?.currentBrush ?: return
            if (brush.isNull || dc == null) return
            val target = resolveTargetLocked(dc)
            fillRectTarget(target, left, top, right, bottom, brush.colorArgb)
            if (target.isScreen) markCustomScreenDrawLocked()
        }
    }

    fun frameRect(hdc: Int, left: Int, top: Int, right: Int, bottom: Int, hBrush: Int): Int {
        synchronized(stateLock) {
            val dc = dcs[hdc] ?: return 0
            val brush = gdiObjects[hBrush] ?: dc.currentBrush
            if (brush.isNull) return 1
            val target = resolveTargetLocked(dc)
            if (right > left && bottom > top) {
                strokeRectTarget(target, left, top, right, bottom, brush.colorArgb, 1)
                if (target.isScreen) markCustomScreenDrawLocked()
            }
            return 1
        }
    }

    fun invertRect(hdc: Int, left: Int, top: Int, right: Int, bottom: Int): Int {
        synchronized(stateLock) {
            val dc = dcs[hdc] ?: return 0
            val target = resolveTargetLocked(dc)
            val x0 = (target.ox + minOf(left, right)).coerceIn(target.clipL, target.clipR)
            val x1 = (target.ox + maxOf(left, right)).coerceIn(target.clipL, target.clipR)
            val y0 = (target.oy + minOf(top, bottom)).coerceIn(target.clipT, target.clipB)
            val y1 = (target.oy + maxOf(top, bottom)).coerceIn(target.clipT, target.clipB)
            if (x0 < x1 && y0 < y1) {
                for (py in y0 until y1) {
                    val rowOff = py * target.w
                    for (px in x0 until x1) {
                        val c = target.pixels[rowOff + px]
                        target.pixels[rowOff + px] = (c and 0xFF000000.toInt()) or ((c.inv()) and 0x00FFFFFF)
                    }
                }
                if (target.isScreen) markCustomScreenDrawLocked()
            }
            return 1
        }
    }

    fun drawEdge(hdc: Int, left: Int, top: Int, right: Int, bottom: Int, edge: Int, flags: Int): Int {
        synchronized(stateLock) {
            val dc = dcs[hdc] ?: return 0
            val target = resolveTargetLocked(dc)
            if (right <= left || bottom <= top) return 1
            val raisedOuter = (edge and 0x0001) != 0
            val sunkenOuter = (edge and 0x0002) != 0
            val hiCol = 0xFF475569.toInt()
            val loCol = 0xFF090E1A.toInt()
            val tlCol = if (sunkenOuter && !raisedOuter) loCol else hiCol
            val brCol = if (sunkenOuter && !raisedOuter) hiCol else loCol
            if ((flags and 0x0800) != 0) { // BF_MIDDLE
                fillRectTarget(target, left, top, right, bottom, 0xFF182235.toInt())
            }
            if ((flags and 0x0002) != 0 || (flags and 0x000F) == 0) { // BF_TOP
                drawLineTarget(target, left, top, right - 1, top, tlCol, 1)
            }
            if ((flags and 0x0001) != 0 || (flags and 0x000F) == 0) { // BF_LEFT
                drawLineTarget(target, left, top, left, bottom - 1, tlCol, 1)
            }
            if ((flags and 0x0008) != 0 || (flags and 0x000F) == 0) { // BF_BOTTOM
                drawLineTarget(target, left, bottom - 1, right - 1, bottom - 1, brCol, 1)
            }
            if ((flags and 0x0004) != 0 || (flags and 0x000F) == 0) { // BF_RIGHT
                drawLineTarget(target, right - 1, top, right - 1, bottom - 1, brCol, 1)
            }
            if (target.isScreen) markCustomScreenDrawLocked()
            return 1
        }
    }

    fun patBlt(hdc: Int, x: Int, y: Int, w: Int, h: Int, rop: Int): Int {
        synchronized(stateLock) {
            val dc = dcs[hdc] ?: return 0
            val target = resolveTargetLocked(dc)
            val color = when (rop) {
                0x00000042 -> 0xFF000000.toInt() // BLACKNESS
                0x00FF0062 -> 0xFFFFFFFF.toInt() // WHITENESS
                else -> dc.currentBrush.colorArgb
            }
            if (!dc.currentBrush.isNull || rop == 0x00000042 || rop == 0x00FF0062) {
                fillRectTarget(target, x, y, x + w, y + h, color)
                if (target.isScreen) markCustomScreenDrawLocked()
            }
            return 1
        }
    }

    fun gradientFill(
        hdc: Int,
        x0: Int,
        y0: Int,
        x1: Int,
        y1: Int,
        argb0: Int,
        argb1: Int,
        vertical: Boolean
    ): Int {
        synchronized(stateLock) {
            val dc = dcs[hdc] ?: return 0
            val target = resolveTargetLocked(dc)
            val l = minOf(x0, x1); val r = maxOf(x0, x1)
            val t = minOf(y0, y1); val b = maxOf(y0, y1)
            val sx0 = (target.ox + l).coerceIn(target.clipL, target.clipR)
            val sx1 = (target.ox + r).coerceIn(target.clipL, target.clipR)
            val sy0 = (target.oy + t).coerceIn(target.clipT, target.clipB)
            val sy1 = (target.oy + b).coerceIn(target.clipT, target.clipB)
            if (sx0 >= sx1 || sy0 >= sy1) return 1
            val r0 = (argb0 ushr 16) and 0xFF; val g0 = (argb0 ushr 8) and 0xFF; val b0 = argb0 and 0xFF
            val r1 = (argb1 ushr 16) and 0xFF; val g1 = (argb1 ushr 8) and 0xFF; val b1 = argb1 and 0xFF
            val span = if (vertical) maxOf(1, b - t) else maxOf(1, r - l)
            for (py in sy0 until sy1) {
                val rowOff = py * target.w
                if (vertical) {
                    val f = ((py - (target.oy + t)).toFloat() / span).coerceIn(0f, 1f)
                    val col = (0xFF shl 24) or
                        ((r0 + ((r1 - r0) * f).toInt()) shl 16) or
                        ((g0 + ((g1 - g0) * f).toInt()) shl 8) or
                        (b0 + ((b1 - b0) * f).toInt())
                    target.pixels.fill(col, rowOff + sx0, rowOff + sx1)
                } else {
                    for (px in sx0 until sx1) {
                        val f = ((px - (target.ox + l)).toFloat() / span).coerceIn(0f, 1f)
                        target.pixels[rowOff + px] = (0xFF shl 24) or
                            ((r0 + ((r1 - r0) * f).toInt()) shl 16) or
                            ((g0 + ((g1 - g0) * f).toInt()) shl 8) or
                            (b0 + ((b1 - b0) * f).toInt())
                    }
                }
            }
            if (target.isScreen) markCustomScreenDrawLocked()
            return 1
        }
    }

    fun rectangle(hdc: Int, left: Int, top: Int, right: Int, bottom: Int) {
        synchronized(stateLock) {
            val dc = dcs[hdc] ?: return
            val target = resolveTargetLocked(dc)
            if (!dc.currentBrush.isNull) {
                fillRectTarget(target, left, top, right, bottom, dc.currentBrush.colorArgb)
            }
            if (!dc.currentPen.isNull) {
                strokeRectTarget(target, left, top, right, bottom, dc.currentPen.colorArgb, dc.currentPen.penWidth)
            }
            if (target.isScreen) markCustomScreenDrawLocked()
        }
    }

    fun ellipse(hdc: Int, left: Int, top: Int, right: Int, bottom: Int) {
        synchronized(stateLock) {
            val dc = dcs[hdc] ?: return
            val target = resolveTargetLocked(dc)
            val l = target.ox + left; val t = target.oy + top
            val r = target.ox + right; val b = target.oy + bottom
            val cx = (l + r) / 2.0
            val cy = (t + b) / 2.0
            val rx = maxOf(1.0, (r - l) / 2.0)
            val ry = maxOf(1.0, (b - t) / 2.0)
            val fill = !dc.currentBrush.isNull
            val stroke = !dc.currentPen.isNull
            val fillCol = dc.currentBrush.colorArgb
            val penCol = dc.currentPen.colorArgb
            val py0 = t.coerceIn(target.clipT, target.clipB - 1)
            val py1 = b.coerceIn(target.clipT, target.clipB - 1)
            val px0 = l.coerceIn(target.clipL, target.clipR - 1)
            val px1 = r.coerceIn(target.clipL, target.clipR - 1)
            if (py0 <= py1 && px0 <= px1) {
                for (py in py0..py1) {
                    val dy = (py - cy) / ry
                    for (px in px0..px1) {
                        val dx = (px - cx) / rx
                        val dist = dx * dx + dy * dy
                        if (dist <= 1.0) {
                            val isEdge = dist >= (1.0 - (2.2 / minOf(rx, ry))).coerceAtLeast(0.5)
                            if (stroke && isEdge) {
                                target.pixels[py * target.w + px] = penCol
                            } else if (fill) {
                                target.pixels[py * target.w + px] = fillCol
                            }
                        }
                    }
                }
            }
            if (target.isScreen) markCustomScreenDrawLocked()
        }
    }

    fun moveTo(hdc: Int, x: Int, y: Int) {
        val dc = dcs[hdc] ?: return
        dc.penX = x
        dc.penY = y
    }

    fun lineTo(hdc: Int, x: Int, y: Int) {
        synchronized(stateLock) {
            val dc = dcs[hdc] ?: return
            val target = resolveTargetLocked(dc)
            if (!dc.currentPen.isNull) {
                drawLineTarget(target, dc.penX, dc.penY, x, y, dc.currentPen.colorArgb, dc.currentPen.penWidth)
                if (target.isScreen) markCustomScreenDrawLocked()
            }
            dc.penX = x
            dc.penY = y
        }
    }

    fun setPixel(hdc: Int, x: Int, y: Int, colorRef: Int): Int {
        synchronized(stateLock) {
            val dc = dcs[hdc]
            if (dc != null) {
                val target = resolveTargetLocked(dc)
                val px = target.ox + x
                val py = target.oy + y
                if (px in target.clipL until target.clipR && py in target.clipT until target.clipB) {
                    target.pixels[py * target.w + px] = colorRefToArgb(colorRef)
                    if (target.isScreen) markCustomScreenDrawLocked()
                    return colorRef
                }
                return -1
            }
            if (x in 0 until width && y in 0 until height) {
                hasCustomGdiDraws = true
                framebuffer[y * width + x] = colorRefToArgb(colorRef)
                frameRevision++
                return colorRef
            }
            return -1
        }
    }

    fun getPixel(x: Int, y: Int): Int {
        if (x !in 0 until width || y !in 0 until height) return 0
        val argb = framebuffer[y * width + x]
        val r = (argb ushr 16) and 0xFF
        val g = (argb ushr 8) and 0xFF
        val b = argb and 0xFF
        return r or (g shl 8) or (b shl 16)
    }

    private fun resolveTextScale(dc: DeviceContext, explicitScale: Int): Int {
        if (explicitScale > 0) return explicitScale
        val fh = dc.selectedFont?.fontHeight ?: 0
        return when {
            fh == 0 -> 2 // Legacy direct TextOutA without CreateFont/SelectObject
            fh >= 22 -> 2
            else -> 1
        }
    }

    fun textOut(hdc: Int, x: Int, y: Int, text: String, scale: Int = -1) {
        synchronized(stateLock) {
            val dc = dcs[hdc] ?: return
            val target = resolveTargetLocked(dc)
            val s = resolveTextScale(dc, scale)
            drawBitmapTextTo(
                pixels = target.pixels,
                bufW = target.w,
                x = target.ox + x,
                y = target.oy + y,
                text = normalizeCalcText(text),
                colorArgb = dc.textColor,
                bgArgb = if (dc.bkModeTransparent) null else dc.bkColor,
                scale = s,
                clipL = target.clipL,
                clipT = target.clipT,
                clipR = target.clipR,
                clipB = target.clipB
            )
            if (target.isScreen) markCustomScreenDrawLocked()
        }
    }

    /**
     * Implements Win32 DrawTextA/W alignment, word wrap, clipping, and DT_CALCRECT measurement.
     * Returns pair(textHeight, measuredRect [l, t, r, b]).
     */
    fun drawText(
        hdc: Int,
        text: String,
        left: Int,
        top: Int,
        right: Int,
        bottom: Int,
        uFormat: Int
    ): Pair<Int, IntArray> = synchronized(stateLock) {
        val dc = dcs[hdc] ?: return 0 to intArrayOf(left, top, right, bottom)
        val target = resolveTargetLocked(dc)
        val scale = if ((dc.selectedFont?.fontHeight ?: 0) >= 22) 2 else 1
        val charW = 6 * scale
        val lineH = 9 * scale
        val clean = normalizeCalcText(text)
        val boxW = maxOf(charW, right - left)
        val boxH = maxOf(lineH, bottom - top)
        val isCalcRect = (uFormat and 0x0400) != 0
        val isWordBreak = (uFormat and 0x0010) != 0 && (uFormat and 0x0020) == 0
        val isSingleLine = (uFormat and 0x0020) != 0
        val lines = when {
            isSingleLine -> listOf(clean.replace('\r', ' ').replace('\n', ' '))
            isWordBreak -> wrapTextForWidth(clean, maxOf(1, boxW / charW), 64)
            else -> clean.replace("\r\n", "\n").replace('\r', '\n').split('\n')
        }
        val maxLineW = lines.maxOfOrNull { it.length * charW } ?: 0
        val totalH = lines.size * lineH
        if (isCalcRect) {
            return totalH to intArrayOf(left, top, left + maxLineW, top + totalH)
        }
        val noClip = (uFormat and 0x0100) != 0
        val cl = if (noClip) target.clipL else maxOf(target.clipL, target.ox + left)
        val ct = if (noClip) target.clipT else maxOf(target.clipT, target.oy + top)
        val cr = if (noClip) target.clipR else minOf(target.clipR, target.ox + right)
        val cb = if (noClip) target.clipB else minOf(target.clipB, target.oy + bottom)
        var cy = when {
            isSingleLine && (uFormat and 0x0004) != 0 -> top + maxOf(0, (boxH - 7 * scale) / 2)
            isSingleLine && (uFormat and 0x0008) != 0 -> bottom - 7 * scale
            else -> top
        }
        val bgArgb = if (dc.bkModeTransparent) null else dc.bkColor
        for (ln in lines) {
            if (!noClip && cy >= bottom) break
            val lw = ln.length * charW
            val tx = when {
                (uFormat and 0x0001) != 0 -> left + maxOf(0, (boxW - lw) / 2) // DT_CENTER
                (uFormat and 0x0002) != 0 -> right - lw                      // DT_RIGHT
                else -> left
            }
            drawBitmapTextTo(
                pixels = target.pixels,
                bufW = target.w,
                x = target.ox + tx,
                y = target.oy + cy,
                text = ln,
                colorArgb = dc.textColor,
                bgArgb = bgArgb,
                scale = scale,
                clipL = cl,
                clipT = ct,
                clipR = cr,
                clipB = cb
            )
            cy += lineH
        }
        if (target.isScreen) markCustomScreenDrawLocked()
        return totalH to intArrayOf(left, top, right, bottom)
    }

    fun bitBlt(
        hdcDst: Int,
        xDst: Int,
        yDst: Int,
        w: Int,
        h: Int,
        hdcSrc: Int,
        xSrc: Int,
        ySrc: Int,
        rop: Int
    ): Int = stretchBlt(hdcDst, xDst, yDst, w, h, hdcSrc, xSrc, ySrc, w, h, rop)

    fun stretchBlt(
        hdcDst: Int,
        xDst: Int,
        yDst: Int,
        dstW: Int,
        dstH: Int,
        hdcSrc: Int,
        xSrc: Int,
        ySrc: Int,
        srcW: Int,
        srcH: Int,
        rop: Int
    ): Int {
        if (dstW <= 0 || dstH <= 0) return 0
        synchronized(stateLock) {
            val dstDc = dcs[hdcDst] ?: return 0
            val dstT = resolveTargetLocked(dstDc)
            // Handle ROPs that ignore source DC (BLACKNESS=0x42, WHITENESS=0xFF0062, PATCOPY=0xF00021)
            when (rop) {
                0x00000042 -> {
                    fillRectTarget(dstT, xDst, yDst, xDst + dstW, yDst + dstH, 0xFF000000.toInt())
                    if (dstT.isScreen) markCustomScreenDrawLocked()
                    return 1
                }
                0x00FF0062 -> {
                    fillRectTarget(dstT, xDst, yDst, xDst + dstW, yDst + dstH, 0xFFFFFFFF.toInt())
                    if (dstT.isScreen) markCustomScreenDrawLocked()
                    return 1
                }
                0x00F00021 -> {
                    if (!dstDc.currentBrush.isNull) {
                        fillRectTarget(dstT, xDst, yDst, xDst + dstW, yDst + dstH, dstDc.currentBrush.colorArgb)
                        if (dstT.isScreen) markCustomScreenDrawLocked()
                    }
                    return 1
                }
            }
            val srcDc = dcs[hdcSrc] ?: return 0
            val srcT = resolveTargetLocked(srcDc)
            val sW = maxOf(1, srcW)
            val sH = maxOf(1, srcH)
            // Copy src region to scratch in case src == dst and regions overlap
            val snap = IntArray(sW * sH)
            for (sy in 0 until sH) {
                val py = (srcT.oy + ySrc + sy)
                if (py !in 0 until srcT.h) continue
                for (sx in 0 until sW) {
                    val px = (srcT.ox + xSrc + sx)
                    if (px in 0 until srcT.w) {
                        snap[sy * sW + sx] = srcT.pixels[py * srcT.w + px]
                    }
                }
            }
            for (dy in 0 until dstH) {
                val py = dstT.oy + yDst + dy
                if (py !in dstT.clipT until dstT.clipB) continue
                val sy = ((dy.toLong() * sH) / dstH).toInt().coerceIn(0, sH - 1)
                val dstRow = py * dstT.w
                val srcRow = sy * sW
                for (dx in 0 until dstW) {
                    val px = dstT.ox + xDst + dx
                    if (px !in dstT.clipL until dstT.clipR) continue
                    val sx = ((dx.toLong() * sW) / dstW).toInt().coerceIn(0, sW - 1)
                    val sPix = snap[srcRow + sx]
                    val dPix = dstT.pixels[dstRow + px]
                    dstT.pixels[dstRow + px] = when (rop) {
                        0x008800C6 -> (dPix and sPix) or 0xFF000000.toInt() // SRCAND
                        0x00EE0086 -> (dPix or sPix) or 0xFF000000.toInt()  // SRCPAINT
                        0x00660046 -> ((dPix xor sPix) and 0x00FFFFFF) or 0xFF000000.toInt() // SRCINVERT
                        0x00330008 -> ((sPix.inv()) and 0x00FFFFFF) or 0xFF000000.toInt()    // NOTSRCCOPY
                        else -> sPix // SRCCOPY
                    }
                }
            }
            if (dstT.isScreen) markCustomScreenDrawLocked()
            return 1
        }
    }

    fun transparentBlt(
        hdcDst: Int, xDst: Int, yDst: Int, dstW: Int, dstH: Int,
        hdcSrc: Int, xSrc: Int, ySrc: Int, srcW: Int, srcH: Int,
        transparentColorRef: Int
    ): Int {
        if (dstW <= 0 || dstH <= 0 || srcW <= 0 || srcH <= 0) return 0
        val skipRgb = colorRefToArgb(transparentColorRef) and 0x00FFFFFF
        synchronized(stateLock) {
            val dstDc = dcs[hdcDst] ?: return 0
            val srcDc = dcs[hdcSrc] ?: return 0
            val dstT = resolveTargetLocked(dstDc)
            val srcT = resolveTargetLocked(srcDc)
            for (dy in 0 until dstH) {
                val py = dstT.oy + yDst + dy
                if (py !in dstT.clipT until dstT.clipB) continue
                val sy = srcT.oy + ySrc + ((dy.toLong() * srcH) / dstH).toInt().coerceIn(0, srcH - 1)
                if (sy !in 0 until srcT.h) continue
                val dstRow = py * dstT.w
                val srcRow = sy * srcT.w
                for (dx in 0 until dstW) {
                    val px = dstT.ox + xDst + dx
                    if (px !in dstT.clipL until dstT.clipR) continue
                    val sx = srcT.ox + xSrc + ((dx.toLong() * srcW) / dstW).toInt().coerceIn(0, srcW - 1)
                    if (sx !in 0 until srcT.w) continue
                    val pix = srcT.pixels[srcRow + sx]
                    if ((pix and 0x00FFFFFF) != skipRgb) {
                        dstT.pixels[dstRow + px] = pix or 0xFF000000.toInt()
                    }
                }
            }
            if (dstT.isScreen) markCustomScreenDrawLocked()
            return 1
        }
    }

    fun alphaBlend(
        hdcDst: Int, xDst: Int, yDst: Int, dstW: Int, dstH: Int,
        hdcSrc: Int, xSrc: Int, ySrc: Int, srcW: Int, srcH: Int,
        blendFunc: Int
    ): Int {
        if (dstW <= 0 || dstH <= 0 || srcW <= 0 || srcH <= 0) return 0
        val constAlpha = (blendFunc ushr 16) and 0xFF
        val useSrcAlpha = ((blendFunc ushr 24) and 0x01) != 0
        synchronized(stateLock) {
            val dstDc = dcs[hdcDst] ?: return 0
            val srcDc = dcs[hdcSrc] ?: return 0
            val dstT = resolveTargetLocked(dstDc)
            val srcT = resolveTargetLocked(srcDc)
            for (dy in 0 until dstH) {
                val py = dstT.oy + yDst + dy
                if (py !in dstT.clipT until dstT.clipB) continue
                val sy = srcT.oy + ySrc + ((dy.toLong() * srcH) / dstH).toInt().coerceIn(0, srcH - 1)
                if (sy !in 0 until srcT.h) continue
                val dstRow = py * dstT.w
                val srcRow = sy * srcT.w
                for (dx in 0 until dstW) {
                    val px = dstT.ox + xDst + dx
                    if (px !in dstT.clipL until dstT.clipR) continue
                    val sx = srcT.ox + xSrc + ((dx.toLong() * srcW) / dstW).toInt().coerceIn(0, srcW - 1)
                    if (sx !in 0 until srcT.w) continue
                    val sp = srcT.pixels[srcRow + sx]
                    val dp = dstT.pixels[dstRow + px]
                    val srcA = if (useSrcAlpha) ((sp ushr 24) and 0xFF) else 255
                    val effA = (srcA * constAlpha) / 255
                    val invA = 255 - effA
                    val r = (((sp ushr 16) and 0xFF) * effA + ((dp ushr 16) and 0xFF) * invA) / 255
                    val g = (((sp ushr 8) and 0xFF) * effA + ((dp ushr 8) and 0xFF) * invA) / 255
                    val b = ((sp and 0xFF) * effA + (dp and 0xFF) * invA) / 255
                    dstT.pixels[dstRow + px] = (0xFF shl 24) or (r shl 16) or (g shl 8) or b
                }
            }
            if (dstT.isScreen) markCustomScreenDrawLocked()
            return 1
        }
    }

    fun sysColorRef(index: Int): Int = when (index) {
        0 -> 0x001E120C   // COLOR_SCROLLBAR
        1 -> 0x001E120C   // COLOR_BACKGROUND / DESKTOP
        2 -> 0x005E3B17   // COLOR_ACTIVECAPTION
        3 -> 0x00332215   // COLOR_INACTIVECAPTION
        4 -> 0x00241610   // COLOR_MENU
        5 -> 0x0022140A   // COLOR_WINDOW
        6 -> 0x005E3B2B   // COLOR_WINDOWFRAME
        7 -> 0x00FFEFE5   // COLOR_MENUTEXT
        8 -> 0x00FFF4EF   // COLOR_WINDOWTEXT
        9 -> 0x00FFFFFF   // COLOR_CAPTIONTEXT
        10, 11 -> 0x004A3523 // COLOR_ACTIVEBORDER / INACTIVEBORDER
        12 -> 0x001E120C  // COLOR_APPWORKSPACE
        13 -> 0x00D84E1D  // COLOR_HIGHLIGHT
        14 -> 0x00FFFFFF  // COLOR_HIGHLIGHTTEXT
        15 -> 0x0042291E  // COLOR_BTNFACE / 3DFACE
        16 -> 0x002B1C14  // COLOR_BTNSHADOW
        17 -> 0x008B7464  // COLOR_GRAYTEXT
        18 -> 0x00FFF4EF  // COLOR_BTNTEXT
        19 -> 0x00CBD5E1  // COLOR_INACTIVECAPTIONTEXT
        20 -> 0x00695547  // COLOR_BTNHIGHLIGHT
        21 -> 0x00140E09  // COLOR_3DDKSHADOW
        22 -> 0x005E4B3B  // COLOR_3DLIGHT
        23 -> 0x00FFF4EF  // COLOR_INFOTEXT
        24 -> 0x002F1F15  // COLOR_INFOBK
        26 -> 0x00F8BD38  // COLOR_HOTLIGHT
        29, 30 -> 0x00382217 // COLOR_MENUBAR / MENUHILIGHT
        else -> 0x00241610
    }

    private val sysColorBrushes = HashMap<Int, Int>()

    fun getSysColorBrush(index: Int): Int = synchronized(stateLock) {
        sysColorBrushes.getOrPut(index) {
            val h = nextGdi++
            gdiObjects[h] = GdiObject(h, GdiKind.BRUSH, colorRefToArgb(sysColorRef(index)))
            h
        }
    }

    fun blitArgbBitmap(
        hdc: Int,
        dstX: Int,
        dstY: Int,
        dstW: Int,
        dstH: Int,
        srcPixels: IntArray,
        srcW: Int,
        srcH: Int
    ) {
        if (dstW <= 0 || dstH <= 0 || srcW <= 0 || srcH <= 0) return
        synchronized(stateLock) {
            val dc = dcs[hdc] ?: return
            val target = resolveTargetLocked(dc)
            for (dy in 0 until dstH) {
                val py = target.oy + dstY + dy
                if (py !in target.clipT until target.clipB) continue
                val sy = ((dy.toLong() * srcH) / dstH).toInt().coerceIn(0, srcH - 1)
                val srcRow = sy * srcW
                val dstRow = py * target.w
                for (dx in 0 until dstW) {
                    val px = target.ox + dstX + dx
                    if (px !in target.clipL until target.clipR) continue
                    val sx = ((dx.toLong() * srcW) / dstW).toInt().coerceIn(0, srcW - 1)
                    target.pixels[dstRow + px] = srcPixels[srcRow + sx]
                }
            }
            if (target.isScreen) markCustomScreenDrawLocked()
        }
    }

    fun clearFramebuffer(argb: Int) {
        hasCustomGdiDraws = false
        for (w in windows.values) {
            w.staticBgBackup = null
        }
        framebuffer.fill(argb)
        frameRevision++
    }

    private data class ViewportTransform(val scale: Float, val offX: Int, val offY: Int)

    private fun isEffectivelyVisibleLocked(ctrl: WinWindow): Boolean {
        var cur: WinWindow? = ctrl
        var depth = 0
        while (cur != null && depth++ < 16) {
            if (!cur.visible) return false
            if (cur.parentHwnd == 0) break
            cur = windows[cur.parentHwnd]
        }
        return true
    }

    private fun isDrawableControlLocked(ctrl: WinWindow): Boolean {
        if (ctrl.parentHwnd == 0 || !isEffectivelyVisibleLocked(ctrl)) return false
        return when (ctrl.className) {
            "BUTTON", "EDIT", "LISTBOX", "COMBOBOX",
            "MSCTLS_PROGRESS32", "PROGRESS_CLASS",
            "MSCTLS_TRACKBAR32", "MSCTLS_STATUSBAR32",
            "SYSTABCONTROL32", "SYSLISTVIEW32", "SYSTREEVIEW32",
            "RICHEDIT20A", "RICHEDIT20W", "RICHEDIT" -> true
            "STATIC" -> {
                val ssType = ctrl.style and 0x1F
                when (ssType) {
                    0x0E -> ctrl.iconOrBitmapHandle != 0
                    0x10, 0x11 -> true
                    0x03, 0x0D -> false
                    else -> getControlEffectiveTitle(ctrl).isNotBlank()
                }
            }
            else -> false
        }
    }

    private fun logicalOriginLocked(ctrl: WinWindow): Pair<Int, Int> {
        var lx = ctrl.x
        var ly = ctrl.y
        var pid = ctrl.parentHwnd
        var depth = 0
        while (pid != 0 && depth++ < 16) {
            val p = windows[pid] ?: break
            if (p.parentHwnd == 0) break
            lx += p.x
            ly += p.y
            pid = p.parentHwnd
        }
        return lx to ly
    }

    private fun computeViewportTransformLocked(): ViewportTransform {
        var minX = Int.MAX_VALUE
        var minY = Int.MAX_VALUE
        var maxR = Int.MIN_VALUE
        var maxB = Int.MIN_VALUE
        var count = 0
        for (c in windows.values) {
            if (!isDrawableControlLocked(c)) continue
            val (lx, ly) = logicalOriginLocked(c)
            if (lx < minX) minX = lx
            if (ly < minY) minY = ly
            if (lx + c.w > maxR) maxR = lx + c.w
            if (ly + c.h > maxB) maxB = ly + c.h
            count++
        }
        if (count == 0) return ViewportTransform(1f, 0, 0)
        val spanW = (maxR - minX).coerceAtLeast(1)
        val spanH = (maxB - minY).coerceAtLeast(1)
        val isCompactDesktopApp = !hasCustomGdiDraws && count >= 6 && spanW <= 360 && spanH <= 320
        val fitsNative = minX >= 0 && minY >= 0 && maxR <= width && maxB <= height
        if (fitsNative && !isCompactDesktopApp) {
            return ViewportTransform(1f, 0, 0)
        }
        val padX = 20f
        val topReserve = if (isCompactDesktopApp) 36f else 12f
        val padBottom = 16f
        val maxScale = if (isCompactDesktopApp) 1.75f else 1.5f
        val scale = minOf(
            (width - 2f * padX) / spanW,
            (height - topReserve - padBottom) / spanH
        ).coerceIn(0.25f, maxScale)
        val offX = ((width - spanW * scale) / 2f - minX * scale).toInt()
        val offY = (topReserve + (height - topReserve - padBottom - spanH * scale) / 2f - minY * scale).toInt()
        return ViewportTransform(scale, offX, offY)
    }

    private fun logicalToScreenBoundsLocked(ctrl: WinWindow, vp: ViewportTransform): IntArray {
        val (lx, ly) = logicalOriginLocked(ctrl)
        val sx = vp.offX + (lx * vp.scale).toInt()
        val sy = vp.offY + (ly * vp.scale).toInt()
        val sw = maxOf(8, (ctrl.w * vp.scale).toInt())
        val sh = maxOf(8, (ctrl.h * vp.scale).toInt())
        return intArrayOf(sx, sy, sw, sh)
    }

    private fun repaintNativeTreeOrControl(ctrl: WinWindow) {
        if (!hasCustomGdiDraws) {
            repaintNativeTreeLocked()
        } else {
            val vp = computeViewportTransformLocked()
            if (isDrawableControlLocked(ctrl)) drawChildControl(ctrl, vp)
        }
    }

    private fun repaintNativeTreeLocked() {
        if (!hasCustomGdiDraws) {
            framebuffer.fill(0xFF0C121E.toInt())
        }
        val vp = computeViewportTransformLocked()
        if (!hasCustomGdiDraws) {
            var minSx = Int.MAX_VALUE
            var minSy = Int.MAX_VALUE
            var maxSr = Int.MIN_VALUE
            var maxSb = Int.MIN_VALUE
            var count = 0
            for (ctrl in windows.values) {
                if (!isDrawableControlLocked(ctrl)) continue
                val b = logicalToScreenBoundsLocked(ctrl, vp)
                if (b[0] < minSx) minSx = b[0]
                if (b[1] < minSy) minSy = b[1]
                if (b[0] + b[2] > maxSr) maxSr = b[0] + b[2]
                if (b[1] + b[3] > maxSb) maxSb = b[1] + b[3]
                count++
            }
            if (count >= 6 && minSy >= 28) {
                val frameL = maxOf(4, minSx - 12)
                val frameR = minOf(width - 4, maxSr + 12)
                val frameT = maxOf(4, minSy - 32)
                val frameB = minOf(height - 4, maxSb + 12)
                fillRectColor(frameL, frameT, frameR, frameB, 0xFF101624.toInt())
                fillRectColor(frameL, frameT, frameR, frameT + 22, 0xFF172238.toInt())
                strokeRectColor(frameL, frameT, frameR, frameB, 0xFF2B3B5E.toInt(), 1)
                val winTitle = activeWindowTitle.ifBlank { "Win32 App" }
                drawBitmapText(frameL + 8, frameT + 7, winTitle.take((frameR - frameL - 16) / 6), 0xFFE2E8F0.toInt(), null, scale = 1)
            }
        }
        for (ctrl in windows.values) {
            if (isDrawableControlLocked(ctrl) && ctrl.controlId != 404) {
                drawChildControl(ctrl, vp)
            }
        }
        // Paint secondary readout overlays (e.g. Calc expression history id=404) on top without occluding LCD box
        for (ctrl in windows.values) {
            if (isDrawableControlLocked(ctrl) && ctrl.controlId == 404) {
                drawChildControl(ctrl, vp)
            }
        }
    }

    private fun drawChildControl(ctrl: WinWindow, vp: ViewportTransform = computeViewportTransformLocked()) {
        if (!isDrawableControlLocked(ctrl)) return
        val bounds = logicalToScreenBoundsLocked(ctrl, vp)
        val bx = bounds[0]
        val by = bounds[1]
        val bw = bounds[2]
        val bh = bounds[3]
        val cleanTitle = normalizeCalcText(getControlEffectiveTitle(ctrl))
        val clipL = maxOf(0, bx)
        val clipT = maxOf(0, by)
        val clipR = minOf(width, bx + bw)
        val clipB = minOf(height, by + bh)
        when (ctrl.className) {
            "EDIT", "RICHEDIT20A", "RICHEDIT20W", "RICHEDIT" -> {
                fillRectColor(bx, by, bx + bw, by + bh, 0xFF0A1422.toInt())
                strokeRectColor(bx, by, bx + bw, by + bh, 0xFF38BDF8.toInt(), 1)
                val isMultiLine = (ctrl.style and 0x0004) != 0 || bh >= 36 || cleanTitle.contains('\n')
                if (isMultiLine && bh >= 24) {
                    val maxChars = maxOf(1, (bw - 10) / 6)
                    val boxMaxLines = maxOf(1, (bh - 6) / 9)
                    val allLines = wrapTextForWidth(cleanTitle, maxChars, if (ctrl.scrollToEnd) 512 else boxMaxLines)
                    val lines = if (ctrl.scrollToEnd && allLines.size > boxMaxLines) allLines.takeLast(boxMaxLines) else allLines
                    var cy = by + 4
                    for (ln in lines) {
                        if (cy + 7 > by + bh) break
                        drawBitmapText(bx + 4, cy, ln, 0xFF7DD3FC.toInt(), null, 1, clipL, clipT, clipR, clipB)
                        cy += 9
                    }
                } else {
                    val scale = if (bh >= 24 && cleanTitle.length * 12 <= bw - 10) 2 else 1
                    val charW = 6 * scale
                    val maxChars = maxOf(1, (bw - 10) / charW)
                    val shown = if (cleanTitle.length > maxChars) cleanTitle.takeLast(maxChars) else cleanTitle
                    val esRight = (ctrl.style and 0x0002) != 0
                    val tx = if (esRight) maxOf(bx + 4, bx + bw - 6 - shown.length * charW) else bx + 4
                    val ty = by + maxOf(2, (bh - 7 * scale) / 2)
                    drawBitmapText(tx, ty, shown, 0xFF7DD3FC.toInt(), null, scale, clipL, clipT, clipR, clipB)
                }
            }
            "MSCTLS_PROGRESS32", "PROGRESS_CLASS" -> {
                fillRectColor(bx, by, bx + bw, by + bh, 0xFF09111E.toInt())
                strokeRectColor(bx, by, bx + bw, by + bh, 0xFF38BDF8.toInt(), 1)
                val range = maxOf(1, ctrl.progressMax - ctrl.progressMin)
                val frac = ((ctrl.progressPos - ctrl.progressMin).toFloat() / range).coerceIn(0f, 1f)
                val innerW = maxOf(0, bw - 4)
                val fillW = (innerW * frac).toInt()
                if (fillW > 0 && bh > 4) {
                    val x0 = (bx + 2).coerceIn(0, width)
                    val x1 = (bx + 2 + fillW).coerceIn(0, width)
                    val y0 = (by + 2).coerceIn(0, height)
                    val y1 = (by + bh - 2).coerceIn(0, height)
                    for (py in y0 until y1) {
                        val rowOff = py * width
                        for (px in x0 until x1) {
                            val t = ((px - x0).toFloat() / maxOf(1, fillW)).coerceIn(0f, 1f)
                            val r = (14 + (2 * t)).toInt()
                            val g = (165 + (25 * t)).toInt()
                            val b = (233 - (104 * t)).toInt()
                            framebuffer[rowOff + px] = (0xFF shl 24) or (r shl 16) or (g shl 8) or b
                        }
                    }
                }
                val pct = "${(frac * 100).toInt()}%"
                if (bw >= 36 && bh >= 12) {
                    val tx = bx + maxOf(2, (bw - pct.length * 6) / 2)
                    val ty = by + maxOf(1, (bh - 7) / 2)
                    drawBitmapText(tx + 1, ty + 1, pct, 0xFF050A14.toInt(), null, 1, clipL, clipT, clipR, clipB)
                    drawBitmapText(tx, ty, pct, 0xFFF8FAFC.toInt(), null, 1, clipL, clipT, clipR, clipB)
                }
            }
            "LISTBOX", "SYSLISTVIEW32", "SYSTREEVIEW32" -> {
                fillRectColor(bx, by, bx + bw, by + bh, 0xFF0A1422.toInt())
                strokeRectColor(bx, by, bx + bw, by + bh, 0xFF334155.toInt(), 1)
                val maxChars = maxOf(1, (bw - 10) / 6)
                val maxRows = maxOf(1, (bh - 6) / 10)
                val items = ctrl.listItems
                if (items.isNotEmpty()) {
                    val startIdx = if (ctrl.selectedIndex >= maxRows) ctrl.selectedIndex - maxRows + 1 else 0
                    var cy = by + 3
                    for (idx in startIdx until minOf(items.size, startIdx + maxRows)) {
                        if (idx == ctrl.selectedIndex) {
                            fillRectColor(bx + 2, cy - 1, bx + bw - 2, cy + 8, 0xFF1D4ED8.toInt())
                        }
                        val col = if (idx == ctrl.selectedIndex) 0xFFFFFFFF.toInt() else 0xFFCBD5E1.toInt()
                        drawBitmapText(bx + 5, cy, items[idx].take(maxChars), col, null, 1, clipL, clipT, clipR, clipB)
                        cy += 10
                    }
                } else if (cleanTitle.isNotEmpty()) {
                    drawBitmapText(bx + 5, by + 4, cleanTitle.take(maxChars), 0xFFCBD5E1.toInt(), null, 1, clipL, clipT, clipR, clipB)
                }
            }
            "COMBOBOX" -> {
                fillRectColor(bx, by, bx + bw, by + bh, 0xFF0A1422.toInt())
                strokeRectColor(bx, by, bx + bw, by + bh, 0xFF38BDF8.toInt(), 1)
                val btnW = minOf(18, bw / 4)
                fillRectColor(bx + bw - btnW, by + 1, bx + bw - 1, by + bh - 1, 0xFF1E2942.toInt())
                val selText = ctrl.listItems.getOrNull(ctrl.selectedIndex) ?: cleanTitle
                val maxChars = maxOf(1, (bw - btnW - 8) / 6)
                drawBitmapText(bx + 4, by + maxOf(2, (bh - 7) / 2), selText.take(maxChars), 0xFFEFF4FF.toInt(), null, 1, clipL, clipT, clipR, clipB)
                drawBitmapText(bx + bw - btnW + maxOf(2, (btnW - 6) / 2), by + maxOf(2, (bh - 7) / 2), "v", 0xFF38BDF8.toInt(), null, 1, clipL, clipT, clipR, clipB)
            }
            "MSCTLS_STATUSBAR32" -> {
                fillRectColor(bx, by, bx + bw, by + bh, 0xFF141D2F.toInt())
                strokeRectColor(bx, by, bx + bw, by + bh, 0xFF2B3B5E.toInt(), 1)
                drawBitmapText(bx + 6, by + maxOf(2, (bh - 7) / 2), cleanTitle, 0xFFCBD5E1.toInt(), null, 1, clipL, clipT, clipR, clipB)
            }
            "MSCTLS_TRACKBAR32" -> {
                fillRectColor(bx, by, bx + bw, by + bh, 0xFF0F172A.toInt())
                val midY = by + bh / 2
                fillRectColor(bx + 6, midY - 2, bx + bw - 6, midY + 2, 0xFF334155.toInt())
                val range = maxOf(1, ctrl.progressMax - ctrl.progressMin)
                val frac = ((ctrl.progressPos - ctrl.progressMin).toFloat() / range).coerceIn(0f, 1f)
                val thumbX = bx + 6 + ((bw - 16) * frac).toInt()
                fillRectColor(thumbX, by + 2, thumbX + 8, by + bh - 2, 0xFF38BDF8.toInt())
            }
            "SYSTABCONTROL32" -> {
                fillRectColor(bx, by, bx + bw, by + bh, 0xFF0F172A.toInt())
                strokeRectColor(bx, by, bx + bw, by + bh, 0xFF334155.toInt(), 1)
                fillRectColor(bx, by, bx + bw, minOf(by + 22, by + bh), 0xFF172238.toInt())
            }
            "STATIC" -> {
                val ssType = ctrl.style and 0x1F
                if (ssType == 0x0E && ctrl.iconOrBitmapHandle != 0) {
                    val bmp = gdiObjects[ctrl.iconOrBitmapHandle]
                    if (bmp?.bmpPixels != null && bmp.bmpWidth > 0 && bmp.bmpHeight > 0) {
                        for (dy in 0 until bh) {
                            val py = by + dy
                            if (py !in 0 until height) continue
                            val sy = ((dy.toLong() * bmp.bmpHeight) / bh).toInt().coerceIn(0, bmp.bmpHeight - 1)
                            for (dx in 0 until bw) {
                                val px = bx + dx
                                if (px !in 0 until width) continue
                                val sx = ((dx.toLong() * bmp.bmpWidth) / bw).toInt().coerceIn(0, bmp.bmpWidth - 1)
                                framebuffer[py * width + px] = bmp.bmpPixels[sy * bmp.bmpWidth + sx]
                            }
                        }
                    }
                    return
                }
                if (ssType == 0x10) {
                    drawLine(bx, by + bh / 2, bx + bw - 1, by + bh / 2, 0xFF334155.toInt(), 1)
                    return
                }
                if (ssType == 0x11) {
                    drawLine(bx + bw / 2, by, bx + bw / 2, by + bh - 1, 0xFF334155.toInt(), 1)
                    return
                }
                val ssRight = ssType == 0x02
                val ssCenter = ssType == 0x01
                if (ssRight && cleanTitle.isNotBlank() && ctrl.controlId == 150) {
                    val topExpand = (8 * vp.scale).toInt()
                    val boxT = maxOf(0, by - topExpand)
                    val boxH = maxOf(bh + topExpand, (34 * vp.scale).toInt().coerceAtLeast(32))
                    fillRectColor(bx, boxT, bx + bw, boxT + boxH, 0xFF0A1422.toInt())
                    strokeRectColor(bx, boxT, bx + bw, boxT + boxH, 0xFF38BDF8.toInt(), 1)
                    val scale = if (boxH >= 24) 2 else 1
                    val charW = 6 * scale
                    val maxChars = maxOf(1, (bw - 14) / charW)
                    val shown = if (cleanTitle.length > maxChars) cleanTitle.takeLast(maxChars) else cleanTitle
                    val tx = maxOf(bx + 6, bx + bw - 8 - shown.length * charW)
                    val ty = boxT + maxOf(14, boxH - 7 * scale - 8)
                    drawBitmapText(tx, ty, shown, 0xFF7DD3FC.toInt(), null, scale, bx, boxT, bx + bw, boxT + boxH)
                } else {
                    if (hasCustomGdiDraws) {
                        val rx0 = bx.coerceIn(0, width)
                        val ry0 = by.coerceIn(0, height)
                        val rx1 = (bx + bw).coerceIn(0, width)
                        val ry1 = (by + bh).coerceIn(0, height)
                        val rw = rx1 - rx0
                        val rh = ry1 - ry0
                        if (rw > 0 && rh > 0) {
                            val existing = ctrl.staticBgBackup
                            if (existing != null && ctrl.staticBgBx == rx0 && ctrl.staticBgBy == ry0 && ctrl.staticBgBw == rw && ctrl.staticBgBh == rh && existing.size == rw * rh) {
                                for (row in 0 until rh) {
                                    System.arraycopy(existing, row * rw, framebuffer, (ry0 + row) * width + rx0, rw)
                                }
                            } else {
                                val snap = IntArray(rw * rh)
                                for (row in 0 until rh) {
                                    System.arraycopy(framebuffer, (ry0 + row) * width + rx0, snap, row * rw, rw)
                                }
                                ctrl.staticBgBackup = snap
                                ctrl.staticBgBx = rx0
                                ctrl.staticBgBy = ry0
                                ctrl.staticBgBw = rw
                                ctrl.staticBgBh = rh
                            }
                        }
                    }
                    val isExprHistory = ctrl.controlId == 404
                    val scale = if (!hasCustomGdiDraws && !isExprHistory && bh >= 28 && !cleanTitle.contains('\n') && cleanTitle.length * 12 <= bw - 8) 2 else 1
                    val charW = 6 * scale
                    val lineH = 9 * scale
                    val maxChars = maxOf(1, (bw - 6) / charW)
                    val color = when {
                        isExprHistory -> 0xFF94A3B8.toInt()
                        hasCustomGdiDraws -> 0xFFF1F5F9.toInt()
                        else -> 0xFFCBD5E1.toInt()
                    }
                    val lines = wrapTextForWidth(cleanTitle, maxChars, maxOf(1, bh / lineH))
                    var cy = if (lines.size <= 1) {
                        if (isExprHistory) by + 2 else by + maxOf(1, (bh - 7 * scale) / 2)
                    } else {
                        by + 2
                    }
                    for (ln in lines) {
                        if (cy + 7 * scale > by + bh) break
                        val lw = ln.length * charW
                        val tx = when {
                            ssRight -> maxOf(bx + 2, bx + bw - 4 - lw)
                            ssCenter -> bx + maxOf(2, (bw - lw) / 2)
                            else -> bx + 4
                        }
                        if (hasCustomGdiDraws && ln.isNotBlank()) {
                            // Subtle dark translucent scrim + drop shadow so labels stay crisp over splash artwork
                            blendRectColor(
                                maxOf(clipL, tx - 3),
                                maxOf(clipT, cy - 1),
                                minOf(clipR, tx + lw + 3),
                                minOf(clipB, cy + 7 * scale + 2),
                                0x060A14,
                                155
                            )
                            drawBitmapText(tx + 1, cy + 1, ln, 0xFF04070E.toInt(), null, scale, clipL, clipT, clipR, clipB)
                        }
                        drawBitmapText(tx, cy, ln, color, null, scale, clipL, clipT, clipR, clipB)
                        cy += lineH
                    }
                }
            }
            "BUTTON" -> {
                val bsType = ctrl.style and 0x0F
                if (bsType == 0x07) { // BS_GROUPBOX
                    strokeRectColor(bx, by, bx + bw, by + bh, 0xFF334155.toInt(), 1)
                    if (cleanTitle.isNotEmpty()) {
                        drawBitmapText(bx + 8, maxOf(0, by - 3), cleanTitle, 0xFF94A3B8.toInt(), 0xFF101624.toInt(), 1, clipL, maxOf(0, by - 3), clipR, clipB)
                    }
                } else if (bsType in listOf(0x02, 0x03, 0x04, 0x09)) { // Checkbox / Radio
                    val isRadio = bsType == 0x04 || bsType == 0x09
                    val boxSz = 11
                    val boxY = by + maxOf(1, (bh - boxSz) / 2)
                    fillRectColor(bx + 2, boxY, bx + 2 + boxSz, boxY + boxSz, 0xFF0A1422.toInt())
                    strokeRectColor(bx + 2, boxY, bx + 2 + boxSz, boxY + boxSz, if (ctrl.enabled) 0xFF38BDF8.toInt() else 0xFF475569.toInt(), 1)
                    if (ctrl.checkState != 0) {
                        fillRectColor(bx + 5, boxY + 3, bx + boxSz - 1, boxY + boxSz - 3, if (isRadio) 0xFF22D3EE.toInt() else 0xFF10B981.toInt())
                    }
                    val textColor = if (ctrl.enabled) 0xFFEFF4FF.toInt() else 0xFF64748B.toInt()
                    drawBitmapText(bx + boxSz + 7, by + maxOf(2, (bh - 7) / 2), cleanTitle, textColor, null, 1, clipL, clipT, clipR, clipB)
                } else {
                    val isAccentEq = cleanTitle == "=" || ctrl.controlId == 121
                    val bg = when {
                        !ctrl.enabled -> 0xFF151C2C.toInt()
                        ctrl.pressed -> 0xFF0E7490.toInt()
                        isAccentEq -> 0xFF1D4ED8.toInt()
                        else -> 0xFF1E2942.toInt()
                    }
                    val border = when {
                        !ctrl.enabled -> 0xFF334155.toInt()
                        ctrl.pressed -> 0xFF22D3EE.toInt()
                        isAccentEq -> 0xFF60A5FA.toInt()
                        else -> 0xFF38BDF8.toInt()
                    }
                    val textColor = if (ctrl.enabled) 0xFFEFF4FF.toInt() else 0xFF64748B.toInt()
                    fillRectColor(bx, by, bx + bw, by + bh, bg)
                    strokeRectColor(bx, by, bx + bw, by + bh, border, if (ctrl.pressed) 2 else 1)
                    val scale = if (bw >= 34 && bh >= 22 && cleanTitle.length * 12 <= bw - 4) 2 else 1
                    val charW = 6 * scale
                    val maxChars = maxOf(1, (bw - 4) / charW)
                    val shown = cleanTitle.take(maxChars)
                    val textW = shown.length * charW
                    val tx = bx + maxOf(2, (bw - textW) / 2)
                    val ty = by + maxOf(2, (bh - 7 * scale) / 2)
                    drawBitmapText(tx, ty, shown, textColor, null, scale, clipL, clipT, clipR, clipB)
                }
            }
            else -> {
                fillRectColor(bx, by, bx + bw, by + bh, 0xFF0F172A.toInt())
                strokeRectColor(bx, by, bx + bw, by + bh, 0xFF334155.toInt(), 1)
                if (cleanTitle.isNotEmpty()) {
                    drawBitmapText(bx + 4, by + maxOf(2, (bh - 7) / 2), cleanTitle, 0xFFCBD5E1.toInt(), null, 1, clipL, clipT, clipR, clipB)
                }
            }
        }
    }

    private fun normalizeCalcText(s: String): String = s
        .replace("\uD835\uDC65", "x")
        .replace('\uF013', '←')
        .replace('\u232B', '←')
        .replace('\u2212', '-')
        .replace('\u2013', '-')
        .replace("\u00AE", "(R)")
        .replace("\u2122", "(TM)")
        .replace("\t", "  ")

    private fun wrapTextForWidth(text: String, maxChars: Int, maxLines: Int): List<String> {
        if (text.isEmpty() || maxChars <= 0 || maxLines <= 0) return listOf("")
        val result = ArrayList<String>(minOf(maxLines, 8))
        val paragraphs = text.replace("\r\n", "\n").replace('\r', '\n').split('\n')
        for (para in paragraphs) {
            if (result.size >= maxLines) break
            if (para.isEmpty()) {
                result.add("")
                continue
            }
            var idx = 0
            while (idx < para.length && result.size < maxLines) {
                val end = minOf(para.length, idx + maxChars)
                if (end == para.length) {
                    result.add(para.substring(idx))
                    break
                }
                var split = para.lastIndexOf(' ', end)
                if (split <= idx) {
                    result.add(para.substring(idx, end))
                    idx = end
                } else {
                    result.add(para.substring(idx, split))
                    idx = split + 1
                }
            }
        }
        return result.ifEmpty { listOf("") }
    }

    private fun fillRectColor(l: Int, t: Int, r: Int, b: Int, argb: Int) {
        val x0 = l.coerceIn(0, width)
        val x1 = r.coerceIn(0, width)
        if (x0 >= x1) return
        val y0 = t.coerceIn(0, height)
        val y1 = b.coerceIn(0, height)
        for (py in y0 until y1) {
            val rowOff = py * width
            framebuffer.fill(argb, rowOff + x0, rowOff + x1)
        }
    }

    private fun strokeRectColor(l: Int, t: Int, r: Int, b: Int, argb: Int, thickness: Int) {
        drawLine(l, t, r - 1, t, argb, thickness)
        drawLine(l, b - 1, r - 1, b - 1, argb, thickness)
        drawLine(l, t, l, b - 1, argb, thickness)
        drawLine(r - 1, t, r - 1, b - 1, argb, thickness)
    }

    private fun drawLine(x0i: Int, y0i: Int, x1i: Int, y1i: Int, argb: Int, thickness: Int) {
        var x0 = x0i
        var y0 = y0i
        val dx = abs(x1i - x0)
        val sx = if (x0 < x1i) 1 else -1
        val dy = -abs(y1i - y0)
        val sy = if (y0 < y1i) 1 else -1
        var err = dx + dy
        val r = maxOf(0, thickness / 2)

        while (true) {
            for (oy in -r..r) {
                for (ox in -r..r) {
                    val px = x0 + ox
                    val py = y0 + oy
                    if (px in 0 until width && py in 0 until height) {
                        framebuffer[py * width + px] = argb
                    }
                }
            }
            if (x0 == x1i && y0 == y1i) break
            val e2 = 2 * err
            if (e2 >= dy) { err += dy; x0 += sx }
            if (e2 <= dx) { err += dx; y0 += sy }
        }
    }

    private fun colorRefToArgb(colorRef: Int): Int {
        val r = colorRef and 0xFF
        val g = (colorRef ushr 8) and 0xFF
        val b = (colorRef ushr 16) and 0xFF
        return (0xFF shl 24) or (r shl 16) or (g shl 8) or b
    }

    private fun blendRectColor(l: Int, t: Int, r: Int, b: Int, rgb24: Int, alpha: Int) {
        val x0 = l.coerceIn(0, width)
        val x1 = r.coerceIn(0, width)
        if (x0 >= x1) return
        val y0 = t.coerceIn(0, height)
        val y1 = b.coerceIn(0, height)
        val a = alpha.coerceIn(0, 255)
        val invA = 255 - a
        val sr = ((rgb24 ushr 16) and 0xFF) * a
        val sg = ((rgb24 ushr 8) and 0xFF) * a
        val sb = (rgb24 and 0xFF) * a
        for (py in y0 until y1) {
            val rowOff = py * width
            for (px in x0 until x1) {
                val dst = framebuffer[rowOff + px]
                val dr = ((dst ushr 16) and 0xFF) * invA + sr
                val dg = ((dst ushr 8) and 0xFF) * invA + sg
                val db = (dst and 0xFF) * invA + sb
                framebuffer[rowOff + px] = (0xFF shl 24) or ((dr / 255) shl 16) or ((dg / 255) shl 8) or (db / 255)
            }
        }
    }

    private fun drawBitmapText(
        x: Int,
        y: Int,
        text: String,
        colorArgb: Int,
        bgArgb: Int?,
        scale: Int,
        clipL: Int = 0,
        clipT: Int = 0,
        clipR: Int = width,
        clipB: Int = height
    ) {
        drawBitmapTextTo(framebuffer, width, x, y, text, colorArgb, bgArgb, scale, clipL, clipT, clipR, clipB)
    }

    private fun drawBitmapTextTo(
        pixels: IntArray,
        bufW: Int,
        x: Int,
        y: Int,
        text: String,
        colorArgb: Int,
        bgArgb: Int?,
        scale: Int,
        clipL: Int,
        clipT: Int,
        clipR: Int,
        clipB: Int
    ) {
        var cx = x
        val bufH = pixels.size / maxOf(1, bufW)
        val cl = clipL.coerceIn(0, bufW)
        val ct = clipT.coerceIn(0, bufH)
        val cr = clipR.coerceIn(0, bufW)
        val cb = clipB.coerceIn(0, bufH)
        if (cl >= cr || ct >= cb) return
        for (ch in text) {
            if (cx >= cr) break
            val glyph = FONT_5X7[ch] ?: FONT_5X7[ch.uppercaseChar()] ?: FONT_5X7['?']!!
            if (bgArgb != null) {
                val bx0 = cx.coerceIn(cl, cr)
                val bx1 = (cx + 6 * scale).coerceIn(cl, cr)
                val by0 = y.coerceIn(ct, cb)
                val by1 = (y + 8 * scale).coerceIn(ct, cb)
                if (bx0 < bx1 && by0 < by1) {
                    for (py in by0 until by1) {
                        pixels.fill(bgArgb, py * bufW + bx0, py * bufW + bx1)
                    }
                }
            }
            for (row in 0 until 7) {
                val bits = glyph[row]
                for (col in 0 until 5) {
                    if (((bits ushr (4 - col)) and 1) != 0) {
                        val px0 = cx + col * scale
                        val py0 = y + row * scale
                        for (sy in 0 until scale) {
                            val py = py0 + sy
                            if (py !in ct until cb) continue
                            val rowOff = py * bufW
                            for (sx in 0 until scale) {
                                val px = px0 + sx
                                if (px in cl until cr) {
                                    pixels[rowOff + px] = colorArgb
                                }
                            }
                        }
                    }
                }
            }
            cx += 6 * scale
        }
    }

    // Crisp 5x7 embedded bitmap font for ASCII 32..126
    private val FONT_5X7: Map<Char, IntArray> = mapOf(
        ' ' to intArrayOf(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00),
        '!' to intArrayOf(0x04, 0x04, 0x04, 0x04, 0x00, 0x00, 0x04),
        '"' to intArrayOf(0x0A, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00),
        '#' to intArrayOf(0x0A, 0x1F, 0x0A, 0x0A, 0x1F, 0x0A, 0x00),
        '$' to intArrayOf(0x04, 0x0F, 0x14, 0x0E, 0x05, 0x1E, 0x04),
        '%' to intArrayOf(0x18, 0x19, 0x02, 0x04, 0x08, 0x13, 0x03),
        '&' to intArrayOf(0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D),
        '\'' to intArrayOf(0x04, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00),
        '(' to intArrayOf(0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02),
        ')' to intArrayOf(0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08),
        '*' to intArrayOf(0x00, 0x0A, 0x04, 0x1F, 0x04, 0x0A, 0x00),
        '+' to intArrayOf(0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00),
        ',' to intArrayOf(0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x08),
        '-' to intArrayOf(0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00),
        '.' to intArrayOf(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04),
        '/' to intArrayOf(0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x10),
        '0' to intArrayOf(0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E),
        '1' to intArrayOf(0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E),
        '2' to intArrayOf(0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F),
        '3' to intArrayOf(0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E),
        '4' to intArrayOf(0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02),
        '5' to intArrayOf(0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E),
        '6' to intArrayOf(0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E),
        '7' to intArrayOf(0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08),
        '8' to intArrayOf(0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E),
        '9' to intArrayOf(0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C),
        ':' to intArrayOf(0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x00),
        ';' to intArrayOf(0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x08),
        '<' to intArrayOf(0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02),
        '=' to intArrayOf(0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00),
        '>' to intArrayOf(0x08, 0x04, 0x02, 0x01, 0x02, 0x04, 0x08),
        '?' to intArrayOf(0x0E, 0x11, 0x01, 0x02, 0x04, 0x00, 0x04),
        '@' to intArrayOf(0x0E, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0E),
        'A' to intArrayOf(0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11),
        'B' to intArrayOf(0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E),
        'C' to intArrayOf(0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E),
        'D' to intArrayOf(0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C),
        'E' to intArrayOf(0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F),
        'F' to intArrayOf(0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10),
        'G' to intArrayOf(0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F),
        'H' to intArrayOf(0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11),
        'I' to intArrayOf(0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E),
        'J' to intArrayOf(0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C),
        'K' to intArrayOf(0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11),
        'L' to intArrayOf(0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F),
        'M' to intArrayOf(0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11),
        'N' to intArrayOf(0x11, 0x11, 0x19, 0x15, 0x13, 0x11, 0x11),
        'O' to intArrayOf(0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E),
        'P' to intArrayOf(0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10),
        'Q' to intArrayOf(0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D),
        'R' to intArrayOf(0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11),
        'S' to intArrayOf(0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E),
        'T' to intArrayOf(0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04),
        'U' to intArrayOf(0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E),
        'V' to intArrayOf(0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04),
        'W' to intArrayOf(0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11),
        'X' to intArrayOf(0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11),
        'Y' to intArrayOf(0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04),
        'Z' to intArrayOf(0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F),
        '[' to intArrayOf(0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E),
        '\\' to intArrayOf(0x10, 0x10, 0x08, 0x04, 0x02, 0x01, 0x01),
        ']' to intArrayOf(0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E),
        '^' to intArrayOf(0x04, 0x0A, 0x11, 0x00, 0x00, 0x00, 0x00),
        '_' to intArrayOf(0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F),
        '`' to intArrayOf(0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00),
        'a' to intArrayOf(0x00, 0x00, 0x0E, 0x01, 0x0F, 0x11, 0x0F),
        'b' to intArrayOf(0x10, 0x10, 0x16, 0x19, 0x11, 0x11, 0x1E),
        'c' to intArrayOf(0x00, 0x00, 0x0E, 0x10, 0x10, 0x11, 0x0E),
        'd' to intArrayOf(0x01, 0x01, 0x0D, 0x13, 0x11, 0x11, 0x0F),
        'e' to intArrayOf(0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E),
        'f' to intArrayOf(0x06, 0x09, 0x08, 0x1C, 0x08, 0x08, 0x08),
        'g' to intArrayOf(0x00, 0x0F, 0x11, 0x11, 0x0F, 0x01, 0x0E),
        'h' to intArrayOf(0x10, 0x10, 0x16, 0x19, 0x11, 0x11, 0x11),
        'i' to intArrayOf(0x04, 0x00, 0x0C, 0x04, 0x04, 0x04, 0x0E),
        'j' to intArrayOf(0x02, 0x00, 0x06, 0x02, 0x02, 0x12, 0x0C),
        'k' to intArrayOf(0x10, 0x10, 0x12, 0x14, 0x18, 0x14, 0x12),
        'l' to intArrayOf(0x0C, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E),
        'm' to intArrayOf(0x00, 0x00, 0x1A, 0x15, 0x15, 0x11, 0x11),
        'n' to intArrayOf(0x00, 0x00, 0x16, 0x19, 0x11, 0x11, 0x11),
        'o' to intArrayOf(0x00, 0x00, 0x0E, 0x11, 0x11, 0x11, 0x0E),
        'p' to intArrayOf(0x00, 0x00, 0x1E, 0x11, 0x1E, 0x10, 0x10),
        'q' to intArrayOf(0x00, 0x00, 0x0F, 0x11, 0x0F, 0x01, 0x01),
        'r' to intArrayOf(0x00, 0x00, 0x16, 0x19, 0x10, 0x10, 0x10),
        's' to intArrayOf(0x00, 0x00, 0x0E, 0x10, 0x0E, 0x01, 0x1E),
        't' to intArrayOf(0x08, 0x08, 0x1C, 0x08, 0x08, 0x09, 0x06),
        'u' to intArrayOf(0x00, 0x00, 0x11, 0x11, 0x11, 0x13, 0x0D),
        'v' to intArrayOf(0x00, 0x00, 0x11, 0x11, 0x11, 0x0A, 0x04),
        'w' to intArrayOf(0x00, 0x00, 0x11, 0x11, 0x15, 0x15, 0x0A),
        'x' to intArrayOf(0x00, 0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11),
        'y' to intArrayOf(0x00, 0x00, 0x11, 0x11, 0x0F, 0x01, 0x0E),
        'z' to intArrayOf(0x00, 0x00, 0x1F, 0x02, 0x04, 0x08, 0x1F),
        '{' to intArrayOf(0x02, 0x04, 0x04, 0x08, 0x04, 0x04, 0x02),
        '|' to intArrayOf(0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04),
        '}' to intArrayOf(0x08, 0x04, 0x04, 0x02, 0x04, 0x04, 0x08),
        '~' to intArrayOf(0x00, 0x00, 0x08, 0x15, 0x02, 0x00, 0x00),
        '←' to intArrayOf(0x00, 0x04, 0x08, 0x1F, 0x08, 0x04, 0x00),
        '±' to intArrayOf(0x04, 0x04, 0x1F, 0x04, 0x04, 0x00, 0x1F),
        '√' to intArrayOf(0x07, 0x04, 0x04, 0x14, 0x0C, 0x04, 0x00),
        '×' to intArrayOf(0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x00),
        '÷' to intArrayOf(0x00, 0x04, 0x00, 0x1F, 0x00, 0x04, 0x00)
    )
}
