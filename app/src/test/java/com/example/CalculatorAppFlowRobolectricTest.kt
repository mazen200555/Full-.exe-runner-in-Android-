package com.example

import android.app.Application
import android.net.Uri
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import com.example.core.kernel.VirtualDisplayServer
import com.example.ui.theme.ExeCoreTheme
import com.example.vm.ExeCoreViewModel
import com.example.vm.MainTab
import com.example.vm.VmStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class CalculatorAppFlowRobolectricTest {

    @get:Rule
    val composeRule = createComposeRule()

    private fun awaitCondition(timeoutMs: Long = 10_000L, predicate: () -> Boolean) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (predicate()) return
            Thread.sleep(20)
        }
        assertTrue("Timed out after ${timeoutMs}ms waiting for VM/UI condition", predicate())
    }

    @Test
    fun loadAndInteractWithDownloadedCalculatorInViewModelAndComposeUi() {
        val rosCalc = File("/tmp/ros_calc_ext/calc.exe")
        if (!rosCalc.exists() || !rosCalc.isFile) return

        val app = ApplicationProvider.getApplicationContext<Application>()
        val vm = ExeCoreViewModel(app)

        // Load external calc.exe through the Android Uri SAF loader path
        vm.loadExeFromUri(app, Uri.fromFile(rosCalc))
        awaitCondition {
            vm.uiState.value.loadedFileName == "calc.exe" &&
                vm.uiState.value.vmStatus == VmStatus.READY
        }

        val readyState = vm.uiState.value
        assertTrue(readyState.isGuiApp)
        assertNull(readyState.errorBanner)

        // Start execution through the ViewModel runner and wait for ReactOS Calculator GUI
        vm.startExecution()
        awaitCondition {
            val s = vm.uiState.value
            s.hasGuiDisplay &&
                s.windowTitle == "ReactOS Calculator" &&
                s.displayServerTitleReady(vm)
        }

        val display = vm.displayServer
        fun readCalcDisplay(): String =
            display.getWindowText(display.getDlgItem(display.mainHwnd, 1074))

        assertEquals("0.", readCalcDisplay())

        fun tapControl(label: String) {
            val ctrl = display.getAllChildControls().first {
                it.className == "BUTTON" && it.visible && it.enabled && it.title == label
            }
            val nx = (ctrl.x + ctrl.w / 2f) / display.width.toFloat()
            val ny = (ctrl.y + ctrl.h / 2f) / display.height.toFloat()
            vm.onDisplayPointer(nx, ny, VirtualDisplayServer.WM_LBUTTONDOWN)
            vm.onDisplayPointer(nx, ny, VirtualDisplayServer.WM_LBUTTONUP)
        }

        // Perform 7 + 7 = 14 via normalized display touch coordinates (same path as ExeCoreGlSurfaceView)
        tapControl("7")
        awaitCondition { readCalcDisplay() == "7." }
        tapControl("+")
        tapControl("7")
        awaitCondition { readCalcDisplay() == "7." }
        tapControl("=")
        awaitCondition { readCalcDisplay() == "14." }

        // Wait for ViewModel UI snapshot to sync updated bitmap and title
        awaitCondition {
            val s = vm.uiState.value
            s.displayBitmap != null && s.displayRevision > 0L
        }

        val runningState = vm.uiState.value
        assertEquals(MainTab.DISPLAY, runningState.activeTab)
        assertEquals("ReactOS Calculator", runningState.windowTitle)
        assertNotNull(runningState.displayBitmap)
        assertNull(runningState.errorBanner)

        // Render full ExeCoreRootApp in Compose and verify Calculator window & canvas appear
        composeRule.setContent {
            ExeCoreTheme {
                ExeCoreRootApp(vm = vm)
            }
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithText("calc.exe").assertIsDisplayed()
        composeRule.onNodeWithText("ReactOS Calculator").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("win32_gdi_canvas").performScrollTo().assertIsDisplayed()

        vm.pauseExecution()
    }

    private fun com.example.vm.ExeCoreUiState.displayServerTitleReady(vm: ExeCoreViewModel): Boolean {
        return vm.displayServer.getAllChildControls().any {
            it.className == "STATIC" && it.controlId == 1074 && it.title == "0."
        }
    }
}
