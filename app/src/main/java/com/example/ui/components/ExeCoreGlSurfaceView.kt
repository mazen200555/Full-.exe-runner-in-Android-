package com.example.ui.components

import android.opengl.GLES20
import android.opengl.GLSurfaceView
import android.view.MotionEvent
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.example.core.gpu.GpuCommandStream
import com.example.core.kernel.VirtualDisplayServer
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.FloatBuffer
import java.nio.IntBuffer
import javax.microedition.khronos.egl.EGLConfig
import javax.microedition.khronos.opengles.GL10

/**
 * Hardware-accelerated Android OpenGL ES 2.0 GLSurfaceView composable.
 *
 * Uses on-demand RENDERMODE_WHEN_DIRTY driven by swapBuffers/frameRevision changes,
 * reusable growable native scratch ByteBuffers (zero per-batch native allocations),
 * and GL state deduplication across coalesced batches.
 */
@Composable
fun ExeCoreGlSurfaceView(
    gpu: GpuCommandStream,
    display: VirtualDisplayServer,
    onPointerEvent: (Float, Float, Int) -> Unit,
    onGpuInfoReady: () -> Unit,
    modifier: Modifier = Modifier,
    renderRevision: Long = 0L,
    gpuFrameCount: Long = 0L
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current

    val renderer = remember(gpu, display) {
        ExeCoreGlRenderer(gpu, display, onGpuInfoReady)
    }

    val glSurfaceView = remember(context, renderer) {
        GLSurfaceView(context).apply {
            setEGLContextClientVersion(2)
            setRenderer(renderer)
            renderMode = GLSurfaceView.RENDERMODE_WHEN_DIRTY
            setOnTouchListener { v, event ->
                val w = v.width.coerceAtLeast(1).toFloat()
                val h = v.height.coerceAtLeast(1).toFloat()
                val nx = (event.x / w).coerceIn(0f, 1f)
                val ny = (event.y / h).coerceIn(0f, 1f)
                when (event.actionMasked) {
                    MotionEvent.ACTION_DOWN -> {
                        v.parent?.requestDisallowInterceptTouchEvent(true)
                        onPointerEvent(nx, ny, VirtualDisplayServer.WM_LBUTTONDOWN)
                    }
                    MotionEvent.ACTION_MOVE -> {
                        v.parent?.requestDisallowInterceptTouchEvent(true)
                        onPointerEvent(nx, ny, VirtualDisplayServer.WM_MOUSEMOVE)
                    }
                    MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                        v.parent?.requestDisallowInterceptTouchEvent(false)
                        onPointerEvent(nx, ny, VirtualDisplayServer.WM_LBUTTONUP)
                    }
                }
                true
            }
        }
    }

    LaunchedEffect(renderRevision, gpuFrameCount) {
        glSurfaceView.requestRender()
    }

    DisposableEffect(lifecycleOwner, glSurfaceView, gpu) {
        gpu.onSwapRequested = { glSurfaceView.requestRender() }
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> {
                    glSurfaceView.onResume()
                    glSurfaceView.requestRender()
                }
                Lifecycle.Event.ON_PAUSE -> glSurfaceView.onPause()
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            gpu.onSwapRequested = null
            lifecycleOwner.lifecycle.removeObserver(observer)
            glSurfaceView.onPause()
        }
    }

    AndroidView(
        factory = { glSurfaceView },
        modifier = modifier
    )
}

private class ExeCoreGlRenderer(
    private val gpu: GpuCommandStream,
    private val display: VirtualDisplayServer,
    private val onGpuInfoReady: () -> Unit
) : GLSurfaceView.Renderer {

    private var texProgram = 0
    private var texLocPos = 0
    private var texLocUv = 0
    private var texLocSampler = 0
    private var textureId = 0

    private var geomProgram = 0
    private var geomLocPos = 0
    private var geomLocCol = 0
    private var geomLocUv = 0
    private var geomLocUv1 = 0
    private var geomLocMvp = 0
    private var geomLocTex = 0
    private var geomLocTex1 = 0
    private var geomLocHasTex = 0
    private var geomLocHasTex1 = 0
    private var geomLocTexEnv0 = 0
    private var geomLocTexEnv1 = 0
    private var geomLocAlphaTest = 0
    private var geomLocAlphaFunc = 0
    private var geomLocAlphaRef = 0

    private val guestTexCache = HashMap<Int, Pair<Int, Long>>() // guestTexId -> (glTexId, version)
    private var lastResetGen = -1L

    private var surfaceW = 640
    private var surfaceH = 440

    private val quadPosBuf: FloatBuffer = ByteBuffer.allocateDirect(4 * 2 * 4)
        .order(ByteOrder.nativeOrder()).asFloatBuffer().apply {
            put(floatArrayOf(-1f, -1f, 1f, -1f, -1f, 1f, 1f, 1f))
            position(0)
        }
    private val quadUvBuf: FloatBuffer = ByteBuffer.allocateDirect(4 * 2 * 4)
        .order(ByteOrder.nativeOrder()).asFloatBuffer().apply {
            put(floatArrayOf(0f, 1f, 1f, 1f, 0f, 0f, 1f, 0f))
            position(0)
        }

    // Reusable growable direct scratch buffers (eliminates per-batch native ByteBuffer allocations)
    private var scratchVFloatCap = 16384
    private var scratchVFloatBuf: FloatBuffer = ByteBuffer.allocateDirect(scratchVFloatCap * 4)
        .order(ByteOrder.nativeOrder()).asFloatBuffer()

    private var scratchUvFloatCap = 8192
    private var scratchUvFloatBuf: FloatBuffer = ByteBuffer.allocateDirect(scratchUvFloatCap * 4)
        .order(ByteOrder.nativeOrder()).asFloatBuffer()

    private var scratchUv1FloatCap = 8192
    private var scratchUv1FloatBuf: FloatBuffer = ByteBuffer.allocateDirect(scratchUv1FloatCap * 4)
        .order(ByteOrder.nativeOrder()).asFloatBuffer()

    private var scratchTexPixelCap = 256 * 256
    private var scratchTexRgba = IntArray(scratchTexPixelCap)
    private var scratchTexIntBuf: IntBuffer = ByteBuffer.allocateDirect(scratchTexPixelCap * 4)
        .order(ByteOrder.nativeOrder()).asIntBuffer()

    private val pixelUploadBuffer: IntBuffer = ByteBuffer.allocateDirect(display.width * display.height * 4)
        .order(ByteOrder.nativeOrder()).asIntBuffer()
    private val rgbaScratch = IntArray(display.width * display.height)
    private var lastUploadedGdiRev = -1L

    private fun ensureVertexBuffer(floatCount: Int): FloatBuffer {
        if (floatCount > scratchVFloatCap) {
            scratchVFloatCap = maxOf(floatCount, scratchVFloatCap * 2)
            scratchVFloatBuf = ByteBuffer.allocateDirect(scratchVFloatCap * 4)
                .order(ByteOrder.nativeOrder()).asFloatBuffer()
        }
        return scratchVFloatBuf
    }

    private fun ensureUvBuffer(floatCount: Int): FloatBuffer {
        if (floatCount > scratchUvFloatCap) {
            scratchUvFloatCap = maxOf(floatCount, scratchUvFloatCap * 2)
            scratchUvFloatBuf = ByteBuffer.allocateDirect(scratchUvFloatCap * 4)
                .order(ByteOrder.nativeOrder()).asFloatBuffer()
        }
        return scratchUvFloatBuf
    }

    private fun ensureUv1Buffer(floatCount: Int): FloatBuffer {
        if (floatCount > scratchUv1FloatCap) {
            scratchUv1FloatCap = maxOf(floatCount, scratchUv1FloatCap * 2)
            scratchUv1FloatBuf = ByteBuffer.allocateDirect(scratchUv1FloatCap * 4)
                .order(ByteOrder.nativeOrder()).asFloatBuffer()
        }
        return scratchUv1FloatBuf
    }

    private fun ensureTexBuffers(pixelCount: Int): Pair<IntArray, IntBuffer> {
        if (pixelCount > scratchTexPixelCap) {
            scratchTexPixelCap = maxOf(pixelCount, scratchTexPixelCap * 2)
            scratchTexRgba = IntArray(scratchTexPixelCap)
            scratchTexIntBuf = ByteBuffer.allocateDirect(scratchTexPixelCap * 4)
                .order(ByteOrder.nativeOrder()).asIntBuffer()
        }
        return scratchTexRgba to scratchTexIntBuf
    }

    override fun onSurfaceCreated(gl: GL10?, config: EGLConfig?) {
        gpu.gpuVendor = GLES20.glGetString(GLES20.GL_VENDOR) ?: "Android EGL"
        gpu.gpuRenderer = GLES20.glGetString(GLES20.GL_RENDERER) ?: "OpenGL ES 2.0 GPU"
        gpu.gpuVersion = GLES20.glGetString(GLES20.GL_VERSION) ?: "OpenGL ES 2.0"
        onGpuInfoReady()
        guestTexCache.clear()
        lastResetGen = gpu.resetGeneration

        texProgram = linkProgram(TEX_VS, TEX_FS)
        texLocPos = GLES20.glGetAttribLocation(texProgram, "a_Pos")
        texLocUv = GLES20.glGetAttribLocation(texProgram, "a_Uv")
        texLocSampler = GLES20.glGetUniformLocation(texProgram, "u_Tex")

        geomProgram = linkProgram(GEOM_VS, GEOM_FS)
        geomLocPos = GLES20.glGetAttribLocation(geomProgram, "a_Pos")
        geomLocCol = GLES20.glGetAttribLocation(geomProgram, "a_Color")
        geomLocUv = GLES20.glGetAttribLocation(geomProgram, "a_Uv")
        geomLocUv1 = GLES20.glGetAttribLocation(geomProgram, "a_Uv1")
        geomLocMvp = GLES20.glGetUniformLocation(geomProgram, "u_Mvp")
        geomLocTex = GLES20.glGetUniformLocation(geomProgram, "u_Tex")
        geomLocTex1 = GLES20.glGetUniformLocation(geomProgram, "u_Tex1")
        geomLocHasTex = GLES20.glGetUniformLocation(geomProgram, "u_HasTex")
        geomLocHasTex1 = GLES20.glGetUniformLocation(geomProgram, "u_HasTex1")
        geomLocTexEnv0 = GLES20.glGetUniformLocation(geomProgram, "u_TexEnv0")
        geomLocTexEnv1 = GLES20.glGetUniformLocation(geomProgram, "u_TexEnv1")
        geomLocAlphaTest = GLES20.glGetUniformLocation(geomProgram, "u_AlphaTest")
        geomLocAlphaFunc = GLES20.glGetUniformLocation(geomProgram, "u_AlphaFunc")
        geomLocAlphaRef = GLES20.glGetUniformLocation(geomProgram, "u_AlphaRef")

        val ids = IntArray(1)
        GLES20.glGenTextures(1, ids, 0)
        textureId = ids[0]
        GLES20.glBindTexture(GLES20.GL_TEXTURE_2D, textureId)
        GLES20.glTexParameteri(GLES20.GL_TEXTURE_2D, GLES20.GL_TEXTURE_MIN_FILTER, GLES20.GL_LINEAR)
        GLES20.glTexParameteri(GLES20.GL_TEXTURE_2D, GLES20.GL_TEXTURE_MAG_FILTER, GLES20.GL_NEAREST)
        GLES20.glTexParameteri(GLES20.GL_TEXTURE_2D, GLES20.GL_TEXTURE_WRAP_S, GLES20.GL_CLAMP_TO_EDGE)
        GLES20.glTexParameteri(GLES20.GL_TEXTURE_2D, GLES20.GL_TEXTURE_WRAP_T, GLES20.GL_CLAMP_TO_EDGE)

        GLES20.glTexImage2D(
            GLES20.GL_TEXTURE_2D, 0, GLES20.GL_RGBA,
            display.width, display.height, 0,
            GLES20.GL_RGBA, GLES20.GL_UNSIGNED_BYTE, null
        )
        lastUploadedGdiRev = -1L
    }

    override fun onSurfaceChanged(gl: GL10?, width: Int, height: Int) {
        surfaceW = width.coerceAtLeast(1)
        surfaceH = height.coerceAtLeast(1)
        GLES20.glViewport(0, 0, surfaceW, surfaceH)
    }

    override fun onDrawFrame(gl: GL10?) {
        val resetGen = gpu.resetGeneration
        if (resetGen != lastResetGen) {
            if (guestTexCache.isNotEmpty()) {
                val delIds = guestTexCache.values.map { it.first }.toIntArray()
                GLES20.glDeleteTextures(delIds.size, delIds, 0)
                guestTexCache.clear()
            }
            lastResetGen = resetGen
        }

        val scene = gpu.getPublishedScene()
        GLES20.glDisable(GLES20.GL_SCISSOR_TEST)
        GLES20.glViewport(0, 0, surfaceW, surfaceH)
        GLES20.glDepthMask(true)
        val cc = scene.clearColor
        GLES20.glClearColor(cc[0], cc[1], cc[2], cc[3])
        GLES20.glClear(GLES20.GL_COLOR_BUFFER_BIT or GLES20.GL_DEPTH_BUFFER_BIT)

        // Pass 1: Composite GDI / Win32 HWND window texture on GPU
        val curGdiRev = display.frameRevision
        if (!gpu.hasGpuContext || !scene.clearRequested && scene.batches.isEmpty()) {
            drawGdiTextureQuad(curGdiRev)
        } else {
            val scaleX = surfaceW.toFloat() / display.width.coerceAtLeast(1)
            val scaleY = surfaceH.toFloat() / display.height.coerceAtLeast(1)
            val gx = (scene.viewportX * scaleX).toInt()
            val gy = (scene.viewportY * scaleY).toInt()
            val gw = (scene.viewportW * scaleX).toInt().coerceAtLeast(1)
            val gh = (scene.viewportH * scaleY).toInt().coerceAtLeast(1)
            GLES20.glViewport(gx, gy, gw, gh)

            GLES20.glUseProgram(geomProgram)
            GLES20.glActiveTexture(GLES20.GL_TEXTURE0)
            GLES20.glUniform1i(geomLocTex, 0)
            GLES20.glActiveTexture(GLES20.GL_TEXTURE1)
            GLES20.glUniform1i(geomLocTex1, 1)
            GLES20.glActiveTexture(GLES20.GL_TEXTURE0)
            GLES20.glEnableVertexAttribArray(geomLocPos)
            GLES20.glEnableVertexAttribArray(geomLocCol)

            var prevMvp: FloatArray? = null
            var curHasTex0 = -1
            var curHasTex1 = -1
            var curTexEnv0 = -1
            var curTexEnv1 = -1
            var curBoundGlTex0 = -1
            var curBoundGlTex1 = -1
            var uvAttribEnabled = false
            var uv1AttribEnabled = false
            var curDepthEnabled: Boolean? = null
            var curDepthMask: Boolean? = null
            var curDepthFunc = -1
            var curBlendEnabled: Boolean? = null
            var curBlendSrc = -1
            var curBlendDst = -1
            var curCullEnabled: Boolean? = null
            var curCullMode = -1
            var curFrontFace = -1
            var curScissorEnabled: Boolean? = null
            var curAlphaEnabled = -1
            var curAlphaFunc = -1
            var curAlphaRef = -1f

            val stride = 7 * 4
            for (batch in scene.coalescedBatches) {
                val vc = batch.vertexCount
                if (vc <= 0) continue

                if (curDepthEnabled != batch.depthTestEnabled) {
                    curDepthEnabled = batch.depthTestEnabled
                    if (curDepthEnabled) GLES20.glEnable(GLES20.GL_DEPTH_TEST)
                    else GLES20.glDisable(GLES20.GL_DEPTH_TEST)
                }
                if (curDepthMask != batch.depthMask) {
                    curDepthMask = batch.depthMask
                    GLES20.glDepthMask(curDepthMask)
                }
                if (curDepthFunc != batch.depthFunc) {
                    curDepthFunc = batch.depthFunc
                    GLES20.glDepthFunc(curDepthFunc)
                }
                if (curBlendEnabled != batch.blendEnabled) {
                    curBlendEnabled = batch.blendEnabled
                    if (curBlendEnabled) GLES20.glEnable(GLES20.GL_BLEND)
                    else GLES20.glDisable(GLES20.GL_BLEND)
                }
                if (batch.blendEnabled && (batch.blendSrc != curBlendSrc || batch.blendDst != curBlendDst)) {
                    curBlendSrc = batch.blendSrc
                    curBlendDst = batch.blendDst
                    GLES20.glBlendFunc(curBlendSrc, curBlendDst)
                }
                if (curCullEnabled != batch.cullFaceEnabled) {
                    curCullEnabled = batch.cullFaceEnabled
                    if (curCullEnabled) GLES20.glEnable(GLES20.GL_CULL_FACE)
                    else GLES20.glDisable(GLES20.GL_CULL_FACE)
                }
                if (batch.cullFaceEnabled) {
                    if (curCullMode != batch.cullMode) {
                        curCullMode = batch.cullMode
                        GLES20.glCullFace(curCullMode)
                    }
                    if (curFrontFace != batch.frontFace) {
                        curFrontFace = batch.frontFace
                        GLES20.glFrontFace(curFrontFace)
                    }
                }
                if (curScissorEnabled != batch.scissorEnabled) {
                    curScissorEnabled = batch.scissorEnabled
                    if (curScissorEnabled) GLES20.glEnable(GLES20.GL_SCISSOR_TEST)
                    else GLES20.glDisable(GLES20.GL_SCISSOR_TEST)
                }
                if (batch.scissorEnabled) {
                    val sx = (batch.scissorX * scaleX).toInt().coerceIn(0, surfaceW)
                    val sy = (batch.scissorY * scaleY).toInt().coerceIn(0, surfaceH)
                    val sw = (batch.scissorW * scaleX).toInt().coerceIn(0, surfaceW - sx)
                    val sh = (batch.scissorH * scaleY).toInt().coerceIn(0, surfaceH - sy)
                    GLES20.glScissor(sx, sy, sw, sh)
                }

                val alphaInt = if (batch.alphaTestEnabled) 1 else 0
                if (curAlphaEnabled != alphaInt) {
                    curAlphaEnabled = alphaInt
                    GLES20.glUniform1i(geomLocAlphaTest, alphaInt)
                }
                if (batch.alphaTestEnabled) {
                    if (curAlphaFunc != batch.alphaFunc) {
                        curAlphaFunc = batch.alphaFunc
                        GLES20.glUniform1i(geomLocAlphaFunc, curAlphaFunc)
                    }
                    if (curAlphaRef != batch.alphaRef) {
                        curAlphaRef = batch.alphaRef
                        GLES20.glUniform1f(geomLocAlphaRef, curAlphaRef)
                    }
                }

                if (prevMvp == null || (prevMvp !== batch.mvpMatrix && !prevMvp.contentEquals(batch.mvpMatrix))) {
                    GLES20.glUniformMatrix4fv(geomLocMvp, 1, false, batch.mvpMatrix, 0)
                    prevMvp = batch.mvpMatrix
                }

                val floatCount = vc * 7
                val vBuf = ensureVertexBuffer(floatCount)
                vBuf.clear()
                vBuf.put(batch.vertexData, 0, floatCount)
                vBuf.position(0)
                GLES20.glVertexAttribPointer(geomLocPos, 3, GLES20.GL_FLOAT, false, stride, vBuf)

                vBuf.position(3)
                GLES20.glVertexAttribPointer(geomLocCol, 4, GLES20.GL_FLOAT, false, stride, vBuf)

                // Texture Unit 0
                val uvData = batch.uvData
                val texData = if (batch.textureEnabled && batch.textureId != 0 && uvData != null) {
                    gpu.getTexture(batch.textureId)
                } else null

                if (texData != null && uvData != null && uvData.size >= vc * 2) {
                    val glTex = ensureGuestGlTexture(texData)
                    if (glTex != curBoundGlTex0) {
                        GLES20.glActiveTexture(GLES20.GL_TEXTURE0)
                        GLES20.glBindTexture(GLES20.GL_TEXTURE_2D, glTex)
                        curBoundGlTex0 = glTex
                    }
                    if (curHasTex0 != 1) {
                        GLES20.glUniform1i(geomLocHasTex, 1)
                        curHasTex0 = 1
                    }
                    val modeCode0 = texEnvCode(batch.texEnvMode0)
                    if (curTexEnv0 != modeCode0) {
                        GLES20.glUniform1i(geomLocTexEnv0, modeCode0)
                        curTexEnv0 = modeCode0
                    }
                    val uvCount = vc * 2
                    val uvBuf = ensureUvBuffer(uvCount)
                    uvBuf.clear()
                    uvBuf.put(uvData, 0, uvCount)
                    uvBuf.position(0)
                    if (!uvAttribEnabled) {
                        GLES20.glEnableVertexAttribArray(geomLocUv)
                        uvAttribEnabled = true
                    }
                    GLES20.glVertexAttribPointer(geomLocUv, 2, GLES20.GL_FLOAT, false, 0, uvBuf)
                } else {
                    if (curHasTex0 != 0) {
                        GLES20.glUniform1i(geomLocHasTex, 0)
                        curHasTex0 = 0
                    }
                    if (uvAttribEnabled) {
                        GLES20.glDisableVertexAttribArray(geomLocUv)
                        uvAttribEnabled = false
                    }
                }

                // Texture Unit 1 (multitexture / lightmap pass)
                val uv1Data = batch.uv1Data
                val tex1Data = if (batch.texture1Enabled && batch.texture1Id != 0 && uv1Data != null) {
                    gpu.getTexture(batch.texture1Id)
                } else null

                if (tex1Data != null && uv1Data != null && uv1Data.size >= vc * 2) {
                    val glTex1 = ensureGuestGlTexture(tex1Data)
                    if (glTex1 != curBoundGlTex1) {
                        GLES20.glActiveTexture(GLES20.GL_TEXTURE1)
                        GLES20.glBindTexture(GLES20.GL_TEXTURE_2D, glTex1)
                        GLES20.glActiveTexture(GLES20.GL_TEXTURE0)
                        curBoundGlTex1 = glTex1
                    }
                    if (curHasTex1 != 1) {
                        GLES20.glUniform1i(geomLocHasTex1, 1)
                        curHasTex1 = 1
                    }
                    val modeCode1 = texEnvCode(batch.texEnvMode1)
                    if (curTexEnv1 != modeCode1) {
                        GLES20.glUniform1i(geomLocTexEnv1, modeCode1)
                        curTexEnv1 = modeCode1
                    }
                    val uv1Count = vc * 2
                    val uv1Buf = ensureUv1Buffer(uv1Count)
                    uv1Buf.clear()
                    uv1Buf.put(uv1Data, 0, uv1Count)
                    uv1Buf.position(0)
                    if (!uv1AttribEnabled) {
                        GLES20.glEnableVertexAttribArray(geomLocUv1)
                        uv1AttribEnabled = true
                    }
                    GLES20.glVertexAttribPointer(geomLocUv1, 2, GLES20.GL_FLOAT, false, 0, uv1Buf)
                } else {
                    if (curHasTex1 != 0) {
                        GLES20.glUniform1i(geomLocHasTex1, 0)
                        curHasTex1 = 0
                    }
                    if (uv1AttribEnabled) {
                        GLES20.glDisableVertexAttribArray(geomLocUv1)
                        uv1AttribEnabled = false
                    }
                }

                val glMode = when (batch.primitiveType) {
                    GpuCommandStream.PRIM_POINTS -> GLES20.GL_POINTS
                    GpuCommandStream.PRIM_LINES -> GLES20.GL_LINES
                    GpuCommandStream.PRIM_LINE_STRIP -> GLES20.GL_LINE_STRIP
                    GpuCommandStream.PRIM_TRIANGLE_STRIP -> GLES20.GL_TRIANGLE_STRIP
                    GpuCommandStream.PRIM_TRIANGLE_FAN -> GLES20.GL_TRIANGLE_FAN
                    else -> GLES20.GL_TRIANGLES
                }
                GLES20.glDrawArrays(glMode, 0, vc)
            }

            GLES20.glDisableVertexAttribArray(geomLocPos)
            GLES20.glDisableVertexAttribArray(geomLocCol)
            if (uvAttribEnabled) GLES20.glDisableVertexAttribArray(geomLocUv)
            if (uv1AttribEnabled) GLES20.glDisableVertexAttribArray(geomLocUv1)
            GLES20.glDisable(GLES20.GL_SCISSOR_TEST)
            GLES20.glDisable(GLES20.GL_CULL_FACE)
            GLES20.glDepthMask(true)
            GLES20.glViewport(0, 0, surfaceW, surfaceH)

            // Composite visible Win32 child controls if any exist over the 3D viewport
            if (display.hasVisibleChildControls()) {
                GLES20.glDisable(GLES20.GL_DEPTH_TEST)
                GLES20.glEnable(GLES20.GL_BLEND)
                GLES20.glBlendFunc(GLES20.GL_SRC_ALPHA, GLES20.GL_ONE_MINUS_SRC_ALPHA)
                drawGdiTextureQuad(curGdiRev)
            }
        }
    }

    private fun texEnvCode(mode: Int): Int = when (mode) {
        GpuCommandStream.GL_REPLACE -> 1
        GpuCommandStream.GL_ADD -> 2
        GpuCommandStream.GL_DECAL -> 3
        else -> 0 // GL_MODULATE
    }

    private fun ensureGuestGlTexture(tex: GpuCommandStream.GpuTextureData): Int {
        val cached = guestTexCache[tex.id]
        val glTexId = if (cached != null) {
            if (cached.second == tex.version) return cached.first
            cached.first
        } else {
            val ids = IntArray(1)
            GLES20.glGenTextures(1, ids, 0)
            ids[0]
        }
        val isPot = (tex.width and (tex.width - 1)) == 0 && (tex.height and (tex.height - 1)) == 0
        val glesMin = if (tex.minFilter == GpuCommandStream.GL_NEAREST) GLES20.GL_NEAREST else GLES20.GL_LINEAR
        val glesMag = if (tex.magFilter == GpuCommandStream.GL_NEAREST) GLES20.GL_NEAREST else GLES20.GL_LINEAR
        val glesWrapS = if (!isPot || tex.wrapS == GpuCommandStream.GL_CLAMP_TO_EDGE || tex.wrapS == GpuCommandStream.GL_CLAMP) {
            GLES20.GL_CLAMP_TO_EDGE
        } else {
            GLES20.GL_REPEAT
        }
        val glesWrapT = if (!isPot || tex.wrapT == GpuCommandStream.GL_CLAMP_TO_EDGE || tex.wrapT == GpuCommandStream.GL_CLAMP) {
            GLES20.GL_CLAMP_TO_EDGE
        } else {
            GLES20.GL_REPEAT
        }

        GLES20.glBindTexture(GLES20.GL_TEXTURE_2D, glTexId)
        GLES20.glTexParameteri(GLES20.GL_TEXTURE_2D, GLES20.GL_TEXTURE_MIN_FILTER, glesMin)
        GLES20.glTexParameteri(GLES20.GL_TEXTURE_2D, GLES20.GL_TEXTURE_MAG_FILTER, glesMag)
        GLES20.glTexParameteri(GLES20.GL_TEXTURE_2D, GLES20.GL_TEXTURE_WRAP_S, glesWrapS)
        GLES20.glTexParameteri(GLES20.GL_TEXTURE_2D, GLES20.GL_TEXTURE_WRAP_T, glesWrapT)

        val pixelCount = tex.width * tex.height
        val (rgba, buf) = ensureTexBuffers(pixelCount)
        val src = tex.argbPixels
        for (i in 0 until pixelCount) {
            val argb = src[i]
            rgba[i] = (argb and 0xFF00FF00.toInt()) or
                ((argb and 0x00FF0000) ushr 16) or
                ((argb and 0x000000FF) shl 16)
        }
        buf.clear()
        buf.put(rgba, 0, pixelCount)
        buf.position(0)
        GLES20.glTexImage2D(
            GLES20.GL_TEXTURE_2D, 0, GLES20.GL_RGBA,
            tex.width, tex.height, 0,
            GLES20.GL_RGBA, GLES20.GL_UNSIGNED_BYTE, buf
        )
        guestTexCache[tex.id] = glTexId to tex.version
        return glTexId
    }

    private fun drawGdiTextureQuad(curGdiRev: Long) {
        GLES20.glDisable(GLES20.GL_DEPTH_TEST)
        GLES20.glActiveTexture(GLES20.GL_TEXTURE0)
        GLES20.glBindTexture(GLES20.GL_TEXTURE_2D, textureId)
        if (curGdiRev != lastUploadedGdiRev) {
            val src = display.framebuffer
            for (i in src.indices) {
                val argb = src[i]
                rgbaScratch[i] = (argb and 0xFF00FF00.toInt()) or
                    ((argb and 0x00FF0000) ushr 16) or
                    ((argb and 0x000000FF) shl 16)
            }
            pixelUploadBuffer.clear()
            pixelUploadBuffer.put(rgbaScratch)
            pixelUploadBuffer.position(0)
            GLES20.glTexSubImage2D(
                GLES20.GL_TEXTURE_2D, 0, 0, 0,
                display.width, display.height,
                GLES20.GL_RGBA, GLES20.GL_UNSIGNED_BYTE, pixelUploadBuffer
            )
            lastUploadedGdiRev = curGdiRev
        }

        GLES20.glUseProgram(texProgram)
        GLES20.glUniform1i(texLocSampler, 0)

        GLES20.glEnableVertexAttribArray(texLocPos)
        GLES20.glVertexAttribPointer(texLocPos, 2, GLES20.GL_FLOAT, false, 0, quadPosBuf)
        GLES20.glEnableVertexAttribArray(texLocUv)
        GLES20.glVertexAttribPointer(texLocUv, 2, GLES20.GL_FLOAT, false, 0, quadUvBuf)
        GLES20.glDrawArrays(GLES20.GL_TRIANGLE_STRIP, 0, 4)
        GLES20.glDisableVertexAttribArray(texLocPos)
        GLES20.glDisableVertexAttribArray(texLocUv)
    }

    private fun linkProgram(vsSrc: String, fsSrc: String): Int {
        val vs = compileShader(GLES20.GL_VERTEX_SHADER, vsSrc)
        val fs = compileShader(GLES20.GL_FRAGMENT_SHADER, fsSrc)
        val prog = GLES20.glCreateProgram()
        GLES20.glAttachShader(prog, vs)
        GLES20.glAttachShader(prog, fs)
        GLES20.glLinkProgram(prog)
        return prog
    }

    private fun compileShader(type: Int, src: String): Int {
        val shader = GLES20.glCreateShader(type)
        GLES20.glShaderSource(shader, src)
        GLES20.glCompileShader(shader)
        return shader
    }

    companion object {
        private const val TEX_VS = """
            attribute vec2 a_Pos;
            attribute vec2 a_Uv;
            varying vec2 v_Uv;
            void main() {
                v_Uv = a_Uv;
                gl_Position = vec4(a_Pos, 0.0, 1.0);
            }
        """
        private const val TEX_FS = """
            precision mediump float;
            varying vec2 v_Uv;
            uniform sampler2D u_Tex;
            void main() {
                gl_FragColor = texture2D(u_Tex, v_Uv);
            }
        """
        private const val GEOM_VS = """
            uniform mat4 u_Mvp;
            attribute vec3 a_Pos;
            attribute vec4 a_Color;
            attribute vec2 a_Uv;
            attribute vec2 a_Uv1;
            varying vec4 v_Color;
            varying vec2 v_Uv;
            varying vec2 v_Uv1;
            void main() {
                v_Color = a_Color;
                v_Uv = a_Uv;
                v_Uv1 = a_Uv1;
                gl_Position = u_Mvp * vec4(a_Pos, 1.0);
                gl_PointSize = 6.0;
            }
        """
        private const val GEOM_FS = """
            precision mediump float;
            varying vec4 v_Color;
            varying vec2 v_Uv;
            varying vec2 v_Uv1;
            uniform sampler2D u_Tex;
            uniform sampler2D u_Tex1;
            uniform int u_HasTex;
            uniform int u_HasTex1;
            uniform int u_TexEnv0;
            uniform int u_TexEnv1;
            uniform int u_AlphaTest;
            uniform int u_AlphaFunc;
            uniform float u_AlphaRef;

            vec4 applyEnv(vec4 base, vec4 texel, int mode) {
                if (mode == 1) return texel;
                if (mode == 2) return vec4(clamp(base.rgb + texel.rgb, 0.0, 1.0), base.a * texel.a);
                if (mode == 3) return vec4(mix(base.rgb, texel.rgb, texel.a), base.a);
                return base * texel;
            }

            void main() {
                vec4 col = v_Color;
                if (u_HasTex != 0) {
                    col = applyEnv(col, texture2D(u_Tex, v_Uv), u_TexEnv0);
                }
                if (u_HasTex1 != 0) {
                    col = applyEnv(col, texture2D(u_Tex1, v_Uv1), u_TexEnv1);
                }
                if (u_AlphaTest != 0) {
                    bool pass = true;
                    if (u_AlphaFunc == 512) pass = false;
                    else if (u_AlphaFunc == 513) pass = (col.a < u_AlphaRef);
                    else if (u_AlphaFunc == 514) pass = (abs(col.a - u_AlphaRef) < 0.001);
                    else if (u_AlphaFunc == 515) pass = (col.a <= u_AlphaRef);
                    else if (u_AlphaFunc == 516) pass = (col.a > u_AlphaRef);
                    else if (u_AlphaFunc == 517) pass = (abs(col.a - u_AlphaRef) >= 0.001);
                    else if (u_AlphaFunc == 518) pass = (col.a >= u_AlphaRef);
                    if (!pass) discard;
                }
                gl_FragColor = col;
            }
        """
    }
}
