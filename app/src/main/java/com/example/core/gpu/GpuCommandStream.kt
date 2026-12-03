package com.example.core.gpu

import java.util.concurrent.ConcurrentHashMap
import kotlin.math.cos
import kotlin.math.sin

/**
 * Hardware-accelerated GPU Command Stream & State Machine for Win32 opengl32.dll and d3d9.dll.
 *
 * Uses primitive staging arrays (zero Float boxing), cached MVP matrices, scratch transform
 * matrices, lock-free ConcurrentHashMap texture lookup, and sequential triangle batch
 * coalescing before handing double-buffered GpuSceneSnapshots to OpenGL ES 2.0.
 */
class GpuCommandStream {

    companion object {
        const val PRIM_POINTS = 0
        const val PRIM_LINES = 1
        const val PRIM_LINE_STRIP = 3
        const val PRIM_TRIANGLES = 4
        const val PRIM_TRIANGLE_STRIP = 5
        const val PRIM_TRIANGLE_FAN = 6

        const val GL_QUADS = 7
        const val GL_POLYGON = 9

        const val GL_MODELVIEW = 0x1700
        const val GL_PROJECTION = 0x1701

        const val GL_COLOR_BUFFER_BIT = 0x4000
        const val GL_DEPTH_BUFFER_BIT = 0x0100

        const val GL_CULL_FACE = 0x0B44
        const val GL_DEPTH_TEST = 0x0B71
        const val GL_ALPHA_TEST = 0x0BC0
        const val GL_BLEND = 0x0BE2
        const val GL_SCISSOR_TEST = 0x0C11
        const val GL_TEXTURE_2D = 0x0DE1
        const val GL_POLYGON_OFFSET_FILL = 0x8037

        const val GL_TEXTURE0 = 0x84C0
        const val GL_TEXTURE1 = 0x84C1

        const val GL_NEVER = 0x0200
        const val GL_LESS = 0x0201
        const val GL_EQUAL = 0x0202
        const val GL_LEQUAL = 0x0203
        const val GL_GREATER = 0x0204
        const val GL_NOTEQUAL = 0x0205
        const val GL_GEQUAL = 0x0206
        const val GL_ALWAYS = 0x0207

        const val GL_FRONT = 0x0404
        const val GL_BACK = 0x0405
        const val GL_FRONT_AND_BACK = 0x0408
        const val GL_CW = 0x0900
        const val GL_CCW = 0x0901

        const val GL_MODULATE = 0x2100
        const val GL_DECAL = 0x2101
        const val GL_ADD = 0x0104
        const val GL_REPLACE = 0x1E01

        const val GL_NEAREST = 0x2600
        const val GL_LINEAR = 0x2601
        const val GL_NEAREST_MIPMAP_NEAREST = 0x2700
        const val GL_LINEAR_MIPMAP_NEAREST = 0x2701
        const val GL_NEAREST_MIPMAP_LINEAR = 0x2702
        const val GL_LINEAR_MIPMAP_LINEAR = 0x2703
        const val GL_TEXTURE_MAG_FILTER = 0x2800
        const val GL_TEXTURE_MIN_FILTER = 0x2801
        const val GL_TEXTURE_WRAP_S = 0x2802
        const val GL_TEXTURE_WRAP_T = 0x2803
        const val GL_CLAMP = 0x2900
        const val GL_REPEAT = 0x2901
        const val GL_CLAMP_TO_EDGE = 0x812F

        private const val MAX_COALESCED_VERTS = 1536
    }

    data class GpuTextureData(
        val id: Int,
        val width: Int,
        val height: Int,
        val argbPixels: IntArray,
        val version: Long,
        val minFilter: Int = GL_LINEAR,
        val magFilter: Int = GL_LINEAR,
        val wrapS: Int = GL_REPEAT,
        val wrapT: Int = GL_REPEAT
    )

    private data class MutableTexParams(
        var minFilter: Int = GL_LINEAR,
        var magFilter: Int = GL_LINEAR,
        var wrapS: Int = GL_REPEAT,
        var wrapT: Int = GL_REPEAT
    )

    data class GpuDrawBatch(
        val primitiveType: Int,
        val vertexData: FloatArray, // interleaved [x, y, z, r, g, b, a] * vertexCount
        val vertexCount: Int,
        val mvpMatrix: FloatArray,
        val uvData: FloatArray? = null, // [u, v] * vertexCount when present (unit 0)
        val textureId: Int = 0,
        val textureEnabled: Boolean = false,
        val blendSrc: Int = 0x0302, // GL_SRC_ALPHA
        val blendDst: Int = 0x0303, // GL_ONE_MINUS_SRC_ALPHA
        val uv1Data: FloatArray? = null, // [u1, v1] * vertexCount when present (unit 1)
        val texture1Id: Int = 0,
        val texture1Enabled: Boolean = false,
        val texEnvMode0: Int = GL_MODULATE,
        val texEnvMode1: Int = GL_MODULATE,
        val blendEnabled: Boolean = true,
        val depthTestEnabled: Boolean = false,
        val depthMask: Boolean = true,
        val depthFunc: Int = GL_LESS,
        val alphaTestEnabled: Boolean = false,
        val alphaFunc: Int = GL_ALWAYS,
        val alphaRef: Float = 0f,
        val cullFaceEnabled: Boolean = false,
        val cullMode: Int = GL_BACK,
        val frontFace: Int = GL_CCW,
        val scissorEnabled: Boolean = false,
        val scissorX: Int = 0,
        val scissorY: Int = 0,
        val scissorW: Int = 640,
        val scissorH: Int = 440
    )

    data class GpuSceneSnapshot(
        val activeApi: String = "GDI Compositor",
        val clearColor: FloatArray = floatArrayOf(0.039f, 0.055f, 0.094f, 1.0f),
        val clearRequested: Boolean = false,
        val depthTestEnabled: Boolean = false,
        val blendEnabled: Boolean = true,
        val viewportX: Int = 0,
        val viewportY: Int = 0,
        val viewportW: Int = 640,
        val viewportH: Int = 440,
        val batches: List<GpuDrawBatch> = emptyList(),
        val coalescedBatches: List<GpuDrawBatch> = batches,
        val frameNumber: Long = 0L,
        val totalDrawCalls: Long = 0L,
        val totalVertices: Long = 0L
    )

    @Volatile
    var gpuVendor: String = "Android EGL"
    @Volatile
    var gpuRenderer: String = "OpenGL ES 2.0 GPU"
    @Volatile
    var gpuVersion: String = "OpenGL ES 2.0"

    @Volatile
    var activeApiName: String = "GDI Compositor"
        private set

    @Volatile
    var resetGeneration: Long = 0L
        private set

    @Volatile
    var onSwapRequested: (() -> Unit)? = null

    var hasGpuContext: Boolean = false
        private set

    private val lock = Any()

    // Immediate-mode & matrix state
    private var matrixMode = GL_MODELVIEW
    private val modelView = identityMatrix()
    private val projection = FloatArray(16).also { setOrthoInto(it, -1f, 1f, -1f, 1f, -10f, 10f) }
    private val mvStack = ArrayDeque<FloatArray>()
    private val projStack = ArrayDeque<FloatArray>()
    private val tmpMatA = FloatArray(16)
    private val tmpMatB = FloatArray(16)
    private var cachedMvp = FloatArray(16)
    private var mvpDirty = true

    private var clearColor = floatArrayOf(0.039f, 0.055f, 0.094f, 1.0f)
    private var clearPending = false
    private var depthTest = false
    private var depthMask = true
    private var depthFunc = GL_LESS
    private var blend = true
    private var blendSrc = 0x0302 // GL_SRC_ALPHA
    private var blendDst = 0x0303 // GL_ONE_MINUS_SRC_ALPHA
    private var alphaTest = false
    private var alphaFunc = GL_ALWAYS
    private var alphaRef = 0f
    private var cullFace = false
    private var cullMode = GL_BACK
    private var frontFace = GL_CCW
    private var scissorTest = false
    private var scissorX = 0
    private var scissorY = 0
    private var scissorW = 640
    private var scissorH = 440
    private var polyOffsetEnabled = false

    private var activeTextureUnit = 0
    private var clientActiveTextureUnit = 0
    private var tex2dEnabled0 = false
    private var tex2dEnabled1 = false
    private var boundTex2d0 = 0
    private var boundTex2d1 = 0
    private var texEnvMode0 = GL_MODULATE
    private var texEnvMode1 = GL_MODULATE

    private var texVersionSeq = 1L
    private val textures = ConcurrentHashMap<Int, GpuTextureData>()
    private val texParamsMap = ConcurrentHashMap<Int, MutableTexParams>()
    private var vpX = 0
    private var vpY = 0
    private var vpW = 640
    private var vpH = 440

    private var inBegin = false
    private var currentBeginMode = PRIM_TRIANGLES
    private var curR = 1f
    private var curG = 1f
    private var curB = 1f
    private var curA = 1f
    private var curU0 = 0f
    private var curV0 = 0f
    private var curU1 = 0f
    private var curV1 = 0f
    private var stagingVerts = FloatArray(1024)
    private var stagingVertLen = 0
    private var stagingUvs = FloatArray(512)
    private var stagingUvLen = 0
    private var stagingUvs1 = FloatArray(512)
    private var stagingUv1Len = 0
    private val pendingBatches = ArrayList<GpuDrawBatch>(64)

    private var frameCounter = 0L
    private var drawCallCounter = 0L
    private var vertexCounter = 0L

    @Volatile
    private var publishedScene: GpuSceneSnapshot = GpuSceneSnapshot()

    fun reset() {
        synchronized(lock) {
            activeApiName = "GDI Compositor"
            hasGpuContext = false
            matrixMode = GL_MODELVIEW
            resetMatrix(modelView)
            setOrthoInto(projection, -1f, 1f, -1f, 1f, -10f, 10f)
            mvStack.clear()
            projStack.clear()
            mvpDirty = true
            clearColor = floatArrayOf(0.039f, 0.055f, 0.094f, 1.0f)
            clearPending = false
            depthTest = false
            depthMask = true
            depthFunc = GL_LESS
            blend = true
            blendSrc = 0x0302
            blendDst = 0x0303
            alphaTest = false
            alphaFunc = GL_ALWAYS
            alphaRef = 0f
            cullFace = false
            cullMode = GL_BACK
            frontFace = GL_CCW
            scissorTest = false
            scissorX = 0; scissorY = 0; scissorW = 640; scissorH = 440
            polyOffsetEnabled = false
            activeTextureUnit = 0
            clientActiveTextureUnit = 0
            tex2dEnabled0 = false
            tex2dEnabled1 = false
            boundTex2d0 = 0
            boundTex2d1 = 0
            texEnvMode0 = GL_MODULATE
            texEnvMode1 = GL_MODULATE
            textures.clear()
            texParamsMap.clear()
            resetGeneration++
            vpX = 0; vpY = 0; vpW = 640; vpH = 440
            curR = 1f; curG = 1f; curB = 1f; curA = 1f
            curU0 = 0f; curV0 = 0f; curU1 = 0f; curV1 = 0f
            inBegin = false
            stagingVertLen = 0
            stagingUvLen = 0
            stagingUv1Len = 0
            pendingBatches.clear()
            frameCounter = 0L
            drawCallCounter = 0L
            vertexCounter = 0L
            publishedScene = GpuSceneSnapshot()
        }
        onSwapRequested?.invoke()
    }

    fun getPublishedScene(): GpuSceneSnapshot = publishedScene

    fun getTexture(texId: Int): GpuTextureData? = textures[texId]

    fun getViewportSnapshot(): IntArray = synchronized(lock) { intArrayOf(vpX, vpY, vpW, vpH) }

    fun getCurrentColor(): FloatArray = synchronized(lock) { floatArrayOf(curR, curG, curB, curA) }

    fun isCapEnabled(cap: Int): Boolean = synchronized(lock) {
        when (cap) {
            GL_DEPTH_TEST -> depthTest
            GL_BLEND -> blend
            GL_TEXTURE_2D -> if (activeTextureUnit == 1) tex2dEnabled1 else tex2dEnabled0
            GL_ALPHA_TEST -> alphaTest
            GL_CULL_FACE -> cullFace
            GL_SCISSOR_TEST -> scissorTest
            GL_POLYGON_OFFSET_FILL -> polyOffsetEnabled
            else -> false
        }
    }

    fun setContextActive(apiName: String) {
        synchronized(lock) {
            hasGpuContext = true
            activeApiName = apiName
        }
    }

    fun glClearColor(r: Float, g: Float, b: Float, a: Float) {
        synchronized(lock) {
            clearColor = floatArrayOf(
                r.coerceIn(0f, 1f),
                g.coerceIn(0f, 1f),
                b.coerceIn(0f, 1f),
                a.coerceIn(0f, 1f)
            )
        }
    }

    fun glClear(mask: Int) {
        synchronized(lock) {
            if ((mask and GL_COLOR_BUFFER_BIT) != 0) {
                pendingBatches.clear()
                clearPending = true
            }
        }
    }

    fun glViewport(x: Int, y: Int, w: Int, h: Int) {
        synchronized(lock) {
            vpX = x; vpY = y
            vpW = w.coerceAtLeast(1)
            vpH = h.coerceAtLeast(1)
        }
    }

    fun glScissor(x: Int, y: Int, w: Int, h: Int) {
        synchronized(lock) {
            scissorX = x
            scissorY = y
            scissorW = w.coerceAtLeast(0)
            scissorH = h.coerceAtLeast(0)
        }
    }

    fun glEnable(cap: Int, enabled: Boolean) {
        synchronized(lock) {
            when (cap) {
                GL_DEPTH_TEST -> depthTest = enabled
                GL_BLEND -> blend = enabled
                GL_TEXTURE_2D -> {
                    if (activeTextureUnit == 1) tex2dEnabled1 = enabled else tex2dEnabled0 = enabled
                }
                GL_ALPHA_TEST -> alphaTest = enabled
                GL_CULL_FACE -> cullFace = enabled
                GL_SCISSOR_TEST -> scissorTest = enabled
                GL_POLYGON_OFFSET_FILL -> polyOffsetEnabled = enabled
            }
        }
    }

    fun glActiveTexture(textureUnitEnum: Int) {
        synchronized(lock) {
            activeTextureUnit = (textureUnitEnum - GL_TEXTURE0).coerceIn(0, 1)
        }
    }

    fun glClientActiveTexture(textureUnitEnum: Int) {
        synchronized(lock) {
            clientActiveTextureUnit = (textureUnitEnum - GL_TEXTURE0).coerceIn(0, 1)
        }
    }

    fun getClientActiveTextureUnit(): Int = synchronized(lock) { clientActiveTextureUnit }

    fun glBlendFunc(sfactor: Int, dfactor: Int) {
        synchronized(lock) {
            blendSrc = sfactor
            blendDst = dfactor
        }
    }

    fun glAlphaFunc(func: Int, ref: Float) {
        synchronized(lock) {
            alphaFunc = func
            alphaRef = ref.coerceIn(0f, 1f)
        }
    }

    fun glCullFace(mode: Int) {
        synchronized(lock) { cullMode = mode }
    }

    fun glFrontFace(mode: Int) {
        synchronized(lock) { frontFace = mode }
    }

    fun glDepthMask(flag: Boolean) {
        synchronized(lock) { depthMask = flag }
    }

    fun glDepthFunc(func: Int) {
        synchronized(lock) { depthFunc = func }
    }

    fun glTexEnvMode(mode: Int) {
        synchronized(lock) {
            if (activeTextureUnit == 1) texEnvMode1 = mode else texEnvMode0 = mode
        }
    }

    fun glBindTexture(texId: Int) {
        synchronized(lock) {
            if (activeTextureUnit == 1) boundTex2d1 = texId else boundTex2d0 = texId
        }
    }

    fun glTexParameteri(pname: Int, param: Int) {
        synchronized(lock) {
            val id = if (activeTextureUnit == 1) boundTex2d1 else boundTex2d0
            if (id == 0) return
            val params = texParamsMap.getOrPut(id) { MutableTexParams() }
            val normalizedFilter = when (param) {
                GL_NEAREST, GL_NEAREST_MIPMAP_NEAREST -> GL_NEAREST
                GL_LINEAR, GL_LINEAR_MIPMAP_NEAREST, GL_NEAREST_MIPMAP_LINEAR, GL_LINEAR_MIPMAP_LINEAR -> GL_LINEAR
                else -> param
            }
            val normalizedWrap = when (param) {
                GL_CLAMP, GL_CLAMP_TO_EDGE -> GL_CLAMP_TO_EDGE
                GL_REPEAT -> GL_REPEAT
                else -> param
            }
            when (pname) {
                GL_TEXTURE_MIN_FILTER -> params.minFilter = normalizedFilter
                GL_TEXTURE_MAG_FILTER -> params.magFilter = if (normalizedFilter == GL_NEAREST) GL_NEAREST else GL_LINEAR
                GL_TEXTURE_WRAP_S -> params.wrapS = normalizedWrap
                GL_TEXTURE_WRAP_T -> params.wrapT = normalizedWrap
                else -> return
            }
            textures[id]?.let { existing ->
                textures[id] = existing.copy(
                    version = texVersionSeq++,
                    minFilter = params.minFilter,
                    magFilter = params.magFilter,
                    wrapS = params.wrapS,
                    wrapT = params.wrapT
                )
            }
        }
    }

    fun glTexImage2D(width: Int, height: Int, argbPixels: IntArray) {
        if (width <= 0 || height <= 0 || argbPixels.size < width * height) return
        synchronized(lock) {
            val id = if (activeTextureUnit == 1) boundTex2d1 else boundTex2d0
            val p = texParamsMap[id]
            textures[id] = GpuTextureData(
                id = id,
                width = width,
                height = height,
                argbPixels = argbPixels,
                version = texVersionSeq++,
                minFilter = p?.minFilter ?: GL_LINEAR,
                magFilter = p?.magFilter ?: GL_LINEAR,
                wrapS = p?.wrapS ?: GL_REPEAT,
                wrapT = p?.wrapT ?: GL_REPEAT
            )
        }
    }

    fun glTexSubImage2D(xOffset: Int, yOffset: Int, subW: Int, subH: Int, argbPixels: IntArray) {
        if (subW <= 0 || subH <= 0 || argbPixels.size < subW * subH) return
        synchronized(lock) {
            val id = if (activeTextureUnit == 1) boundTex2d1 else boundTex2d0
            val existing = textures[id]
            val p = texParamsMap[id]
            if (existing == null) {
                val tw = (xOffset + subW).coerceAtLeast(1)
                val th = (yOffset + subH).coerceAtLeast(1)
                val full = IntArray(tw * th)
                for (row in 0 until subH) {
                    val dstY = yOffset + row
                    if (dstY in 0 until th) {
                        val copyW = minOf(subW, tw - xOffset.coerceAtLeast(0))
                        if (copyW > 0) {
                            System.arraycopy(argbPixels, row * subW, full, dstY * tw + xOffset.coerceAtLeast(0), copyW)
                        }
                    }
                }
                textures[id] = GpuTextureData(
                    id = id, width = tw, height = th, argbPixels = full, version = texVersionSeq++,
                    minFilter = p?.minFilter ?: GL_LINEAR,
                    magFilter = p?.magFilter ?: GL_LINEAR,
                    wrapS = p?.wrapS ?: GL_REPEAT,
                    wrapT = p?.wrapT ?: GL_REPEAT
                )
            } else {
                val tw = existing.width
                val th = existing.height
                val buf = existing.argbPixels.copyOf()
                for (row in 0 until subH) {
                    val dstY = yOffset + row
                    if (dstY !in 0 until th) continue
                    val startDstX = maxOf(0, xOffset)
                    val endDstX = minOf(tw, xOffset + subW)
                    val copyLen = endDstX - startDstX
                    if (copyLen > 0) {
                        System.arraycopy(argbPixels, row * subW + (startDstX - xOffset), buf, dstY * tw + startDstX, copyLen)
                    }
                }
                textures[id] = existing.copy(argbPixels = buf, version = texVersionSeq++)
            }
        }
    }

    fun glDeleteTextures(ids: IntArray) {
        synchronized(lock) {
            for (id in ids) {
                if (id != 0) {
                    textures.remove(id)
                    texParamsMap.remove(id)
                }
                if (boundTex2d0 == id) boundTex2d0 = 0
                if (boundTex2d1 == id) boundTex2d1 = 0
            }
        }
    }

    fun glMatrixMode(mode: Int) {
        synchronized(lock) { matrixMode = mode }
    }

    private fun currentMat(): FloatArray = if (matrixMode == GL_PROJECTION) projection else modelView

    private fun ensureMvpLocked(): FloatArray {
        if (mvpDirty) {
            val m = FloatArray(16)
            multiplyMatrices(m, projection, modelView)
            cachedMvp = m
            mvpDirty = false
        }
        return cachedMvp
    }

    fun glLoadIdentity() {
        synchronized(lock) {
            resetMatrix(currentMat())
            mvpDirty = true
        }
    }

    fun glPushMatrix() {
        synchronized(lock) {
            val stack = if (matrixMode == GL_PROJECTION) projStack else mvStack
            if (stack.size < 32) stack.addLast(currentMat().copyOf())
        }
    }

    fun glPopMatrix() {
        synchronized(lock) {
            val stack = if (matrixMode == GL_PROJECTION) projStack else mvStack
            if (stack.isNotEmpty()) {
                val top = stack.removeLast()
                System.arraycopy(top, 0, currentMat(), 0, 16)
                mvpDirty = true
            }
        }
    }

    fun glLoadMatrixf(m: FloatArray) {
        synchronized(lock) {
            if (m.size >= 16) {
                System.arraycopy(m, 0, currentMat(), 0, 16)
                mvpDirty = true
            }
        }
    }

    fun glMultMatrixf(m: FloatArray) {
        synchronized(lock) {
            if (m.size >= 16) {
                multiplyInto(currentMat(), m)
                mvpDirty = true
            }
        }
    }

    fun submitArrayBatch(
        primitiveType: Int,
        interleavedFloats: FloatArray,
        vertexCount: Int,
        uvData: FloatArray? = null,
        uv1Data: FloatArray? = null
    ) {
        if (vertexCount <= 0) return
        synchronized(lock) {
            hasGpuContext = true
            if (activeApiName == "GDI Compositor") activeApiName = "OpenGL 32 (GLES2)"
            val mvp = ensureMvpLocked()
            val useTex0 = tex2dEnabled0 && boundTex2d0 != 0 && uvData != null
            val useTex1 = tex2dEnabled1 && boundTex2d1 != 0 && uv1Data != null
            addBatchLocked(
                GpuDrawBatch(
                    primitiveType = primitiveType,
                    vertexData = interleavedFloats,
                    vertexCount = vertexCount,
                    mvpMatrix = mvp,
                    uvData = uvData,
                    textureId = boundTex2d0,
                    textureEnabled = useTex0,
                    blendSrc = blendSrc,
                    blendDst = blendDst,
                    uv1Data = uv1Data,
                    texture1Id = boundTex2d1,
                    texture1Enabled = useTex1,
                    texEnvMode0 = texEnvMode0,
                    texEnvMode1 = texEnvMode1,
                    blendEnabled = blend,
                    depthTestEnabled = depthTest,
                    depthMask = depthMask,
                    depthFunc = depthFunc,
                    alphaTestEnabled = alphaTest,
                    alphaFunc = alphaFunc,
                    alphaRef = alphaRef,
                    cullFaceEnabled = cullFace,
                    cullMode = cullMode,
                    frontFace = frontFace,
                    scissorEnabled = scissorTest,
                    scissorX = scissorX,
                    scissorY = scissorY,
                    scissorW = scissorW,
                    scissorH = scissorH
                )
            )
            drawCallCounter++
            vertexCounter += vertexCount
        }
    }

    private fun addBatchLocked(batch: GpuDrawBatch) {
        if (pendingBatches.size >= 16384) {
            pendingBatches.removeAt(0)
        }
        pendingBatches.add(batch)
    }

    fun glOrtho(l: Float, r: Float, b: Float, t: Float, n: Float, f: Float) {
        synchronized(lock) {
            setOrthoInto(tmpMatA, l, r, b, t, n, f)
            multiplyInto(currentMat(), tmpMatA)
            mvpDirty = true
        }
    }

    fun glFrustum(l: Float, r: Float, b: Float, t: Float, n: Float, f: Float) {
        synchronized(lock) {
            setFrustumInto(tmpMatA, l, r, b, t, n, f)
            multiplyInto(currentMat(), tmpMatA)
            mvpDirty = true
        }
    }

    fun gluPerspective(fovyDeg: Float, aspect: Float, zNear: Float, zFar: Float) {
        val near = if (zNear > 0f) zNear else 0.01f
        val far = if (zFar > near) zFar else near + 100f
        val safeAspect = if (kotlin.math.abs(aspect) > 1e-5f) aspect else 1f
        val top = (near * kotlin.math.tan(Math.toRadians(fovyDeg.toDouble() * 0.5))).toFloat()
        val bottom = -top
        val right = top * safeAspect
        val left = -right
        glFrustum(left, right, bottom, top, near, far)
    }

    fun gluOrtho2D(left: Float, right: Float, bottom: Float, top: Float) {
        glOrtho(left, right, bottom, top, -1f, 1f)
    }

    fun gluLookAt(
        eyeX: Float, eyeY: Float, eyeZ: Float,
        centerX: Float, centerY: Float, centerZ: Float,
        upX: Float, upY: Float, upZ: Float
    ) {
        var fx = centerX - eyeX
        var fy = centerY - eyeY
        var fz = centerZ - eyeZ
        val fLen = kotlin.math.sqrt(fx * fx + fy * fy + fz * fz)
        if (fLen < 1e-6f) return
        fx /= fLen; fy /= fLen; fz /= fLen

        // s = f x up
        var sx = fy * upZ - fz * upY
        var sy = fz * upX - fx * upZ
        var sz = fx * upY - fy * upX
        val sLen = kotlin.math.sqrt(sx * sx + sy * sy + sz * sz)
        if (sLen < 1e-6f) return
        sx /= sLen; sy /= sLen; sz /= sLen

        // u = s x f
        val ux = sy * fz - sz * fy
        val uy = sz * fx - sx * fz
        val uz = sx * fy - sy * fx

        val m = floatArrayOf(
            sx, ux, -fx, 0f,
            sy, uy, -fy, 0f,
            sz, uz, -fz, 0f,
            0f, 0f, 0f, 1f
        )
        synchronized(lock) {
            multiplyInto(currentMat(), m)
            resetMatrix(tmpMatA)
            tmpMatA[12] = -eyeX; tmpMatA[13] = -eyeY; tmpMatA[14] = -eyeZ
            multiplyInto(currentMat(), tmpMatA)
            mvpDirty = true
        }
    }

    fun glTranslatef(x: Float, y: Float, z: Float) {
        synchronized(lock) {
            resetMatrix(tmpMatA)
            tmpMatA[12] = x; tmpMatA[13] = y; tmpMatA[14] = z
            multiplyInto(currentMat(), tmpMatA)
            mvpDirty = true
        }
    }

    fun glScalef(x: Float, y: Float, z: Float) {
        synchronized(lock) {
            resetMatrix(tmpMatA)
            tmpMatA[0] = x; tmpMatA[5] = y; tmpMatA[10] = z
            multiplyInto(currentMat(), tmpMatA)
            mvpDirty = true
        }
    }

    fun glRotatef(angleDeg: Float, x: Float, y: Float, z: Float) {
        synchronized(lock) {
            val len = kotlin.math.sqrt(x * x + y * y + z * z)
            if (len < 1e-6f) return
            val nx = x / len; val ny = y / len; val nz = z / len
            val rad = Math.toRadians(angleDeg.toDouble())
            val c = cos(rad).toFloat()
            val s = sin(rad).toFloat()
            val ic = 1f - c
            tmpMatA[0] = nx * nx * ic + c;       tmpMatA[1] = ny * nx * ic + nz * s;  tmpMatA[2] = nz * nx * ic - ny * s;  tmpMatA[3] = 0f
            tmpMatA[4] = nx * ny * ic - nz * s;  tmpMatA[5] = ny * ny * ic + c;       tmpMatA[6] = nz * ny * ic + nx * s;  tmpMatA[7] = 0f
            tmpMatA[8] = nx * nz * ic + ny * s;  tmpMatA[9] = ny * nz * ic - nx * s;  tmpMatA[10] = nz * nz * ic + c;      tmpMatA[11] = 0f
            tmpMatA[12] = 0f;                    tmpMatA[13] = 0f;                    tmpMatA[14] = 0f;                   tmpMatA[15] = 1f
            multiplyInto(currentMat(), tmpMatA)
            mvpDirty = true
        }
    }

    fun glColor4f(r: Float, g: Float, b: Float, a: Float) {
        synchronized(lock) {
            curR = r.coerceIn(0f, 1f)
            curG = g.coerceIn(0f, 1f)
            curB = b.coerceIn(0f, 1f)
            curA = a.coerceIn(0f, 1f)
        }
    }

    fun glTexCoord2f(u: Float, v: Float) {
        synchronized(lock) {
            curU0 = u
            curV0 = v
        }
    }

    fun glMultiTexCoord2f(targetEnum: Int, u: Float, v: Float) {
        synchronized(lock) {
            if (targetEnum - GL_TEXTURE0 == 1) {
                curU1 = u
                curV1 = v
            } else {
                curU0 = u
                curV0 = v
            }
        }
    }

    fun glBegin(mode: Int) {
        synchronized(lock) {
            hasGpuContext = true
            if (activeApiName == "GDI Compositor") activeApiName = "OpenGL 32 (GLES2)"
            inBegin = true
            currentBeginMode = mode
            stagingVertLen = 0
            stagingUvLen = 0
            stagingUv1Len = 0
        }
    }

    fun glVertex3f(x: Float, y: Float, z: Float) {
        synchronized(lock) {
            if (!inBegin) return
            val vLen = stagingVertLen
            if (vLen + 7 > stagingVerts.size) {
                stagingVerts = stagingVerts.copyOf(maxOf(vLen + 7, stagingVerts.size * 2))
            }
            stagingVerts[vLen + 0] = x
            stagingVerts[vLen + 1] = y
            stagingVerts[vLen + 2] = z
            stagingVerts[vLen + 3] = curR
            stagingVerts[vLen + 4] = curG
            stagingVerts[vLen + 5] = curB
            stagingVerts[vLen + 6] = curA
            stagingVertLen = vLen + 7

            val uLen = stagingUvLen
            if (uLen + 2 > stagingUvs.size) {
                stagingUvs = stagingUvs.copyOf(maxOf(uLen + 2, stagingUvs.size * 2))
                stagingUvs1 = stagingUvs1.copyOf(stagingUvs.size)
            }
            stagingUvs[uLen + 0] = curU0
            stagingUvs[uLen + 1] = curV0
            stagingUvLen = uLen + 2

            stagingUvs1[stagingUv1Len + 0] = curU1
            stagingUvs1[stagingUv1Len + 1] = curV1
            stagingUv1Len += 2
        }
    }

    fun glEnd() {
        synchronized(lock) {
            if (!inBegin) return
            inBegin = false
            val rawVerts = stagingVertLen / 7
            if (rawVerts == 0) return

            val mvp = ensureMvpLocked()
            val useTex0 = tex2dEnabled0 && boundTex2d0 != 0
            val useTex1 = tex2dEnabled1 && boundTex2d1 != 0

            when (currentBeginMode) {
                GL_QUADS -> {
                    val quadCount = rawVerts / 4
                    if (quadCount > 0) {
                        val vCount = quadCount * 6
                        val triFloats = FloatArray(vCount * 7)
                        val triUvs = if (useTex0) FloatArray(vCount * 2) else null
                        val triUvs1 = if (useTex1) FloatArray(vCount * 2) else null
                        var dstV = 0
                        var dstU = 0
                        var dstU1 = 0
                        var q = 0
                        while (q < quadCount) {
                            val v0 = q * 4
                            val v1 = v0 + 1
                            val v2 = v0 + 2
                            val v3 = v0 + 3
                            // Triangle 1: (0, 1, 2)
                            System.arraycopy(stagingVerts, v0 * 7, triFloats, dstV, 7); dstV += 7
                            System.arraycopy(stagingVerts, v1 * 7, triFloats, dstV, 7); dstV += 7
                            System.arraycopy(stagingVerts, v2 * 7, triFloats, dstV, 7); dstV += 7
                            // Triangle 2: (0, 2, 3)
                            System.arraycopy(stagingVerts, v0 * 7, triFloats, dstV, 7); dstV += 7
                            System.arraycopy(stagingVerts, v2 * 7, triFloats, dstV, 7); dstV += 7
                            System.arraycopy(stagingVerts, v3 * 7, triFloats, dstV, 7); dstV += 7

                            if (triUvs != null) {
                                triUvs[dstU++] = stagingUvs[v0 * 2]; triUvs[dstU++] = stagingUvs[v0 * 2 + 1]
                                triUvs[dstU++] = stagingUvs[v1 * 2]; triUvs[dstU++] = stagingUvs[v1 * 2 + 1]
                                triUvs[dstU++] = stagingUvs[v2 * 2]; triUvs[dstU++] = stagingUvs[v2 * 2 + 1]
                                triUvs[dstU++] = stagingUvs[v0 * 2]; triUvs[dstU++] = stagingUvs[v0 * 2 + 1]
                                triUvs[dstU++] = stagingUvs[v2 * 2]; triUvs[dstU++] = stagingUvs[v2 * 2 + 1]
                                triUvs[dstU++] = stagingUvs[v3 * 2]; triUvs[dstU++] = stagingUvs[v3 * 2 + 1]
                            }
                            if (triUvs1 != null) {
                                triUvs1[dstU1++] = stagingUvs1[v0 * 2]; triUvs1[dstU1++] = stagingUvs1[v0 * 2 + 1]
                                triUvs1[dstU1++] = stagingUvs1[v1 * 2]; triUvs1[dstU1++] = stagingUvs1[v1 * 2 + 1]
                                triUvs1[dstU1++] = stagingUvs1[v2 * 2]; triUvs1[dstU1++] = stagingUvs1[v2 * 2 + 1]
                                triUvs1[dstU1++] = stagingUvs1[v0 * 2]; triUvs1[dstU1++] = stagingUvs1[v0 * 2 + 1]
                                triUvs1[dstU1++] = stagingUvs1[v2 * 2]; triUvs1[dstU1++] = stagingUvs1[v2 * 2 + 1]
                                triUvs1[dstU1++] = stagingUvs1[v3 * 2]; triUvs1[dstU1++] = stagingUvs1[v3 * 2 + 1]
                            }
                            q++
                        }
                        addBatchLocked(
                            GpuDrawBatch(
                                primitiveType = PRIM_TRIANGLES,
                                vertexData = triFloats,
                                vertexCount = vCount,
                                mvpMatrix = mvp,
                                uvData = triUvs,
                                textureId = boundTex2d0,
                                textureEnabled = useTex0,
                                blendSrc = blendSrc,
                                blendDst = blendDst,
                                uv1Data = triUvs1,
                                texture1Id = boundTex2d1,
                                texture1Enabled = useTex1,
                                texEnvMode0 = texEnvMode0,
                                texEnvMode1 = texEnvMode1,
                                blendEnabled = blend,
                                depthTestEnabled = depthTest,
                                depthMask = depthMask,
                                depthFunc = depthFunc,
                                alphaTestEnabled = alphaTest,
                                alphaFunc = alphaFunc,
                                alphaRef = alphaRef,
                                cullFaceEnabled = cullFace,
                                cullMode = cullMode,
                                frontFace = frontFace,
                                scissorEnabled = scissorTest,
                                scissorX = scissorX,
                                scissorY = scissorY,
                                scissorW = scissorW,
                                scissorH = scissorH
                            )
                        )
                        drawCallCounter++
                        vertexCounter += vCount
                    }
                }
                else -> {
                    val prim = if (currentBeginMode == GL_POLYGON) PRIM_TRIANGLE_FAN else currentBeginMode
                    addBatchLocked(
                        GpuDrawBatch(
                            primitiveType = prim,
                            vertexData = stagingVerts.copyOf(stagingVertLen),
                            vertexCount = rawVerts,
                            mvpMatrix = mvp,
                            uvData = if (useTex0) stagingUvs.copyOf(stagingUvLen) else null,
                            textureId = boundTex2d0,
                            textureEnabled = useTex0,
                            blendSrc = blendSrc,
                            blendDst = blendDst,
                            uv1Data = if (useTex1) stagingUvs1.copyOf(stagingUv1Len) else null,
                            texture1Id = boundTex2d1,
                            texture1Enabled = useTex1,
                            texEnvMode0 = texEnvMode0,
                            texEnvMode1 = texEnvMode1,
                            blendEnabled = blend,
                            depthTestEnabled = depthTest,
                            depthMask = depthMask,
                            depthFunc = depthFunc,
                            alphaTestEnabled = alphaTest,
                            alphaFunc = alphaFunc,
                            alphaRef = alphaRef,
                            cullFaceEnabled = cullFace,
                            cullMode = cullMode,
                            frontFace = frontFace,
                            scissorEnabled = scissorTest,
                            scissorX = scissorX,
                            scissorY = scissorY,
                            scissorW = scissorW,
                            scissorH = scissorH
                        )
                    )
                    drawCallCounter++
                    vertexCounter += rawVerts
                }
            }
            stagingVertLen = 0
            stagingUvLen = 0
            stagingUv1Len = 0
        }
    }

    /**
     * Submits a Direct3D 9 DrawPrimitiveUP batch directly from guest memory coordinates.
     */
    fun d3d9SubmitBatch(
        primitiveType: Int,
        interleavedFloats: FloatArray,
        vertexCount: Int,
        isScreenSpaceRhw: Boolean
    ) {
        synchronized(lock) {
            hasGpuContext = true
            activeApiName = "Direct3D 9"
            val mvp = if (isScreenSpaceRhw) {
                FloatArray(16).also { setOrthoInto(it, 0f, vpW.toFloat(), vpH.toFloat(), 0f, -1f, 1f) }
            } else {
                ensureMvpLocked()
            }
            addBatchLocked(
                GpuDrawBatch(
                    primitiveType = primitiveType,
                    vertexData = interleavedFloats,
                    vertexCount = vertexCount,
                    mvpMatrix = mvp,
                    depthTestEnabled = !isScreenSpaceRhw && depthTest,
                    blendEnabled = blend
                )
            )
            drawCallCounter++
            vertexCounter += vertexCount
        }
    }

    fun d3d9Clear(argb: Int) {
        synchronized(lock) {
            hasGpuContext = true
            activeApiName = "Direct3D 9"
            val a = ((argb ushr 24) and 0xFF) / 255f
            val r = ((argb ushr 16) and 0xFF) / 255f
            val g = ((argb ushr 8) and 0xFF) / 255f
            val b = (argb and 0xFF) / 255f
            clearColor = floatArrayOf(r, g, b, a)
            pendingBatches.clear()
            clearPending = true
        }
    }

    private fun canCoalesce(a: GpuDrawBatch, b: GpuDrawBatch): Boolean {
        return b.primitiveType == PRIM_TRIANGLES &&
            b.vertexCount > 0 &&
            a.textureEnabled == b.textureEnabled &&
            (!a.textureEnabled || a.textureId == b.textureId) &&
            a.texture1Enabled == b.texture1Enabled &&
            (!a.texture1Enabled || a.texture1Id == b.texture1Id) &&
            a.texEnvMode0 == b.texEnvMode0 &&
            a.texEnvMode1 == b.texEnvMode1 &&
            a.blendEnabled == b.blendEnabled &&
            a.blendSrc == b.blendSrc &&
            a.blendDst == b.blendDst &&
            a.depthTestEnabled == b.depthTestEnabled &&
            a.depthMask == b.depthMask &&
            a.depthFunc == b.depthFunc &&
            a.alphaTestEnabled == b.alphaTestEnabled &&
            (!a.alphaTestEnabled || (a.alphaFunc == b.alphaFunc && a.alphaRef == b.alphaRef)) &&
            a.cullFaceEnabled == b.cullFaceEnabled &&
            (!a.cullFaceEnabled || (a.cullMode == b.cullMode && a.frontFace == b.frontFace)) &&
            a.scissorEnabled == b.scissorEnabled &&
            (!a.scissorEnabled || (a.scissorX == b.scissorX && a.scissorY == b.scissorY && a.scissorW == b.scissorW && a.scissorH == b.scissorH)) &&
            (a.mvpMatrix === b.mvpMatrix || a.mvpMatrix.contentEquals(b.mvpMatrix)) &&
            (a.uvData != null) == (b.uvData != null) &&
            (a.uv1Data != null) == (b.uv1Data != null)
    }

    /**
     * Coalesces consecutive compatible PRIM_TRIANGLES batches to drastically cut OpenGL ES draw calls.
     */
    private fun buildCoalescedBatchesLocked(): List<GpuDrawBatch> {
        val count = pendingBatches.size
        if (count <= 1) return pendingBatches.toList()

        val result = ArrayList<GpuDrawBatch>(minOf(count, 64))
        var i = 0
        while (i < count) {
            val first = pendingBatches[i]
            if (first.primitiveType != PRIM_TRIANGLES || first.vertexCount <= 0) {
                result.add(first)
                i++
                continue
            }
            var j = i + 1
            var mergedVerts = first.vertexCount
            while (j < count) {
                val next = pendingBatches[j]
                if (mergedVerts + next.vertexCount <= MAX_COALESCED_VERTS && canCoalesce(first, next)) {
                    mergedVerts += next.vertexCount
                    j++
                } else {
                    break
                }
            }
            if (j == i + 1) {
                result.add(first)
            } else {
                val mergedVertArr = FloatArray(mergedVerts * 7)
                val mergedUvArr = if (first.uvData != null) FloatArray(mergedVerts * 2) else null
                val mergedUv1Arr = if (first.uv1Data != null) FloatArray(mergedVerts * 2) else null
                var vPos = 0
                var uPos = 0
                var u1Pos = 0
                for (k in i until j) {
                    val b = pendingBatches[k]
                    val vLen = b.vertexCount * 7
                    System.arraycopy(b.vertexData, 0, mergedVertArr, vPos, vLen)
                    vPos += vLen
                    if (mergedUvArr != null && b.uvData != null) {
                        val uLen = b.vertexCount * 2
                        System.arraycopy(b.uvData, 0, mergedUvArr, uPos, uLen)
                        uPos += uLen
                    }
                    if (mergedUv1Arr != null && b.uv1Data != null) {
                        val uLen = b.vertexCount * 2
                        System.arraycopy(b.uv1Data, 0, mergedUv1Arr, u1Pos, uLen)
                        u1Pos += uLen
                    }
                }
                result.add(
                    first.copy(
                        vertexData = mergedVertArr,
                        vertexCount = mergedVerts,
                        uvData = mergedUvArr,
                        uv1Data = mergedUv1Arr
                    )
                )
            }
            i = j
        }
        return result
    }

    fun swapBuffers() {
        synchronized(lock) {
            frameCounter++
            publishedScene = GpuSceneSnapshot(
                activeApi = activeApiName,
                clearColor = clearColor.copyOf(),
                clearRequested = clearPending,
                depthTestEnabled = depthTest,
                blendEnabled = blend,
                viewportX = vpX,
                viewportY = vpY,
                viewportW = vpW,
                viewportH = vpH,
                batches = pendingBatches.toList(),
                coalescedBatches = buildCoalescedBatchesLocked(),
                frameNumber = frameCounter,
                totalDrawCalls = drawCallCounter,
                totalVertices = vertexCounter
            )
            clearPending = false
        }
        onSwapRequested?.invoke()
    }

    private fun passesCompare(func: Int, value: Float, ref: Float): Boolean = when (func) {
        GL_NEVER -> false
        GL_LESS -> value < ref
        GL_EQUAL -> kotlin.math.abs(value - ref) < 1e-4f
        GL_LEQUAL -> value <= ref + 1e-5f
        GL_GREATER -> value > ref
        GL_NOTEQUAL -> kotlin.math.abs(value - ref) >= 1e-4f
        GL_GEQUAL -> value >= ref - 1e-5f
        else -> true // GL_ALWAYS
    }

    private fun sampleTex(tex: GpuTextureData, u: Float, v: Float): Int {
        val fu = if (tex.wrapS == GL_CLAMP_TO_EDGE || tex.wrapS == GL_CLAMP) {
            u.coerceIn(0f, 0.9999f)
        } else {
            u - kotlin.math.floor(u)
        }
        val fv = if (tex.wrapT == GL_CLAMP_TO_EDGE || tex.wrapT == GL_CLAMP) {
            v.coerceIn(0f, 0.9999f)
        } else {
            v - kotlin.math.floor(v)
        }
        val tx = (fu * tex.width).toInt().coerceIn(0, tex.width - 1)
        val ty = (fv * tex.height).toInt().coerceIn(0, tex.height - 1)
        return tex.argbPixels[ty * tex.width + tx]
    }

    private fun applyTexEnv(
        mode: Int,
        cr: Float, cg: Float, cb: Float, ca: Float,
        tr: Float, tg: Float, tb: Float, ta: Float
    ): FloatArray = when (mode) {
        GL_REPLACE -> floatArrayOf(tr, tg, tb, ta)
        GL_ADD -> floatArrayOf((cr + tr).coerceIn(0f, 1f), (cg + tg).coerceIn(0f, 1f), (cb + tb).coerceIn(0f, 1f), ca * ta)
        GL_DECAL -> floatArrayOf(
            cr * (1f - ta) + tr * ta,
            cg * (1f - ta) + tg * ta,
            cb * (1f - ta) + tb * ta,
            ca
        )
        else -> floatArrayOf(cr * tr, cg * tg, cb * tb, ca * ta) // GL_MODULATE
    }

    /**
     * Software textured rasterizer for the current published GPU scene (used for diagnostics/headless capture).
     */
    fun renderSnapshotToArgb(outArgb: IntArray, outW: Int, outH: Int) {
        val scene = publishedScene
        val cc = scene.clearColor
        val clearCol = ((((cc[3] * 255f).toInt().coerceIn(0, 255)) shl 24) or
            (((cc[0] * 255f).toInt().coerceIn(0, 255)) shl 16) or
            (((cc[1] * 255f).toInt().coerceIn(0, 255)) shl 8) or
            ((cc[2] * 255f).toInt().coerceIn(0, 255)))
        outArgb.fill(clearCol)
        val depthBuf = FloatArray(outW * outH) { 1f }

        val vpScaleX = outW.toFloat() / scene.viewportW.coerceAtLeast(1)
        val vpScaleY = outH.toFloat() / scene.viewportH.coerceAtLeast(1)
        val vpOffX = (scene.viewportX * vpScaleX)
        val vpOffY = ((scene.viewportH - scene.viewportY - scene.viewportH) * vpScaleY)
        val vpWidthPx = (scene.viewportW * vpScaleX).coerceAtLeast(1f)
        val vpHeightPx = (scene.viewportH * vpScaleY).coerceAtLeast(1f)

        var sx = FloatArray(256)
        var sy = FloatArray(256)
        var sz = FloatArray(256)
        var valid = BooleanArray(256)

        for (batch in scene.coalescedBatches) {
            val vc = batch.vertexCount
            if (vc <= 0) continue
            val m = batch.mvpMatrix
            val vd = batch.vertexData
            val uvs = batch.uvData
            val uvs1 = batch.uv1Data
            val tex0 = if (batch.textureEnabled && batch.textureId != 0) textures[batch.textureId] else null
            val tex1 = if (batch.texture1Enabled && batch.texture1Id != 0) textures[batch.texture1Id] else null

            val scMinX: Int
            val scMaxX: Int
            val scMinY: Int
            val scMaxY: Int
            if (batch.scissorEnabled) {
                scMinX = kotlin.math.floor(batch.scissorX * vpScaleX).toInt().coerceIn(0, outW)
                scMaxX = (kotlin.math.ceil((batch.scissorX + batch.scissorW) * vpScaleX).toInt() - 1).coerceIn(-1, outW - 1)
                val topGlY = scene.viewportH - (batch.scissorY + batch.scissorH)
                val botGlY = scene.viewportH - batch.scissorY
                scMinY = kotlin.math.floor(topGlY * vpScaleY).toInt().coerceIn(0, outH)
                scMaxY = (kotlin.math.ceil(botGlY * vpScaleY).toInt() - 1).coerceIn(-1, outH - 1)
            } else {
                scMinX = 0; scMaxX = outW - 1
                scMinY = 0; scMaxY = outH - 1
            }

            if (vc > sx.size) {
                sx = FloatArray(vc)
                sy = FloatArray(vc)
                sz = FloatArray(vc)
                valid = BooleanArray(vc)
            }
            for (i in 0 until vc) {
                val o = i * 7
                val vx = vd[o + 0]; val vy = vd[o + 1]; val vz = vd[o + 2]
                val cx = m[0] * vx + m[4] * vy + m[8] * vz + m[12]
                val cy = m[1] * vx + m[5] * vy + m[9] * vz + m[13]
                val cz = m[2] * vx + m[6] * vy + m[10] * vz + m[14]
                val cw = m[3] * vx + m[7] * vy + m[11] * vz + m[15]
                if (cw > 0.0001f) {
                    val nx = cx / cw
                    val ny = cy / cw
                    val nz = (cz / cw).coerceIn(-1f, 1f)
                    sx[i] = vpOffX + (nx * 0.5f + 0.5f) * vpWidthPx
                    sy[i] = vpOffY + (0.5f - ny * 0.5f) * vpHeightPx
                    sz[i] = nz * 0.5f + 0.5f
                    valid[i] = true
                } else {
                    valid[i] = false
                }
            }

            fun drawTri(i0: Int, i1: Int, i2: Int) {
                if (!valid[i0] || !valid[i1] || !valid[i2]) return
                val x0 = sx[i0]; val y0 = sy[i0]; val z0 = sz[i0]
                val x1 = sx[i1]; val y1 = sy[i1]; val z1 = sz[i1]
                val x2 = sx[i2]; val y2 = sy[i2]; val z2 = sz[i2]
                // In screen space (Y down), a GL CCW triangle has negative signed area
                val area = (x1 - x0) * (y2 - y0) - (y1 - y0) * (x2 - x0)
                if (kotlin.math.abs(area) < 0.001f) return
                if (batch.cullFaceEnabled) {
                    if (batch.cullMode == GL_FRONT_AND_BACK) return
                    val isGlCcw = area < 0f
                    val isFront = if (batch.frontFace == GL_CW) !isGlCcw else isGlCcw
                    if (batch.cullMode == GL_BACK && !isFront) return
                    if (batch.cullMode == GL_FRONT && isFront) return
                }

                val minX = maxOf(scMinX, kotlin.math.floor(minOf(x0, x1, x2)).toInt())
                val maxX = minOf(scMaxX, kotlin.math.ceil(maxOf(x0, x1, x2)).toInt())
                val minY = maxOf(scMinY, kotlin.math.floor(minOf(y0, y1, y2)).toInt())
                val maxY = minOf(scMaxY, kotlin.math.ceil(maxOf(y0, y1, y2)).toInt())
                if (minX > maxX || minY > maxY) return
                val invArea = 1f / area

                val r0 = vd[i0 * 7 + 3]; val g0 = vd[i0 * 7 + 4]; val b0 = vd[i0 * 7 + 5]; val a0 = vd[i0 * 7 + 6]
                val r1 = vd[i1 * 7 + 3]; val g1 = vd[i1 * 7 + 4]; val b1 = vd[i1 * 7 + 5]; val a1 = vd[i1 * 7 + 6]
                val r2 = vd[i2 * 7 + 3]; val g2 = vd[i2 * 7 + 4]; val b2 = vd[i2 * 7 + 5]; val a2 = vd[i2 * 7 + 6]

                val u0 = uvs?.getOrNull(i0 * 2) ?: 0f; val v0 = uvs?.getOrNull(i0 * 2 + 1) ?: 0f
                val u1 = uvs?.getOrNull(i1 * 2) ?: 0f; val v1 = uvs?.getOrNull(i1 * 2 + 1) ?: 0f
                val u2 = uvs?.getOrNull(i2 * 2) ?: 0f; val v2 = uvs?.getOrNull(i2 * 2 + 1) ?: 0f

                val s0 = uvs1?.getOrNull(i0 * 2) ?: 0f; val t0 = uvs1?.getOrNull(i0 * 2 + 1) ?: 0f
                val s1 = uvs1?.getOrNull(i1 * 2) ?: 0f; val t1 = uvs1?.getOrNull(i1 * 2 + 1) ?: 0f
                val s2 = uvs1?.getOrNull(i2 * 2) ?: 0f; val t2 = uvs1?.getOrNull(i2 * 2 + 1) ?: 0f

                for (py in minY..maxY) {
                    val cy = py + 0.5f
                    val rowOff = py * outW
                    for (px in minX..maxX) {
                        val cx = px + 0.5f
                        val w0 = ((x1 - cx) * (y2 - cy) - (y1 - cy) * (x2 - cx)) * invArea
                        val w1 = ((x2 - cx) * (y0 - cy) - (y2 - cy) * (x0 - cx)) * invArea
                        val w2 = 1f - w0 - w1
                        if (w0 < -0.001f || w1 < -0.001f || w2 < -0.001f) continue

                        val pz = w0 * z0 + w1 * z1 + w2 * z2
                        val pIdx = rowOff + px
                        if (batch.depthTestEnabled && !passesCompare(batch.depthFunc, pz, depthBuf[pIdx])) {
                            continue
                        }

                        var rr = (w0 * r0 + w1 * r1 + w2 * r2).coerceIn(0f, 1f)
                        var gg = (w0 * g0 + w1 * g1 + w2 * g2).coerceIn(0f, 1f)
                        var bb = (w0 * b0 + w1 * b1 + w2 * b2).coerceIn(0f, 1f)
                        var aa = (w0 * a0 + w1 * a1 + w2 * a2).coerceIn(0f, 1f)

                        if (tex0 != null) {
                            val tCol = sampleTex(tex0, w0 * u0 + w1 * u1 + w2 * u2, w0 * v0 + w1 * v1 + w2 * v2)
                            val res0 = applyTexEnv(
                                batch.texEnvMode0, rr, gg, bb, aa,
                                ((tCol ushr 16) and 0xFF) / 255f,
                                ((tCol ushr 8) and 0xFF) / 255f,
                                (tCol and 0xFF) / 255f,
                                ((tCol ushr 24) and 0xFF) / 255f
                            )
                            rr = res0[0]; gg = res0[1]; bb = res0[2]; aa = res0[3]
                        }
                        if (tex1 != null) {
                            val tCol1 = sampleTex(tex1, w0 * s0 + w1 * s1 + w2 * s2, w0 * t0 + w1 * t1 + w2 * t2)
                            val res1 = applyTexEnv(
                                batch.texEnvMode1, rr, gg, bb, aa,
                                ((tCol1 ushr 16) and 0xFF) / 255f,
                                ((tCol1 ushr 8) and 0xFF) / 255f,
                                (tCol1 and 0xFF) / 255f,
                                ((tCol1 ushr 24) and 0xFF) / 255f
                            )
                            rr = res1[0]; gg = res1[1]; bb = res1[2]; aa = res1[3]
                        }

                        if (batch.alphaTestEnabled && !passesCompare(batch.alphaFunc, aa, batch.alphaRef)) {
                            continue
                        }

                        if (batch.depthTestEnabled && batch.depthMask) {
                            depthBuf[pIdx] = pz
                        }

                        if (batch.blendEnabled && !(batch.blendSrc == 1 && batch.blendDst == 0)) {
                            val dst = outArgb[pIdx]
                            val dr = ((dst ushr 16) and 0xFF) / 255f
                            val dg = ((dst ushr 8) and 0xFF) / 255f
                            val db = (dst and 0xFF) / 255f
                            val sr: Float; val sg: Float; val sb: Float
                            when (batch.blendSrc) {
                                0 -> { sr = 0f; sg = 0f; sb = 0f }
                                1 -> { sr = 1f; sg = 1f; sb = 1f }
                                0x0300 -> { sr = dr; sg = dg; sb = db }
                                0x0301 -> { sr = 1f - dr; sg = 1f - dg; sb = 1f - db }
                                0x0303 -> { sr = 1f - aa; sg = 1f - aa; sb = 1f - aa }
                                else -> { sr = aa; sg = aa; sb = aa }
                            }
                            val kdr: Float; val kdg: Float; val kdb: Float
                            when (batch.blendDst) {
                                0 -> { kdr = 0f; kdg = 0f; kdb = 0f }
                                1 -> { kdr = 1f; kdg = 1f; kdb = 1f }
                                0x0302 -> { kdr = aa; kdg = aa; kdb = aa }
                                0x0306 -> { kdr = rr; kdg = gg; kdb = bb }
                                0x0307 -> { kdr = 1f - rr; kdg = 1f - gg; kdb = 1f - bb }
                                else -> { kdr = 1f - aa; kdg = 1f - aa; kdb = 1f - aa }
                            }
                            val nr = ((rr * sr + dr * kdr) * 255f).toInt().coerceIn(0, 255)
                            val ng = ((gg * sg + dg * kdg) * 255f).toInt().coerceIn(0, 255)
                            val nb = ((bb * sb + db * kdb) * 255f).toInt().coerceIn(0, 255)
                            outArgb[pIdx] = (0xFF shl 24) or (nr shl 16) or (ng shl 8) or nb
                        } else {
                            val nr = (rr * 255f).toInt().coerceIn(0, 255)
                            val ng = (gg * 255f).toInt().coerceIn(0, 255)
                            val nb = (bb * 255f).toInt().coerceIn(0, 255)
                            outArgb[pIdx] = (0xFF shl 24) or (nr shl 16) or (ng shl 8) or nb
                        }
                    }
                }
            }

            when (batch.primitiveType) {
                PRIM_TRIANGLES -> {
                    var i = 0
                    while (i + 2 < vc) {
                        drawTri(i, i + 1, i + 2)
                        i += 3
                    }
                }
                PRIM_TRIANGLE_STRIP -> {
                    for (i in 0 until vc - 2) {
                        if (i % 2 == 0) drawTri(i, i + 1, i + 2) else drawTri(i + 1, i, i + 2)
                    }
                }
                PRIM_TRIANGLE_FAN -> {
                    for (i in 1 until vc - 1) drawTri(0, i, i + 1)
                }
            }
        }
    }

    private fun identityMatrix(): FloatArray = floatArrayOf(
        1f, 0f, 0f, 0f,
        0f, 1f, 0f, 0f,
        0f, 0f, 1f, 0f,
        0f, 0f, 0f, 1f
    )

    private fun resetMatrix(m: FloatArray) {
        m.fill(0f)
        m[0] = 1f; m[5] = 1f; m[10] = 1f; m[15] = 1f
    }

    private fun setOrthoInto(out: FloatArray, l: Float, r: Float, b: Float, t: Float, n: Float, f: Float) {
        val rl = (r - l).takeIf { it != 0f } ?: 1f
        val tb = (t - b).takeIf { it != 0f } ?: 1f
        val fn = (f - n).takeIf { it != 0f } ?: 1f
        out.fill(0f)
        out[0] = 2f / rl
        out[5] = 2f / tb
        out[10] = -2f / fn
        out[12] = -(r + l) / rl
        out[13] = -(t + b) / tb
        out[14] = -(f + n) / fn
        out[15] = 1f
    }

    private fun setFrustumInto(out: FloatArray, l: Float, r: Float, b: Float, t: Float, n: Float, f: Float) {
        val rl = (r - l).takeIf { it != 0f } ?: 1f
        val tb = (t - b).takeIf { it != 0f } ?: 1f
        val fn = (f - n).takeIf { it != 0f } ?: 1f
        out.fill(0f)
        out[0] = 2f * n / rl
        out[5] = 2f * n / tb
        out[8] = (r + l) / rl
        out[9] = (t + b) / tb
        out[10] = -(f + n) / fn
        out[11] = -1f
        out[14] = -(2f * f * n) / fn
    }

    private fun multiplyInto(dst: FloatArray, rhs: FloatArray) {
        multiplyMatrices(tmpMatB, dst, rhs)
        System.arraycopy(tmpMatB, 0, dst, 0, 16)
    }

    private fun multiplyMatrices(out: FloatArray, a: FloatArray, b: FloatArray) {
        for (col in 0 until 4) {
            val c4 = col * 4
            val b0 = b[c4 + 0]
            val b1 = b[c4 + 1]
            val b2 = b[c4 + 2]
            val b3 = b[c4 + 3]
            for (row in 0 until 4) {
                out[c4 + row] =
                    a[0 + row] * b0 +
                    a[4 + row] * b1 +
                    a[8 + row] * b2 +
                    a[12 + row] * b3
            }
        }
    }
}
