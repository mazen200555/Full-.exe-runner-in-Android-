package com.example.core.kernel

import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow

/**
 * Real-time Win32 Software Audio Mixer & Hardware AudioTrack Sink.
 *
 * Supports both DirectSound (IDirectSound / IDirectSoundBuffer PCM ring buffers)
 * and WinMM (waveOut* streamed PCM chunks), resampling arbitrary sample rates
 * (8/11.025/22.05/44.1/48 kHz, 8-bit unsigned / 16-bit signed PCM, mono/stereo)
 * into a unified 44.1 kHz 16-bit stereo PCM output stream backed by Android's
 * AudioTrack when running on device, with deterministic software telemetry fallback
 * on headless JVM / Robolectric unit tests.
 */
class VirtualAudioServer(
    val outputSampleRate: Int = 44100
) {
    data class AudioStatusSnapshot(
        val activeVoices: Int = 0,
        val isPlaying: Boolean = false,
        val sampleRate: Int = 44100,
        val framesMixed: Long = 0L,
        val bytesSubmitted: Long = 0L,
        val hardwareOutputReady: Boolean = false,
        val backendLabel: String = "Audio Idle"
    )

    data class DirectSoundBufferState(
        val id: Int,
        val isPrimary: Boolean,
        var bufferBytes: Int,
        var guestBufferVa: Long,
        var sampleRate: Int = 22050,
        var channels: Int = 2,
        var bitsPerSample: Int = 16,
        var backingBytes: ByteArray = ByteArray(bufferBytes.coerceAtLeast(4)),
        var playing: Boolean = false,
        var looping: Boolean = false,
        var volumeMillibels: Int = 0,   // DSBVOLUME_MAX (0) .. DSBVOLUME_MIN (-10000)
        var panMillibels: Int = 0,      // -10000 (left) .. 0 (center) .. +10000 (right)
        var playCursorBytes: Int = 0,
        var playStartNs: Long = 0L,
        var playStartCursorBytes: Int = 0,
        var fracPhase: Double = 0.0
    ) {
        val blockAlign: Int
            get() = (channels.coerceIn(1, 2) * (bitsPerSample.coerceIn(8, 16) / 8)).coerceAtLeast(1)

        val bytesPerSec: Int
            get() = (sampleRate.coerceAtLeast(1) * blockAlign).coerceAtLeast(1)
    }

    internal class WaveChunk(
        val hdrVa: Long,
        val pcm: ByteArray,
        var readBytes: Int = 0
    )

    data class WaveOutDeviceState(
        val handle: Int,
        var sampleRate: Int = 22050,
        var channels: Int = 2,
        var bitsPerSample: Int = 16,
        var volumePacked: Int = 0xFFFFFFFF.toInt(),
        var paused: Boolean = false,
        var bytesPlayed: Long = 0L,
        var samplesSubmitted: Long = 0L,
        var lastWriteNs: Long = 0L,
        var fracPhase: Double = 0.0
    ) {
        internal val queue = ArrayDeque<WaveChunk>()
        val blockAlign: Int
            get() = (channels.coerceIn(1, 2) * (bitsPerSample.coerceIn(8, 16) / 8)).coerceAtLeast(1)
    }

    private val lock = Any()
    private val dsBuffers = LinkedHashMap<Int, DirectSoundBufferState>()
    private val waveDevices = LinkedHashMap<Int, WaveOutDeviceState>()

    private var nextDsBufferId = 1
    private var nextWaveHandle = 0x52000100

    private var framesMixed: Long = 0L
    private var totalBytesSubmitted: Long = 0L
    private var lastBackendLabel: String = "Audio Idle"

    @Volatile
    private var released = false

    @Volatile
    private var mixerRunning = false
    private var mixerThread: Thread? = null

    private var audioTrack: AudioTrack? = null
    private var hardwareInitAttempted = false
    private var hardwareReady = false

    fun reset() {
        synchronized(lock) {
            dsBuffers.clear()
            waveDevices.clear()
            nextDsBufferId = 1
            nextWaveHandle = 0x52000100
            framesMixed = 0L
            totalBytesSubmitted = 0L
            lastBackendLabel = "Audio Idle"
        }
        runCatching { audioTrack?.pause(); audioTrack?.flush() }
    }

    fun release() {
        released = true
        stopMixerThread()
        synchronized(lock) {
            dsBuffers.clear()
            waveDevices.clear()
        }
        runCatching {
            audioTrack?.pause()
            audioTrack?.flush()
            audioTrack?.release()
        }
        audioTrack = null
        hardwareReady = false
    }

    fun getStatusSnapshot(): AudioStatusSnapshot = synchronized(lock) {
        val dsPlaying = dsBuffers.values.count { it.playing && !it.isPrimary }
        val wavePlaying = waveDevices.values.count { !it.paused && it.queue.isNotEmpty() }
        val totalVoices = dsPlaying + wavePlaying
        AudioStatusSnapshot(
            activeVoices = totalVoices,
            isPlaying = totalVoices > 0,
            sampleRate = outputSampleRate,
            framesMixed = framesMixed,
            bytesSubmitted = totalBytesSubmitted,
            hardwareOutputReady = hardwareReady,
            backendLabel = if (totalVoices > 0) lastBackendLabel else "Audio Idle"
        )
    }

    // ---- DirectSound APIs ----

    fun createDirectSoundBuffer(
        isPrimary: Boolean,
        bufferBytes: Int,
        guestBufferVa: Long,
        sampleRate: Int,
        channels: Int,
        bitsPerSample: Int
    ): DirectSoundBufferState = synchronized(lock) {
        val id = nextDsBufferId++
        val safeBytes = bufferBytes.coerceIn(if (isPrimary) 4096 else 256, 2 * 1024 * 1024)
        val state = DirectSoundBufferState(
            id = id,
            isPrimary = isPrimary,
            bufferBytes = safeBytes,
            guestBufferVa = guestBufferVa,
            sampleRate = sampleRate.coerceIn(8000, 96000),
            channels = channels.coerceIn(1, 2),
            bitsPerSample = if (bitsPerSample <= 8) 8 else 16,
            backingBytes = ByteArray(safeBytes)
        )
        dsBuffers[id] = state
        lastBackendLabel = "DirectSound"
        state
    }

    fun releaseDirectSoundBuffer(bufferId: Int) {
        synchronized(lock) {
            dsBuffers.remove(bufferId)
        }
    }

    fun getDirectSoundBuffer(bufferId: Int): DirectSoundBufferState? = synchronized(lock) {
        dsBuffers[bufferId]
    }

    fun setDirectSoundFormat(bufferId: Int, sampleRate: Int, channels: Int, bitsPerSample: Int) {
        synchronized(lock) {
            val buf = dsBuffers[bufferId] ?: return
            buf.sampleRate = sampleRate.coerceIn(8000, 96000)
            buf.channels = channels.coerceIn(1, 2)
            buf.bitsPerSample = if (bitsPerSample <= 8) 8 else 16
        }
    }

    fun writeDirectSoundSpan(bufferId: Int, offsetBytes: Int, data: ByteArray, length: Int = data.size) {
        synchronized(lock) {
            val buf = dsBuffers[bufferId] ?: return
            val len = min(length, min(data.size, buf.bufferBytes))
            if (len <= 0) return
            val start = ((offsetBytes % buf.bufferBytes) + buf.bufferBytes) % buf.bufferBytes
            val firstPart = min(len, buf.bufferBytes - start)
            System.arraycopy(data, 0, buf.backingBytes, start, firstPart)
            if (firstPart < len) {
                System.arraycopy(data, firstPart, buf.backingBytes, 0, len - firstPart)
            }
            totalBytesSubmitted += len
        }
    }

    fun playDirectSoundBuffer(bufferId: Int, looping: Boolean) {
        synchronized(lock) {
            val buf = dsBuffers[bufferId] ?: return
            buf.looping = looping
            if (!buf.playing) {
                buf.playing = true
                buf.playStartNs = System.nanoTime()
                buf.playStartCursorBytes = buf.playCursorBytes
            }
            lastBackendLabel = "DirectSound ${buf.sampleRate}Hz"
        }
        ensureMixerRunning()
    }

    fun stopDirectSoundBuffer(bufferId: Int) {
        synchronized(lock) {
            val buf = dsBuffers[bufferId] ?: return
            updateVoicePlayCursorLocked(buf, System.nanoTime())
            buf.playing = false
        }
    }

    fun setDirectSoundCursor(bufferId: Int, newPosBytes: Int) {
        synchronized(lock) {
            val buf = dsBuffers[bufferId] ?: return
            val clamped = ((newPosBytes % buf.bufferBytes) + buf.bufferBytes) % buf.bufferBytes
            val align = buf.blockAlign
            buf.playCursorBytes = clamped - (clamped % align)
            buf.playStartCursorBytes = buf.playCursorBytes
            buf.playStartNs = System.nanoTime()
        }
    }

    fun setDirectSoundVolume(bufferId: Int, volumeMb: Int) {
        synchronized(lock) {
            dsBuffers[bufferId]?.volumeMillibels = volumeMb.coerceIn(-10000, 0)
        }
    }

    fun setDirectSoundPan(bufferId: Int, panMb: Int) {
        synchronized(lock) {
            dsBuffers[bufferId]?.panMillibels = panMb.coerceIn(-10000, 10000)
        }
    }

    fun setDirectSoundFrequency(bufferId: Int, freqHz: Int) {
        synchronized(lock) {
            if (freqHz in 100..100000) {
                dsBuffers[bufferId]?.sampleRate = freqHz
            }
        }
    }

    fun getDirectSoundPosition(bufferId: Int): Pair<Int, Int> = synchronized(lock) {
        val buf = dsBuffers[bufferId] ?: return 0 to 0
        if (buf.playing) {
            updateVoicePlayCursorLocked(buf, System.nanoTime())
        }
        val playPos = buf.playCursorBytes
        val leadBytes = max(buf.blockAlign * 4, (buf.bytesPerSec / 60) and (buf.blockAlign - 1).inv())
        val writePos = (playPos + leadBytes) % buf.bufferBytes.coerceAtLeast(1)
        playPos to writePos
    }

    private fun updateVoicePlayCursorLocked(buf: DirectSoundBufferState, nowNs: Long) {
        if (!buf.playing || buf.bufferBytes <= 0) return
        val elapsedNs = max(0L, nowNs - buf.playStartNs)
        val align = buf.blockAlign
        val deltaSamples = (elapsedNs.toDouble() * buf.sampleRate / 1_000_000_000.0).toLong()
        val deltaBytes = deltaSamples * align
        val totalPos = buf.playStartCursorBytes.toLong() + deltaBytes
        if (buf.looping) {
            buf.playCursorBytes = ((totalPos % buf.bufferBytes) + buf.bufferBytes).toInt() % buf.bufferBytes
        } else if (totalPos >= buf.bufferBytes) {
            buf.playCursorBytes = 0
            buf.playing = false
        } else {
            buf.playCursorBytes = totalPos.toInt()
        }
    }

    // ---- WinMM waveOut APIs ----

    fun openWaveOut(sampleRate: Int, channels: Int, bitsPerSample: Int): Int = synchronized(lock) {
        val handle = nextWaveHandle++
        waveDevices[handle] = WaveOutDeviceState(
            handle = handle,
            sampleRate = sampleRate.coerceIn(8000, 96000),
            channels = channels.coerceIn(1, 2),
            bitsPerSample = if (bitsPerSample <= 8) 8 else 16
        )
        lastBackendLabel = "WaveOut ${sampleRate}Hz"
        handle
    }

    fun closeWaveOut(handle: Int): Boolean = synchronized(lock) {
        waveDevices.remove(handle) != null
    }

    fun submitWaveOutBuffer(handle: Int, hdrVa: Long, pcmBytes: ByteArray): Boolean {
        val ok = synchronized(lock) {
            val dev = waveDevices[handle] ?: return false
            if (pcmBytes.isNotEmpty()) {
                dev.queue.addLast(WaveChunk(hdrVa, pcmBytes))
                dev.bytesPlayed += pcmBytes.size
                dev.samplesSubmitted += pcmBytes.size / dev.blockAlign
                dev.lastWriteNs = System.nanoTime()
                totalBytesSubmitted += pcmBytes.size
                lastBackendLabel = "WaveOut ${dev.sampleRate}Hz"
            }
            true
        }
        if (ok) ensureMixerRunning()
        return ok
    }

    fun resetWaveOut(handle: Int): Boolean = synchronized(lock) {
        val dev = waveDevices[handle] ?: return false
        dev.queue.clear()
        true
    }

    fun pauseWaveOut(handle: Int, paused: Boolean): Boolean = synchronized(lock) {
        val dev = waveDevices[handle] ?: return false
        dev.paused = paused
        true
    }

    fun setWaveOutVolume(handle: Int, packedVol: Int): Boolean = synchronized(lock) {
        val dev = waveDevices[handle] ?: return false
        dev.volumePacked = packedVol
        true
    }

    fun getWaveOutVolume(handle: Int): Int = synchronized(lock) {
        waveDevices[handle]?.volumePacked ?: 0xFFFFFFFF.toInt()
    }

    fun getWaveOutPositionBytes(handle: Int): Long = synchronized(lock) {
        waveDevices[handle]?.bytesPlayed ?: 0L
    }

    fun getWaveOutPositionSamples(handle: Int): Long = synchronized(lock) {
        waveDevices[handle]?.samplesSubmitted ?: 0L
    }

    // ---- Mixer Engine ----

    private fun ensureMixerRunning() {
        if (released || mixerRunning) return
        synchronized(lock) {
            if (released || mixerRunning) return
            mixerRunning = true
            val t = Thread({ runMixerLoop() }, "ExeCore-AudioMixer")
            t.isDaemon = true
            mixerThread = t
            t.start()
        }
    }

    private fun stopMixerThread() {
        mixerRunning = false
        mixerThread?.interrupt()
        mixerThread = null
    }

    private fun ensureAudioTrackInitialized(): AudioTrack? {
        if (hardwareInitAttempted) return audioTrack
        hardwareInitAttempted = true
        val track = runCatching {
            val minBuf = AudioTrack.getMinBufferSize(
                outputSampleRate,
                AudioFormat.CHANNEL_OUT_STEREO,
                AudioFormat.ENCODING_PCM_16BIT
            ).coerceAtLeast(4096)
            val attrs = AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_GAME)
                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                .build()
            val fmt = AudioFormat.Builder()
                .setSampleRate(outputSampleRate)
                .setChannelMask(AudioFormat.CHANNEL_OUT_STEREO)
                .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                .build()
            AudioTrack.Builder()
                .setAudioAttributes(attrs)
                .setAudioFormat(fmt)
                .setBufferSizeInBytes(minBuf * 2)
                .setTransferMode(AudioTrack.MODE_STREAM)
                .build().also { at ->
                    if (at.state == AudioTrack.STATE_INITIALIZED) {
                        at.play()
                        hardwareReady = true
                    } else {
                        at.release()
                    }
                }
        }.getOrNull()
        audioTrack = if (track != null && hardwareReady) track else null
        return audioTrack
    }

    private fun runMixerLoop() {
        val framesPerChunk = 512
        val mixFloat = FloatArray(framesPerChunk * 2)
        val outShort = ShortArray(framesPerChunk * 2)
        var idleTicks = 0

        while (mixerRunning && !released) {
            val active = mixFrames(framesPerChunk, mixFloat, outShort)
            if (active) {
                idleTicks = 0
                val track = ensureAudioTrackInitialized()
                if (track != null) {
                    val written = runCatching {
                        track.write(outShort, 0, outShort.size, AudioTrack.WRITE_BLOCKING)
                    }.getOrDefault(-1)
                    if (written <= 0) {
                        runCatching { Thread.sleep(11) }
                    }
                } else {
                    runCatching { Thread.sleep(11) }
                }
            } else {
                idleTicks++
                if (idleTicks >= 30) {
                    synchronized(lock) {
                        val stillIdle = dsBuffers.values.none { it.playing && !it.isPrimary } &&
                            waveDevices.values.none { !it.paused && it.queue.isNotEmpty() }
                        if (stillIdle) {
                            mixerRunning = false
                            mixerThread = null
                            return
                        }
                    }
                }
                runCatching { Thread.sleep(15) }
            }
        }
    }

    /**
     * Mixes [frameCount] stereo frames across all active DirectSound and WaveOut voices.
     * Exposed internally for deterministic testing as well as hardware playback.
     */
    internal fun mixFrames(
        frameCount: Int,
        mixAccum: FloatArray = FloatArray(frameCount * 2),
        outPcm16: ShortArray = ShortArray(frameCount * 2)
    ): Boolean {
        mixAccum.fill(0f, 0, frameCount * 2)
        var anyAudio = false
        val nowNs = System.nanoTime()

        synchronized(lock) {
            for (buf in dsBuffers.values) {
                if (!buf.playing || buf.isPrimary || buf.bufferBytes <= 0) continue
                updateVoicePlayCursorLocked(buf, nowNs)
                if (!buf.playing) continue
                anyAudio = true
                val (gainL, gainR) = computeDsGains(buf.volumeMillibels, buf.panMillibels)
                val stepRatio = buf.sampleRate.toDouble() / outputSampleRate.toDouble()
                val align = buf.blockAlign
                val totalFrames = buf.bufferBytes / align
                if (totalFrames <= 0) continue

                var posFrames = (buf.playCursorBytes / align) % totalFrames
                var phase = buf.fracPhase

                for (i in 0 until frameCount) {
                    val byteOff = (posFrames % totalFrames) * align
                    val (lSample, rSample) = decodePcmFrame(
                        buf.backingBytes,
                        byteOff,
                        buf.channels,
                        buf.bitsPerSample
                    )
                    mixAccum[i * 2] += lSample * gainL
                    mixAccum[i * 2 + 1] += rSample * gainR
                    phase += stepRatio
                    val adv = phase.toInt()
                    if (adv > 0) {
                        phase -= adv
                        posFrames += adv
                        if (buf.looping) {
                            posFrames %= totalFrames
                        } else if (posFrames >= totalFrames) {
                            posFrames = totalFrames - 1
                            break
                        }
                    }
                }
                buf.fracPhase = phase
            }

            for (dev in waveDevices.values) {
                if (dev.paused || dev.queue.isEmpty()) continue
                anyAudio = true
                val volL = (dev.volumePacked and 0xFFFF) / 65535f
                val volR = ((dev.volumePacked ushr 16) and 0xFFFF) / 65535f
                val stepRatio = dev.sampleRate.toDouble() / outputSampleRate.toDouble()
                val align = dev.blockAlign
                var phase = dev.fracPhase

                var frameIdx = 0
                while (frameIdx < frameCount && dev.queue.isNotEmpty()) {
                    val chunk = dev.queue.first()
                    if (chunk.readBytes + align > chunk.pcm.size) {
                        dev.queue.removeFirst()
                        continue
                    }
                    val (lSample, rSample) = decodePcmFrame(
                        chunk.pcm,
                        chunk.readBytes,
                        dev.channels,
                        dev.bitsPerSample
                    )
                    mixAccum[frameIdx * 2] += lSample * volL
                    mixAccum[frameIdx * 2 + 1] += rSample * volR
                    frameIdx++

                    phase += stepRatio
                    val adv = phase.toInt()
                    if (adv > 0) {
                        phase -= adv
                        chunk.readBytes += adv * align
                        while (dev.queue.isNotEmpty() && dev.queue.first().readBytes + align > dev.queue.first().pcm.size) {
                            val finished = dev.queue.removeFirst()
                            val leftover = max(0, finished.readBytes - finished.pcm.size)
                            if (dev.queue.isNotEmpty() && leftover > 0) {
                                dev.queue.first().readBytes += leftover
                            }
                        }
                    }
                }
                dev.fracPhase = phase
            }

            if (anyAudio) {
                framesMixed += frameCount
            }
        }

        if (anyAudio) {
            for (i in 0 until frameCount * 2) {
                val clamped = mixAccum[i].coerceIn(-1f, 1f)
                outPcm16[i] = (clamped * 32767f).toInt().toShort()
            }
        } else {
            outPcm16.fill(0, 0, frameCount * 2)
        }
        return anyAudio
    }

    private fun computeDsGains(volumeMb: Int, panMb: Int): Pair<Float, Float> {
        val master = if (volumeMb <= -10000) 0f else 10.0.pow(volumeMb / 2000.0).toFloat().coerceIn(0f, 1f)
        val panLeftDb = if (panMb > 0) -panMb else 0
        val panRightDb = if (panMb < 0) panMb else 0
        val panL = if (panLeftDb <= -10000) 0f else 10.0.pow(panLeftDb / 2000.0).toFloat().coerceIn(0f, 1f)
        val panR = if (panRightDb <= -10000) 0f else 10.0.pow(panRightDb / 2000.0).toFloat().coerceIn(0f, 1f)
        return (master * panL) to (master * panR)
    }

    private fun decodePcmFrame(
        bytes: ByteArray,
        offset: Int,
        channels: Int,
        bitsPerSample: Int
    ): Pair<Float, Float> {
        if (offset < 0 || offset >= bytes.size) return 0f to 0f
        return if (bitsPerSample <= 8) {
            val l = ((bytes[offset].toInt() and 0xFF) - 128) / 128f
            val r = if (channels >= 2 && offset + 1 < bytes.size) {
                ((bytes[offset + 1].toInt() and 0xFF) - 128) / 128f
            } else {
                l
            }
            l to r
        } else {
            if (offset + 1 >= bytes.size) return 0f to 0f
            val lo = bytes[offset].toInt() and 0xFF
            val hi = bytes[offset + 1].toInt()
            val sL = ((hi shl 8) or lo).toShort()
            val l = sL / 32768f
            val r = if (channels >= 2 && offset + 3 < bytes.size) {
                val rLo = bytes[offset + 2].toInt() and 0xFF
                val rHi = bytes[offset + 3].toInt()
                ((rHi shl 8) or rLo).toShort() / 32768f
            } else {
                l
            }
            l to r
        }
    }
}
