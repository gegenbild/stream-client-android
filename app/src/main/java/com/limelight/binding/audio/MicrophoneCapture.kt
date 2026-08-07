package com.limelight.binding.audio

import android.media.AudioFormat
import android.media.AudioRecord
import android.media.MediaRecorder
import android.media.audiofx.AcousticEchoCanceler
import android.media.audiofx.AutomaticGainControl
import android.media.audiofx.NoiseSuppressor
import android.os.Process
import android.os.SystemClock

import com.limelight.LimeLog

import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Captures microphone PCM (48 kHz, mono, S16LE) and emits fixed 20 ms frames.
 */
class MicrophoneCapture(
    private val dataCallback: MicrophoneDataCallback,
) {
    private var captureThread: Thread? = null
    private var audioRecord: AudioRecord? = null
    private val running = AtomicBoolean(false)
    private var bufferSize: Int = MicrophoneConfig.CAPTURE_BUFFER_SIZE

    private var echoCanceler: AcousticEchoCanceler? = null
    private var gainControl: AutomaticGainControl? = null
    private var noiseSuppressor: NoiseSuppressor? = null

    private val frameBuffer = ByteArray(MicrophoneConfig.BYTES_PER_FRAME)
    private var frameBufferPos = 0

    private var lastFrameTime = 0L
    private var frameCount = 0L

    fun interface MicrophoneDataCallback {
        fun onMicrophoneData(data: ByteArray, offset: Int, length: Int)
    }

    fun start(): Boolean {
        if (running.get()) return true

        try {
            val minBufferSize =
                AudioRecord.getMinBufferSize(
                    MicrophoneConfig.SAMPLE_RATE,
                    AudioFormat.CHANNEL_IN_MONO,
                    AudioFormat.ENCODING_PCM_16BIT,
                )
            if (minBufferSize == AudioRecord.ERROR_BAD_VALUE ||
                minBufferSize == AudioRecord.ERROR
            ) {
                LimeLog.severe("Microphone capture: unsupported audio parameters")
                return false
            }

            bufferSize = maxOf(minBufferSize * 2, MicrophoneConfig.CAPTURE_BUFFER_SIZE)

            audioRecord = AudioRecord(
                MediaRecorder.AudioSource.VOICE_COMMUNICATION,
                MicrophoneConfig.SAMPLE_RATE,
                AudioFormat.CHANNEL_IN_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
                bufferSize,
            )

            if (audioRecord!!.state != AudioRecord.STATE_INITIALIZED) {
                LimeLog.severe("Microphone capture: AudioRecord init failed: ${audioRecord!!.state}")
                release()
                return false
            }

            initializeAudioEffects()

            running.set(true)
            lastFrameTime = SystemClock.elapsedRealtimeNanos()

            captureThread = Thread({
                Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_AUDIO)

                val buffer = ByteBuffer.allocateDirect(bufferSize)
                val data = ByteArray(bufferSize)

                try {
                    audioRecord!!.startRecording()
                    LimeLog.info("Microphone capture started, buffer: $bufferSize bytes")

                    while (running.get()) {
                        val bytesRead = audioRecord!!.read(buffer, bufferSize)
                        if (bytesRead > 0) {
                            buffer.get(data, 0, bytesRead)
                            buffer.clear()
                            processAudioData(data, 0, bytesRead)
                        } else if (bytesRead == AudioRecord.ERROR_INVALID_OPERATION ||
                            bytesRead == AudioRecord.ERROR_BAD_VALUE
                        ) {
                            LimeLog.warning("Microphone capture: AudioRecord read error: $bytesRead")
                            break
                        }
                    }
                } catch (e: SecurityException) {
                    LimeLog.severe("Microphone capture: permission denied: ${e.message}")
                } catch (e: Exception) {
                    LimeLog.severe("Microphone capture error: ${e.message}")
                } finally {
                    if (audioRecord?.state == AudioRecord.STATE_INITIALIZED) {
                        try {
                            audioRecord!!.stop()
                        } catch (e: Exception) {
                            LimeLog.warning("Microphone capture stop error: ${e.message}")
                        }
                    }
                }
            }, "MicrophoneCapture")

            captureThread!!.start()
            return true
        } catch (e: SecurityException) {
            LimeLog.severe("Microphone capture: permission denied: ${e.message}")
            release()
            return false
        } catch (e: Exception) {
            LimeLog.severe("Microphone capture: failed to start: ${e.message}")
            release()
            return false
        }
    }

    private fun processAudioData(data: ByteArray, offset: Int, length: Int) {
        var remainingBytes = length
        var dataOffset = offset

        while (remainingBytes > 0) {
            val bytesNeeded = MicrophoneConfig.BYTES_PER_FRAME - frameBufferPos
            val bytesToCopy = minOf(remainingBytes, bytesNeeded)

            System.arraycopy(data, dataOffset, frameBuffer, frameBufferPos, bytesToCopy)
            frameBufferPos += bytesToCopy
            dataOffset += bytesToCopy
            remainingBytes -= bytesToCopy

            if (frameBufferPos >= MicrophoneConfig.BYTES_PER_FRAME) {
                val currentTime = SystemClock.elapsedRealtimeNanos()
                val timeDiff = currentTime - lastFrameTime

                if (timeDiff < 16_000_000L) {
                    // Captured faster than real time; drop the duplicate frame.
                    frameBufferPos = 0
                    continue
                }

                dataCallback.onMicrophoneData(frameBuffer, 0, MicrophoneConfig.BYTES_PER_FRAME)
                frameBufferPos = 0
                lastFrameTime = currentTime
                frameCount++
            }
        }
    }

    fun stop() {
        running.set(false)

        captureThread?.let {
            try {
                it.join(300)
            } catch (_: InterruptedException) {
            }
        }
        captureThread = null

        release()
    }

    private fun initializeAudioEffects() {
        try {
            val sessionId = audioRecord!!.audioSessionId
            if (AcousticEchoCanceler.isAvailable()) {
                echoCanceler = AcousticEchoCanceler.create(sessionId)
                echoCanceler?.enabled = true
            }
            if (NoiseSuppressor.isAvailable()) {
                noiseSuppressor = NoiseSuppressor.create(sessionId)
                noiseSuppressor?.enabled = true
            }
            if (AutomaticGainControl.isAvailable()) {
                gainControl = AutomaticGainControl.create(sessionId)
                gainControl?.enabled = true
            }
        } catch (e: Exception) {
            LimeLog.warning("Microphone capture: audio effects unavailable: ${e.message}")
        }
    }

    private fun release() {
        try {
            echoCanceler?.release()
            noiseSuppressor?.release()
            gainControl?.release()
        } catch (_: Exception) {
        }
        echoCanceler = null
        noiseSuppressor = null
        gainControl = null

        audioRecord?.release()
        audioRecord = null
    }
}
