package com.limelight.binding.audio

import com.limelight.LimeLog

import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Owns microphone capture and opus encoding for one streaming session.
 *
 * Encoded opus frames are handed to [sender] for QUIC MIC DATAGRAM
 * submission. The sender must be thread-safe (it is invoked from the
 * dedicated sender thread).
 */
class MicrophoneStream(
    private val sender: (ByteArray) -> Unit,
) : MicrophoneCapture.MicrophoneDataCallback {

    private var capture: MicrophoneCapture? = null
    private var encoder: OpusEncoder? = null
    private val encoderLock = Any()
    private var senderThread: Thread? = null
    private val running = AtomicBoolean(false)
    private val micActive = AtomicBoolean(false)
    private var packetQueue = LinkedBlockingQueue<ByteArray>(MicrophoneConfig.MAX_QUEUE_SIZE)
    private var droppedFrames = 0L

    /**
     * Start capture and encoding. Idempotent.
     */
    fun start(): Boolean {
        if (micActive.get()) return true

        try {
            encoder = OpusEncoder(
                MicrophoneConfig.SAMPLE_RATE,
                MicrophoneConfig.CHANNELS,
                MicrophoneConfig.opusBitrate,
            )
            capture = MicrophoneCapture(this)
            if (!capture!!.start()) {
                LimeLog.severe("Microphone stream: capture failed to start")
                cleanup()
                return false
            }

            if (senderThread == null || !senderThread!!.isAlive) {
                running.set(true)
                senderThread = Thread(::senderThreadProc, "MicSender").apply {
                    priority = Thread.MAX_PRIORITY
                    start()
                }
            }

            micActive.set(true)
            LimeLog.info("Microphone stream started")
            return true
        } catch (e: SecurityException) {
            LimeLog.severe("Microphone stream: permission denied: ${e.message}")
            cleanup()
            return false
        } catch (e: Exception) {
            LimeLog.severe("Microphone stream: failed to start: ${e.message}")
            cleanup()
            return false
        }
    }

    /**
     * Stop capture, encoding, and the sender thread.
     */
    fun stop() {
        running.set(false)

        senderThread?.let {
            try {
                it.join(300)
            } catch (_: InterruptedException) {
            }
        }
        senderThread = null

        if (micActive.getAndSet(false)) {
            capture?.stop()
            capture = null

            synchronized(encoderLock) {
                encoder?.release()
                encoder = null
            }

            packetQueue.clear()
            LimeLog.info("Microphone stream stopped")
        }
    }

    override fun onMicrophoneData(data: ByteArray, offset: Int, length: Int) {
        val encoder = synchronized(encoderLock) { encoder }
            ?: return
        val encoded = try {
            encoder.encode(data, offset, length)
        } catch (e: Exception) {
            LimeLog.warning("Microphone stream: opus encode failed: ${e.message}")
            null
        }
        if (encoded != null && encoded.isNotEmpty()) {
            if (!packetQueue.offer(encoded)) {
                packetQueue.poll()
                packetQueue.offer(encoded)
                droppedFrames++
            }
        }
    }

    private fun senderThreadProc() {
        while (running.get()) {
            try {
                val frame = packetQueue.poll(10, java.util.concurrent.TimeUnit.MILLISECONDS)
                    ?: continue
                try {
                    sender(frame)
                } catch (e: Exception) {
                    LimeLog.warning("Microphone stream: sender failed: ${e.message}")
                }
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                break
            }
        }
    }

    private fun cleanup() {
        running.set(false)
        senderThread?.let {
            try {
                it.join(300)
            } catch (_: InterruptedException) {
            }
        }
        senderThread = null
        capture?.stop()
        capture = null
        synchronized(encoderLock) {
            encoder?.release()
            encoder = null
        }
        packetQueue.clear()
        micActive.set(false)
    }
}
