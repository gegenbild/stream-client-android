package com.limelight.binding.audio

/**
 * Configuration for the client-to-host microphone stream.
 */
object MicrophoneConfig {
    // Audio capture parameters
    const val SAMPLE_RATE = 48000
    const val CHANNELS = 1
    const val FRAME_SIZE_MS = 20
    const val SAMPLES_PER_FRAME = SAMPLE_RATE * FRAME_SIZE_MS / 1000
    const val BYTES_PER_FRAME = SAMPLES_PER_FRAME * CHANNELS * 2

    // Capture buffering (40 ms)
    const val CAPTURE_BUFFER_SIZE_MS = 40
    const val CAPTURE_BUFFER_SIZE =
        SAMPLE_RATE * CAPTURE_BUFFER_SIZE_MS / 1000 * CHANNELS * 2

    // Sender queue
    const val MAX_QUEUE_SIZE = 8

    // Opus bitrate (bps)
    @JvmField
    var opusBitrate = 64 * 1000

    // Master switch, snapshotted from the settings screen before connecting.
    @JvmField
    var enabled = false
}
