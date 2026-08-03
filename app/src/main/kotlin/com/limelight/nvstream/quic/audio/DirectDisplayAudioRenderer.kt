package com.limelight.nvstream.quic.audio

import android.content.Context
import android.content.Intent
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioTrack
import android.media.audiofx.AudioEffect
import android.os.Build
import android.os.Handler
import android.os.Looper
import com.limelight.LimeLog
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Instance-owned low-latency AudioTrack sink for one direct-display session.
 *
 * <p>The renderer accepts only 48 kHz stereo PCM16 blocks described by
 * [DirectDisplayAudioProfile]. It does not query MoonBridge or any process-global pending-audio
 * duration. One worker owns AudioTrack creation, blocking writes, discontinuity recovery, and
 * release, so an Activity or controller can inject this object as a session-scoped
 * [DirectDisplayAudioSink].
 *
 * <p>When [enableAudioFx] is true, low-latency AudioTrack modes are skipped because Android's
 * low-latency path may bypass the audio-effect pipeline. The renderer opens and closes the same
 * game-content audio-effect control session used by legacy playback.
 *
 * @param context Context used for AudioTrack effect-session broadcasts. Only its application
 * context is retained.
 * @param enableAudioFx Whether the existing audio-effects preference is enabled.
 * @param listener Session lifecycle listener.
 * @param callbackExecutor Executor receiving listener callbacks.
 */
class DirectDisplayAudioRenderer
    @JvmOverloads
    constructor(
        context: Context,
        enableAudioFx: Boolean,
        listener: DirectDisplayAudioListener,
        callbackExecutor: Executor = DirectDisplayAudioMainThreadExecutor(),
    ) : DirectDisplayAudioSink {
        private val pipeline =
            DirectDisplayAudioPipeline(
                callbackExecutor,
                listener,
                AndroidAudioTrackBackendFactory(
                    context.applicationContext,
                    enableAudioFx,
                ),
            )

        override fun start(): DirectDisplayAudioStartResult = pipeline.start()

        override fun submitPcmBlock(
            pcm: ShortArray,
            firstPcmSampleIndex: Long,
        ): DirectDisplayAudioSubmitResult = pipeline.submitPcmBlock(pcm, firstPcmSampleIndex)

        override fun resetForSessionReplacement(): DirectDisplayAudioReplacementResult = pipeline.resetForSessionReplacement()

        /**
         * Request shutdown and wait for the pipeline's bounded cleanup interval.
         *
         * <p>Queued PCM is overwritten before return. An in-progress platform write retains its exact
         * array until that call returns, after which the worker overwrites it and releases AudioTrack.
         */
        override fun close() {
            pipeline.close()
        }

        override val isShutdownComplete: Boolean
            get() = pipeline.isShutdownComplete
    }

/**
 * One AudioTrack construction attempt.
 *
 * @property bufferSizeBytes Requested streaming buffer size.
 * @property lowLatency Whether Android's low-latency mode is requested.
 */
private data class AudioTrackCandidate(
    val bufferSizeBytes: Int,
    val lowLatency: Boolean,
)

/**
 * Creates and starts an AudioTrack using bounded low-latency fallbacks.
 *
 * @param context Application context used for effect-session broadcasts.
 * @param enableAudioFx Whether AudioTrack must remain on the effect-capable standard path.
 */
private class AndroidAudioTrackBackendFactory(
    private val context: Context,
    private val enableAudioFx: Boolean,
) : DirectDisplayAudioBackendFactory {
    override fun create(): DirectDisplayAudioBackend {
        val candidates = candidates()
        var lastFailure: Throwable? = null
        for (candidate in candidates) {
            var backend: AndroidAudioTrackBackend? = null
            try {
                val track = createTrack(candidate)
                backend = AndroidAudioTrackBackend(context, track, enableAudioFx)
                check(track.state == AudioTrack.STATE_INITIALIZED) {
                    "AudioTrack was not initialized"
                }
                backend.start()
                LimeLog.info(
                    "Direct-display audio track: ${candidate.bufferSizeBytes} bytes, " +
                        "lowLatency=${candidate.lowLatency}",
                )
                return backend
            } catch (failure: Throwable) {
                if (failure is VirtualMachineError || failure is ThreadDeath) {
                    try {
                        backend?.close()
                    } catch (cleanupFailure: Throwable) {
                        if (cleanupFailure !== failure) {
                            failure.addSuppressed(cleanupFailure)
                        }
                    }
                    throw failure
                }
                lastFailure = failure
                try {
                    backend?.close()
                } catch (_: Throwable) {
                    // Continue through the finite fallback set after best-effort cleanup.
                }
                LimeLog.warning(
                    "Direct-display audio candidate failed: ${failure.javaClass.simpleName}",
                )
            }
        }
        throw DirectDisplayAudioBackendException(
            DirectDisplayAudioFailureReason.BACKEND_INITIALIZATION,
            lastFailure ?: IllegalStateException("no AudioTrack candidate was eligible"),
        )
    }

    /** Return eligible candidates in latency-first fallback order. */
    private fun candidates(): List<AudioTrackCandidate> {
        val smallBuffer = DirectDisplayAudioProfile.BYTES_PER_BLOCK * 2
        val minimumBuffer =
            AudioTrack.getMinBufferSize(
                DirectDisplayAudioProfile.SAMPLE_RATE_HZ,
                AudioFormat.CHANNEL_OUT_STEREO,
                AudioFormat.ENCODING_PCM_16BIT,
            )
        val largeBuffer =
            roundUpToBlock(
                maxOf(smallBuffer, minimumBuffer),
            )
        val nativeRateMatches =
            AudioTrack.getNativeOutputSampleRate(AudioManager.STREAM_MUSIC) ==
                DirectDisplayAudioProfile.SAMPLE_RATE_HZ
        val result = ArrayList<AudioTrackCandidate>(4)
        for (lowLatency in listOf(true, false)) {
            if (lowLatency && (!nativeRateMatches || enableAudioFx)) {
                continue
            }
            result.add(AudioTrackCandidate(smallBuffer, lowLatency))
            result.add(AudioTrackCandidate(largeBuffer, lowLatency))
        }
        return result
    }

    /** Round a platform minimum up to a complete 20 ms PCM block. */
    private fun roundUpToBlock(bytes: Int): Int {
        val blockBytes = DirectDisplayAudioProfile.BYTES_PER_BLOCK
        return (bytes + blockBytes - 1) / blockBytes * blockBytes
    }

    /** Create one unstarted AudioTrack candidate. */
    @Suppress("DEPRECATION")
    private fun createTrack(candidate: AudioTrackCandidate): AudioTrack {
        val attributesBuilder =
            AudioAttributes
                .Builder()
                .setUsage(AudioAttributes.USAGE_GAME)
        val format =
            AudioFormat
                .Builder()
                .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                .setSampleRate(DirectDisplayAudioProfile.SAMPLE_RATE_HZ)
                .setChannelMask(AudioFormat.CHANNEL_OUT_STEREO)
                .build()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O && candidate.lowLatency) {
            attributesBuilder.setFlags(AudioAttributes.FLAG_LOW_LATENCY)
        }
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            AudioTrack
                .Builder()
                .setAudioFormat(format)
                .setAudioAttributes(attributesBuilder.build())
                .setTransferMode(AudioTrack.MODE_STREAM)
                .setBufferSizeInBytes(candidate.bufferSizeBytes)
                .apply {
                    if (candidate.lowLatency) {
                        setPerformanceMode(AudioTrack.PERFORMANCE_MODE_LOW_LATENCY)
                    }
                }.build()
        } else {
            AudioTrack(
                attributesBuilder.build(),
                format,
                candidate.bufferSizeBytes,
                AudioTrack.MODE_STREAM,
                AudioManager.AUDIO_SESSION_ID_GENERATE,
            )
        }
    }
}

/**
 * Worker-confined AudioTrack backend.
 *
 * @param context Application context used for effect-session broadcasts.
 * @param track Initialized track owned by this backend.
 * @param enableAudioFx Whether to expose an audio-effect control session.
 */
private class AndroidAudioTrackBackend(
    private val context: Context,
    private val track: AudioTrack,
    private val enableAudioFx: Boolean,
) : DirectDisplayAudioBackend {
    private val closed = AtomicBoolean(false)
    private var effectSessionOpen = false

    /** Start playback and expose the optional game audio-effect session. */
    fun start() {
        check(!closed.get()) {
            "AudioTrack backend is closed"
        }
        track.play()
        if (enableAudioFx) {
            context.sendBroadcast(effectIntent(AudioEffect.ACTION_OPEN_AUDIO_EFFECT_CONTROL_SESSION))
            effectSessionOpen = true
        }
    }

    @Suppress("DEPRECATION")
    override fun write(
        pcm: ShortArray,
        offset: Int,
        length: Int,
    ): Int {
        check(!closed.get()) {
            "AudioTrack backend is closed"
        }
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            track.write(
                pcm,
                offset,
                length,
                AudioTrack.WRITE_BLOCKING,
            )
        } else {
            track.write(pcm, offset, length)
        }
    }

    override fun reanchor() {
        check(!closed.get()) {
            "AudioTrack backend is closed"
        }
        track.pause()
        track.flush()
        track.play()
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) {
            return
        }
        var fatalFailure: Throwable? = null

        /** Retain fatal VM failures while completing the required release sequence. */
        fun cleanup(action: () -> Unit) {
            try {
                action()
            } catch (failure: Throwable) {
                if (failure is VirtualMachineError || failure is ThreadDeath) {
                    val previous = fatalFailure
                    if (previous == null) {
                        fatalFailure = failure
                    } else if (previous !== failure) {
                        previous.addSuppressed(failure)
                    }
                }
            }
        }

        if (effectSessionOpen) {
            effectSessionOpen = false
            cleanup {
                context.sendBroadcast(
                    effectIntent(AudioEffect.ACTION_CLOSE_AUDIO_EFFECT_CONTROL_SESSION),
                )
            }
        }
        cleanup(track::pause)
        cleanup(track::flush)
        cleanup(track::release)
        fatalFailure?.let { throw it }
    }

    /** Build one audio-effect control intent for this track's session. */
    private fun effectIntent(action: String): Intent =
        Intent(action)
            .putExtra(AudioEffect.EXTRA_AUDIO_SESSION, track.audioSessionId)
            .putExtra(AudioEffect.EXTRA_PACKAGE_NAME, context.packageName)
            .putExtra(AudioEffect.EXTRA_CONTENT_TYPE, AudioEffect.CONTENT_TYPE_GAME)
}

/** Main-looper executor used by the production audio API. */
private class DirectDisplayAudioMainThreadExecutor : Executor {
    private val handler = Handler(Looper.getMainLooper())

    override fun execute(command: Runnable) {
        if (!handler.post(command)) {
            throw RejectedExecutionException("Android main looper rejected audio callback")
        }
    }
}
