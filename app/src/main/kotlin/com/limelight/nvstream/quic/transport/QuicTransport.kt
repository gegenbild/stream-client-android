package com.limelight.nvstream.quic.transport

import com.limelight.nvstream.quic.SequencedCursorUpdate
import com.limelight.nvstream.quic.ProtocolV1VideoAccessUnitLimits
import java.io.Closeable
import java.util.Arrays

/**
 * Selects the immutable ALPN security profile for one QUIC connection.
 *
 * @property nativeValue Stable value passed across the JNI boundary.
 */
enum class QuicTransportProfile(
    internal val nativeValue: Int,
) {
    /** Pairing connection using the `sunshine-pair/1` ALPN. */
    PAIRING(0),

    /** Streaming connection using the `sunshine-stream/1` ALPN. */
    STREAMING(1),
}

/**
 * Stable bounded-reassembly reason requiring a fresh Host key frame.
 *
 * @property nativeValue Exact value crossing the JNI boundary.
 */
enum class QuicVideoRecoveryReason(
    internal val nativeValue: Int,
) {
    /** A third ordinary frame exceeded the negotiated two-frame reassembly window. */
    REASSEMBLY_WINDOW_EXHAUSTED(1),

    /** Individually valid shards disagreed within one retained frame. */
    CONFLICTING_SHARD(2),

    /** Complete reassembled bytes were not a canonical Annex-B access unit. */
    INVALID_ACCESS_UNIT(3),

    /** Predicted Video arrived before any complete key frame could establish decoder state. */
    KEY_FRAME_MISSING(4),
    ;

    internal companion object {
        /**
         * Resolve one native recovery reason.
         *
         * @param nativeValue Candidate stable JNI value.
         * @return Matching reason, or `null` when undefined.
         */
        fun fromNativeValue(nativeValue: Int): QuicVideoRecoveryReason? = entries.firstOrNull { it.nativeValue == nativeValue }
    }
}

/**
 * Shared protocol-v1 Video ownership limits for transport, actor, and runtime pipelines.
 *
 * <p>Two complete access units may become ready from one DATAGRAM callback. Every bounded queue
 * that can retain both units therefore reserves twice the negotiated per-unit ceiling plus one
 * maximum reliable-Control callback.
 */
internal object VideoReceiveLimits {
    /** Smallest Client-selectable complete H.264 access-unit ceiling. */
    const val MINIMUM_ACCESS_UNIT_BYTES =
        ProtocolV1VideoAccessUnitLimits.MINIMUM_BYTES

    /** Production Client-selected complete H.264 access-unit ceiling. */
    const val DEFAULT_ACCESS_UNIT_BYTES =
        ProtocolV1VideoAccessUnitLimits.DEFAULT_CLIENT_BYTES

    /** Largest Client-selectable complete H.264 access-unit ceiling. */
    const val MAXIMUM_ACCESS_UNIT_BYTES =
        ProtocolV1VideoAccessUnitLimits.MAXIMUM_BYTES

    /** Number of complete frames retained by the native reorder window. */
    const val MAXIMUM_IN_FLIGHT_FRAMES = 2

    /** Largest byte payload in one reliable-Control receive callback. */
    const val CONTROL_CALLBACK_HEADROOM_BYTES = 64 * 1024

    /**
     * Derive the minimum end-to-end queue budget for one selected access-unit ceiling.
     *
     * @param maximumAccessUnitBytes Valid Client-selected per-unit ceiling.
     * @return Exact two-frame plus Control headroom budget.
     */
    fun requiredPipelineBytes(maximumAccessUnitBytes: Int): Int {
        require(maximumAccessUnitBytes in MINIMUM_ACCESS_UNIT_BYTES..MAXIMUM_ACCESS_UNIT_BYTES) {
            "maximumAccessUnitBytes is outside the protocol range"
        }
        return Math.addExact(
            Math.multiplyExact(maximumAccessUnitBytes, MAXIMUM_IN_FLIGHT_FRAMES),
            CONTROL_CALLBACK_HEADROOM_BYTES,
        )
    }
}

/**
 * Fixed protocol-v1 Opus Audio ownership limits shared by transport and runtime pipelines.
 *
 * <p>Audio is always 48 kHz interleaved stereo. One FEC block represents 20 ms and the native
 * reorder window retains at most two blocks, so every serialized callback boundary reserves
 * exactly two complete PCM blocks in addition to its Control headroom.
 */
internal object OpusAudioReceiveLimits {
    /** Fixed decoded sample rate in hertz. */
    const val SAMPLE_RATE_HZ = 48_000

    /** Fixed interleaved decoded channel count. */
    const val CHANNEL_COUNT = 2

    /** Per-channel samples represented by one 5 ms Opus packet. */
    const val PACKET_SAMPLES_PER_CHANNEL = 240

    /** Per-channel samples represented by one complete 20 ms Audio block. */
    const val BLOCK_SAMPLES_PER_CHANNEL = 960

    /** Signed interleaved PCM values delivered for one complete Audio block. */
    const val PCM_VALUES_PER_BLOCK = BLOCK_SAMPLES_PER_CHANNEL * CHANNEL_COUNT

    /** Number of complete PCM blocks retained by the serialized callback boundary. */
    const val MAXIMUM_IN_FLIGHT_BLOCKS = 2

    /** Total serialized callback ownership needed for the fixed Audio window. */
    const val PIPELINE_BYTES =
        PCM_VALUES_PER_BLOCK * Short.SIZE_BYTES * MAXIMUM_IN_FLIGHT_BLOCKS
}

/**
 * Immutable connection parameters consumed by a [QuicTransport].
 *
 * <p>The expected Host identity is the SHA-256 digest of the exact DER
 * SubjectPublicKeyInfo authorized by pairing. It is copied at construction and on every access.
 *
 * @param host DNS name or numeric address of the Host.
 * @param port UDP port of the Host QUIC listener.
 * @param profile Immutable ALPN security profile.
 * @param expectedHostSpkiSha256 Exact 32-byte Host SPKI digest.
 */
class QuicTransportConfig(
    val host: String,
    val port: Int,
    val profile: QuicTransportProfile,
    expectedHostSpkiSha256: ByteArray,
) {
    private val hostSpkiSha256 = expectedHostSpkiSha256.clone()

    init {
        require(host.isNotBlank() && host.length <= MAX_HOST_CHARACTERS && '\u0000' !in host) {
            "host must be a non-empty name or address of at most $MAX_HOST_CHARACTERS characters"
        }
        require(port in 1..65535) {
            "port must be between 1 and 65535"
        }
        require(hostSpkiSha256.size == SHA256_BYTES) {
            "expectedHostSpkiSha256 must contain exactly $SHA256_BYTES bytes"
        }
    }

    /**
     * Return a defensive copy of the expected Host SPKI digest.
     *
     * @return Exact 32-byte SHA-256 digest.
     */
    fun getExpectedHostSpkiSha256(): ByteArray = hostSpkiSha256.clone()

    /**
     * Copy the pin for a single native call.
     *
     * @return Independently owned pin bytes.
     */
    internal fun copyHostSpkiSha256(): ByteArray = hostSpkiSha256.clone()

    private companion object {
        const val MAX_HOST_CHARACTERS = 253
        const val SHA256_BYTES = 32
    }
}

/**
 * Secret-owning input for one pre-start Streaming Early Hello attempt.
 *
 * <p>Both arrays remain process-memory-only and are defensively copied. Closing the value
 * overwrites the retained opaque TLS ticket and canonical Early Hello. The caller must already
 * have atomically removed the ticket from its volatile one-time store.
 *
 * @param resumptionTicket Nonempty bounded opaque quiche ticket.
 * @param earlyHello Exact Control preface plus one canonical CLIENT_HELLO.
 */
class QuicEarlyAdmissionAttempt internal constructor(
    resumptionTicket: ByteArray,
    earlyHello: ByteArray,
) : Closeable {
    private var ticket = ByteArray(0)
    private var hello = ByteArray(0)
    private var closed = false

    init {
        require(
            resumptionTicket.isNotEmpty() &&
                resumptionTicket.size <= MAXIMUM_TICKET_BYTES,
        ) {
            "resumptionTicket must contain between 1 and $MAXIMUM_TICKET_BYTES bytes"
        }
        require(
            earlyHello.size in MINIMUM_EARLY_HELLO_BYTES..MAXIMUM_EARLY_HELLO_BYTES,
        ) {
            "earlyHello must contain one bounded Control preface and CLIENT_HELLO"
        }
        var ticketCopy: ByteArray? = null
        try {
            val ownedTicket = resumptionTicket.clone()
            ticketCopy = ownedTicket
            val helloCopy = earlyHello.clone()
            ticket = ownedTicket
            hello = helloCopy
            ticketCopy = null
        } finally {
            ticketCopy?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    /** Return a temporary native-call copy of the opaque ticket. */
    @Synchronized
    internal fun copyTicket(): ByteArray {
        check(!closed) {
            "Early Admission attempt is closed"
        }
        return ticket.clone()
    }

    /** Return a temporary native-call copy of the exact Early Hello. */
    @Synchronized
    internal fun copyEarlyHello(): ByteArray {
        check(!closed) {
            "Early Admission attempt is closed"
        }
        return hello.clone()
    }

    /** Overwrite every retained secret or admission byte. */
    @Synchronized
    override fun close() {
        if (closed) {
            return
        }
        closed = true
        Arrays.fill(ticket, 0.toByte())
        Arrays.fill(hello, 0.toByte())
        ticket = ByteArray(0)
        hello = ByteArray(0)
    }

    private companion object {
        const val MAXIMUM_TICKET_BYTES = 16 * 1024
        const val CONTROL_PREFACE_BYTES = 16
        const val CONTROL_ENVELOPE_BYTES = 24
        const val MINIMUM_CLIENT_HELLO_PAYLOAD_BYTES = 35
        const val MINIMUM_EARLY_HELLO_BYTES =
            CONTROL_PREFACE_BYTES +
                CONTROL_ENVELOPE_BYTES +
                MINIMUM_CLIENT_HELLO_PAYLOAD_BYTES
        const val MAXIMUM_EARLY_HELLO_BYTES = 138
    }
}

/** The native reassembler consumes opaque access units for either negotiated codec. */
typealias VideoReceiveConfig = H264VideoReceiveConfig

/**
 * Immutable initial-profile H.264 DATAGRAM receive configuration.
 *
 * <p>The values are the exact Client-selected SESSION_READY limits and the exact identifiers from
 * its successful START_SESSION proposal. Frame-scoped sizes and parity require negotiated capabilities.
 *
 * @property sessionWireId Exact nonzero unsigned Stream Session wire identifier.
 * @property mediaEpoch Exact nonzero unsigned active Media Epoch.
 * @property completeDatagram Exact maximum complete QUIC DATAGRAM payload.
 * @property videoShard Exact aligned Video coding-shard size.
 * @property codecConfigurationGeneration Exact nonzero unsigned video configuration generation.
 * @property maximumVideoAccessUnitBytes Exact Client-selected complete access-unit ceiling.
 */
class H264VideoReceiveConfig @JvmOverloads constructor(
    val sessionWireId: Long,
    val mediaEpoch: Long,
    val completeDatagram: Int,
    val videoShard: Int,
    val codecConfigurationGeneration: Long,
    val maximumVideoAccessUnitBytes: Int,
    val maximumFecPercentage: Int = 0,
) {
    init {
        require(maximumFecPercentage in 0..40) { "invalid video FEC percentage" }
        require(sessionWireId in 1..UNSIGNED_INT_MAX) {
            "sessionWireId must be a nonzero unsigned 32-bit value"
        }
        require(mediaEpoch in 1..UNSIGNED_INT_MAX) {
            "mediaEpoch must be a nonzero unsigned 32-bit value"
        }
        require(completeDatagram in MINIMUM_COMPLETE_DATAGRAM..UNSIGNED_SHORT_MAX) {
            "completeDatagram is outside the protocol range"
        }
        require(videoShard in MINIMUM_VIDEO_SHARD..MAXIMUM_VIDEO_SHARD) {
            "videoShard is outside the protocol range"
        }
        require(videoShard % VIDEO_SHARD_ALIGNMENT == 0) {
            "videoShard must be a multiple of $VIDEO_SHARD_ALIGNMENT"
        }
        require(videoShard + VIDEO_DATAGRAM_HEADER_BYTES <= completeDatagram) {
            "videoShard does not fit the completeDatagram limit"
        }
        require(codecConfigurationGeneration in 1..UNSIGNED_INT_MAX) {
            "codecConfigurationGeneration must be a nonzero unsigned 32-bit value"
        }
        require(
            maximumVideoAccessUnitBytes in
                VideoReceiveLimits.MINIMUM_ACCESS_UNIT_BYTES..VideoReceiveLimits.MAXIMUM_ACCESS_UNIT_BYTES,
        ) {
            "maximumVideoAccessUnitBytes is outside the protocol range"
        }
    }

    private companion object {
        const val UNSIGNED_INT_MAX = 0xffff_ffffL
        const val UNSIGNED_SHORT_MAX = 0xffff
        const val MINIMUM_COMPLETE_DATAGRAM = 552
        const val MINIMUM_VIDEO_SHARD = 512
        const val MAXIMUM_VIDEO_SHARD = 65_488
        const val VIDEO_SHARD_ALIGNMENT = 16
        const val VIDEO_DATAGRAM_HEADER_BYTES = 40
    }
}

/**
 * Immutable fixed-profile Opus Audio DATAGRAM receive configuration.
 *
 * <p>The protocol profile always enables both four data and two parity shards, decodes 5 ms
 * packets at 48 kHz stereo, and emits one 20 ms PCM block at a time. [maximumPacketBytes] is the
 * deterministic protocol `P_sel` derived from [completeDatagram]; two additional length-prefix
 * bytes fit its aligned coding shard by construction.
 *
 * @property sessionWireId Exact nonzero unsigned Stream Session wire identifier.
 * @property completeDatagram Exact maximum complete QUIC DATAGRAM payload.
 */
class OpusAudioReceiveConfig(
    val sessionWireId: Long,
    val completeDatagram: Int,
) {
    /** Deterministic immutable maximum meaningful Opus packet size for [completeDatagram]. */
    val maximumPacketBytes: Int = maximumPacketBytesFor(completeDatagram)

    init {
        require(sessionWireId in 1..UNSIGNED_INT_MAX) {
            "sessionWireId must be a nonzero unsigned 32-bit value"
        }
        require(completeDatagram in MINIMUM_COMPLETE_DATAGRAM..UNSIGNED_SHORT_MAX) {
            "completeDatagram is outside the Audio protocol range"
        }
    }

    internal companion object {
        const val UNSIGNED_INT_MAX = 0xffff_ffffL
        const val UNSIGNED_SHORT_MAX = 0xffff
        const val CODING_SHARD_ALIGNMENT = 16
        const val AUDIO_DATAGRAM_HEADER_BYTES = 36
        const val PACKET_LENGTH_BYTES = 2
        const val MINIMUM_COMPLETE_DATAGRAM = 552
        const val MAXIMUM_PACKET_BYTES = 1150

        /**
         * Derive protocol-v1 `P_sel` from the Client-selected complete DATAGRAM limit.
         *
         * @param completeDatagram Valid `D_ready` selected for SESSION_READY.
         * @return `min(1150, floor((D_ready - 36) / 16) * 16 - 2)`.
         */
        fun maximumPacketBytesFor(completeDatagram: Int): Int {
            require(completeDatagram in MINIMUM_COMPLETE_DATAGRAM..UNSIGNED_SHORT_MAX) {
                "completeDatagram is outside the Audio protocol range"
            }
            val codingCapacity =
                ((completeDatagram - AUDIO_DATAGRAM_HEADER_BYTES) / CODING_SHARD_ALIGNMENT) *
                    CODING_SHARD_ALIGNMENT
            return minOf(MAXIMUM_PACKET_BYTES, codingCapacity - PACKET_LENGTH_BYTES)
        }
    }
}

/**
 * Immutable, atomically installed receive state for one Stream Session generation.
 *
 * <p>Video and optional Audio receivers share the exact Stream Session and complete-DATAGRAM
 * selection. Keeping them in one value prevents a partially installed generation from becoming
 * visible across the JNI boundary.
 *
 * @property video Exact initial-profile H.264 receive configuration.
 * @property audio Exact fixed-profile Opus receive configuration, or `null` when Audio was not
 * negotiated.
 */
class MediaReceiveGenerationConfig(
    val video: VideoReceiveConfig,
    val audio: OpusAudioReceiveConfig?,
) {
    /** Exact nonzero Stream Session wire identifier owned by this generation. */
    val sessionWireId: Long = video.sessionWireId

    init {
        require(
            audio == null ||
                (
                    audio.sessionWireId == video.sessionWireId &&
                        audio.completeDatagram == video.completeDatagram
                ),
        ) {
            "Audio and Video must name the same Stream Session and DATAGRAM selection"
        }
    }
}

/**
 * Immutable sender binding for one authenticated direct-display input session.
 *
 * <p>The native transport installs this binding only after the correlated SESSION_READY success.
 * It opens no stream during configuration, so input can never be emitted as admission or 0-RTT
 * data.
 *
 * @property sessionWireId Exact nonzero active Stream Session wire identifier.
 * @property realtimeInputEnabled Must be true: direct touch is negotiated only as the atomic
 * reliable-edge and real-time-move pair.
 */
class DirectInputSendConfig(
    val sessionWireId: Long,
    val realtimeInputEnabled: Boolean,
) {
    init {
        require(sessionWireId in 1..UNSIGNED_INT_MAX) {
            "sessionWireId must be a nonzero unsigned 32-bit value"
        }
        require(realtimeInputEnabled) {
            "direct touch requires the atomic reliable-edge and real-time-move pair"
        }
    }

    private companion object {
        const val UNSIGNED_INT_MAX = 0xffff_ffffL
    }
}

/**
 * Result of beginning one per-Stream-Session Reliable Input sender transition.
 */
enum class DirectInputSenderTransition {
    /** Native rejected the request and retained the predecessor sender unchanged. */
    REJECTED,

    /** No lane was open, so the successor sender became usable synchronously. */
    READY,

    /** The predecessor lane is retiring; readiness will arrive as a transport event. */
    RETIRING,
}

/**
 * Instance-owned QUIC connection transport.
 *
 * <p>Implementations serialize callbacks but do not implement pairing, Client Proof, or the
 * application connection actor. Callers must copy event byte fields during their callback if the
 * data must outlive that callback.
 */
interface QuicTransport : Closeable {
    /** Opaque process-local generation assigned to this connection instance. */
    val generation: Long

    /**
     * Start the native connection exactly once.
     *
     * @param config Immutable connection configuration.
     * @return Whether the native backend accepted the asynchronous start.
     */
    fun start(config: QuicTransportConfig): Boolean

    /**
     * Start Streaming with one already-burned, pre-staged Early Hello attempt.
     *
     * <p>The default rejects the optional acceleration path. Production accepts this only for
     * [QuicTransportProfile.STREAMING], consumes the ticket before native ConnectionStart, and
     * never exposes these bytes to Pairing.
     *
     * @param config Exact Streaming route, profile, and Host identity pin.
     * @param attempt Volatile opaque ticket and canonical Early Hello.
     * @return Whether native startup accepted the connection attempt.
     */
    fun startWithEarlyAdmission(
        config: QuicTransportConfig,
        attempt: QuicEarlyAdmissionAttempt,
    ): Boolean = false

    /**
     * Send bytes on the protocol-v1 reliable control stream.
     *
     * <p>One send may contain at most one maximum 65,536-byte Control payload plus its 24-byte
     * canonical message envelope. This outbound bound does not relax the transport's per-callback
     * receive limit.
     *
     * @param data Bytes copied before entering native code.
     * @param fin Whether this send closes the local side of the stream.
     * @param tag Opaque caller tag returned by [QuicTransportEvent.Stream0SendComplete]. It must
     * remain unique until that completion is received.
     * @return Whether the bounded Kotlin send ledger and native backend accepted the send.
     */
    fun sendStream0(
        data: ByteArray,
        fin: Boolean,
        tag: Long,
    ): Boolean

    /**
     * Publish streams after the connection actor has completed admission.
     *
     * @return Whether the native backend accepted promotion.
     */
    fun promote(): Boolean

    /**
     * Atomically install the first receive generation before initial SESSION_READY.
     *
     * <p>This operation succeeds exactly once after Streaming admission promotion. No Video or
     * Audio receiver from [config] becomes visible unless the entire generation is ready.
     *
     * @param config Exact initial Stream Session media selection.
     * @return Whether the generation became the active native receive generation.
     */
    fun installInitialMediaReceiveGeneration(config: MediaReceiveGenerationConfig): Boolean = false

    /**
     * Atomically install one dormant successor receive generation before replacement commit.
     *
     * <p>The active predecessor remains unchanged. Successor callbacks are tagged with their exact
     * wire ID so the connection actor can defer them until correlated commit success.
     *
     * @param config Exact prepared successor media selection.
     * @return Whether the sole prepared generation was installed.
     */
    fun prepareMediaReceiveGeneration(config: MediaReceiveGenerationConfig): Boolean = false

    /**
     * Promote the exact prepared generation and retire its active predecessor atomically.
     *
     * @param sessionWireId Exact prepared successor wire identifier.
     * @return Whether native performed the promotion.
     */
    fun promotePreparedMediaReceiveGeneration(sessionWireId: Long): Boolean = false

    /**
     * Destroy the exact prepared generation without changing the active predecessor.
     *
     * @param sessionWireId Exact prepared successor wire identifier.
     * @return Whether native cancelled the prepared generation.
     */
    fun cancelPreparedMediaReceiveGeneration(sessionWireId: Long): Boolean = false

    /**
     * Drop retained Video and Audio state for one exact active generation.
     *
     * <p>This is used only when an initial or replacement readiness request is legally retried.
     *
     * @param sessionWireId Exact active receive-generation wire identifier.
     * @return Whether both configured receivers were reset.
     */
    fun resetActiveMediaReceiveGeneration(sessionWireId: Long): Boolean = false

    /**
     * Bind the sole post-SESSION_READY Reliable Input Lane and input DATAGRAM sender.
     *
     * <p>When real-time input is enabled, configuration succeeds only after QUIC DATAGRAM sending
     * is negotiated with capacity for the exact 40-byte TOUCH_MOVE record.
     *
     * @param config Exact active session identity and negotiated real-time capability.
     * @return Whether the sender became active exactly once.
     */
    fun configureDirectInputSender(config: DirectInputSendConfig): Boolean

    /**
     * Fence one exact predecessor sender and bind a fresh successor input generation.
     *
     * <p>If the predecessor never opened its Reliable Input Lane, native can replace the binding
     * synchronously. Otherwise it gracefully retires the old lane before enabling a fresh lane
     * with the next client-unidirectional stream ID. No input send is accepted while retiring.
     *
     * @param predecessorSessionWireId Exact currently active predecessor wire identifier.
     * @param config Exact successor session identity and real-time input capability.
     * @return Rejected, synchronously ready, or asynchronously retiring disposition.
     */
    fun replaceDirectInputSender(
        predecessorSessionWireId: Long,
        config: DirectInputSendConfig,
    ): DirectInputSenderTransition = DirectInputSenderTransition.REJECTED

    /**
     * Send one complete preface-free INPUT_RELIABLE notification.
     *
     * <p>The transport prepends the Reliable Input Lane preface exactly once, on the first
     * accepted notification. Rejection means no bytes from this notification were queued.
     *
     * @param frame Canonical message envelope and payload copied synchronously.
     * @return Whether native retained the complete reliable notification.
     */
    fun sendDirectInputReliable(frame: ByteArray): Boolean

    /**
     * Send one complete canonical real-time input DATAGRAM.
     *
     * @param datagram Exact POINTER_ABSOLUTE or TOUCH_MOVE DATAGRAM.
     * @return Whether the negotiated native DATAGRAM sender retained the payload.
     */
    fun sendDirectInputDatagram(datagram: ByteArray): Boolean

    /**
     * Send one complete canonical real-time MIC DATAGRAM carrying one opus frame.
     *
     * @param datagram Complete common header plus opus payload.
     * @return Whether the negotiated native DATAGRAM sender retained the payload.
     */
    fun sendDirectMicDatagram(datagram: ByteArray): Boolean

    /**
     * Close and release this connection with an application error code.
     *
     * <p>This operation is idempotent. Its first invocation invalidates every queued callback,
     * requests native shutdown, and releases the Java owner's native reference.
     *
     * @param appCode Unsigned QUIC application error code in the 62-bit varint range.
     */
    fun close(appCode: Long)
}

/**
 * Consumes serialized transport events.
 */
fun interface QuicTransportListener {
    /**
     * Handle one transport event on the connection's bounded callback thread.
     *
     * <p>Byte-valued event accessors return copies. The event's internal buffers are overwritten
     * immediately after this method returns. Any non-fatal exception escaping this method
     * fail-closes and releases the transport; [VirtualMachineError] and [ThreadDeath] are
     * rethrown after owned event buffers are cleared.
     *
     * @param event Event carrying its connection generation and native submission sequence.
     */
    fun onEvent(event: QuicTransportEvent)
}

/**
 * One native transport event, ordered by a per-connection sequence.
 *
 * @property generation Process-local connection generation.
 * @property eventSeq Native-assigned sequence, starting at one and shared by every event type.
 */
sealed class QuicTransportEvent(
    val generation: Long,
    val eventSeq: Long,
) {
    /**
     * The regular TLS handshake completed and the exact Host pin matched.
     *
     * @param generation Process-local connection generation.
     * @param eventSeq Native event sequence.
     * @param exporter Exact 32-byte regular TLS exporter.
     * @param peerSpkiSha256 Exact expected 32-byte Host identity. A full handshake observes and
     * matches it through certificate validation; a resumed handshake authenticates its bound PSK.
     * @property resumed Whether TLS authenticated through the offered Host-bound PSK.
     */
    class HandshakeComplete internal constructor(
        generation: Long,
        eventSeq: Long,
        exporter: ByteArray,
        peerSpkiSha256: ByteArray,
        val resumed: Boolean = false,
    ) : QuicTransportEvent(generation, eventSeq) {
        private val exporterBytes = exporter
        private val peerSpkiBytes = peerSpkiSha256

        /**
         * Copy the regular TLS exporter for immediate admission work.
         *
         * @return Independently owned 32-byte exporter.
         */
        fun copyExporter(): ByteArray = exporterBytes.clone()

        /**
         * Copy the Host SPKI digest observed by native TLS validation.
         *
         * @return Independently owned 32-byte SHA-256 digest.
         */
        fun copyPeerSpkiSha256(): ByteArray = peerSpkiBytes.clone()

        override fun clear() {
            Arrays.fill(exporterBytes, 0.toByte())
            Arrays.fill(peerSpkiBytes, 0.toByte())
        }

        override val ownedByteCount: Int
            get() = exporterBytes.size + peerSpkiBytes.size
    }

    /**
     * One opaque TLS ticket received after handshake completion.
     *
     * <p>The event carries no durable application authority. A Streaming actor may move it into
     * the process ticket store only after exporter Proof plus CLIENT_HELLO admission reaches
     * READY.
     *
     * @param generation Process-local connection generation.
     * @param eventSeq Native event sequence shared with every transport event.
     * @param ticket Nonempty bounded opaque quiche ticket.
     */
    class ResumptionTicket internal constructor(
        generation: Long,
        eventSeq: Long,
        ticket: ByteArray,
    ) : QuicTransportEvent(generation, eventSeq) {
        private var ticketBytes = ticket

        /** Copy the opaque ticket without transferring callback ownership. */
        fun copyTicket(): ByteArray =
            synchronized(this) {
                ticketBytes.clone()
            }

        /** Transfer the sole callback-owned ticket to the in-module actor. */
        internal fun takeTicket(): ByteArray =
            synchronized(this) {
                val owned = ticketBytes
                ticketBytes = ByteArray(0)
                owned
            }

        override fun clear() {
            synchronized(this) {
                Arrays.fill(ticketBytes, 0.toByte())
            }
        }

        override val ownedByteCount: Int
            get() =
                synchronized(this) {
                    ticketBytes.size
                }
    }

    class CursorRecord internal constructor(
        generation: Long,
        eventSeq: Long,
        record: SequencedCursorUpdate,
        encodedSize: Int,
    ) : QuicTransportEvent(generation, eventSeq) {
        override val ownedByteCount = if (record.update.shape == null) 0 else encodedSize
        private var retained: SequencedCursorUpdate? = record

        internal fun delivery(task: Runnable) = CursorEventQueue.delivery(checkNotNull(retained), task)

        fun take(): SequencedCursorUpdate = checkNotNull(retained).also { retained = null }

        override fun clear() {
            retained?.update?.shape?.bgra?.fill(0)
            retained = null
        }
    }

    /**
     * Bytes received on the protocol-v1 reliable control stream.
     *
     * @param generation Process-local connection generation.
     * @param eventSeq Native event sequence.
     * @param offset Absolute stream byte offset.
     * @param data Contiguous bytes at [offset].
     * @property fin Whether the peer closed its side of the stream after these bytes.
     * @property earlyData Whether quiche received these bytes as TLS early data.
     */
    class Stream0Data internal constructor(
        generation: Long,
        eventSeq: Long,
        val offset: Long,
        data: ByteArray,
        val fin: Boolean,
        val earlyData: Boolean,
    ) : QuicTransportEvent(generation, eventSeq) {
        private val streamBytes = data

        /**
         * Copy the received stream bytes.
         *
         * @return Independently owned stream data.
         */
        fun copyData(): ByteArray = streamBytes.clone()

        override fun clear() {
            Arrays.fill(streamBytes, 0.toByte())
        }

        override val ownedByteCount: Int
            get() = streamBytes.size
    }

    /**
     * One complete, reassembled H.264 Annex-B access unit.
     *
     * @param generation Process-local connection generation.
     * @param eventSeq Native event sequence assigned only after complete reassembly.
     * @param accessUnit Nonempty independently owned Annex-B bytes.
     * @property sessionWireId Exact receive generation that produced this access unit.
     * @property keyFrame Whether the Host marked every shard as independently decodable.
     * @property frameId Nonzero protocol frame identifier.
     * @property codecConfigurationGeneration Exact active codec configuration generation.
     */
    class VideoAccessUnit internal constructor(
        generation: Long,
        eventSeq: Long,
        accessUnit: ByteArray,
        val sessionWireId: Long,
        val keyFrame: Boolean,
        val frameId: Long,
        val codecConfigurationGeneration: Long,
    ) : QuicTransportEvent(generation, eventSeq) {
        private var accessUnitBytes = accessUnit

        /**
         * Copy the complete Annex-B access unit.
         *
         * @return Independently owned access-unit bytes.
         */
        fun copyAccessUnit(): ByteArray =
            synchronized(this) {
                accessUnitBytes.clone()
            }

        /**
         * Transfer the sole callback-owned access unit to the in-module actor.
         *
         * @return Original access-unit array, or empty after a prior transfer.
         */
        internal fun takeAccessUnit(): ByteArray =
            synchronized(this) {
                val owned = accessUnitBytes
                accessUnitBytes = ByteArray(0)
                owned
            }

        override fun clear() {
            synchronized(this) {
                Arrays.fill(accessUnitBytes, 0.toByte())
            }
        }

        override val ownedByteCount: Int
            get() =
                synchronized(this) {
                    accessUnitBytes.size
                }
    }

    /**
     * The bounded native reassembler requires one coalesced fresh-key-frame request.
     *
     * @param generation Process-local connection generation.
     * @param eventSeq Native event sequence assigned only for the first recovery notification.
     * @property sessionWireId Exact receive generation that requires recovery.
     * @property reason Exact bounded-reassembly recovery reason.
     */
    class VideoRecoveryRequired internal constructor(
        generation: Long,
        eventSeq: Long,
        val sessionWireId: Long,
        val reason: QuicVideoRecoveryReason,
    ) : QuicTransportEvent(generation, eventSeq) {
        override fun clear() = Unit

        override val ownedByteCount: Int
            get() = 0
    }

    /**
     * One ordered 20 ms fixed-profile Opus decode result.
     *
     * @param generation Process-local connection generation.
     * @param eventSeq Native event sequence shared with every Control and Video event.
     * @param interleavedPcm Exact 48 kHz signed stereo PCM values; ownership transfers here.
     * @property sessionWireId Exact receive generation that produced this PCM block.
     * @property firstPcmSampleIndex First per-channel sample index represented by this block.
     * @property recoveredPacketCount Number of its four packets reconstructed from parity.
     * @property concealedPacketCount Number of its four 5 ms intervals decoded with Opus PLC.
     */
    class AudioPcmBlock internal constructor(
        generation: Long,
        eventSeq: Long,
        interleavedPcm: ShortArray,
        val sessionWireId: Long,
        val firstPcmSampleIndex: Long,
        val recoveredPacketCount: Int,
        val concealedPacketCount: Int,
    ) : QuicTransportEvent(generation, eventSeq) {
        private var pcmValues = interleavedPcm

        /**
         * Copy the complete interleaved PCM block.
         *
         * @return Independently owned signed stereo PCM values.
         */
        fun copyInterleavedPcm(): ShortArray =
            synchronized(this) {
                pcmValues.clone()
            }

        /**
         * Transfer the sole callback-owned PCM block to an in-module consumer.
         *
         * @return Original PCM array, or empty after a prior transfer.
         */
        internal fun takeInterleavedPcm(): ShortArray =
            synchronized(this) {
                val owned = pcmValues
                pcmValues = ShortArray(0)
                owned
            }

        override fun clear() {
            synchronized(this) {
                Arrays.fill(pcmValues, 0.toShort())
            }
        }

        override val ownedByteCount: Int
            get() =
                synchronized(this) {
                    Math.multiplyExact(pcmValues.size, Short.SIZE_BYTES)
                }
    }

    /**
     * One asynchronously retired predecessor Reliable Input Lane exposed its successor sender.
     *
     * @property sessionWireId Exact successor Stream Session wire identifier now ready for input.
     */
    class DirectInputSenderReady internal constructor(
        generation: Long,
        eventSeq: Long,
        val sessionWireId: Long,
    ) : QuicTransportEvent(generation, eventSeq) {
        override fun clear() = Unit

        override val ownedByteCount: Int
            get() = 0
    }

    /**
     * Native completion for one previously accepted reliable-stream send.
     *
     * @property tag Opaque caller tag supplied to [QuicTransport.sendStream0].
     * @property status Stable [QuicNativeStatus] value.
     */
    class Stream0SendComplete internal constructor(
        generation: Long,
        eventSeq: Long,
        val tag: Long,
        val status: Int,
    ) : QuicTransportEvent(generation, eventSeq) {
        override fun clear() = Unit

        override val ownedByteCount: Int
            get() = 0
    }

    /**
     * The native connection reached its terminal state.
     *
     * @property status Stable [QuicNativeStatus] value.
     * @property appCode Peer or local QUIC application error code.
     */
    class Closed internal constructor(
        generation: Long,
        eventSeq: Long,
        val status: Int,
        val appCode: Long,
    ) : QuicTransportEvent(generation, eventSeq) {
        override fun clear() = Unit

        override val ownedByteCount: Int
            get() = 0
    }

    /**
     * Overwrite every byte buffer owned by this event.
     */
    internal abstract fun clear()

    /**
     * Number of array payload bytes retained until delivery or discard.
     */
    internal abstract val ownedByteCount: Int
}

/**
 * Stable status values crossing the Artemis native QUIC boundary.
 */
object QuicNativeStatus {
    /** Operation completed successfully. */
    const val SUCCESS: Int = 0

    /** quiche or a local transport operation failed without a more specific stable category. */
    const val TRANSPORT_FAILURE: Int = -1

    /** The peer certificate did not match the expected Host SPKI digest. */
    const val HOST_IDENTITY_MISMATCH: Int = -2

    /** TLS negotiation or exporter capture failed. */
    const val TLS_FAILURE: Int = -3

    /** Protocol framing, ordering, or admission invariants failed. */
    const val PROTOCOL_FAILURE: Int = -4

    /** Work was cancelled during connection shutdown. */
    const val CANCELLED: Int = -5
}
