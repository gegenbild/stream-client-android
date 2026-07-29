package com.limelight.nvstream.quic.transport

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
     * @param peerSpkiSha256 Exact 32-byte digest observed and matched by native TLS validation.
     */
    class HandshakeComplete internal constructor(
        generation: Long,
        eventSeq: Long,
        exporter: ByteArray,
        peerSpkiSha256: ByteArray,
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
     * Bytes received on the protocol-v1 reliable control stream.
     *
     * @param generation Process-local connection generation.
     * @param eventSeq Native event sequence.
     * @param offset Absolute stream byte offset.
     * @param data Contiguous bytes at [offset].
     * @property fin Whether the peer closed its side of the stream after these bytes.
     * @property earlyData Whether MsQuic received these bytes as TLS early data.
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
     * Number of byte-array payload bytes retained until delivery or discard.
     */
    internal abstract val ownedByteCount: Int
}

/**
 * Stable status values crossing the Artemis native QUIC boundary.
 */
object QuicNativeStatus {
    /** Operation completed successfully. */
    const val SUCCESS: Int = 0

    /** MsQuic or a local transport operation failed without a more specific stable category. */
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
