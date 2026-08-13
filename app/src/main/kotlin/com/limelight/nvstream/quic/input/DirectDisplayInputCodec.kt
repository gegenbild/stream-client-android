package com.limelight.nvstream.quic.input

import com.limelight.nvstream.jni.ProtocolV1Bridge

/**
 * Stable disposition of one direct-display input update.
 */
enum class DirectDisplayInputSubmitResult {
    /** The exact reliable record or DATAGRAM was retained by native transport. */
    ACCEPTED,

    /** A coalescible MOVE was not retained and may be replaced by a newer state. */
    DROPPED,

    /** SESSION_READY has not yet activated the authenticated input sender. */
    NOT_READY,

    /** A required lifecycle edge or local codec operation failed and the connection is closing. */
    FAILED,
}

/**
 * One additive high-resolution pointer-scroll update in canonical wheel units.
 *
 * <p>One wheel detent is 120 units. At least one signed 16-bit axis must be nonzero.
 */
data class DirectDisplayScrollUpdate(
    val vertical: Int,
    val horizontal: Int,
) {
    init {
        require(vertical in Short.MIN_VALUE..Short.MAX_VALUE) {
            "vertical must fit a signed 16-bit integer"
        }
        require(horizontal in Short.MIN_VALUE..Short.MAX_VALUE) {
            "horizontal must fit a signed 16-bit integer"
        }
        require(vertical != 0 || horizontal != 0) {
            "a pointer-scroll update must move at least one axis"
        }
    }
}

/**
 * Canonical wire-codec boundary for direct-display input.
 *
 * <p>The connection actor owns the shared input sequence. Implementations return a newly owned
 * complete frame suitable for the exact QUIC lane.
 */
internal interface DirectDisplayInputCodec {
    /**
     * Encode one reliable physical-keyboard edge.
     *
     * @param inputSequence Nonzero unsigned 32-bit shared input sequence.
     * @param update Immutable USB HID edge and post-edge modifier snapshot.
     * @return Complete preface-free INPUT_RELIABLE notification.
     */
    fun encodeReliableKeyEdge(
        inputSequence: Long,
        update: DirectDisplayKeyUpdate,
    ): ByteArray

    /**
     * Encode one reliable additive high-resolution pointer-scroll update.
     *
     * @param inputSequence Nonzero unsigned 32-bit shared input sequence.
     * @param update Immutable signed wheel deltas.
     * @return Complete preface-free INPUT_RELIABLE notification.
     */
    fun encodeReliablePointerScroll(
        inputSequence: Long,
        update: DirectDisplayScrollUpdate,
    ): ByteArray

    /**
     * Encode one reliable touch lifecycle edge.
     *
     * @param inputSequence Nonzero unsigned 32-bit shared input sequence.
     * @param update DOWN, UP, or CANCEL update.
     * @return Complete preface-free INPUT_RELIABLE notification.
     */
    fun encodeReliableTouchEdge(
        inputSequence: Long,
        update: DirectDisplayTouchUpdate,
    ): ByteArray

    /**
     * Encode one coalescible current touch state.
     *
     * @param sessionWireId Exact nonzero active Stream Session identifier.
     * @param inputSequence Nonzero unsigned 32-bit shared input sequence.
     * @param contact Current MOVE contact.
     * @return Complete canonical real-time input DATAGRAM.
     */
    fun encodeTouchMoveDatagram(
        sessionWireId: Long,
        inputSequence: Long,
        contact: DirectDisplayTouchContact,
    ): ByteArray
}

/**
 * Production codec backed by the shared moonlight-common-c implementation.
 */
internal object NativeDirectDisplayInputCodec : DirectDisplayInputCodec {
    override fun encodeReliableKeyEdge(
        inputSequence: Long,
        update: DirectDisplayKeyUpdate,
    ): ByteArray =
        ProtocolV1Bridge.encodeDirectInputKeyEdge(
            inputSequence,
            update.usagePage,
            update.usage,
            update.pressed,
            update.modifiers,
        )

    override fun encodeReliablePointerScroll(
        inputSequence: Long,
        update: DirectDisplayScrollUpdate,
    ): ByteArray =
        ProtocolV1Bridge.encodeDirectInputPointerScroll(
            inputSequence,
            update.vertical,
            update.horizontal,
        )

    override fun encodeReliableTouchEdge(
        inputSequence: Long,
        update: DirectDisplayTouchUpdate,
    ): ByteArray {
        val event =
            when (update.phase) {
                DirectDisplayTouchPhase.DOWN -> TOUCH_EVENT_DOWN
                DirectDisplayTouchPhase.UP -> TOUCH_EVENT_UP
                DirectDisplayTouchPhase.CANCEL -> TOUCH_EVENT_CANCEL
                DirectDisplayTouchPhase.MOVE -> {
                    throw IllegalArgumentException("MOVE belongs on the input DATAGRAM channel")
                }
            }
        return ProtocolV1Bridge.encodeDirectInputTouchEdge(
            inputSequence,
            update.contact.contactId,
            event,
            update.contact.normalizedX,
            update.contact.normalizedY,
            update.contact.normalizedPressure,
            update.contact.normalizedMajor,
            update.contact.normalizedMinor,
            update.contact.rotationCentidegrees,
        )
    }

    override fun encodeTouchMoveDatagram(
        sessionWireId: Long,
        inputSequence: Long,
        contact: DirectDisplayTouchContact,
    ): ByteArray =
        ProtocolV1Bridge.encodeDirectInputTouchMove(
            sessionWireId,
            inputSequence,
            contact.contactId,
            contact.normalizedX,
            contact.normalizedY,
            contact.normalizedPressure,
            contact.normalizedMajor,
            contact.normalizedMinor,
            contact.rotationCentidegrees,
        )

    private const val TOUCH_EVENT_DOWN = 1
    private const val TOUCH_EVENT_UP = 2
    private const val TOUCH_EVENT_CANCEL = 3
}
