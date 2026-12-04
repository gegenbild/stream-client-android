package com.limelight.nvstream.quic.input

import com.limelight.nvstream.jni.ProtocolV1Bridge

/**
 * Stable disposition of one direct-display input update.
 */
enum class DirectDisplayInputSubmitResult {
    /** The exact reliable record or DATAGRAM was retained by native transport. */
    ACCEPTED,

    /** The actor retained the predecessor's final button state while display commit is pending. */
    DEFERRED_BUTTON,

    /** A coalescible current position was not retained and may be replaced by newer state. */
    DROPPED,

    /** SESSION_READY has not yet activated the authenticated input sender. */
    NOT_READY,

    /** A required lifecycle edge or local codec operation failed and the connection is closing. */
    FAILED,
}

/** One normalized absolute pointer position over the complete unsigned 16-bit wire range. */
data class DirectDisplayPointerPosition(
    val normalizedX: Int,
    val normalizedY: Int,
) {
    init {
        require(normalizedX in 0..0xffff) {
            "normalizedX must fit an unsigned 16-bit integer"
        }
        require(normalizedY in 0..0xffff) {
            "normalizedY must fit an unsigned 16-bit integer"
        }
    }
}

/** Canonical physical pointer button. */
enum class DirectDisplayPointerButton(
    internal val wireValue: Int,
) {
    LEFT(1),
    MIDDLE(2),
    RIGHT(3),
    X1(4),
    X2(5),
}

/** One mouse update submitted through the shared input sequence. A null position leaves the compositor cursor in place. */
sealed interface DirectDisplayPointerUpdate {
    val position: DirectDisplayPointerPosition?

    /** Coalescible current cursor position. */
    data class Move(
        override val position: DirectDisplayPointerPosition,
    ) : DirectDisplayPointerUpdate

    /** Captured movement in relative device units, ordered with button and wheel events. */
    data class Delta(val dx: Int, val dy: Int) : DirectDisplayPointerUpdate {
        override val position: DirectDisplayPointerPosition? get() = null
        init {
            require(dx != 0 || dy != 0)
        }
    }

    /** Displacement in signed Q16.16 fractions of the full video View on each axis. */
    data class ViewDelta(val dx: Int, val dy: Int) : DirectDisplayPointerUpdate {
        override val position: DirectDisplayPointerPosition? get() = null
        init {
            require(dx != 0 || dy != 0)
        }
    }

    /** Reliable physical-button edge. */
    data class Button(
        override val position: DirectDisplayPointerPosition?,
        val button: DirectDisplayPointerButton,
        val pressed: Boolean,
        /** Local ownership fence; the reliable lane carries the session identity on the wire. */
        val sessionWireId: Long? = null,
    ) : DirectDisplayPointerUpdate

    /**
     * Reliable high-resolution wheel update.
     *
     * <p>One wheel detent is 120 units. At least one signed 16-bit axis must be nonzero.
     */
    data class Scroll(
        override val position: DirectDisplayPointerPosition?,
        val vertical: Int,
        val horizontal: Int,
    ) : DirectDisplayPointerUpdate {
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
     * Encode one coalescible current absolute pointer position.
     */
    fun encodePointerMoveDatagram(
        sessionWireId: Long,
        inputSequence: Long,
        position: DirectDisplayPointerPosition,
    ): ByteArray

    fun encodePointerDelta(inputSequence: Long, update: DirectDisplayPointerUpdate.Delta): ByteArray

    fun encodeViewPointerDelta(inputSequence: Long, update: DirectDisplayPointerUpdate.ViewDelta): ByteArray

    /**
     * Encode one reliable positioned pointer-button edge.
     */
    fun encodeReliablePointerButton(
        inputSequence: Long,
        update: DirectDisplayPointerUpdate.Button,
    ): ByteArray

    /**
     * Encode one reliable positioned high-resolution pointer-scroll update.
     */
    fun encodeReliablePointerScroll(
        inputSequence: Long,
        update: DirectDisplayPointerUpdate.Scroll,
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

    override fun encodePointerMoveDatagram(
        sessionWireId: Long,
        inputSequence: Long,
        position: DirectDisplayPointerPosition,
    ): ByteArray =
        ProtocolV1Bridge.encodeDirectInputPointerAbsolute(
            sessionWireId,
            inputSequence,
            position.normalizedX,
            position.normalizedY,
        )

    override fun encodePointerDelta(inputSequence: Long, update: DirectDisplayPointerUpdate.Delta): ByteArray =
        ProtocolV1Bridge.encodeDirectInputPointerDelta(inputSequence, update.dx, update.dy)

    override fun encodeViewPointerDelta(inputSequence: Long, update: DirectDisplayPointerUpdate.ViewDelta): ByteArray =
        ProtocolV1Bridge.encodeDirectInputViewPointerDelta(inputSequence, update.dx, update.dy)

    override fun encodeReliablePointerButton(
        inputSequence: Long,
        update: DirectDisplayPointerUpdate.Button,
    ): ByteArray {
        val position = update.position ?: return ProtocolV1Bridge.encodeDirectInputCapturedButton(
            inputSequence, update.button.wireValue, update.pressed,
        )
        return ProtocolV1Bridge.encodeDirectInputPointerButton(
            inputSequence, position.normalizedX, position.normalizedY, update.button.wireValue, update.pressed,
        )
    }

    override fun encodeReliablePointerScroll(
        inputSequence: Long,
        update: DirectDisplayPointerUpdate.Scroll,
    ): ByteArray {
        val position = update.position ?: return ProtocolV1Bridge.encodeDirectInputPointerScroll(
            inputSequence, update.vertical, update.horizontal,
        )
        return ProtocolV1Bridge.encodeDirectInputPointerScrollAt(
            inputSequence, position.normalizedX, position.normalizedY, update.vertical, update.horizontal,
        )
    }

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
