package com.limelight.nvstream.quic

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Exercises bounded post-READY Control framing without JNI or Android dependencies.
 */
class StreamingControlFrameAssemblerTest {
    /**
     * Verifies every two-fragment split produces the same one complete frame.
     */
    @Test
    fun acceptsEveryFragmentBoundary() {
        val frame = responseFrame(0x0200, 3, byteArrayOf(1, 2, 3, 4, 5))
        for (split in 0..frame.size) {
            val assembler = StreamingControlFrameAssembler(INITIAL_OFFSET, 64)
            val observed = ArrayList<ByteArray>()
            if (split > 0) {
                assembler.accept(
                    INITIAL_OFFSET,
                    frame.copyOfRange(0, split),
                    false,
                ) { _, _, bytes -> observed.add(bytes.clone()) }
            }
            if (split < frame.size) {
                assembler.accept(
                    INITIAL_OFFSET + split,
                    frame.copyOfRange(split, frame.size),
                    true,
                ) { _, _, bytes -> observed.add(bytes.clone()) }
            } else {
                assembler.accept(
                    INITIAL_OFFSET + split,
                    ByteArray(0),
                    true,
                ) { _, _, bytes -> observed.add(bytes.clone()) }
            }

            assertEquals("split $split", 1, observed.size)
            assertArrayEquals("split $split", frame, observed.single())
        }
    }

    /**
     * Verifies bytewise fragmentation and coalesced frames retain exact offsets and envelopes.
     */
    @Test
    fun acceptsBytewiseAndCoalescedFrames() {
        val first = responseFrame(0x0200, 3, byteArrayOf(9, 8))
        val second = responseFrame(0x0002, 4, ByteArray(0))
        val combined = first + second
        val assembler = StreamingControlFrameAssembler(INITIAL_OFFSET, 64)
        val observed = ArrayList<ObservedFrame>()

        for (index in combined.indices) {
            assembler.accept(
                INITIAL_OFFSET + index,
                byteArrayOf(combined[index]),
                index == combined.lastIndex,
            ) { offset, envelope, bytes ->
                observed.add(ObservedFrame(offset, envelope, bytes.clone()))
            }
        }

        assertEquals(2, observed.size)
        assertEquals(INITIAL_OFFSET, observed[0].offset)
        assertEquals(0x0200, observed[0].envelope.messageType)
        assertEquals(2, observed[0].envelope.payloadLength)
        assertEquals(3L, observed[0].envelope.correlationId)
        assertArrayEquals(first, observed[0].bytes)
        assertEquals(INITIAL_OFFSET + first.size, observed[1].offset)
        assertEquals(0x0002, observed[1].envelope.messageType)
        assertEquals(0, observed[1].envelope.payloadLength)
        assertEquals(4L, observed[1].envelope.correlationId)
        assertArrayEquals(second, observed[1].bytes)
    }

    /**
     * Verifies the negotiated maximum payload and exact maximum complete frame are accepted.
     */
    @Test
    fun acceptsExactMaximumFrame() {
        val payload = ByteArray(MAXIMUM_PAYLOAD) { (it and 0xff).toByte() }
        val frame = responseFrame(0x0200, 3, payload)
        val assembler = StreamingControlFrameAssembler(INITIAL_OFFSET, MAXIMUM_PAYLOAD)
        var observedSize = 0

        assembler.accept(INITIAL_OFFSET, frame, true) { _, envelope, bytes ->
            assertEquals(MAXIMUM_PAYLOAD, envelope.payloadLength)
            observedSize = bytes.size
        }

        assertEquals(24 + MAXIMUM_PAYLOAD, observedSize)
    }

    /**
     * Verifies gaps, overlaps, and absolute-offset overflow fail before consuming bytes.
     */
    @Test
    fun rejectsNonContiguousAndOverflowingOffsets() {
        val frame = responseFrame(0x0200, 3, byteArrayOf(1))
        assertThrows(IllegalArgumentException::class.java) {
            StreamingControlFrameAssembler(INITIAL_OFFSET, 64)
                .accept(INITIAL_OFFSET + 1, frame, false, ::ignoreFrame)
        }

        val overlap = StreamingControlFrameAssembler(INITIAL_OFFSET, 64)
        overlap.accept(
            INITIAL_OFFSET,
            frame.copyOfRange(0, 4),
            false,
            ::ignoreFrame,
        )
        assertThrows(IllegalArgumentException::class.java) {
            overlap.accept(
                INITIAL_OFFSET + 3,
                frame.copyOfRange(4, frame.size),
                false,
                ::ignoreFrame,
            )
        }

        assertThrows(IllegalArgumentException::class.java) {
            StreamingControlFrameAssembler(Long.MAX_VALUE - 1, 64)
                .accept(Long.MAX_VALUE - 1, byteArrayOf(1, 2), false, ::ignoreFrame)
        }
    }

    /**
     * Verifies declared payload limits are checked as soon as the header completes.
     */
    @Test
    fun rejectsPayloadAboveNegotiatedOrProtocolLimit() {
        val oversized = responseFrame(0x0200, 3, ByteArray(65))
        assertThrows(IllegalStateException::class.java) {
            StreamingControlFrameAssembler(INITIAL_OFFSET, 64)
                .accept(INITIAL_OFFSET, oversized, false, ::ignoreFrame)
        }
        assertThrows(IllegalArgumentException::class.java) {
            StreamingControlFrameAssembler(INITIAL_OFFSET, MAXIMUM_PAYLOAD + 1)
        }
    }

    /**
     * Verifies magic, type, flags, status, and correlation header invariants fail closed.
     */
    @Test
    fun rejectsMalformedOrNonSuccessEnvelope() {
        val valid = responseFrame(0x0200, 3, ByteArray(0))
        val mutations =
            listOf(
                mutateInt(valid, 0, 0),
                mutateShort(valid, 6, 2),
                mutateShort(valid, 6, 5),
                mutateInt(valid, 12, 1),
                mutateLong(valid, 16, 0),
            )

        for ((index, malformed) in mutations.withIndex()) {
            assertThrows("mutation $index", IllegalStateException::class.java) {
                StreamingControlFrameAssembler(INITIAL_OFFSET, 64)
                    .accept(INITIAL_OFFSET, malformed, false, ::ignoreFrame)
            }
        }
    }

    /**
     * Verifies FIN is legal only at a frame boundary and permanently fences later input.
     */
    @Test
    fun rejectsPartialOrRepeatedFin() {
        val frame = responseFrame(0x0200, 3, byteArrayOf(1, 2))
        assertThrows(IllegalStateException::class.java) {
            StreamingControlFrameAssembler(INITIAL_OFFSET, 64)
                .accept(
                    INITIAL_OFFSET,
                    frame.copyOfRange(0, frame.lastIndex),
                    true,
                    ::ignoreFrame,
                )
        }

        val complete = StreamingControlFrameAssembler(INITIAL_OFFSET, 64)
        complete.accept(INITIAL_OFFSET, frame, true, ::ignoreFrame)
        assertThrows(IllegalStateException::class.java) {
            complete.accept(
                INITIAL_OFFSET + frame.size,
                responseFrame(0x0002, 4, ByteArray(0)),
                false,
                ::ignoreFrame,
            )
        }
    }

    /**
     * Verifies explicit cleanup also fences future data.
     */
    @Test
    fun clearRejectsFutureInput() {
        val assembler = StreamingControlFrameAssembler(INITIAL_OFFSET, 64)
        val frame = responseFrame(0x0200, 3, byteArrayOf(1))
        assembler.accept(
            INITIAL_OFFSET,
            frame.copyOfRange(0, 12),
            false,
            ::ignoreFrame,
        )
        assembler.clear()

        assertThrows(IllegalStateException::class.java) {
            assembler.accept(
                INITIAL_OFFSET + 12,
                frame.copyOfRange(12, frame.size),
                false,
                ::ignoreFrame,
            )
        }
    }

    private data class ObservedFrame(
        val offset: Long,
        val envelope: StreamingControlEnvelope,
        val bytes: ByteArray,
    )

    private companion object {
        const val INITIAL_OFFSET = 122L
        const val MAXIMUM_PAYLOAD = 65_536

        fun responseFrame(
            messageType: Int,
            correlationId: Long,
            payload: ByteArray,
        ): ByteArray =
            ByteBuffer
                .allocate(24 + payload.size)
                .order(ByteOrder.BIG_ENDIAN)
                .putInt(0x53514d31)
                .putShort(messageType.toShort())
                .putShort(1)
                .putInt(payload.size)
                .putInt(0)
                .putLong(correlationId)
                .put(payload)
                .array()

        fun mutateShort(
            source: ByteArray,
            offset: Int,
            value: Int,
        ): ByteArray =
            source.clone().also {
                ByteBuffer.wrap(it).order(ByteOrder.BIG_ENDIAN).putShort(offset, value.toShort())
            }

        fun mutateInt(
            source: ByteArray,
            offset: Int,
            value: Int,
        ): ByteArray =
            source.clone().also {
                ByteBuffer.wrap(it).order(ByteOrder.BIG_ENDIAN).putInt(offset, value)
            }

        fun mutateLong(
            source: ByteArray,
            offset: Int,
            value: Long,
        ): ByteArray =
            source.clone().also {
                ByteBuffer.wrap(it).order(ByteOrder.BIG_ENDIAN).putLong(offset, value)
            }

        fun ignoreFrame(
            offset: Long,
            envelope: StreamingControlEnvelope,
            bytes: ByteArray,
        ) {
            check(offset >= 0)
            check(envelope.messageType > 0)
            check(bytes.isNotEmpty())
        }
    }
}
