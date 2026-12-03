package com.limelight.nvstream.quic

import java.nio.ByteBuffer

/** Source pixels and optional new premultiplied BGRA bitmap from the negotiated cursor stream. */
class RemoteCursorUpdate internal constructor(
    val wireId: Long,
    val sourceWidth: Int,
    val sourceHeight: Int,
    val x: Int,
    val y: Int,
    val shape: Shape?,
) {
    class Shape internal constructor(
        val width: Int,
        val height: Int,
        val hotspotX: Int,
        val hotspotY: Int,
        val bitmapWidth: Int,
        val bitmapHeight: Int,
        internal val bgra: ByteArray,
    ) {
        fun copyBgra(): ByteArray = bgra.clone()
    }

    internal fun withShape(bitmap: Shape?): RemoteCursorUpdate =
        RemoteCursorUpdate(wireId, sourceWidth, sourceHeight, x, y, bitmap)

    internal companion object {
        const val MESSAGE = 0x0334
        const val SHAPE_MESSAGE = 0x0335
        const val POSITION_CHANNEL = 9
        const val MAX_SHAPE_RECORD = 96 + 96 * 96 * 4

        private fun readPosition(input: ByteBuffer, wire: Long): RemoteCursorUpdate {
            val sw = input.int
            val sh = input.int
            require(wire != 0L && sw in 1..65535 && sh in 1..65535)
            return RemoteCursorUpdate(wire, sw, sh, input.int, input.int, null)
        }

        private fun readShape(input: ByteBuffer): Shape {
            require(input.remaining() >= 16)
            val width = input.short.toInt() and 0xffff
            val height = input.short.toInt() and 0xffff
            val hotX = input.int
            val hotY = input.int
            val bw = input.short.toInt() and 0xffff
            val bh = input.short.toInt() and 0xffff
            require(width in 1..384 && height in 1..384 && bw in 1..minOf(width, 96) &&
                bh in 1..minOf(height, 96) && input.remaining() == bw * bh * 4)
            return Shape(width, height, hotX, hotY, bw, bh, ByteArray(input.remaining()).also { input.get(it) })
        }

        fun decode(frame: ByteArray): RemoteCursorUpdate {
            require(frame.size >= 24 + 20)
            val input = ByteBuffer.wrap(frame)
            input.position(24)
            val position = readPosition(input, input.int.toLong() and 0xffffffffL)
            return if (input.hasRemaining()) position.withShape(readShape(input)) else position
        }

        /** One position DATAGRAM or one complete reliable shape record without its lane preface. */
        fun decodeRecord(bytes: ByteArray): SequencedCursorUpdate {
            val input = ByteBuffer.wrap(bytes)
            if (bytes.size == 32) {
                require(input.int == POSITION_CHANNEL shl 24)
                val wire = input.int.toLong() and 0xffffffffL
                require(input.int == 0)
                val sequence = input.int
                require(sequence != 0)
                return SequencedCursorUpdate(sequence, readPosition(input, wire))
            }
            require(bytes.size in 100..MAX_SHAPE_RECORD)
            require(input.int == 0x53514d31 && input.short.toInt() == SHAPE_MESSAGE &&
                input.short.toInt() == 4 && input.int == bytes.size - 24 &&
                input.int == 0 && input.long == 0L)
            fun field(id: Int, size: Int) {
                require(input.short.toInt() == id && input.short.toInt() == 0 && input.int == size)
            }
            field(1, 4)
            val wire = input.int.toLong() and 0xffffffffL
            field(2, 4)
            val sequence = input.int
            require(sequence != 0)
            field(3, 16)
            val position = readPosition(input, wire)
            field(4, input.remaining() - 8)
            return SequencedCursorUpdate(sequence, position.withShape(readShape(input)))
        }
    }
}

class SequencedCursorUpdate internal constructor(val sequence: Int, val update: RemoteCursorUpdate)

/** One wire generation. Shape order follows its reliable stream independently of position order. */
internal class CursorChannelState {
    private var position: RemoteCursorUpdate? = null
    private var sequence = 0
    private var pendingShape: RemoteCursorUpdate.Shape? = null
    private var changed = false

    fun accept(record: SequencedCursorUpdate) {
        val update = record.update
        if (position == null || record.sequence - sequence > 0) {
            sequence = record.sequence
            position = update.withShape(null)
            changed = true
        }
        if (update.shape != null) {
            pendingShape = update.shape
            changed = true
        }
    }

    /** While waiting for SESSION_READY or COMMIT, retain the latest bitmap and position. */
    fun take(): RemoteCursorUpdate? {
        if (!changed) return null
        val result = checkNotNull(position).withShape(pendingShape)
        changed = false
        pendingShape = null
        return result
    }
}
