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
    )

    internal companion object {
        const val MESSAGE = 0x0334

        fun decode(frame: ByteArray): RemoteCursorUpdate {
            require(frame.size >= 24 + 20)
            val input = ByteBuffer.wrap(frame)
            input.position(24)
            val wire = input.int.toLong() and 0xffffffffL
            val sw = input.int
            val sh = input.int
            val x = input.int
            val y = input.int
            require(wire != 0L && sw in 1..65535 && sh in 1..65535)
            val shape = if (!input.hasRemaining()) null else {
                require(input.remaining() >= 16)
                val width = input.short.toInt() and 0xffff
                val height = input.short.toInt() and 0xffff
                val hotX = input.int
                val hotY = input.int
                val bw = input.short.toInt() and 0xffff
                val bh = input.short.toInt() and 0xffff
                require(width in 1..384 && height in 1..384 && bw in 1..minOf(width, 96) &&
                    bh in 1..minOf(height, 96) && input.remaining() == bw * bh * 4)
                Shape(width, height, hotX, hotY, bw, bh, ByteArray(input.remaining()).also { input.get(it) })
            }
            return RemoteCursorUpdate(wire, sw, sh, x, y, shape)
        }
    }
}
