package com.limelight.nvstream.quic

import com.limelight.nvstream.jni.ProtocolV1Bridge
import java.nio.ByteBuffer

/** Post-admission extension negotiation. The baseline catalog body stays byte-for-byte reusable. */
internal object DisplayCatalogExtensions {
    const val MESSAGE_TYPE = 0x0204
    private const val HEADER_SIZE = 24
    private const val MASK_TLV_SIZE = 16

    fun encodeRequest(correlationId: Long, offered: Long): ByteArray {
        require(correlationId >= DisplayCatalogSnapshot.FIRST_POST_READY_CORRELATION_ID)
        return ByteBuffer.allocate(HEADER_SIZE + MASK_TLV_SIZE)
            .putInt(0x53514d31).putShort(MESSAGE_TYPE.toShort()).putShort(0)
            .putInt(MASK_TLV_SIZE).putInt(0).putLong(correlationId)
            .putShort(1).putShort(0).putInt(8).putLong(offered).array()
    }

    /** The actor has already validated the outer envelope and its correlation. */
    fun decodeResponse(
        frame: ByteArray,
        offered: Long,
        decoder: (ByteArray) -> DisplayCatalogSnapshot,
    ): DisplayCatalogSnapshot {
        check(frame.size >= HEADER_SIZE + MASK_TLV_SIZE * 2)
        val tail = ByteBuffer.wrap(frame, frame.size - MASK_TLV_SIZE, MASK_TLV_SIZE)
        check(tail.short.toInt() == 3 && tail.short.toInt() == 0 && tail.int == 8)
        val selected = tail.long
        check(selected and offered.inv() == 0L)
        check(selected and DisplayCatalogSnapshot.EXT_CURSOR_CHANNELS == 0L ||
            selected and DisplayCatalogSnapshot.EXT_CURSOR != 0L)
        check(selected and DisplayCatalogSnapshot.EXT_VIEW_POINTER_DELTA == 0L ||
            selected and DisplayCatalogSnapshot.EXT_CAPTURED_POINTER != 0L)
        val baseline = frame.copyOf(frame.size - MASK_TLV_SIZE)
        ByteBuffer.wrap(baseline)
            .putShort(4, ProtocolV1Bridge.MESSAGE_GET_DISPLAY_LIST.toShort())
            .putInt(8, baseline.size - HEADER_SIZE)
        val snapshot = decoder(baseline)
        return DisplayCatalogSnapshot(snapshot.correlationId, snapshot.catalogRevision, snapshot.displays, selected)
    }
}
