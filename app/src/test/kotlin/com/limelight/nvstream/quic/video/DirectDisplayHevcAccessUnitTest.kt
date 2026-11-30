package com.limelight.nvstream.quic.video

import com.limelight.nvstream.quic.QuicVideoCodec
import java.nio.ByteBuffer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class DirectDisplayHevcAccessUnitTest {
    private val parser = DirectDisplayAnnexBAccessUnitParser(codec = QuicVideoCodec.HEVC)
    private fun nal(type: Int, temporalIdPlusOne: Int = 1): ByteArray =
        byteArrayOf(0, 0, 1, (type shl 1).toByte(), temporalIdPlusOne.toByte(), 0x80.toByte())
    private val parameters = nal(32) + nal(33) + nal(34)

    @Test
    fun bothIdrTypesQueueTheCompleteConfigurationBeforeThePictureAndRetryByIdentity() {
        for (type in listOf(19, 20)) {
            val planner = DirectDisplayAnnexBSubmissionPlanner(parser)
            val aud = nal(35)
            val image = nal(39) + nal(type) + nal(40)
            val bytes = aud + parameters + image
            val frame = DirectDisplayVideoFrame(bytes, 1L, keyFrame = true)
            val config = planner.nextInput(frame)
            assertSame(config, planner.nextInput(frame))
            val configData = ByteBuffer.allocate(config.byteCount)
            config.copyTo(bytes, configData)
            assertArrayEquals(parameters, configData.array())
            assertFalse(planner.inputQueued(frame, config))
            val picture = planner.nextInput(frame)
            val picData = ByteBuffer.allocate(picture.byteCount)
            picture.copyTo(bytes, picData)
            assertArrayEquals(aud + image, picData.array())
            assertTrue(planner.inputQueued(frame, picture))
            val next = DirectDisplayVideoFrame(nal(1), 2L, keyFrame = false)
            assertTrue(planner.inputQueued(next, planner.nextInput(next)))
        }
    }

    @Test
    fun rejectsMissingParametersFalseIdrFlagsInvalidHeadersAndExcessNalCounts() {
        val badKeys = listOf(
            nal(33) + nal(34) + nal(19), nal(32) + nal(34) + nal(19), nal(32) + nal(33) + nal(19),
            parameters + nal(21), parameters + nal(1), parameters + nal(19) + nal(1),
        )
        for (bytes in badKeys) assertThrows(DirectDisplayAnnexBAccessUnitException::class.java) {
            parser.parse(DirectDisplayVideoFrame(bytes, 1L, true))
        }
        for (bytes in listOf(nal(19), nal(1, 0), nal(1, 9), nal(1).copyOf(4), nal(1).copyOf(5))) {
            assertThrows(DirectDisplayAnnexBAccessUnitException::class.java) {
                parser.parse(DirectDisplayVideoFrame(bytes, 2L, false))
            }
        }
        assertThrows(DirectDisplayAnnexBAccessUnitException::class.java) {
            DirectDisplayAnnexBAccessUnitParser(3, QuicVideoCodec.HEVC)
                .parse(DirectDisplayVideoFrame(parameters + nal(20), 1L, true))
        }
    }
}
