package com.limelight.nvstream.quic.video

import java.nio.ByteBuffer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * JVM coverage for strict direct-display H.264 parsing and retry planning.
 */
class DirectDisplayH264AccessUnitTest {
    @Test
    fun keyPictureSeparatesEveryParameterSetAndPreservesPictureNalOrder() {
        val audienceDelimiter = nalUnit(9, 0xf0, fourByteStartCode = true)
        val sequenceParameterSet = nalUnit(7, 0x42, fourByteStartCode = false)
        val sequenceParameterSetExtension = nalUnit(13, 0x01, fourByteStartCode = true)
        val subsetSequenceParameterSet = nalUnit(15, 0x02, fourByteStartCode = false)
        val pictureParameterSet = nalUnit(8, 0xce, fourByteStartCode = true)
        val supplementalEnhancement = nalUnit(6, 0x05, fourByteStartCode = false)
        val firstIdrSlice = nalUnit(5, 0x88, fourByteStartCode = true)
        val secondIdrSlice = nalUnit(5, 0x99, fourByteStartCode = false)
        val bytes =
            concatenate(
                audienceDelimiter,
                sequenceParameterSet,
                sequenceParameterSetExtension,
                subsetSequenceParameterSet,
                pictureParameterSet,
                supplementalEnhancement,
                firstIdrSlice,
                secondIdrSlice,
            )

        val plan =
            DirectDisplayAnnexBAccessUnitParser().parse(
                DirectDisplayVideoFrame(bytes, frameId = 41L, keyFrame = true),
            )

        val codecConfiguration = requireNotNull(plan.codecConfiguration)
        assertEquals(
            DirectDisplayAnnexBInputKind.CODEC_CONFIGURATION,
            codecConfiguration.kind,
        )
        assertArrayEquals(
            concatenate(
                sequenceParameterSet,
                sequenceParameterSetExtension,
                subsetSequenceParameterSet,
                pictureParameterSet,
            ),
            copy(codecConfiguration, bytes),
        )
        assertEquals(DirectDisplayAnnexBInputKind.PICTURE, plan.picture.kind)
        assertArrayEquals(
            concatenate(
                audienceDelimiter,
                supplementalEnhancement,
                firstIdrSlice,
                secondIdrSlice,
            ),
            copy(plan.picture, bytes),
        )
    }

    @Test
    fun predictionPictureRemainsOneExactMediaCodecInput() {
        val bytes =
            concatenate(
                nalUnit(9, 0xf0, fourByteStartCode = true),
                nalUnit(6, 0x05, fourByteStartCode = false),
                nalUnit(1, 0x88, fourByteStartCode = true),
                nalUnit(12, 0xff, fourByteStartCode = false),
            )

        val plan =
            DirectDisplayAnnexBAccessUnitParser().parse(
                DirectDisplayVideoFrame(bytes, frameId = 42L, keyFrame = false),
            )

        assertNull(plan.codecConfiguration)
        assertEquals(DirectDisplayAnnexBInputKind.PICTURE, plan.picture.kind)
        assertEquals(bytes.size, plan.picture.byteCount)
        assertArrayEquals(bytes, copy(plan.picture, bytes))
    }

    @Test
    fun plannerRetriesEachExactInputAndCompletesOnlyAfterPicture() {
        val firstFrame = keyFrame(frameId = 51L)
        val planner = DirectDisplayAnnexBSubmissionPlanner()

        val codecConfiguration = planner.nextInput(firstFrame)
        assertSame(codecConfiguration, planner.nextInput(firstFrame))
        assertFalse(planner.inputQueued(firstFrame, codecConfiguration))
        val picture = planner.nextInput(firstFrame)
        assertSame(picture, planner.nextInput(firstFrame))
        assertTrue(planner.inputQueued(firstFrame, picture))

        val predictionFrame =
            DirectDisplayVideoFrame(
                nalUnit(1, 0x55, fourByteStartCode = true),
                frameId = 52L,
                keyFrame = false,
            )
        val prediction = planner.nextInput(predictionFrame)
        assertEquals(DirectDisplayAnnexBInputKind.PICTURE, prediction.kind)
        assertTrue(planner.inputQueued(predictionFrame, prediction))
    }

    @Test
    fun resetRequiresCodecConfigurationToBeResubmitted() {
        val frame = keyFrame(frameId = 61L)
        val planner = DirectDisplayAnnexBSubmissionPlanner()

        val firstConfiguration = planner.nextInput(frame)
        assertFalse(planner.inputQueued(frame, firstConfiguration))
        planner.reset()

        val repeatedConfiguration = planner.nextInput(frame)
        assertEquals(
            DirectDisplayAnnexBInputKind.CODEC_CONFIGURATION,
            repeatedConfiguration.kind,
        )
        assertFalse(planner.inputQueued(frame, repeatedConfiguration))
        assertEquals(
            DirectDisplayAnnexBInputKind.PICTURE,
            planner.nextInput(frame).kind,
        )
    }

    @Test
    fun plannerRejectsOwnershipAndAcknowledgementMismatches() {
        val frame = keyFrame(frameId = 71L)
        val replacement = keyFrame(frameId = 72L)
        val planner = DirectDisplayAnnexBSubmissionPlanner()
        val expected = planner.nextInput(frame)
        val unrelated = DirectDisplayAnnexBAccessUnitParser().parse(replacement).picture

        assertThrows(DirectDisplayAnnexBAccessUnitException::class.java) {
            planner.nextInput(replacement)
        }
        assertThrows(DirectDisplayAnnexBAccessUnitException::class.java) {
            planner.inputQueued(frame, unrelated)
        }
        assertFalse(planner.inputQueued(frame, expected))
        assertThrows(DirectDisplayAnnexBAccessUnitException::class.java) {
            planner.inputQueued(frame, expected)
        }
        planner.reset()
        assertThrows(DirectDisplayAnnexBAccessUnitException::class.java) {
            planner.inputQueued(frame, expected)
        }
    }

    @Test
    fun parserRejectsMalformedOrContradictoryAccessUnits() {
        val malformedFrames =
            listOf(
                DirectDisplayVideoFrame(byteArrayOf(1, 2, 3), 1L, false),
                DirectDisplayVideoFrame(byteArrayOf(0, 0, 1), 2L, false),
                DirectDisplayVideoFrame(nalUnit(0, 1), 3L, false),
                DirectDisplayVideoFrame(nalUnit(24, 1), 4L, false),
                DirectDisplayVideoFrame(
                    byteArrayOf(0, 0, 1, 0x81.toByte(), 1),
                    5L,
                    false,
                ),
                DirectDisplayVideoFrame(
                    concatenate(nalUnit(7, 1), nalUnit(8, 2)),
                    6L,
                    true,
                ),
                DirectDisplayVideoFrame(nalUnit(5, 1), 7L, true),
                DirectDisplayVideoFrame(
                    concatenate(nalUnit(7, 1), nalUnit(8, 2), nalUnit(1, 3)),
                    8L,
                    true,
                ),
                DirectDisplayVideoFrame(
                    concatenate(
                        nalUnit(7, 1),
                        nalUnit(8, 2),
                        nalUnit(5, 3),
                        nalUnit(1, 4),
                    ),
                    9L,
                    true,
                ),
                DirectDisplayVideoFrame(nalUnit(5, 1), 10L, false),
                DirectDisplayVideoFrame(
                    concatenate(nalUnit(7, 1), nalUnit(8, 2), nalUnit(1, 3)),
                    11L,
                    false,
                ),
                DirectDisplayVideoFrame(
                    concatenate(nalUnit(1, 1), byteArrayOf(0, 0, 1)),
                    12L,
                    false,
                ),
            )

        malformedFrames.forEach { frame ->
            assertThrows(
                "frame ${frame.frameId} should be rejected",
                DirectDisplayAnnexBAccessUnitException::class.java,
            ) {
                DirectDisplayAnnexBAccessUnitParser().parse(frame)
            }
        }
    }

    @Test
    fun parserAndCopyBoundsRemainHard() {
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayAnnexBAccessUnitParser(maximumNalUnits = 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayAnnexBAccessUnitParser(
                maximumNalUnits =
                    DirectDisplayAnnexBAccessUnitParser.HARD_MAXIMUM_NAL_UNITS + 1,
            )
        }
        assertThrows(DirectDisplayAnnexBAccessUnitException::class.java) {
            DirectDisplayAnnexBAccessUnitParser(maximumNalUnits = 1).parse(
                DirectDisplayVideoFrame(
                    concatenate(nalUnit(9, 1), nalUnit(1, 2)),
                    frameId = 81L,
                    keyFrame = false,
                ),
            )
        }

        val bytes = nalUnit(1, 3)
        val input =
            DirectDisplayAnnexBAccessUnitParser()
                .parse(DirectDisplayVideoFrame(bytes, 82L, false))
                .picture
        assertThrows(IllegalArgumentException::class.java) {
            input.copyTo(bytes, ByteBuffer.allocate(input.byteCount - 1))
        }
        assertThrows(IllegalStateException::class.java) {
            input.copyTo(bytes.copyOf(bytes.size - 1), ByteBuffer.allocate(input.byteCount))
        }
    }

    /**
     * Build one valid key frame with independent codec configuration.
     *
     * @param frameId Protocol frame identifier.
     * @return Owned complete access unit.
     */
    private fun keyFrame(frameId: Long): DirectDisplayVideoFrame =
        DirectDisplayVideoFrame(
            concatenate(
                nalUnit(7, 0x42, fourByteStartCode = true),
                nalUnit(8, 0xce, fourByteStartCode = false),
                nalUnit(5, 0x88, fourByteStartCode = true),
            ),
            frameId,
            keyFrame = true,
        )

    /**
     * Build one small Annex-B NAL unit.
     *
     * @param type Five-bit NAL-unit type.
     * @param payload One synthetic payload byte.
     * @param fourByteStartCode Whether to use the four-byte start-code form.
     * @return Complete synthetic Annex-B NAL unit.
     */
    private fun nalUnit(
        type: Int,
        payload: Int,
        fourByteStartCode: Boolean = true,
    ): ByteArray {
        val startCode =
            if (fourByteStartCode) {
                byteArrayOf(0, 0, 0, 1)
            } else {
                byteArrayOf(0, 0, 1)
            }
        return startCode + byteArrayOf(type.toByte(), payload.toByte())
    }

    /**
     * Concatenate complete NAL units without changing their bytes.
     *
     * @param parts Ordered byte arrays.
     * @return Exact concatenation.
     */
    private fun concatenate(vararg parts: ByteArray): ByteArray {
        val result = ByteArray(parts.sumOf(ByteArray::size))
        var offset = 0
        parts.forEach { part ->
            part.copyInto(result, destinationOffset = offset)
            offset += part.size
        }
        return result
    }

    /**
     * Materialize one zero-copy input plan for assertions.
     *
     * @param input Parsed input plan.
     * @param source Complete source access unit.
     * @return Exact planned bytes.
     */
    private fun copy(
        input: DirectDisplayAnnexBInputPlan,
        source: ByteArray,
    ): ByteArray =
        ByteBuffer
            .allocate(input.byteCount)
            .also { input.copyTo(source, it) }
            .array()
}
