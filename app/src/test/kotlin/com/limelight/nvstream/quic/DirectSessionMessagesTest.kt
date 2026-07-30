package com.limelight.nvstream.quic

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Exercises immutable direct-display session values and their transaction-level constraints.
 */
class DirectSessionMessagesTest {
    /**
     * Verifies START_SESSION retains exact opaque selection bytes and ordered codec preferences
     * without exposing either input collection by reference.
     */
    @Test
    fun startRequestDefensivelyRetainsSelectionAndPreferences() {
        val displayId = ByteArray(16) { (it + 1).toByte() }
        val preferences = arrayListOf(QuicVideoCodec.H264, QuicVideoCodec.HEVC)
        val request = startRequest(displayId = displayId, codecPreferences = preferences)

        displayId.fill(0)
        preferences.clear()
        assertArrayEquals(ByteArray(16) { (it + 1).toByte() }, request.copyDisplayId())
        assertTrue(
            request.codecPreferences ==
                listOf(QuicVideoCodec.H264, QuicVideoCodec.HEVC),
        )

        val copiedId = request.copyDisplayId()
        copiedId.fill(0)
        assertArrayEquals(ByteArray(16) { (it + 1).toByte() }, request.copyDisplayId())
        assertFalse(request.toString().contains("displayId"))
        assertFalse(request.toString().contains("catalogRevision"))
    }

    /**
     * Verifies request construction rejects noncanonical identifiers, rationals, and codec
     * preferences before JNI is reached.
     */
    @Test
    fun startRequestRejectsInvalidStandaloneFields() {
        assertIllegalArgument {
            startRequest(displayId = ByteArray(16))
        }
        assertIllegalArgument {
            startRequest(frameRateNumerator = 60, frameRateDenominator = 2)
        }
        assertIllegalArgument {
            startRequest(
                codecPreferences =
                    listOf(
                        QuicVideoCodec.H264,
                        QuicVideoCodec.H264,
                    ),
            )
        }
        assertIllegalArgument {
            startRequest(codecPreferences = emptyList())
        }
        assertIllegalArgument {
            startRequest(width = StartSessionRequest.VIDEO_WIDTH_MIN - 1)
        }
        assertIllegalArgument {
            startRequest(bitrateKbps = 0)
        }
    }

    /**
     * Verifies a successful Host response is compatible only when its selected codec was offered
     * and its initial target does not exceed the exact Client bitrate ceiling.
     */
    @Test
    fun startResponseMustRespectCodecOfferAndBitrateCeiling() {
        val request =
            startRequest(
                bitrateKbps = 20_000,
                codecPreferences =
                    listOf(
                        QuicVideoCodec.HEVC,
                        QuicVideoCodec.H264,
                    ),
            )

        assertTrue(
            request.accepts(
                startResponse(
                    video = acceptedVideo(codec = QuicVideoCodec.H264, bitrateKbps = 20_000),
                ),
            ),
        )
        assertFalse(
            request.accepts(
                startResponse(
                    video = acceptedVideo(codec = QuicVideoCodec.AV1, bitrateKbps = 20_000),
                ),
            ),
        )
        assertFalse(
            request.accepts(
                startResponse(
                    video = acceptedVideo(codec = QuicVideoCodec.HEVC, bitrateKbps = 20_001),
                ),
            ),
        )
    }

    /**
     * Verifies accepted Video FEC and reduced-rational invariants are enforced independently of
     * the native shared decoder.
     */
    @Test
    fun acceptedVideoRejectsInvalidFecAndFrameRate() {
        assertIllegalArgument {
            acceptedVideo(
                initialFecPercentage = 26,
                minimumFecPercentage = 0,
                maximumFecPercentage = 40,
            )
        }
        assertIllegalArgument {
            acceptedVideo(
                initialFecPercentage = 5,
                minimumFecPercentage = 6,
                maximumFecPercentage = 10,
            )
        }
        assertIllegalArgument {
            acceptedVideo(frameRateNumerator = 120, frameRateDenominator = 2)
        }
    }

    /**
     * Verifies SESSION_READY requires exact session identifiers, standalone packet fit, and
     * Client-selected limits no larger than the Host proposal.
     */
    @Test
    fun readyMatchesOnlyExactProposalAndLoweredLimits() {
        val proposal = startResponse(maximumCompleteDatagram = 1_200, maximumVideoShard = 1_152)
        val sessionId = proposal.copySessionId()
        val ready =
            SessionReadyRequest(
                sessionId,
                proposal.sessionWireId,
                proposal.mediaEpoch,
                1_000,
                960,
                DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES,
            )
        sessionId.fill(0)

        assertTrue(ready.matches(proposal))
        assertFalse(
            SessionReadyRequest(
                proposal.copySessionId(),
                proposal.sessionWireId + 1,
                proposal.mediaEpoch,
                1_000,
                960,
                DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES,
            ).matches(proposal),
        )
        assertFalse(
            SessionReadyRequest(
                proposal.copySessionId(),
                proposal.sessionWireId,
                proposal.mediaEpoch,
                1_216,
                1_152,
                DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES,
            ).matches(proposal),
        )
        assertFalse(ready.toString().contains("sessionId"))
        assertFalse(ready.toString().contains("sessionWireId"))
        assertFalse(proposal.toString().contains("sessionId"))
        assertFalse(proposal.toString().contains("sessionWireId"))
        assertFalse(proposal.toString().contains("correlationId"))
    }

    /**
     * Verifies SESSION_READY rejects packet selections that cannot carry one aligned Video shard.
     */
    @Test
    fun readyRejectsInvalidStandalonePacketLimits() {
        val sessionId = ByteArray(16).also { it[0] = 1 }
        assertIllegalArgument {
            SessionReadyRequest(
                sessionId,
                1,
                1,
                551,
                512,
                DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES,
            )
        }
        assertIllegalArgument {
            SessionReadyRequest(
                sessionId,
                1,
                1,
                600,
                513,
                DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES,
            )
        }
        assertIllegalArgument {
            SessionReadyRequest(
                sessionId,
                1,
                1,
                552,
                528,
                DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES,
            )
        }
        assertIllegalArgument {
            SessionReadyRequest(
                sessionId,
                1,
                1,
                552,
                512,
                SessionReadyRequest.MINIMUM_VIDEO_ACCESS_UNIT_BYTES - 1,
            )
        }
        assertIllegalArgument {
            SessionReadyRequest(
                sessionId,
                1,
                1,
                552,
                512,
                SessionReadyRequest.MAXIMUM_VIDEO_ACCESS_UNIT_BYTES + 1,
            )
        }
        SessionReadyRequest(
            sessionId,
            1,
            1,
            552,
            512,
            SessionReadyRequest.MINIMUM_VIDEO_ACCESS_UNIT_BYTES,
        )
        SessionReadyRequest(
            sessionId,
            1,
            1,
            552,
            512,
            SessionReadyRequest.MAXIMUM_VIDEO_ACCESS_UNIT_BYTES,
        )
    }

    private companion object {
        const val DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES = 8 * 1024 * 1024

        fun startRequest(
            displayId: ByteArray = ByteArray(16) { (it + 1).toByte() },
            width: Int = 1_920,
            frameRateNumerator: Long = 60,
            frameRateDenominator: Long = 1,
            bitrateKbps: Long = 20_000,
            codecPreferences: List<QuicVideoCodec> = listOf(QuicVideoCodec.H264),
        ): StartSessionRequest =
            StartSessionRequest(
                displayId,
                7,
                width,
                1_080,
                frameRateNumerator,
                frameRateDenominator,
                bitrateKbps,
                codecPreferences,
                QuicVideoDynamicRange.SDR,
                QuicVideoChroma.YUV420,
            )

        fun acceptedVideo(
            codec: QuicVideoCodec = QuicVideoCodec.H264,
            bitrateKbps: Long = 20_000,
            frameRateNumerator: Long = 60,
            frameRateDenominator: Long = 1,
            initialFecPercentage: Int = 0,
            minimumFecPercentage: Int = 0,
            maximumFecPercentage: Int = 0,
        ): AcceptedVideoConfiguration =
            AcceptedVideoConfiguration(
                codec,
                100,
                8,
                QuicVideoChroma.YUV420,
                QuicVideoDynamicRange.SDR,
                1_920,
                1_080,
                frameRateNumerator,
                frameRateDenominator,
                bitrateKbps,
                initialFecPercentage,
                1,
                minimumFecPercentage,
                maximumFecPercentage,
            )

        fun startResponse(
            maximumCompleteDatagram: Int = 1_200,
            maximumVideoShard: Int = 1_152,
            video: AcceptedVideoConfiguration = acceptedVideo(),
        ): StartSessionResponse =
            StartSessionResponse(
                3,
                ByteArray(16) { (it + 33).toByte() },
                0x0102_0304,
                1,
                maximumCompleteDatagram,
                maximumVideoShard,
                video,
            )

        fun assertIllegalArgument(block: () -> Unit) {
            try {
                block()
                fail("Expected IllegalArgumentException")
            } catch (_: IllegalArgumentException) {
                Unit
            }
        }
    }
}
