package com.limelight.nvstream.quic

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** Exercises immutable session-replacement identities and transaction matching. */
class SessionReplacementMessagesTest {
    /**
     * Verifies preparation retains the predecessor identity and matches only its exact active
     * session tuple.
     */
    @Test
    fun prepareRequestMatchesOnlyExactPredecessor() {
        val predecessor = startResponse(sessionSeed = 1, wireId = 41)
        val predecessorId = predecessor.copySessionId()
        val request =
            PrepareSessionReplacementRequest(
                predecessorId,
                predecessor.sessionWireId,
                startRequest(displaySeed = 91),
            )
        predecessorId.fill(0)

        assertTrue(request.matchesPredecessor(predecessor))
        assertFalse(request.matchesPredecessor(startResponse(sessionSeed = 2, wireId = 41)))
        assertFalse(request.matchesPredecessor(startResponse(sessionSeed = 1, wireId = 42)))
        assertArrayEquals(ByteArray(16) { (it + 1).toByte() }, request.copyPredecessorSessionId())
        assertFalse(request.toString().contains("predecessorSessionId"))
    }

    /**
     * Verifies commit and cancel require the exact prepared identity triple and successor limits.
     */
    @Test
    fun commitAndCancelMatchOnlyOnePreparedTransaction() {
        val predecessor = startResponse(sessionSeed = 1, wireId = 41)
        val successor = startResponse(sessionSeed = 33, wireId = 73)
        val replacementId = ByteArray(16) { (it + 65).toByte() }
        val preparation =
            PrepareSessionReplacementResponse(
                correlationId = 9,
                replacementId = replacementId,
                successor = successor,
                commitLifetimeMillis = 15_000,
            )
        val successorId = successor.copySessionId()
        val ready =
            SessionReadyRequest(
                successorId,
                successor.sessionWireId,
                successor.mediaEpoch,
                successor.maximumCompleteDatagram,
                successor.maximumVideoShard,
                8 * 1024 * 1024,
            )
        val predecessorId = predecessor.copySessionId()
        val commit = CommitSessionReplacementRequest(replacementId, predecessorId, ready)
        val cancel =
            CancelSessionReplacementRequest(
                replacementId,
                predecessorId,
                successorId,
            )
        replacementId.fill(0)
        predecessorId.fill(0)
        successorId.fill(0)

        assertTrue(commit.matches(predecessor, preparation))
        assertTrue(cancel.matches(predecessor, preparation))

        val anotherPreparation =
            PrepareSessionReplacementResponse(
                correlationId = 10,
                replacementId = ByteArray(16) { (it + 81).toByte() },
                successor = successor,
                commitLifetimeMillis = 15_000,
            )
        assertFalse(commit.matches(predecessor, anotherPreparation))
        assertFalse(cancel.matches(predecessor, anotherPreparation))
        assertFalse(commit.toString().contains("replacementId"))
        assertFalse(cancel.toString().contains("successorSessionId"))
    }

    /** Verifies invalid UUIDs and Host lifetimes are rejected before native encoding. */
    @Test
    fun replacementValuesRejectInvalidStandaloneFields() {
        assertIllegalArgument {
            PrepareSessionReplacementRequest(ByteArray(16), 1, startRequest())
        }
        assertIllegalArgument {
            PrepareSessionReplacementRequest(ByteArray(16).also { it[0] = 1 }, 0, startRequest())
        }
        assertIllegalArgument {
            PrepareSessionReplacementResponse(
                correlationId = 2,
                replacementId = ByteArray(16).also { it[0] = 1 },
                successor = startResponse(),
                commitLifetimeMillis = 15_000,
            )
        }
        assertIllegalArgument {
            PrepareSessionReplacementResponse(
                correlationId = 3,
                replacementId = ByteArray(16).also { it[0] = 1 },
                successor = startResponse(),
                commitLifetimeMillis =
                    PrepareSessionReplacementResponse.MINIMUM_COMMIT_LIFETIME_MILLIS - 1,
            )
        }
        assertIllegalArgument {
            CancelSessionReplacementRequest(
                ByteArray(16).also { it[0] = 1 },
                ByteArray(16).also { it[0] = 1 },
                ByteArray(15).also { it[0] = 1 },
            )
        }
    }

    private companion object {
        fun startRequest(displaySeed: Int = 91): StartSessionRequest =
            StartSessionRequest(
                ByteArray(16) { (it + displaySeed).toByte() },
                7,
                1_920,
                1_080,
                60,
                1,
                20_000,
                listOf(QuicVideoCodec.H264),
                QuicVideoDynamicRange.SDR,
                QuicVideoChroma.YUV420,
            )

        fun startResponse(
            sessionSeed: Int = 33,
            wireId: Long = 73,
        ): StartSessionResponse =
            StartSessionResponse(
                3,
                ByteArray(16) { (it + sessionSeed).toByte() },
                wireId,
                1,
                1_200,
                1_152,
                AcceptedVideoConfiguration(
                    QuicVideoCodec.H264,
                    100,
                    8,
                    QuicVideoChroma.YUV420,
                    QuicVideoDynamicRange.SDR,
                    1_920,
                    1_080,
                    60,
                    1,
                    20_000,
                    0,
                    1,
                    0,
                    0,
                ),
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
