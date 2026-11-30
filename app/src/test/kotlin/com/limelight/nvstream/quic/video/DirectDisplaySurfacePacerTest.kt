package com.limelight.nvstream.quic.video

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DirectDisplaySurfacePacerTest {
    @Test
    fun releasedFramesKeepNegotiatedFractionalCadenceAcrossSmallJitter() {
        val pacer = DirectDisplaySurfacePacer(60000, 1001)
        val period = 16_683_333L
        val start = 347_000_000_000L
        val steadyLead = 33_333_334L * 3 / 4
        for (i in 0L..600L) {
            val ideal = start + i * period
            val release = ideal - (i % 4) * 1_000_000L
            assertEquals(if (i == 0L) ideal else ideal + steadyLead, pacer.targetNs(i + 1, release))
        }
    }

    @Test
    fun aBurstCannotFillMoreThanTwoDisplayIntervals() {
        val pacer = DirectDisplaySurfacePacer(60, 1)
        val start = 180_000_000_000L
        var previous = pacer.targetNs(1, start)
        for (frameId in 2L..50L) {
            val now = start + frameId * 100_000
            val target = pacer.targetNs(frameId, now)
            assertTrue(target >= previous)
            assertTrue(target - now in 0L..33_333_334L)
            previous = target
        }
        val slow = DirectDisplaySurfacePacer(1, 1)
        slow.targetNs(1, start)
        assertTrue(slow.targetNs(2, start) - start <= 33_333_334L)
    }

    @Test
    fun highRefreshTargetsTwoSourceIntervalsAndAStaticHeartbeatRestartsAtOnce() {
        val pacer = DirectDisplaySurfacePacer(120, 1)
        val now = 400_000_000L
        val period = 8_333_333L
        assertEquals(now, pacer.targetNs(1, now))
        assertEquals(now + period + 2 * period * 3 / 4, pacer.targetNs(2, now + period))
        val ceiling = now + period + period * 2
        assertEquals(ceiling, pacer.targetNs(3, now + period))
        val heartbeat = now + 1_000_000_000L
        assertEquals(heartbeat, pacer.targetNs(4, heartbeat))
    }

    @Test
    fun immediateModeUsesEachOutputReleaseTimeWithoutBuildingALead() {
        val pacer = DirectDisplaySurfacePacer(60, 1, immediatePresentation = true)
        val releases = listOf(1L to 300_000_000L, 2L to 316_666_667L,
            3L to 316_700_000L, 8L to 900_000_000L)
        for ((frameId, release) in releases) {
            assertEquals(release, pacer.targetNs(frameId, release))
        }
        pacer.reset()
        assertEquals(905_000_000L, pacer.targetNs(9, 905_000_000L))
    }

    @Test
    fun stallsDiscontinuitiesAndCodecFlushRestartImmediately() {
        val pacer = DirectDisplaySurfacePacer(50, 1)
        val start = 23_000_000_000L
        assertEquals(start, pacer.targetNs(1, start))
        assertEquals(start + 5_000_000L + 33_333_334L, pacer.targetNs(2, start + 5_000_000L))
        val late = start + 200_000_000L
        assertEquals(late, pacer.targetNs(3, late))
        assertEquals(late + 1_000_000L, pacer.targetNs(9, late + 1_000_000L))
        pacer.reset()
        assertEquals(late + 2_000_000L, pacer.targetNs(10, late + 2_000_000L))
    }
}
