package com.limelight.nvstream.quic.video

import java.io.File
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class DirectDisplayFrameTraceTest {
    @get:Rule val directory = TemporaryFolder()

    @Test
    fun capturesActualPresentationTimeAndKeepsReplacementSessionsIndependent() {
        val dir = directory.root
        assertNull(DirectDisplayFrameTrace.open(dir, 19, 17))
        File(dir, "frame-trace.enable").createNewFile()
        val predecessor = checkNotNull(DirectDisplayFrameTrace.open(dir, 19, 17))
        predecessor.record("render", 3, time = 4567)
        predecessor.recordTouchDown(5000, 5020, 5030)
        predecessor.recordTouchDown(6000, 6050, 6090)
        val successor = checkNotNull(DirectDisplayFrameTrace.open(dir, 19, 23))
        try {
            assertNull(DirectDisplayFrameTrace.forSession(19, 17))
            assertNull(DirectDisplayFrameTrace.forSession(7, 23))
            assertSame(successor, DirectDisplayFrameTrace.forSession(19, 23))
            predecessor.record("render", 4, time = 5678)
            successor.record("receive", 1, 512, 6789)
            successor.recordTouchDown(7000, 7040, 7050)
        } finally {
            predecessor.close()
            successor.close()
        }
        assertNull(DirectDisplayFrameTrace.forSession(19, 23))
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
        val first = File(dir, "frame-trace-17.tsv")
        val second = File(dir, "frame-trace-23.tsv")
        while ((first.length() == 0L || second.length() == 0L) && System.nanoTime() < deadline) Thread.sleep(5)
        val header = "stage\tframe_id\tmono_ns\tvalue"
        assertEquals(
            listOf(header, "render\t3\t4567\t0",
                "touch_down\t1\t5000\t5020", "touch_submit_return\t1\t5030\t0",
                "touch_down\t2\t6000\t6050", "touch_submit_return\t2\t6090\t0"),
            first.readLines(),
        )
        assertEquals(
            listOf(header, "receive\t1\t6789\t512", "touch_down\t1\t7000\t7040", "touch_submit_return\t1\t7050\t0"),
            second.readLines(),
        )
    }
}
