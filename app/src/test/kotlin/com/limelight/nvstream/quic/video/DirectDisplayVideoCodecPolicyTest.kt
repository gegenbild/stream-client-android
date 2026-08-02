package com.limelight.nvstream.quic.video

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DirectDisplayVideoCodecPolicyTest {
    @Test
    fun `hardware decoder wins over first exact software decoder`() {
        val ordered =
            DirectDisplayVideoCodecPolicy.orderCandidates(
                listOf(
                    candidate(
                        name = "c2.android.avc.decoder",
                        softwareOnly = true,
                        support = DirectDisplayVideoCodecSupport.EXACT,
                        discoveryOrder = 0,
                    ),
                    candidate(
                        name = "OMX.hisi.video.decoder.avc",
                        hardwareAccelerated = true,
                        support = DirectDisplayVideoCodecSupport.ROTATED,
                        discoveryOrder = 1,
                    ),
                ),
            )

        assertEquals(
            listOf("OMX.hisi.video.decoder.avc", "c2.android.avc.decoder"),
            ordered.map { it.name },
        )
    }

    @Test
    fun `standard low latency and exact support break equal hardware ties`() {
        val ordered =
            DirectDisplayVideoCodecPolicy.orderCandidates(
                listOf(
                    candidate(
                        name = "hardware-rotated",
                        hardwareAccelerated = true,
                        lowLatency = true,
                        support = DirectDisplayVideoCodecSupport.ROTATED,
                        discoveryOrder = 2,
                    ),
                    candidate(
                        name = "hardware-exact",
                        hardwareAccelerated = true,
                        lowLatency = true,
                        support = DirectDisplayVideoCodecSupport.EXACT,
                        discoveryOrder = 3,
                    ),
                    candidate(
                        name = "hardware-without-low-latency",
                        hardwareAccelerated = true,
                        support = DirectDisplayVideoCodecSupport.EXACT,
                        discoveryOrder = 0,
                    ),
                ),
            )

        assertEquals(
            listOf(
                "hardware-exact",
                "hardware-rotated",
                "hardware-without-low-latency",
            ),
            ordered.map { it.name },
        )
    }

    @Test
    fun `aliases and explicit unsupported candidates are excluded`() {
        val ordered =
            DirectDisplayVideoCodecPolicy.orderCandidates(
                listOf(
                    candidate(
                        name = "alias",
                        hardwareAccelerated = true,
                        alias = true,
                    ),
                    candidate(
                        name = "unsupported",
                        hardwareAccelerated = true,
                        support = DirectDisplayVideoCodecSupport.UNSUPPORTED,
                    ),
                    candidate(name = "fallback"),
                ),
            )

        assertEquals(listOf("fallback"), ordered.map { it.name })
    }

    @Test
    fun `software fallback is bounded to a 1080p30-equivalent macroblock rate`() {
        assertTrue(
            DirectDisplayVideoCodecPolicy.allowsSoftwareFallback(
                1_920,
                1_080,
                30,
                1,
            ),
        )
        assertTrue(
            DirectDisplayVideoCodecPolicy.allowsSoftwareFallback(
                1_280,
                720,
                60,
                1,
            ),
        )
        assertFalse(
            DirectDisplayVideoCodecPolicy.allowsSoftwareFallback(
                1_920,
                1_080,
                60,
                1,
            ),
        )
        assertFalse(
            DirectDisplayVideoCodecPolicy.allowsSoftwareFallback(
                2_160,
                3_840,
                60,
                1,
            ),
        )
    }

    @Test
    fun `legacy software and HiSilicon names are case insensitive`() {
        assertTrue(
            DirectDisplayVideoCodecPolicy.isKnownSoftwareCodec(
                "C2.Android.AVC.Decoder",
            ),
        )
        assertTrue(
            DirectDisplayVideoCodecPolicy.isKnownSoftwareCodec(
                "OMX.GOOGLE.H264.DECODER",
            ),
        )
        assertFalse(
            DirectDisplayVideoCodecPolicy.isKnownSoftwareCodec(
                "OMX.hisi.video.decoder.avc",
            ),
        )
        assertTrue(
            DirectDisplayVideoCodecPolicy.isHiSiliconCodec(
                "OMX.HISI.VIDEO.DECODER.AVC",
            ),
        )
        assertFalse(
            DirectDisplayVideoCodecPolicy.isHiSiliconCodec(
                "c2.android.avc.decoder",
            ),
        )
    }

    private fun candidate(
        name: String,
        hardwareAccelerated: Boolean = false,
        softwareOnly: Boolean = false,
        alias: Boolean = false,
        lowLatency: Boolean = false,
        support: DirectDisplayVideoCodecSupport = DirectDisplayVideoCodecSupport.UNVERIFIED,
        discoveryOrder: Int = 0,
    ) =
        DirectDisplayVideoCodecCandidate(
            name,
            hardwareAccelerated,
            softwareOnly,
            alias,
            lowLatency,
            support,
            discoveryOrder,
        )
}
