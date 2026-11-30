package com.limelight.nvstream.quic.video

/**
 * Select Surface presentation times on the decoder worker. Closely spaced output buffers can
 * otherwise compete for the same refresh even when the encoder is producing at a steady rate.
 */
internal class DirectDisplaySurfacePacer(
    frameRateNumerator: Long,
    frameRateDenominator: Long,
    private val immediatePresentation: Boolean = false,
) {
    private val periodNs = (1_000_000_000L * frameRateDenominator + frameRateNumerator / 2) / frameRateNumerator
    // Allow the compositor a latch interval as well as the renderer's jitter budget.
    private val maxLeadNs = periodNs.coerceAtMost(16_666_667L) * 2
    private val minLeadNs = (periodNs / 2).coerceAtMost(maxLeadNs / 2)
    private val anchorLeadNs = maxLeadNs * 3 / 4
    private var previousFrameId = 0L
    private var nextTargetNs = 0L

    fun reset() {
        previousFrameId = 0
    }

    fun targetNs(frameId: Long, nowNs: Long): Long {
        if (immediatePresentation) return nowNs
        val nextFrame = previousFrameId != 0L && frameId == previousFrameId + 1
        previousFrameId = frameId
        if (!nextFrame || nowNs - nextTargetNs > periodNs) {
            // Show the first available picture immediately after a stall. Anchor its successors
            // to a live phase rather than accumulating deadlines from before the interruption.
            nextTargetNs = nowNs + anchorLeadNs + periodNs
            return nowNs
        }
        val lead = (nextTargetNs - nowNs).coerceIn(minLeadNs, maxLeadNs)
        val target = nowNs + lead
        nextTargetNs = target + periodNs
        return target
    }
}
