package com.limelight

/**
 * Presentation orientation for the local Android window that displays a direct stream.
 *
 * <p>This value describes only the Client viewport. It never changes the negotiated encoded
 * dimensions, the exact Display target, or the MediaCodec output contract.
 */
internal enum class DirectDisplayPresentationOrientation {
    /** Present the local Activity in landscape orientation. */
    LANDSCAPE,

    /** Present the local Activity in portrait orientation. */
    PORTRAIT,
    ;

    /**
     * Return the other presentation orientation.
     *
     * @return Portrait for landscape, or landscape for portrait.
     */
    fun opposite(): DirectDisplayPresentationOrientation =
        when (this) {
            LANDSCAPE -> PORTRAIT
            PORTRAIT -> LANDSCAPE
        }
}

/**
 * Chooses local presentation orientation independently from direct-session protocol state.
 *
 * <p>Accepted encoded dimensions establish the automatic orientation. A manual rotation then
 * overrides that automatic choice for the lifetime of this policy. Repeated model publications
 * cannot undo the user's choice.
 */
internal class DirectDisplayStreamOrientationPolicy {
    private var automaticOrientation: DirectDisplayPresentationOrientation? = null
    private var manualOrientation: DirectDisplayPresentationOrientation? = null

    /**
     * Record authenticated encoded dimensions and choose the local presentation.
     *
     * <p>Square video has no inherent presentation orientation, so it retains the current local
     * orientation. The dimensions remain decoder and protocol data and are never rewritten by this
     * policy.
     *
     * @param width Positive accepted encoded width.
     * @param height Positive accepted encoded height.
     * @param currentOrientation Current local presentation orientation.
     * @return Desired local presentation orientation.
     */
    fun onAcceptedVideoDimensions(
        width: Int,
        height: Int,
        currentOrientation: DirectDisplayPresentationOrientation,
    ): DirectDisplayPresentationOrientation {
        require(width > 0) {
            "accepted video width must be positive"
        }
        require(height > 0) {
            "accepted video height must be positive"
        }
        automaticOrientation =
            when {
                width > height -> DirectDisplayPresentationOrientation.LANDSCAPE
                height > width -> DirectDisplayPresentationOrientation.PORTRAIT
                else -> currentOrientation
            }
        return manualOrientation ?: requireNotNull(automaticOrientation)
    }

    /**
     * Toggle only the local presentation orientation.
     *
     * <p>The current policy choice is used as the toggle basis when available, so repeated taps
     * remain deterministic even while Android is still applying an earlier orientation request.
     *
     * @param currentOrientation Current local orientation when no prior policy choice exists.
     * @return New manual local presentation orientation.
     */
    fun rotate(
        currentOrientation: DirectDisplayPresentationOrientation,
    ): DirectDisplayPresentationOrientation {
        val next =
            (
                manualOrientation
                    ?: automaticOrientation
                    ?: currentOrientation
            ).opposite()
        manualOrientation = next
        return next
    }
}
