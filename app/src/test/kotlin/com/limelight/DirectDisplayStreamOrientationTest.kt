package com.limelight

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * Verifies direct-stream presentation orientation remains independent from encoded dimensions.
 */
class DirectDisplayStreamOrientationTest {
    /**
     * Verifies the first accepted portrait dimensions choose portrait presentation.
     */
    @Test
    fun firstPortraitConfigurationChoosesPortraitPresentation() {
        val policy = DirectDisplayStreamOrientationPolicy()

        assertEquals(
            DirectDisplayPresentationOrientation.PORTRAIT,
            policy.onAcceptedVideoDimensions(
                720,
                1280,
                DirectDisplayPresentationOrientation.LANDSCAPE,
            ),
        )
    }

    /**
     * Verifies the first accepted landscape dimensions choose landscape presentation.
     */
    @Test
    fun firstLandscapeConfigurationChoosesLandscapePresentation() {
        val policy = DirectDisplayStreamOrientationPolicy()

        assertEquals(
            DirectDisplayPresentationOrientation.LANDSCAPE,
            policy.onAcceptedVideoDimensions(
                1280,
                720,
                DirectDisplayPresentationOrientation.PORTRAIT,
            ),
        )
    }

    /**
     * Verifies square video preserves the current local presentation.
     */
    @Test
    fun squareConfigurationRetainsCurrentPresentation() {
        val portraitPolicy = DirectDisplayStreamOrientationPolicy()
        val landscapePolicy = DirectDisplayStreamOrientationPolicy()

        assertEquals(
            DirectDisplayPresentationOrientation.PORTRAIT,
            portraitPolicy.onAcceptedVideoDimensions(
                1024,
                1024,
                DirectDisplayPresentationOrientation.PORTRAIT,
            ),
        )
        assertEquals(
            DirectDisplayPresentationOrientation.LANDSCAPE,
            landscapePolicy.onAcceptedVideoDimensions(
                1024,
                1024,
                DirectDisplayPresentationOrientation.LANDSCAPE,
            ),
        )
    }

    /**
     * Verifies a later negotiated shape updates automatic presentation without a manual override.
     */
    @Test
    fun laterAcceptedShapeUpdatesAutomaticPresentation() {
        val policy = DirectDisplayStreamOrientationPolicy()

        policy.onAcceptedVideoDimensions(
            720,
            1280,
            DirectDisplayPresentationOrientation.LANDSCAPE,
        )

        assertEquals(
            DirectDisplayPresentationOrientation.LANDSCAPE,
            policy.onAcceptedVideoDimensions(
                1280,
                720,
                DirectDisplayPresentationOrientation.LANDSCAPE,
            ),
        )
    }

    /**
     * Verifies manual rotation remains authoritative across later model publications.
     */
    @Test
    fun manualRotationOverridesAutomaticPresentation() {
        val policy = DirectDisplayStreamOrientationPolicy()
        policy.onAcceptedVideoDimensions(
            720,
            1280,
            DirectDisplayPresentationOrientation.LANDSCAPE,
        )

        assertEquals(
            DirectDisplayPresentationOrientation.LANDSCAPE,
            policy.rotate(DirectDisplayPresentationOrientation.PORTRAIT),
        )
        assertEquals(
            DirectDisplayPresentationOrientation.LANDSCAPE,
            policy.onAcceptedVideoDimensions(
                720,
                1280,
                DirectDisplayPresentationOrientation.PORTRAIT,
            ),
        )
        assertEquals(
            DirectDisplayPresentationOrientation.PORTRAIT,
            policy.rotate(DirectDisplayPresentationOrientation.LANDSCAPE),
        )
    }

    /**
     * Verifies a manual choice made while connecting survives accepted Video publication.
     */
    @Test
    fun manualRotationBeforeNegotiationRemainsAuthoritative() {
        val policy = DirectDisplayStreamOrientationPolicy()

        assertEquals(
            DirectDisplayPresentationOrientation.PORTRAIT,
            policy.rotate(DirectDisplayPresentationOrientation.LANDSCAPE),
        )
        assertEquals(
            DirectDisplayPresentationOrientation.PORTRAIT,
            policy.onAcceptedVideoDimensions(
                1280,
                720,
                DirectDisplayPresentationOrientation.LANDSCAPE,
            ),
        )
    }

    /**
     * Verifies malformed dimensions are rejected before they can influence presentation.
     */
    @Test
    fun invalidAcceptedDimensionsAreRejected() {
        val policy = DirectDisplayStreamOrientationPolicy()

        assertThrows(IllegalArgumentException::class.java) {
            policy.onAcceptedVideoDimensions(
                0,
                720,
                DirectDisplayPresentationOrientation.LANDSCAPE,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            policy.onAcceptedVideoDimensions(
                1280,
                -1,
                DirectDisplayPresentationOrientation.LANDSCAPE,
            )
        }
    }
}
