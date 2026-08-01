package com.limelight.nvstream.quic.input

import android.content.Context
import android.view.InputDevice
import android.view.MotionEvent
import android.view.View
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Verifies Android touch input maps to bounded direct-display wire-domain contacts.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class DirectDisplayTouchMapperTest {
    /**
     * Verifies coordinates and pressure clamp to the complete unsigned 16-bit range.
     */
    @Test
    fun coordinatesAndPressureClampToViewBounds() {
        val mapper = DirectDisplayTouchMapper()
        val view = laidOutView(width = 200, height = 100)
        val event =
            motionEvent(
                MotionEvent.ACTION_DOWN,
                pointer(
                    id = 7,
                    x = 250.0f,
                    y = -10.0f,
                    pressure = 1.5f,
                ),
            )

        event.recycleAfter {
            val update =
                requireNotNull(mapper.mapMotionEvent(view, event))
                    .updates
                    .single()

            assertEquals(DirectDisplayTouchPhase.DOWN, update.phase)
            assertEquals(7L, update.contact.contactId)
            assertEquals(0xffff, update.contact.normalizedX)
            assertEquals(0, update.contact.normalizedY)
            assertEquals(0xffff, update.contact.normalizedPressure)
        }
    }

    /**
     * Verifies midpoint coordinates and pressure use deterministic nearest-value quantization.
     */
    @Test
    fun midpointValuesRoundToUnsigned16Center() {
        val mapper = DirectDisplayTouchMapper()
        val view = laidOutView(width = 200, height = 100)
        val event =
            motionEvent(
                MotionEvent.ACTION_DOWN,
                pointer(
                    id = 1,
                    x = 100.0f,
                    y = 50.0f,
                    pressure = 0.5f,
                ),
            )

        event.recycleAfter {
            val contact =
                requireNotNull(mapper.mapMotionEvent(view, event))
                    .updates
                    .single()
                    .contact

            assertEquals(32768, contact.normalizedX)
            assertEquals(32768, contact.normalizedY)
            assertEquals(32768, contact.normalizedPressure)
        }
    }

    /**
     * Verifies contact ellipses account for both the View aspect ratio and Android orientation.
     */
    @Test
    fun contactEllipseUsesVerticalOrientationConvention() {
        val mapper = DirectDisplayTouchMapper()
        val view = laidOutView(width = 200, height = 100)
        val vertical =
            motionEvent(
                MotionEvent.ACTION_DOWN,
                pointer(
                    id = 1,
                    x = 100.0f,
                    y = 50.0f,
                    touchMajor = 20.0f,
                    touchMinor = 10.0f,
                    orientationRadians = 0.0f,
                ),
            )

        vertical.recycleAfter {
            val contact =
                requireNotNull(mapper.mapMotionEvent(view, vertical))
                    .updates
                    .last()
                    .contact

            assertEquals(13107, contact.normalizedMajor)
            assertEquals(3277, contact.normalizedMinor)
            assertEquals(0, contact.rotationCentidegrees)
        }

        val horizontal =
            motionEvent(
                MotionEvent.ACTION_DOWN,
                pointer(
                    id = 2,
                    x = 100.0f,
                    y = 50.0f,
                    touchMajor = 20.0f,
                    touchMinor = 10.0f,
                    orientationRadians = (Math.PI / 2.0).toFloat(),
                ),
            )
        horizontal.recycleAfter {
            val updates = requireNotNull(mapper.mapMotionEvent(view, horizontal)).updates
            val contact = updates.last().contact

            assertEquals(6554.0, contact.normalizedMajor.toDouble(), 1.0)
            assertEquals(6554.0, contact.normalizedMinor.toDouble(), 1.0)
            assertEquals(9000, contact.rotationCentidegrees)
        }
    }

    /**
     * Verifies negative Android orientation retains signed centidegree precision.
     */
    @Test
    fun rotationRemainsSignedAndUsesCentidegrees() {
        val mapper = DirectDisplayTouchMapper()
        val view = laidOutView(width = 100, height = 100)
        val event =
            motionEvent(
                MotionEvent.ACTION_DOWN,
                pointer(
                    id = 1,
                    x = 50.0f,
                    y = 50.0f,
                    orientationRadians = Math.toRadians(-45.25).toFloat(),
                ),
            )

        event.recycleAfter {
            val contact =
                requireNotNull(mapper.mapMotionEvent(view, event))
                    .updates
                    .single()
                    .contact

            assertEquals(-4525, contact.rotationCentidegrees)
        }
    }

    /**
     * Verifies a move maps every active Android pointer and retains opaque pointer IDs.
     */
    @Test
    fun moveMapsEveryPointerInIndexOrder() {
        val mapper = DirectDisplayTouchMapper()
        val view = laidOutView(width = 100, height = 100)
        downPointer(mapper, view, id = 3, x = 10.0f, y = 20.0f)
        val secondDown =
            motionEvent(
                MotionEvent.ACTION_POINTER_DOWN or (1 shl MotionEvent.ACTION_POINTER_INDEX_SHIFT),
                pointer(id = 3, x = 10.0f, y = 20.0f),
                pointer(id = 29, x = 80.0f, y = 70.0f),
            )
        secondDown.recycleAfter {
            val update = requireNotNull(mapper.mapMotionEvent(view, secondDown)).updates.single()
            assertEquals(DirectDisplayTouchPhase.DOWN, update.phase)
            assertEquals(29L, update.contact.contactId)
        }

        val move =
            motionEvent(
                MotionEvent.ACTION_MOVE,
                pointer(id = 3, x = 20.0f, y = 30.0f),
                pointer(id = 29, x = 70.0f, y = 60.0f),
            )
        move.recycleAfter {
            val updates = requireNotNull(mapper.mapMotionEvent(view, move)).updates

            assertEquals(
                listOf(DirectDisplayTouchPhase.MOVE, DirectDisplayTouchPhase.MOVE),
                updates.map { update -> update.phase },
            )
            assertEquals(listOf(3L, 29L), updates.map { update -> update.contact.contactId })
            assertEquals(listOf(13107, 45875), updates.map { update -> update.contact.normalizedX })
        }
    }

    /**
     * Verifies pointer-up releases only its action pointer and cancel releases all remaining IDs.
     */
    @Test
    fun pointerUpAndCancelTrackAllActiveContacts() {
        val mapper = DirectDisplayTouchMapper()
        val view = laidOutView(width = 100, height = 100)
        downPointer(mapper, view, id = 4, x = 10.0f, y = 10.0f)
        val secondDown =
            motionEvent(
                MotionEvent.ACTION_POINTER_DOWN or (1 shl MotionEvent.ACTION_POINTER_INDEX_SHIFT),
                pointer(id = 4, x = 10.0f, y = 10.0f),
                pointer(id = 8, x = 80.0f, y = 80.0f),
            )
        secondDown.recycleAfter {
            requireNotNull(mapper.mapMotionEvent(view, secondDown))
        }
        val firstUp =
            motionEvent(
                MotionEvent.ACTION_POINTER_UP,
                pointer(id = 4, x = 12.0f, y = 14.0f),
                pointer(id = 8, x = 80.0f, y = 80.0f),
            )
        firstUp.recycleAfter {
            val update = requireNotNull(mapper.mapMotionEvent(view, firstUp)).updates.single()

            assertEquals(DirectDisplayTouchPhase.UP, update.phase)
            assertEquals(4L, update.contact.contactId)
        }

        val cancel =
            motionEvent(
                MotionEvent.ACTION_CANCEL,
                pointer(id = 8, x = 81.0f, y = 81.0f),
            )
        cancel.recycleAfter {
            val update = requireNotNull(mapper.mapMotionEvent(view, cancel)).updates.single()

            assertEquals(DirectDisplayTouchPhase.CANCEL, update.phase)
            assertEquals(
                DirectDisplayTouchContact.cancelled(8L),
                update.contact,
            )
        }
        assertNull(mapper.cancelActiveContacts())
    }

    /**
     * Verifies Android cancel uses mapper-owned contacts rather than trusting event pointer data.
     */
    @Test
    fun cancelReleasesEveryKnownContactInActivationOrder() {
        val mapper = DirectDisplayTouchMapper()
        val view = laidOutView(width = 100, height = 100)
        downPointer(mapper, view, id = 5, x = 10.0f, y = 10.0f)
        val secondDown =
            motionEvent(
                MotionEvent.ACTION_POINTER_DOWN or (1 shl MotionEvent.ACTION_POINTER_INDEX_SHIFT),
                pointer(id = 5, x = 10.0f, y = 10.0f),
                pointer(id = 9, x = 20.0f, y = 20.0f),
            )
        secondDown.recycleAfter {
            requireNotNull(mapper.mapMotionEvent(view, secondDown))
        }

        val cancelWithUnrelatedPointer =
            motionEvent(
                MotionEvent.ACTION_CANCEL,
                pointer(id = 31, x = 90.0f, y = 90.0f),
            )
        cancelWithUnrelatedPointer.recycleAfter {
            val updates =
                requireNotNull(mapper.mapMotionEvent(view, cancelWithUnrelatedPointer)).updates

            assertEquals(listOf(5L, 9L), updates.map { update -> update.contact.contactId })
            updates.forEach { update ->
                assertEquals(DirectDisplayTouchPhase.CANCEL, update.phase)
                assertEquals(
                    DirectDisplayTouchContact.cancelled(update.contact.contactId),
                    update.contact,
                )
            }
        }
    }

    /**
     * Verifies a gesture cannot begin with MOVE or UP after a locally suppressed DOWN.
     */
    @Test
    fun moveAndUpRequireAnActiveContact() {
        val mapper = DirectDisplayTouchMapper()
        val view = laidOutView(width = 100, height = 100)
        val move =
            motionEvent(
                MotionEvent.ACTION_MOVE,
                pointer(id = 12, x = 20.0f, y = 30.0f),
            )
        move.recycleAfter {
            assertNull(mapper.mapMotionEvent(view, move))
        }
        val up =
            motionEvent(
                MotionEvent.ACTION_UP,
                pointer(id = 12, x = 20.0f, y = 30.0f),
            )
        up.recycleAfter {
            assertNull(mapper.mapMotionEvent(view, up))
        }
        assertNull(mapper.cancelActiveContacts())
    }

    /**
     * Verifies a zero-sized video View rejects coordinates without acquiring contact ownership.
     */
    @Test
    fun zeroSizedViewRejectsTouch() {
        val mapper = DirectDisplayTouchMapper()
        val zeroWidth = laidOutView(width = 0, height = 100)
        val event =
            motionEvent(
                MotionEvent.ACTION_DOWN,
                pointer(id = 1, x = 0.0f, y = 0.0f),
            )

        event.recycleAfter {
            assertNull(mapper.mapMotionEvent(zeroWidth, event))
        }
        assertNull(mapper.cancelActiveContacts())
    }

    /**
     * Verifies malformed contact values cannot bypass canonical integer-domain invariants.
     */
    @Test
    fun contactRejectsOutOfRangeWireValues() {
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayTouchContact(
                contactId = -1L,
                normalizedX = 0,
                normalizedY = 0,
                normalizedPressure = 0,
                normalizedMajor = 0,
                normalizedMinor = 0,
                rotationCentidegrees = 0,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayTouchContact(
                contactId = 0L,
                normalizedX = 0x1_0000,
                normalizedY = 0,
                normalizedPressure = 0,
                normalizedMajor = 0,
                normalizedMinor = 0,
                rotationCentidegrees = 0,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayTouchContact(
                contactId = 0L,
                normalizedX = 0,
                normalizedY = 0,
                normalizedPressure = 0,
                normalizedMajor = 0,
                normalizedMinor = 0,
                rotationCentidegrees = Short.MAX_VALUE.toInt() + 1,
            )
        }
    }

    /**
     * Dispatch one initial down event to the mapper.
     *
     * @param mapper Mapper under test.
     * @param view Video View under test.
     * @param id Android pointer ID.
     * @param x Local horizontal coordinate.
     * @param y Local vertical coordinate.
     */
    private fun downPointer(
        mapper: DirectDisplayTouchMapper,
        view: View,
        id: Int,
        x: Float,
        y: Float,
    ) {
        val down =
            motionEvent(
                MotionEvent.ACTION_DOWN,
                pointer(id = id, x = x, y = y),
            )
        down.recycleAfter {
            requireNotNull(mapper.mapMotionEvent(view, down))
        }
    }

    /**
     * Create and lay out a plain View with exact stream-surface bounds.
     *
     * @param width Desired View width.
     * @param height Desired View height.
     * @return Laid-out View.
     */
    private fun laidOutView(
        width: Int,
        height: Int,
    ): View {
        val context = ApplicationProvider.getApplicationContext<Context>()
        return View(context).also { view ->
            view.layout(0, 0, width, height)
        }
    }

    /**
     * Create one pointer description for a synthetic Android event.
     *
     * @param id Android pointer ID.
     * @param x Local horizontal coordinate.
     * @param y Local vertical coordinate.
     * @param pressure Pressure scalar.
     * @param touchMajor Major ellipse axis in View pixels.
     * @param touchMinor Minor ellipse axis in View pixels.
     * @param orientationRadians Clockwise orientation from screen vertical.
     * @return Synthetic pointer description.
     */
    private fun pointer(
        id: Int,
        x: Float,
        y: Float,
        pressure: Float = 0.5f,
        touchMajor: Float = 0.0f,
        touchMinor: Float = 0.0f,
        orientationRadians: Float = 0.0f,
    ): TestPointer =
        TestPointer(
            id,
            x,
            y,
            pressure,
            touchMajor,
            touchMinor,
            orientationRadians,
        )

    /**
     * Create one synthetic multi-pointer touch event.
     *
     * @param action Android encoded action including the pointer-index bits.
     * @param pointers Pointer descriptions in Android pointer-index order.
     * @return Motion event owned by the caller.
     */
    private fun motionEvent(
        action: Int,
        vararg pointers: TestPointer,
    ): MotionEvent {
        val properties =
            Array(pointers.size) { pointerIndex ->
                MotionEvent.PointerProperties().also { property ->
                    property.id = pointers[pointerIndex].id
                    property.toolType = MotionEvent.TOOL_TYPE_FINGER
                }
            }
        val coordinates =
            Array(pointers.size) { pointerIndex ->
                pointers[pointerIndex].toPointerCoordinates()
            }
        return MotionEvent.obtain(
            1L,
            2L,
            action,
            pointers.size,
            properties,
            coordinates,
            0,
            0,
            1.0f,
            1.0f,
            0,
            0,
            InputDevice.SOURCE_TOUCHSCREEN,
            0,
        )
    }

    /**
     * Immutable synthetic pointer values used by test event construction.
     *
     * @property id Android pointer ID.
     * @property x Local horizontal coordinate.
     * @property y Local vertical coordinate.
     * @property pressure Pressure scalar.
     * @property touchMajor Major ellipse axis in View pixels.
     * @property touchMinor Minor ellipse axis in View pixels.
     * @property orientationRadians Clockwise orientation from screen vertical.
     */
    private data class TestPointer(
        val id: Int,
        val x: Float,
        val y: Float,
        val pressure: Float,
        val touchMajor: Float,
        val touchMinor: Float,
        val orientationRadians: Float,
    ) {
        /**
         * Convert this description to Android mutable pointer coordinates.
         *
         * @return Populated pointer coordinates.
         */
        fun toPointerCoordinates(): MotionEvent.PointerCoords =
            MotionEvent.PointerCoords().also { coordinates ->
                coordinates.x = x
                coordinates.y = y
                coordinates.pressure = pressure
                coordinates.size = 0.0f
                coordinates.touchMajor = touchMajor
                coordinates.touchMinor = touchMinor
                coordinates.orientation = orientationRadians
            }
    }

    /**
     * Run one assertion block and always recycle its synthetic Android event.
     *
     * @param block Assertion block receiving this event.
     * @return Value returned by [block].
     */
    private inline fun <T> MotionEvent.recycleAfter(block: (MotionEvent) -> T): T =
        try {
            block(this)
        } finally {
            recycle()
        }
}
