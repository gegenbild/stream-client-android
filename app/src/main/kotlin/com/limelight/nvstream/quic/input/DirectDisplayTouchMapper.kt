package com.limelight.nvstream.quic.input

import android.view.MotionEvent
import android.view.View
import java.util.Collections
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.roundToInt
import kotlin.math.sin

/**
 * One immutable direct-display touch contact in canonical wire-domain units.
 *
 * <p>Coordinates, pressure, and contact-axis lengths span the complete unsigned 16-bit range.
 * Rotation is clockwise from the screen's vertical axis in signed hundredths of a degree, matching
 * Android's touch-orientation convention without losing sub-degree precision.
 *
 * @property contactId Unsigned 32-bit opaque contact identifier represented as a [Long].
 * @property normalizedX Horizontal position from 0 at the left edge to 65,535 at the right edge.
 * @property normalizedY Vertical position from 0 at the top edge to 65,535 at the bottom edge.
 * @property normalizedPressure Pressure from 0 for unknown or minimum to 65,535 for maximum.
 * @property normalizedMajor Major contact-ellipse axis normalized to the stream surface.
 * @property normalizedMinor Minor contact-ellipse axis normalized to the stream surface.
 * @property rotationCentidegrees Clockwise orientation from vertical in signed hundredths of a
 * degree.
 */
data class DirectDisplayTouchContact(
    val contactId: Long,
    val normalizedX: Int,
    val normalizedY: Int,
    val normalizedPressure: Int,
    val normalizedMajor: Int,
    val normalizedMinor: Int,
    val rotationCentidegrees: Int,
) {
    init {
        require(contactId in MINIMUM_UNSIGNED_32..MAXIMUM_UNSIGNED_32) {
            "contactId must fit an unsigned 32-bit integer"
        }
        require(normalizedX in MINIMUM_UNSIGNED_16..MAXIMUM_UNSIGNED_16) {
            "normalizedX must fit an unsigned 16-bit integer"
        }
        require(normalizedY in MINIMUM_UNSIGNED_16..MAXIMUM_UNSIGNED_16) {
            "normalizedY must fit an unsigned 16-bit integer"
        }
        require(normalizedPressure in MINIMUM_UNSIGNED_16..MAXIMUM_UNSIGNED_16) {
            "normalizedPressure must fit an unsigned 16-bit integer"
        }
        require(normalizedMajor in MINIMUM_UNSIGNED_16..MAXIMUM_UNSIGNED_16) {
            "normalizedMajor must fit an unsigned 16-bit integer"
        }
        require(normalizedMinor in MINIMUM_UNSIGNED_16..MAXIMUM_UNSIGNED_16) {
            "normalizedMinor must fit an unsigned 16-bit integer"
        }
        require(rotationCentidegrees in Short.MIN_VALUE..Short.MAX_VALUE) {
            "rotationCentidegrees must fit a signed 16-bit integer"
        }
    }

    companion object {
        private const val MINIMUM_UNSIGNED_16 = 0
        private const val MAXIMUM_UNSIGNED_16 = 0xffff
        private const val MINIMUM_UNSIGNED_32 = 0L
        private const val MAXIMUM_UNSIGNED_32 = 0xffff_ffffL

        /**
         * Create the canonical body for cancelling one contact.
         *
         * <p>The direct-display protocol requires every field except the contact identifier to be
         * zero for a cancel edge.
         *
         * @param contactId Unsigned 32-bit contact identifier being cancelled.
         * @return Canonical zero-valued cancel contact.
         */
        fun cancelled(contactId: Long): DirectDisplayTouchContact =
            DirectDisplayTouchContact(
                contactId = contactId,
                normalizedX = 0,
                normalizedY = 0,
                normalizedPressure = 0,
                normalizedMajor = 0,
                normalizedMinor = 0,
                rotationCentidegrees = 0,
            )
    }
}

/**
 * Lifecycle phase for one mapped direct-display touch contact.
 */
enum class DirectDisplayTouchPhase {
    /** A new contact became active and requires reliable delivery. */
    DOWN,

    /** Current coalescible state for an active contact. */
    MOVE,

    /** An active contact ended and requires reliable delivery. */
    UP,

    /** An active contact was aborted and requires reliable delivery. */
    CANCEL,
}

/**
 * One contact update produced from an Android motion event.
 *
 * @property phase Lifecycle phase of the update.
 * @property contact Canonical immutable contact state.
 */
data class DirectDisplayTouchUpdate(
    val phase: DirectDisplayTouchPhase,
    val contact: DirectDisplayTouchContact,
)

/**
 * One nonempty, immutable batch produced from a single Android motion event.
 *
 * @param updates Contact updates in deterministic Android pointer-index or activation order.
 */
internal class DirectDisplayTouchBatch private constructor(
    updates: List<DirectDisplayTouchUpdate>,
) {
    /**
     * Contact updates in deterministic Android pointer-index or activation order.
     */
    val updates: List<DirectDisplayTouchUpdate> =
        Collections.unmodifiableList(ArrayList(updates))

    init {
        require(this.updates.isNotEmpty()) {
            "a direct-display touch batch cannot be empty"
        }
    }

    companion object {
        /**
         * Freeze a nonempty contact-update list.
         *
         * @param updates Contact updates to retain.
         * @return Immutable batch containing the updates.
         */
        fun of(updates: List<DirectDisplayTouchUpdate>): DirectDisplayTouchBatch =
            DirectDisplayTouchBatch(updates)
    }
}

/**
 * Stateful mapper from Android touch events to canonical direct-display contact updates.
 *
 * <p>The mapper must receive events from the actual video [View], because Android coordinates are
 * local to the dispatch target and the View's measured width and height define the streamed image
 * bounds. It preserves Android pointer IDs across a gesture, emits every pointer in each move, and
 * remembers active contacts so an Android cancel or lifecycle cancellation can release all of
 * them.
 */
internal class DirectDisplayTouchMapper {
    private val activeContacts = LinkedHashMap<Long, DirectDisplayTouchContact>()

    /**
     * Map one Android touch event without retaining the event or its mutable pointer data.
     *
     * <p>Unsupported actions, malformed coordinates, and non-cancel events received while the
     * stream View has no area are rejected with `null`. Mapping a multi-pointer move is atomic: no
     * active contact is changed unless every pointer maps successfully.
     *
     * @param streamView Actual View whose bounds contain the decoded video.
     * @param event Event dispatched in [streamView]'s local coordinate system.
     * @return A nonempty mapped batch, or `null` when the event cannot be mapped.
     */
    @Synchronized
    fun mapMotionEvent(
        streamView: View,
        event: MotionEvent,
    ): DirectDisplayTouchBatch? =
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> mapDown(streamView, event, resetGesture = true)
            MotionEvent.ACTION_POINTER_DOWN -> mapDown(streamView, event, resetGesture = false)
            MotionEvent.ACTION_MOVE -> mapMove(streamView, event)
            MotionEvent.ACTION_UP,
            MotionEvent.ACTION_POINTER_UP,
            -> mapUp(streamView, event)
            MotionEvent.ACTION_CANCEL -> cancelActiveContactsLocked()
            else -> null
        }

    /**
     * Cancel every contact retained by this mapper.
     *
     * <p>This is suitable for View detachment, Activity focus loss, or stream teardown where
     * Android may not deliver an explicit [MotionEvent.ACTION_CANCEL].
     *
     * @return One cancel per active contact, or `null` when no contacts are active.
     */
    @Synchronized
    fun cancelActiveContacts(): DirectDisplayTouchBatch? = cancelActiveContactsLocked()

    /**
     * Map one new-contact action and update active-contact ownership.
     *
     * @param streamView Actual video View.
     * @param event Down or pointer-down event.
     * @param resetGesture Whether this action begins a new Android gesture.
     * @return Mapped batch, or `null` for invalid input.
     */
    private fun mapDown(
        streamView: View,
        event: MotionEvent,
        resetGesture: Boolean,
    ): DirectDisplayTouchBatch? {
        val contact = mapPointer(streamView, event, event.actionIndex) ?: return null
        val updates = ArrayList<DirectDisplayTouchUpdate>()

        if (resetGesture) {
            activeContacts.keys.forEach { contactId ->
                updates.add(cancelUpdate(contactId))
            }
            activeContacts.clear()
        } else if (activeContacts.containsKey(contact.contactId)) {
            updates.add(cancelUpdate(contact.contactId))
        }

        activeContacts[contact.contactId] = contact
        updates.add(DirectDisplayTouchUpdate(DirectDisplayTouchPhase.DOWN, contact))
        return DirectDisplayTouchBatch.of(updates)
    }

    /**
     * Map all pointers in one Android move atomically.
     *
     * @param streamView Actual video View.
     * @param event Move event.
     * @return Mapped batch, or `null` for invalid input.
     */
    private fun mapMove(
        streamView: View,
        event: MotionEvent,
    ): DirectDisplayTouchBatch? {
        if (event.pointerCount <= 0) {
            return null
        }
        val contacts =
            ArrayList<DirectDisplayTouchContact>(event.pointerCount).also { result ->
                for (pointerIndex in 0 until event.pointerCount) {
                    result.add(mapPointer(streamView, event, pointerIndex) ?: return null)
                }
            }
        if (contacts.any { contact -> !activeContacts.containsKey(contact.contactId) }) {
            return null
        }
        contacts.forEach { contact ->
            activeContacts[contact.contactId] = contact
        }
        return DirectDisplayTouchBatch.of(
            contacts.map { contact ->
                DirectDisplayTouchUpdate(DirectDisplayTouchPhase.MOVE, contact)
            },
        )
    }

    /**
     * Map one ending contact and release its active-contact ownership.
     *
     * @param streamView Actual video View.
     * @param event Up or pointer-up event.
     * @return Mapped batch, or `null` for invalid input.
     */
    private fun mapUp(
        streamView: View,
        event: MotionEvent,
    ): DirectDisplayTouchBatch? {
        val contact = mapPointer(streamView, event, event.actionIndex) ?: return null
        if (!activeContacts.containsKey(contact.contactId)) {
            return null
        }
        activeContacts.remove(contact.contactId)
        return DirectDisplayTouchBatch.of(
            listOf(
                DirectDisplayTouchUpdate(DirectDisplayTouchPhase.UP, contact),
            ),
        )
    }

    /**
     * Build canonical cancel updates and clear all active contacts.
     *
     * @return Immutable cancel batch, or `null` when nothing is active.
     */
    private fun cancelActiveContactsLocked(): DirectDisplayTouchBatch? {
        if (activeContacts.isEmpty()) {
            return null
        }
        val updates =
            activeContacts.keys.map { contactId ->
                cancelUpdate(contactId)
            }
        activeContacts.clear()
        return DirectDisplayTouchBatch.of(updates)
    }

    /**
     * Convert one event pointer to canonical normalized values.
     *
     * @param streamView Actual video View.
     * @param event Source event.
     * @param pointerIndex Pointer index within [event].
     * @return Immutable contact, or `null` if the View or coordinates are invalid.
     */
    private fun mapPointer(
        streamView: View,
        event: MotionEvent,
        pointerIndex: Int,
    ): DirectDisplayTouchContact? {
        val width = streamView.width
        val height = streamView.height
        if (width <= 0 || height <= 0 || pointerIndex !in 0 until event.pointerCount) {
            return null
        }

        val x = event.getX(pointerIndex)
        val y = event.getY(pointerIndex)
        if (!x.isFinite() || !y.isFinite()) {
            return null
        }

        val rawOrientation = event.getOrientation(pointerIndex)
        val orientation =
            if (rawOrientation.isFinite()) {
                rawOrientation.toDouble()
            } else {
                0.0
            }
        return DirectDisplayTouchContact(
            contactId = Integer.toUnsignedLong(event.getPointerId(pointerIndex)),
            normalizedX = normalizeCoordinate(x, width),
            normalizedY = normalizeCoordinate(y, height),
            normalizedPressure = normalizeUnitValue(event.getPressure(pointerIndex).toDouble()),
            normalizedMajor =
                normalizeContactAxis(
                    event.getTouchMajor(pointerIndex),
                    orientation,
                    width,
                    height,
                ),
            normalizedMinor =
                normalizeContactAxis(
                    event.getTouchMinor(pointerIndex),
                    orientation + (PI / 2.0),
                    width,
                    height,
                ),
            rotationCentidegrees = orientationCentidegrees(orientation),
        )
    }

    companion object {
        private const val MAXIMUM_UNSIGNED_16 = 0xffff
        private const val FULL_ROTATION_DEGREES = 360.0
        private const val HALF_ROTATION_DEGREES = 180.0
        private const val CENTIDEGREES_PER_DEGREE = 100.0

        /**
         * Construct one canonical cancel update.
         *
         * @param contactId Contact to cancel.
         * @return Reliable cancel update.
         */
        private fun cancelUpdate(contactId: Long): DirectDisplayTouchUpdate =
            DirectDisplayTouchUpdate(
                DirectDisplayTouchPhase.CANCEL,
                DirectDisplayTouchContact.cancelled(contactId),
            )

        /**
         * Normalize a local View coordinate to the complete unsigned 16-bit range.
         *
         * @param coordinate Finite local coordinate.
         * @param dimension Positive View dimension.
         * @return Clamped unsigned 16-bit normalized coordinate.
         */
        private fun normalizeCoordinate(
            coordinate: Float,
            dimension: Int,
        ): Int = normalizeUnitValue(coordinate.toDouble() / dimension.toDouble())

        /**
         * Normalize one scalar unit value to the complete unsigned 16-bit range.
         *
         * @param value Source unit value.
         * @return Clamped and rounded unsigned 16-bit value; non-finite values become zero.
         */
        private fun normalizeUnitValue(value: Double): Int {
            if (!value.isFinite()) {
                return 0
            }
            return (value.coerceIn(0.0, 1.0) * MAXIMUM_UNSIGNED_16).roundToInt()
        }

        /**
         * Normalize one screen-space ellipse axis after independent X and Y scaling.
         *
         * <p>Android orientation is clockwise from the vertical axis, so the horizontal component
         * is the sine and the vertical component is the cosine.
         *
         * @param lengthPixels Contact-axis length in View pixels.
         * @param orientationRadians Axis orientation clockwise from screen vertical.
         * @param width Positive View width.
         * @param height Positive View height.
         * @return Axis length in unsigned 16-bit normalized-video units.
         */
        private fun normalizeContactAxis(
            lengthPixels: Float,
            orientationRadians: Double,
            width: Int,
            height: Int,
        ): Int {
            if (!lengthPixels.isFinite() || lengthPixels <= 0.0f) {
                return 0
            }
            val horizontal =
                lengthPixels.toDouble() * sin(orientationRadians) / width.toDouble()
            val vertical =
                lengthPixels.toDouble() * cos(orientationRadians) / height.toDouble()
            return normalizeUnitValue(hypot(horizontal, vertical))
        }

        /**
         * Convert a finite Android orientation to canonical signed centidegrees.
         *
         * @param orientationRadians Orientation clockwise from screen vertical.
         * @return Orientation wrapped to [-18000, 18000) centidegrees.
         */
        private fun orientationCentidegrees(orientationRadians: Double): Int {
            var degrees = Math.toDegrees(orientationRadians) % FULL_ROTATION_DEGREES
            if (degrees >= HALF_ROTATION_DEGREES) {
                degrees -= FULL_ROTATION_DEGREES
            } else if (degrees < -HALF_ROTATION_DEGREES) {
                degrees += FULL_ROTATION_DEGREES
            }
            return (degrees * CENTIDEGREES_PER_DEGREE).roundToInt()
        }
    }
}
