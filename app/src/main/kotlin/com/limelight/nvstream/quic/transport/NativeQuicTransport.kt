package com.limelight.nvstream.quic.transport

import com.limelight.nvstream.quic.RemoteCursorUpdate
import com.limelight.nvstream.quic.video.DirectDisplayFrameTrace

import java.util.ArrayList
import java.util.Arrays
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Narrow native operations used by [NativeQuicTransport].
 *
 * <p>The interface keeps transport policy and callback ownership testable without loading JNI.
 */
internal interface NativeQuicBindings {
    /**
     * Allocate an instance-owned native connection context.
     *
     * @param callback Callback proxy retained until [release].
     * @param generation Process-local generation for native diagnostics.
     * @return Nonzero opaque native handle.
     */
    fun create(
        callback: NativeQuicTransport.CallbackProxy,
        generation: Long,
    ): Long

    /**
     * Begin an asynchronous native connection.
     */
    fun start(
        handle: Long,
        host: String,
        port: Int,
        profile: Int,
        expectedHostSpkiSha256: ByteArray,
        resumptionTicket: ByteArray?,
        earlyHello: ByteArray?,
    ): Boolean

    /**
     * Submit one reliable-stream send.
     */
    fun sendStream0(
        handle: Long,
        data: ByteArray,
        fin: Boolean,
        tag: Long,
    ): Boolean

    /**
     * Submit one real-time MIC DATAGRAM send.
     */
    fun sendDirectMicDatagram(
        handle: Long,
        datagram: ByteArray,
    ): Boolean

    /**
     * Move a promoted connection to the local address the system now routes to the Host from.
     *
     * @return Whether the connection moved.
     */
    fun followCurrentRoute(handle: Long): Boolean

    /**
     * Publish the admitted connection's streams.
     */
    fun promote(handle: Long): Boolean

    /**
     * Atomically install the first Stream Session receive generation.
     */
    fun installInitialMediaReceiveGeneration(
        handle: Long,
        config: MediaReceiveGenerationConfig,
    ): Boolean

    /**
     * Atomically install one dormant successor receive generation.
     */
    fun prepareMediaReceiveGeneration(
        handle: Long,
        config: MediaReceiveGenerationConfig,
    ): Boolean

    /**
     * Promote the exact prepared successor receive generation.
     */
    fun promotePreparedMediaReceiveGeneration(
        handle: Long,
        sessionWireId: Long,
    ): Boolean

    /**
     * Cancel the exact prepared successor receive generation.
     */
    fun cancelPreparedMediaReceiveGeneration(
        handle: Long,
        sessionWireId: Long,
    ): Boolean

    /**
     * Reset retained Video, Audio, and decode state in the exact active generation.
     */
    fun resetActiveMediaReceiveGeneration(
        handle: Long,
        sessionWireId: Long,
    ): Boolean

    /**
     * Bind one active direct-display input sender after SESSION_READY.
     */
    fun configureDirectInputSender(
        handle: Long,
        config: DirectInputSendConfig,
    ): Boolean

    /**
     * Fence one predecessor input binding and begin its successor transition.
     */
    fun replaceDirectInputSender(
        handle: Long,
        predecessorSessionWireId: Long,
        config: DirectInputSendConfig,
    ): Int

    /**
     * Submit one preface-free Reliable Input notification.
     */
    fun sendDirectInputReliable(
        handle: Long,
        frame: ByteArray,
    ): Boolean

    /**
     * Submit one complete real-time input DATAGRAM.
     */
    fun sendDirectInputDatagram(
        handle: Long,
        datagram: ByteArray,
    ): Boolean

    /**
     * Request native connection shutdown.
     */
    fun close(
        handle: Long,
        appCode: Long,
    )

    /**
     * Release the Java owner's reference to the native context.
     */
    fun release(handle: Long)
}

/** One atomically published Kotlin-side Reliable Input sender lifecycle. */
private sealed interface InputSenderState {
    /** No Stream Session has installed an input sender. */
    data object Unconfigured : InputSenderState

    /**
     * One Stream Session can submit both reliable edges and real-time moves.
     *
     * @property sessionWireId Exact active Stream Session wire identifier.
     */
    class Ready(
        val sessionWireId: Long,
    ) : InputSenderState

    /**
     * The predecessor is fenced while its native lane retires for one successor.
     *
     * @property predecessor Exact prior state restored if native rejects the transition.
     * @property successorSessionWireId Exact fresh successor wire identifier.
     */
    class Retiring(
        val predecessor: Ready,
        val successorSessionWireId: Long,
    ) : InputSenderState
}

/**
 * Kotlin-first, instance-owned JNI adapter for one QUIC connection.
 *
 * <p>Every JNI callback is reduced to validation and submission to one bounded single-thread
 * executor. Small security and Control arrays are defensively copied and immediately cleared;
 * accepted Video arrays transfer directly to the bounded event owner and are cleared after their
 * final consumer or discard path. The native connection assigns a single event sequence across
 * every callback type before entering the JVM. A non-fatal listener failure invalidates the
 * generation and closes and releases the native transport exactly once from the event thread
 * without waiting for executor termination.
 *
 * @param listener Serialized event consumer.
 * @param eventQueueCapacity Maximum queued events in addition to the currently running callback.
 * @param eventByteBudget Initial byte-array payload retained by running and queued callbacks. Media
 * generation installation raises it, when necessary, to the active-plus-prepared native windows.
 */
class NativeQuicTransport internal constructor(
    listener: QuicTransportListener,
    private val bindings: NativeQuicBindings,
    eventQueueCapacity: Int = DEFAULT_EVENT_QUEUE_CAPACITY,
    eventByteBudget: Int = DEFAULT_EVENT_BYTE_BUDGET,
    threadFactory: ThreadFactory = NativeEventThreadFactory(),
) : QuicTransport {
    /**
     * Construct the production JNI-backed transport.
     */
    @JvmOverloads
    constructor(
        listener: QuicTransportListener,
        eventQueueCapacity: Int = DEFAULT_EVENT_QUEUE_CAPACITY,
        eventByteBudget: Int = DEFAULT_EVENT_BYTE_BUDGET,
    ) : this(
        listener,
        defaultBindings(),
        eventQueueCapacity,
        eventByteBudget,
        NativeEventThreadFactory(),
    )

    private val listener = listener
    private val executor: ThreadPoolExecutor
    private val activeGeneration = AtomicLong(INVALID_GENERATION)
    private val closeStarted = AtomicBoolean(false)
    private val terminalDeliveryClaimed = AtomicBoolean(false)
    private val startAttempted = AtomicBoolean(false)
    private val promotionSucceeded = AtomicBoolean(false)
    private val inputSenderState =
        AtomicReference<InputSenderState>(InputSenderState.Unconfigured)
    private val opusAudioReceiverConfigured = AtomicBoolean(false)
    private val maximumVideoAccessUnitBytes = AtomicInteger(0)
    private val nativeCallLock = Any()
    private val listenerDeliveryLock = Any()
    private val callbackByteBudget: OutstandingByteBudget
    private val outboundSendBudget =
        InFlightSendBudget(
            MAX_IN_FLIGHT_SEND_COUNT,
            MAX_IN_FLIGHT_SEND_BYTES,
        )
    private val callbackProxy: CallbackProxy
    private val handle: Long
    private var activeMediaReceiveGeneration: MediaReceiveGenerationConfig? = null
    private var preparedMediaReceiveGeneration: MediaReceiveGenerationConfig? = null

    override val generation: Long

    init {
        require(eventQueueCapacity in 1..MAX_EVENT_QUEUE_CAPACITY) {
            "eventQueueCapacity must be between 1 and $MAX_EVENT_QUEUE_CAPACITY"
        }
        require(eventByteBudget in MIN_EVENT_BYTE_BUDGET..MAX_EVENT_BYTE_BUDGET) {
            "eventByteBudget must be between $MIN_EVENT_BYTE_BUDGET and $MAX_EVENT_BYTE_BUDGET"
        }
        callbackByteBudget = OutstandingByteBudget(eventByteBudget.toLong())
        executor =
            ThreadPoolExecutor(
                1,
                1,
                0,
                TimeUnit.MILLISECONDS,
                CursorEventQueue(eventQueueCapacity),
                threadFactory,
                ThreadPoolExecutor.AbortPolicy(),
            )
        generation = allocateGeneration()
        activeGeneration.set(generation)
        callbackProxy =
            CallbackProxy(
                generation,
                executor,
                listener,
                ::isGenerationActive,
                ::failClosedAfterProtocolCallbackFailure,
                ::failClosedAfterResourceCallbackFailure,
                ::failClosedAfterListenerFailure,
                { closeStarted.get() },
                callbackByteBudget,
                outboundSendBudget::complete,
                maximumVideoAccessUnitBytes::get,
                opusAudioReceiverConfigured::get,
                ::completeInputSenderTransition,
                listenerDeliveryLock,
                { terminalDeliveryClaimed.compareAndSet(false, true) },
            )

        var createdHandle = 0L
        try {
            createdHandle = bindings.create(callbackProxy, generation)
            check(createdHandle != 0L) {
                "nativeCreate returned a null handle"
            }
        } catch (failure: Throwable) {
            activeGeneration.set(INVALID_GENERATION)
            callbackProxy.invalidate()
            discardQueuedEvents()
            executor.shutdown()
            if (createdHandle != 0L) {
                bindings.release(createdHandle)
            }
            throw failure
        }
        handle = createdHandle
        RouteChangeMonitor.register(this)
    }

    override fun start(config: QuicTransportConfig): Boolean = startInternal(config, null)

    override fun startWithEarlyAdmission(
        config: QuicTransportConfig,
        attempt: QuicEarlyAdmissionAttempt,
    ): Boolean {
        if (config.profile != QuicTransportProfile.STREAMING) {
            return false
        }
        return startInternal(config, attempt)
    }

    /** Start one cold or pre-staged Early Admission native connection exactly once. */
    private fun startInternal(
        config: QuicTransportConfig,
        attempt: QuicEarlyAdmissionAttempt?,
    ): Boolean {
        if (!startAttempted.compareAndSet(false, true)) {
            return false
        }
        val pin = config.copyHostSpkiSha256()
        var ticket: ByteArray? = null
        var earlyHello: ByteArray? = null
        try {
            ticket = attempt?.copyTicket()
            earlyHello = attempt?.copyEarlyHello()
            synchronized(nativeCallLock) {
                if (!isGenerationActive(generation)) {
                    return false
                }
                val accepted =
                    bindings.start(
                        handle,
                        config.host,
                        config.port,
                        config.profile.nativeValue,
                        pin,
                        ticket,
                        earlyHello,
                    )
                return accepted && isGenerationActive(generation)
            }
        } finally {
            Arrays.fill(pin, 0.toByte())
            ticket?.let { Arrays.fill(it, 0.toByte()) }
            earlyHello?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    override fun sendStream0(
        data: ByteArray,
        fin: Boolean,
        tag: Long,
    ): Boolean {
        require(data.size <= MAX_STREAM_SEND_BYTES) {
            "data exceeds the $MAX_STREAM_SEND_BYTES-byte complete Control message bound"
        }
        require(data.isNotEmpty() || fin) {
            "an empty stream send must carry FIN"
        }
        if (!startAttempted.get()) {
            return false
        }

        if (!isGenerationActive(generation) ||
            !outboundSendBudget.tryReserve(tag, data.size)
        ) {
            return false
        }
        var dataCopy: ByteArray? = null
        var nativeAccepted = false
        try {
            val ownedCopy = data.clone()
            dataCopy = ownedCopy
            synchronized(nativeCallLock) {
                if (!isGenerationActive(generation)) {
                    return false
                }
                val accepted = bindings.sendStream0(handle, ownedCopy, fin, tag)
                nativeAccepted = accepted
                return accepted && isGenerationActive(generation)
            }
        } finally {
            dataCopy?.let { Arrays.fill(it, 0.toByte()) }
            if (!nativeAccepted) {
                outboundSendBudget.complete(tag)
            }
        }
    }

    override fun promote(): Boolean =
        synchronized(nativeCallLock) {
            if (
                !startAttempted.get() ||
                promotionSucceeded.get() ||
                !isGenerationActive(generation)
            ) {
                false
            } else {
                val accepted = bindings.promote(handle)
                if (accepted) {
                    promotionSucceeded.set(true)
                }
                accepted && isGenerationActive(generation)
            }
        }

    override fun installInitialMediaReceiveGeneration(
        config: MediaReceiveGenerationConfig,
    ): Boolean =
        synchronized(nativeCallLock) {
            if (!promotionSucceeded.get() ||
                activeMediaReceiveGeneration != null ||
                preparedMediaReceiveGeneration != null ||
                !isGenerationActive(generation)
            ) {
                false
            } else {
                raiseMediaEventByteBudget(config, null)
                noteConfiguredMediaLimits(config)
                val accepted = bindings.installInitialMediaReceiveGeneration(handle, config)
                if (accepted) {
                    activeMediaReceiveGeneration = config
                }
                accepted && isGenerationActive(generation)
            }
        }

    override fun prepareMediaReceiveGeneration(
        config: MediaReceiveGenerationConfig,
    ): Boolean =
        synchronized(nativeCallLock) {
            if (!promotionSucceeded.get() ||
                activeMediaReceiveGeneration == null ||
                preparedMediaReceiveGeneration != null ||
                activeMediaReceiveGeneration?.sessionWireId == config.sessionWireId ||
                !isGenerationActive(generation)
            ) {
                false
            } else {
                raiseMediaEventByteBudget(activeMediaReceiveGeneration, config)
                noteConfiguredMediaLimits(config)
                val accepted = bindings.prepareMediaReceiveGeneration(handle, config)
                if (accepted) {
                    preparedMediaReceiveGeneration = config
                }
                accepted && isGenerationActive(generation)
            }
        }

    override fun promotePreparedMediaReceiveGeneration(sessionWireId: Long): Boolean =
        synchronized(nativeCallLock) {
            promotionSucceeded.get() &&
                sessionWireId in 1..UNSIGNED_INT_MAX &&
                preparedMediaReceiveGeneration?.sessionWireId == sessionWireId &&
                isGenerationActive(generation) &&
                bindings.promotePreparedMediaReceiveGeneration(handle, sessionWireId) &&
                run {
                    activeMediaReceiveGeneration = preparedMediaReceiveGeneration
                    preparedMediaReceiveGeneration = null
                    true
                }
        }

    override fun cancelPreparedMediaReceiveGeneration(sessionWireId: Long): Boolean =
        synchronized(nativeCallLock) {
            promotionSucceeded.get() &&
                sessionWireId in 1..UNSIGNED_INT_MAX &&
                preparedMediaReceiveGeneration?.sessionWireId == sessionWireId &&
                isGenerationActive(generation) &&
                bindings.cancelPreparedMediaReceiveGeneration(handle, sessionWireId) &&
                run {
                    preparedMediaReceiveGeneration = null
                    true
                }
        }

    override fun resetActiveMediaReceiveGeneration(sessionWireId: Long): Boolean =
        synchronized(nativeCallLock) {
            promotionSucceeded.get() &&
                sessionWireId in 1..UNSIGNED_INT_MAX &&
                activeMediaReceiveGeneration?.sessionWireId == sessionWireId &&
                isGenerationActive(generation) &&
                bindings.resetActiveMediaReceiveGeneration(handle, sessionWireId)
        }

    override fun configureDirectInputSender(config: DirectInputSendConfig): Boolean =
        synchronized(nativeCallLock) {
            if (!promotionSucceeded.get() ||
                inputSenderState.get() !is InputSenderState.Unconfigured ||
                !isGenerationActive(generation)
            ) {
                false
            } else {
                val accepted = bindings.configureDirectInputSender(handle, config)
                if (accepted) {
                    inputSenderState.set(InputSenderState.Ready(config.sessionWireId))
                }
                accepted && isGenerationActive(generation)
            }
        }

    override fun replaceDirectInputSender(
        predecessorSessionWireId: Long,
        config: DirectInputSendConfig,
    ): DirectInputSenderTransition =
        synchronized(nativeCallLock) {
            val predecessor = inputSenderState.get() as? InputSenderState.Ready
            if (!promotionSucceeded.get() ||
                predecessorSessionWireId !in 1..UNSIGNED_INT_MAX ||
                predecessor?.sessionWireId != predecessorSessionWireId ||
                config.sessionWireId == predecessorSessionWireId ||
                !isGenerationActive(generation)
            ) {
                return@synchronized DirectInputSenderTransition.REJECTED
            }

            val retiring = InputSenderState.Retiring(predecessor, config.sessionWireId)
            if (!inputSenderState.compareAndSet(predecessor, retiring)) {
                return@synchronized DirectInputSenderTransition.REJECTED
            }
            val nativeTransition =
                bindings.replaceDirectInputSender(
                    handle,
                    predecessorSessionWireId,
                    config,
                )
            when (nativeTransition) {
                NATIVE_INPUT_TRANSITION_READY -> {
                    if (completeInputSenderTransition(config.sessionWireId)) {
                        if (isGenerationActive(generation)) {
                            DirectInputSenderTransition.READY
                        } else {
                            DirectInputSenderTransition.REJECTED
                        }
                    } else {
                        failClosedAfterProtocolCallbackFailure()
                        DirectInputSenderTransition.REJECTED
                    }
                }

                NATIVE_INPUT_TRANSITION_RETIRING -> {
                    if (isGenerationActive(generation)) {
                        DirectInputSenderTransition.RETIRING
                    } else {
                        DirectInputSenderTransition.REJECTED
                    }
                }

                else -> {
                    if (!inputSenderState.compareAndSet(retiring, predecessor) &&
                        isGenerationActive(generation)
                    ) {
                        failClosedAfterProtocolCallbackFailure()
                    }
                    DirectInputSenderTransition.REJECTED
                }
            }
        }

    override fun sendDirectInputReliable(frame: ByteArray): Boolean {
        require(
            frame.size == RELIABLE_CAPTURED_BUTTON_FRAME_BYTES ||
                frame.size == RELIABLE_POINTER_SCROLL_FRAME_BYTES ||
                frame.size == RELIABLE_POINTER_BUTTON_FRAME_BYTES ||
                frame.size == RELIABLE_POINTER_SCROLL_AT_FRAME_BYTES ||
                frame.size == RELIABLE_KEY_EDGE_FRAME_BYTES ||
                frame.size == RELIABLE_TOUCH_EDGE_FRAME_BYTES,
        ) {
            "frame must have a supported reliable input record size"
        }
        if (inputSenderState.get() !is InputSenderState.Ready ||
            !isGenerationActive(generation)
        ) {
            return false
        }
        val owned = frame.clone()
        return try {
            synchronized(nativeCallLock) {
                isGenerationActive(generation) &&
                    inputSenderState.get() is InputSenderState.Ready &&
                    bindings.sendDirectInputReliable(handle, owned)
            }
        } finally {
            Arrays.fill(owned, 0.toByte())
        }
    }

    override fun sendDirectInputDatagram(datagram: ByteArray): Boolean {
        require(
            datagram.size == POINTER_ABSOLUTE_DATAGRAM_BYTES ||
                datagram.size == TOUCH_MOVE_DATAGRAM_BYTES,
        ) {
            "datagram must contain one exact POINTER_ABSOLUTE or TOUCH_MOVE record"
        }
        if (inputSenderState.get() !is InputSenderState.Ready ||
            !isGenerationActive(generation)
        ) {
            return false
        }
        val owned = datagram.clone()
        return try {
            synchronized(nativeCallLock) {
                isGenerationActive(generation) &&
                    inputSenderState.get() is InputSenderState.Ready &&
                    bindings.sendDirectInputDatagram(handle, owned)
            }
        } finally {
            Arrays.fill(owned, 0.toByte())
        }
    }

    override fun sendDirectMicDatagram(datagram: ByteArray): Boolean {
        require(datagram.size in MIC_DATAGRAM_MIN_BYTES..MIC_DATAGRAM_MAX_BYTES) {
            "datagram must contain one complete MIC record"
        }
        if (inputSenderState.get() !is InputSenderState.Ready ||
            !isGenerationActive(generation)
        ) {
            return false
        }
        val owned = datagram.clone()
        return try {
            synchronized(nativeCallLock) {
                isGenerationActive(generation) &&
                    inputSenderState.get() is InputSenderState.Ready &&
                    bindings.sendDirectMicDatagram(handle, owned)
            }
        } finally {
            Arrays.fill(owned, 0.toByte())
        }
    }

    /**
     * Move the connection to the currently routed local address after a network change.
     *
     * @return Whether the connection moved.
     */
    fun followCurrentRoute(): Boolean =
        isGenerationActive(generation) &&
            synchronized(nativeCallLock) {
                isGenerationActive(generation) && bindings.followCurrentRoute(handle)
            }

    override fun close() {
        close(DEFAULT_APP_CODE)
    }

    override fun close(appCode: Long) {
        require(appCode in 0..MAX_QUIC_VARINT) {
            "appCode must fit an unsigned 62-bit QUIC varint"
        }
        if (!closeStarted.compareAndSet(false, true)) {
            return
        }
        prepareOwnerClose()
        finishNativeClose(appCode)?.let { throw it }
    }

    /**
     * Release this transport using the default application error code.
     *
     * <p>This alias exists for native-owner call sites. It has exactly the same idempotent
     * semantics as [close].
     */
    fun release() {
        close(DEFAULT_APP_CODE)
    }

    /**
     * Determine whether a callback still belongs to this live connection generation.
     */
    private fun isGenerationActive(callbackGeneration: Long): Boolean =
        callbackGeneration == generation &&
            activeGeneration.get() == callbackGeneration &&
            !closeStarted.get()

    /**
     * Atomically expose one successor input binding completed by native lane retirement.
     *
     * <p>This method intentionally uses only atomics because quiche may complete retirement on a
     * callback thread while the initiating JNI call still owns [nativeCallLock].
     *
     * @param sessionWireId Exact pending successor wire identifier.
     * @return Whether this call completed the sole pending transition.
     */
    private fun completeInputSenderTransition(sessionWireId: Long): Boolean {
        if (sessionWireId !in 1..UNSIGNED_INT_MAX) {
            return false
        }
        val retiring = inputSenderState.get() as? InputSenderState.Retiring ?: return false
        return retiring.successorSessionWireId == sessionWireId &&
            inputSenderState.compareAndSet(retiring, InputSenderState.Ready(sessionWireId))
    }

    /**
     * Retain the largest callback-level media validation limits ever installed.
     *
     * <p>Limits intentionally do not shrink at cancellation or retirement: a callback sequenced
     * before that transition may still be crossing the JNI boundary with its exact wire ID.
     *
     * @param config Newly installed active or prepared generation.
     */
    private fun noteConfiguredMediaLimits(config: MediaReceiveGenerationConfig) {
        maximumVideoAccessUnitBytes.updateAndGet { current ->
            maxOf(current, config.video.maximumVideoAccessUnitBytes)
        }
        if (config.audio != null) {
            opusAudioReceiverConfigured.set(true)
        }
    }

    /**
     * Raise the callback budget for one active and at most one prepared native media window.
     *
     * @param active Active receive generation, or `null` before initial installation.
     * @param prepared Prepared successor generation, or `null` outside replacement preparation.
     */
    private fun raiseMediaEventByteBudget(
        active: MediaReceiveGenerationConfig?,
        prepared: MediaReceiveGenerationConfig?,
    ) {
        var bytes = VideoReceiveLimits.CONTROL_CALLBACK_HEADROOM_BYTES
        listOfNotNull(active, prepared).forEach { config ->
            bytes =
                Math.addExact(
                    bytes,
                    Math.multiplyExact(
                        config.video.maximumVideoAccessUnitBytes,
                        VideoReceiveLimits.MAXIMUM_IN_FLIGHT_FRAMES,
                    ),
                )
            if (config.audio != null) {
                bytes = Math.addExact(bytes, OpusAudioReceiveLimits.PIPELINE_BYTES)
            }
        }
        callbackByteBudget.raiseMaximum(bytes.toLong())
    }

    /**
     * Fail-close after native supplies a malformed or out-of-sequence callback.
     */
    private fun failClosedAfterProtocolCallbackFailure() {
        failClosedAfterCallbackFailure(
            QuicNativeStatus.PROTOCOL_FAILURE,
            PROTOCOL_FAILURE_APP_CODE,
            null,
            false,
        )
    }

    /**
     * Fail-close after the bounded Java callback pipeline cannot retain an event.
     */
    private fun failClosedAfterResourceCallbackFailure() {
        failClosedAfterCallbackFailure(
            QuicNativeStatus.TRANSPORT_FAILURE,
            RESOURCE_LIMIT_APP_CODE,
            null,
            false,
        )
    }

    /**
     * Fail-close after application event handling throws a non-fatal exception.
     *
     * <p>This method can run on the sole event thread. [close] never waits for executor
     * termination, so shutdown and queue draining cannot deadlock that thread.
     *
     * @param listenerFailure Original non-fatal listener exception.
     */
    private fun failClosedAfterListenerFailure(
        listenerFailure: Throwable,
        terminalAlreadyDelivered: Boolean,
    ) {
        failClosedAfterCallbackFailure(
            QuicNativeStatus.TRANSPORT_FAILURE,
            RESOURCE_LIMIT_APP_CODE,
            listenerFailure,
            terminalAlreadyDelivered,
        )
    }

    /**
     * Invalidate the owner and release its native registry lease after a callback failure.
     *
     * <p>This method can run while native is synchronously dispatching a callback. Native lifetime
     * rundown retains the context until that callback returns. The close path deliberately does not
     * acquire [nativeCallLock]: a callback on another native thread may need to fail-close while
     * `nativeStart` is still returning. The native registry lease and public-call rundown make that
     * close/start overlap safe.
     *
     * @param status Stable synthetic terminal status.
     * @param appCode Exact protocol-v1 close code.
     * @param primaryFailure Optional original application failure.
     * @param terminalAlreadyDelivered Whether the failing callback itself was native terminal.
     */
    private fun failClosedAfterCallbackFailure(
        status: Int,
        appCode: Long,
        primaryFailure: Throwable?,
        terminalAlreadyDelivered: Boolean,
    ) {
        if (!closeStarted.compareAndSet(false, true)) {
            return
        }
        val terminal =
            if (
                terminalAlreadyDelivered ||
                !terminalDeliveryClaimed.compareAndSet(false, true)
            ) {
                null
            } else {
                callbackProxy.claimInternalTerminal(status, appCode)
            }
        prepareOwnerClose()

        var fatalFailure: Throwable? = null
        try {
            if (terminal != null) {
                synchronized(listenerDeliveryLock) {
                    listener.onEvent(terminal)
                }
            }
        } catch (deliveryFailure: Throwable) {
            if (deliveryFailure is VirtualMachineError || deliveryFailure is ThreadDeath) {
                fatalFailure = deliveryFailure
            } else {
                primaryFailure?.addSuppressed(deliveryFailure)
            }
        } finally {
            terminal?.clear()
        }

        val closeFailure = finishNativeClose(appCode)
        if (closeFailure != null) {
            if (closeFailure is VirtualMachineError || closeFailure is ThreadDeath) {
                fatalFailure?.addSuppressed(closeFailure) ?: run {
                    fatalFailure = closeFailure
                }
            } else {
                primaryFailure?.addSuppressed(closeFailure)
            }
        }
        fatalFailure?.let { throw it }
    }

    /**
     * Invalidate callback admission and overwrite every queued owner before native shutdown.
     */
    private fun prepareOwnerClose() {
        RouteChangeMonitor.unregister(this)
        activeGeneration.compareAndSet(generation, INVALID_GENERATION)
        callbackProxy.invalidate()
        outboundSendBudget.clear()
        maximumVideoAccessUnitBytes.set(0)
        opusAudioReceiverConfigured.set(false)
        executor.shutdown()
        discardQueuedEvents()
    }

    /**
     * Request native shutdown and release the Java registry lease exactly once.
     *
     * @param appCode Exact protocol-v1 close code.
     * @return First native failure with any second failure suppressed, or `null`.
     */
    private fun finishNativeClose(appCode: Long): Throwable? {
        var firstFailure: Throwable? = null
        try {
            bindings.close(handle, appCode)
        } catch (failure: Throwable) {
            firstFailure = failure
        }
        try {
            bindings.release(handle)
        } catch (failure: Throwable) {
            firstFailure?.addSuppressed(failure) ?: run {
                firstFailure = failure
            }
        }
        return firstFailure
    }

    /**
     * Remove queued deliveries and overwrite their event buffers without interrupting a listener
     * callback that is already running.
     */
    private fun discardQueuedEvents() {
        val discarded = ArrayList<Runnable>()
        executor.queue.drainTo(discarded)
        for (runnable in discarded) {
            val delivery = (runnable as? CursorEventQueue.Position)?.delivery ?: runnable
            (delivery as? EventDelivery)?.discard()
        }
    }

    /**
     * JNI callback surface retained by one native connection context.
     *
     * <p>Methods return false when the generation is stale, the native event sequence is not
     * exactly continuous, validation fails, or the bounded executor rejects the event. Native code
     * must treat false as a fail-closed connection condition. Once the Java owner has selected a
     * close code, well-formed late callbacks are cleared and acknowledged without delivery so a
     * native callback race cannot replace that close code with a resource or protocol failure.
     */
    class CallbackProxy internal constructor(
        private val generation: Long,
        private val executor: ThreadPoolExecutor,
        private val listener: QuicTransportListener,
        private val isGenerationActive: (Long) -> Boolean,
        private val onProtocolFailure: () -> Unit,
        private val onResourceFailure: () -> Unit,
        private val onListenerFailure: (Throwable, Boolean) -> Unit,
        private val isOwnerCloseStarted: () -> Boolean,
        private val byteBudget: OutstandingByteBudget,
        private val onSendComplete: (Long) -> Boolean,
        private val maximumVideoAccessUnitBytes: () -> Int,
        private val isOpusAudioReceiverConfigured: () -> Boolean,
        private val completeInputSenderTransition: (Long) -> Boolean,
        private val listenerDeliveryLock: Any,
        private val claimTerminalDelivery: () -> Boolean,
    ) {
        private val admissionLock = Any()
        private var nextEventSeq = FIRST_EVENT_SEQUENCE
        private var accepting = true

        /**
         * Verify the portable Host leaf certificate synchronously for the quiche TLS callback.
         *
         * <p>Both JNI arrays transfer to this method and are overwritten before it returns. This
         * callback deliberately bypasses the event executor: quiche requires the certificate
         * verdict before TLS may continue, while all post-handshake events remain serialized by
         * [submit].
         *
         * @param certificateDer Complete portable DER leaf certificate.
         * @param expectedSpkiSha256 Exact paired Host SPKI digest.
         * @return A stable [QuicNativeStatus] certificate verdict.
         */
        @Suppress("unused")
        fun verifyPeerCertificate(
            certificateDer: ByteArray,
            expectedSpkiSha256: ByteArray,
        ): Int =
            try {
                HostCertificatePinVerifier.verify(
                    certificateDer,
                    expectedSpkiSha256,
                )
            } finally {
                Arrays.fill(certificateDer, 0.toByte())
                Arrays.fill(expectedSpkiSha256, 0.toByte())
            }

        /**
         * Submit successful handshake material.
         *
         * @param status Must be [QuicNativeStatus.SUCCESS].
         * @param exporter Exact regular TLS exporter; ownership transfers to this method.
         * @param peerSpkiSha256 Exact expected Host identity; ownership transfers here.
         * @param resumed Whether TLS authenticated through the offered Host-bound PSK.
         * @param eventSeq Native-assigned connection event sequence.
         * @return Whether the bounded Kotlin dispatcher accepted the event.
         */
        @Suppress("unused")
        fun onHandshakeComplete(
            status: Int,
            exporter: ByteArray,
            peerSpkiSha256: ByteArray,
            resumed: Boolean,
            eventSeq: Long,
        ): Boolean {
            var malformed = false
            try {
                if (
                    status != QuicNativeStatus.SUCCESS ||
                    exporter.size != SHA256_BYTES ||
                    peerSpkiSha256.size != SHA256_BYTES
                ) {
                    malformed = true
                    return false
                }
                if (isOwnerCloseStarted()) {
                    return true
                }
                return submit(
                    QuicTransportEvent.HandshakeComplete(
                        generation,
                        eventSeq,
                        exporter.clone(),
                        peerSpkiSha256.clone(),
                        resumed,
                    ),
                )
            } finally {
                Arrays.fill(exporter, 0.toByte())
                Arrays.fill(peerSpkiSha256, 0.toByte())
                if (malformed) {
                    onProtocolFailure()
                }
            }
        }

        /**
         * Submit one bounded opaque TLS resumption ticket.
         *
         * <p>Native and this callback both overwrite their temporary arrays. The serialized
         * event remains process-local and has no authority until the Streaming actor reaches its
         * complete admission READY state.
         *
         * @param ticket Nonempty bounded opaque quiche ticket; ownership transfers here.
         * @param eventSeq Native-assigned connection event sequence.
         * @return Whether the bounded Kotlin dispatcher accepted the event.
         */
        @Suppress("unused")
        fun onResumptionTicket(
            ticket: ByteArray,
            eventSeq: Long,
        ): Boolean {
            var malformed = false
            try {
                if (ticket.isEmpty() || ticket.size > MAX_RESUMPTION_TICKET_BYTES) {
                    malformed = true
                    return false
                }
                if (isOwnerCloseStarted()) {
                    return true
                }
                return submit(
                    QuicTransportEvent.ResumptionTicket(
                        generation,
                        eventSeq,
                        ticket.clone(),
                    ),
                )
            } finally {
                Arrays.fill(ticket, 0.toByte())
                if (malformed) {
                    onProtocolFailure()
                }
            }
        }

        @Suppress("unused")
        fun onCursorRecord(data: ByteArray, eventSeq: Long): Boolean {
            val record = try {
                if (isOwnerCloseStarted()) return true
                RemoteCursorUpdate.decodeRecord(data)
            } catch (invalid: IllegalArgumentException) {
                onProtocolFailure()
                return false
            } finally {
                data.fill(0)
            }
            return submit(QuicTransportEvent.CursorRecord(generation, eventSeq, record, data.size))
        }

        /**
         * Submit one contiguous reliable-stream receive.
         *
         * @param offset Absolute nonnegative stream offset.
         * @param data Received bytes; ownership transfers to this method.
         * @param fin Whether the peer closed its stream side after these bytes.
         * @param earlyData Whether these bytes arrived as TLS early data.
         * @param eventSeq Native-assigned connection event sequence.
         * @return Whether the bounded Kotlin dispatcher accepted the event.
         */
        @Suppress("unused")
        fun onStream0Data(
            offset: Long,
            data: ByteArray,
            fin: Boolean,
            earlyData: Boolean,
            eventSeq: Long,
        ): Boolean {
            var malformed = false
            try {
                if (
                    offset < 0 ||
                    data.size > MAX_STREAM_CALLBACK_BYTES ||
                    (data.isEmpty() && !fin)
                ) {
                    malformed = true
                    return false
                }
                if (isOwnerCloseStarted()) {
                    return true
                }
                return submit(
                    QuicTransportEvent.Stream0Data(
                        generation,
                        eventSeq,
                        offset,
                        data.clone(),
                        fin,
                        earlyData,
                    ),
                )
            } finally {
                Arrays.fill(data, 0.toByte())
                if (malformed) {
                    onProtocolFailure()
                }
            }
        }

        /**
         * Submit one complete native-reassembled H.264 Annex-B access unit.
         *
         * @param accessUnit Nonempty access-unit bytes; ownership transfers to this method.
         * @param sessionWireId Exact native receive generation that produced the unit.
         * @param keyFrame Whether the complete frame is independently decodable.
         * @param frameId Nonzero protocol frame identifier.
         * @param codecConfigurationGeneration Exact nonzero active configuration generation.
         * @param eventSeq Native-assigned connection event sequence.
         * @return Whether the bounded Kotlin dispatcher accepted the event.
         */
        @Suppress("unused")
        fun onVideoAccessUnit(
            accessUnit: ByteArray,
            sessionWireId: Long,
            keyFrame: Boolean,
            frameId: Long,
            codecConfigurationGeneration: Long,
            eventSeq: Long,
        ): Boolean {
            var malformed = false
            var transferred = false
            try {
                val configuredMaximum = maximumVideoAccessUnitBytes()
                if (
                    accessUnit.isEmpty() ||
                    configuredMaximum == 0 ||
                    accessUnit.size > configuredMaximum ||
                    sessionWireId !in 1..UNSIGNED_INT_MAX ||
                    frameId !in 1..MAX_VIDEO_FRAME_ID ||
                    codecConfigurationGeneration !in 1..UNSIGNED_INT_MAX
                ) {
                    malformed = true
                    return false
                }
                if (isOwnerCloseStarted()) {
                    return true
                }
                DirectDisplayFrameTrace.forSession(generation, sessionWireId)?.record("receive", frameId, accessUnit.size.toLong())
                val accepted =
                    submit(
                        QuicTransportEvent.VideoAccessUnit(
                            generation,
                            eventSeq,
                            accessUnit,
                            sessionWireId,
                            keyFrame,
                            frameId,
                            codecConfigurationGeneration,
                        ),
                    )
                transferred = accepted
                return accepted
            } finally {
                if (!transferred) {
                    Arrays.fill(accessUnit, 0.toByte())
                }
                if (malformed) {
                    onProtocolFailure()
                }
            }
        }

        /**
         * Submit a one-shot native Video reassembly recovery notification.
         *
         * @param sessionWireId Exact native receive generation requiring recovery.
         * @param reason Stable native [QuicVideoRecoveryReason] value.
         * @param eventSeq Native-assigned connection event sequence.
         * @return Whether the bounded Kotlin dispatcher accepted the event.
         */
        @Suppress("unused")
        fun onVideoRecoveryRequired(
            sessionWireId: Long,
            reason: Int,
            eventSeq: Long,
        ): Boolean {
            val resolvedReason = QuicVideoRecoveryReason.fromNativeValue(reason)
            if (
                resolvedReason == null ||
                sessionWireId !in 1..UNSIGNED_INT_MAX ||
                maximumVideoAccessUnitBytes() == 0
            ) {
                onProtocolFailure()
                return false
            }
            if (isOwnerCloseStarted()) {
                return true
            }
            DirectDisplayFrameTrace.forSession(generation, sessionWireId)?.record("recovery", 0, reason.toLong())
            return submit(
                QuicTransportEvent.VideoRecoveryRequired(
                    generation,
                    eventSeq,
                    sessionWireId,
                    resolvedReason,
                ),
            )
        }

        /**
         * Submit one complete fixed-profile Opus decode result.
         *
         * @param interleavedPcm Exact 48 kHz signed stereo PCM; ownership transfers here.
         * @param sessionWireId Exact native receive generation that produced the block.
         * @param firstPcmSampleIndex Aligned first per-channel sample represented by the block.
         * @param recoveredPacketCount Number of four packets reconstructed from Audio parity.
         * @param concealedPacketCount Number of four intervals produced with Opus PLC.
         * @param eventSeq Native-assigned sequence shared with every event type.
         * @return Whether the bounded Kotlin dispatcher accepted the event.
         */
        @Suppress("unused")
        fun onAudioPcmBlock(
            interleavedPcm: ShortArray,
            sessionWireId: Long,
            firstPcmSampleIndex: Long,
            recoveredPacketCount: Int,
            concealedPacketCount: Int,
            eventSeq: Long,
        ): Boolean {
            var malformed = false
            var transferred = false
            try {
                if (!isOpusAudioReceiverConfigured() ||
                    interleavedPcm.size != OpusAudioReceiveLimits.PCM_VALUES_PER_BLOCK ||
                    sessionWireId !in 1..UNSIGNED_INT_MAX ||
                    firstPcmSampleIndex < 0 ||
                    firstPcmSampleIndex % OpusAudioReceiveLimits.BLOCK_SAMPLES_PER_CHANNEL != 0L ||
                    recoveredPacketCount !in 0..AUDIO_PACKETS_PER_BLOCK ||
                    concealedPacketCount !in 0..AUDIO_PACKETS_PER_BLOCK ||
                    recoveredPacketCount + concealedPacketCount > AUDIO_PACKETS_PER_BLOCK
                ) {
                    malformed = true
                    return false
                }
                if (isOwnerCloseStarted()) {
                    return true
                }
                DirectDisplayFrameTrace.forSession(generation, sessionWireId)?.let { trace ->
                    trace.record("pcm", firstPcmSampleIndex, concealedPacketCount.toLong())
                    if (recoveredPacketCount != 0) trace.record("audio_fec", firstPcmSampleIndex, recoveredPacketCount.toLong())
                }
                val accepted =
                    submit(
                        QuicTransportEvent.AudioPcmBlock(
                            generation,
                            eventSeq,
                            interleavedPcm,
                            sessionWireId,
                            firstPcmSampleIndex,
                            recoveredPacketCount,
                            concealedPacketCount,
                        ),
                    )
                transferred = accepted
                return accepted
            } finally {
                if (!transferred) {
                    Arrays.fill(interleavedPcm, 0.toShort())
                }
                if (malformed) {
                    onProtocolFailure()
                }
            }
        }

        /**
         * Publish asynchronous readiness of a successor per-session input sender.
         *
         * @param sessionWireId Exact pending successor Stream Session wire identifier.
         * @param eventSeq Native-assigned sequence shared with every event type.
         * @return Whether the exact transition and bounded dispatcher accepted the event.
         */
        @Suppress("unused")
        fun onDirectInputSenderReady(
            sessionWireId: Long,
            eventSeq: Long,
        ): Boolean {
            if (isOwnerCloseStarted()) {
                return true
            }
            if (!completeInputSenderTransition(sessionWireId)) {
                onProtocolFailure()
                return false
            }
            return submit(
                QuicTransportEvent.DirectInputSenderReady(
                    generation,
                    eventSeq,
                    sessionWireId,
                ),
            )
        }

        /**
         * Submit completion of one reliable-stream send.
         *
         * @param tag Opaque caller tag.
         * @param status Stable [QuicNativeStatus] value.
         * @param eventSeq Native-assigned connection event sequence.
         * @return Whether the bounded Kotlin dispatcher accepted the event.
         */
        @Suppress("unused")
        fun onStream0SendComplete(
            tag: Long,
            status: Int,
            eventSeq: Long,
        ): Boolean {
            if (!isKnownNativeStatus(status)) {
                onProtocolFailure()
                return false
            }
            if (isOwnerCloseStarted()) {
                return true
            }
            if (!isGenerationActive(generation)) {
                return isOwnerCloseStarted()
            }
            if (!onSendComplete(tag)) {
                if (isOwnerCloseStarted()) {
                    return true
                }
                onProtocolFailure()
                return false
            }
            return submit(
                QuicTransportEvent.Stream0SendComplete(
                    generation,
                    eventSeq,
                    tag,
                    status,
                ),
            )
        }

        /**
         * Submit the terminal native connection event.
         *
         * @param status Stable [QuicNativeStatus] value.
         * @param appCode Peer or local QUIC application error code.
         * @param eventSeq Native-assigned connection event sequence.
         * @return Whether the bounded Kotlin dispatcher accepted the event.
         */
        @Suppress("unused")
        fun onClosed(
            status: Int,
            appCode: Long,
            eventSeq: Long,
        ): Boolean {
            if (!isKnownNativeStatus(status) || appCode !in 0..MAX_QUIC_VARINT) {
                onProtocolFailure()
                return false
            }
            if (isOwnerCloseStarted()) {
                return true
            }
            return submit(
                QuicTransportEvent.Closed(
                    generation,
                    eventSeq,
                    status,
                    appCode,
                ),
            )
        }

        /**
         * Reject all future native callbacks for this connection generation.
         */
        internal fun invalidate() {
            synchronized(admissionLock) {
                accepting = false
            }
        }

        /**
         * Validate native ordering and enqueue one event without running application code.
         */
        private fun submit(event: QuicTransportEvent): Boolean {
            synchronized(admissionLock) {
                if (!accepting || !isGenerationActive(generation)) {
                    event.clear()
                    return isOwnerCloseStarted()
                }
                if (event.eventSeq != nextEventSeq) {
                    accepting = false
                    event.clear()
                    onProtocolFailure()
                    return false
                }
                if (!byteBudget.tryReserve(event.ownedByteCount)) {
                    accepting = false
                    event.clear()
                    onResourceFailure()
                    return false
                }

                val delivery =
                    EventDelivery(
                        event,
                        generation,
                        listener,
                        isGenerationActive,
                        onListenerFailure,
                        byteBudget,
                        listenerDeliveryLock,
                        claimTerminalDelivery,
                    )
                try {
                    executor.execute(if (event is QuicTransportEvent.CursorRecord) event.delivery(delivery) else delivery)
                } catch (_: RejectedExecutionException) {
                    delivery.discard()
                    accepting = false
                    if (isOwnerCloseStarted()) {
                        return true
                    }
                    onResourceFailure()
                    return false
                } catch (failure: Throwable) {
                    delivery.discard()
                    accepting = false
                    if (failure is VirtualMachineError || failure is ThreadDeath) {
                        throw failure
                    }
                    if (isOwnerCloseStarted()) {
                        return true
                    }
                    onResourceFailure()
                    return false
                }
                nextEventSeq++
                return true
            }
        }

        /**
         * Stop callback admission and allocate the sole synthetic terminal sequence.
         *
         * @param status Stable failure status selected by the Kotlin owner.
         * @param appCode Exact protocol-v1 close code.
         * @return Sole synthetic terminal event for direct serialized delivery.
         */
        internal fun claimInternalTerminal(
            status: Int,
            appCode: Long,
        ): QuicTransportEvent.Closed =
            synchronized(admissionLock) {
                accepting = false
                QuicTransportEvent.Closed(
                    generation,
                    nextEventSeq++,
                    status,
                    appCode,
                )
            }
    }

    /**
     * One queued event owner that clears its payload on delivery, rejection, or stale generation.
     * A non-fatal listener failure fail-closes the owning transport before this task returns.
     */
    private class EventDelivery(
        private val event: QuicTransportEvent,
        private val generation: Long,
        private val listener: QuicTransportListener,
        private val isGenerationActive: (Long) -> Boolean,
        private val onListenerFailure: (Throwable, Boolean) -> Unit,
        private val byteBudget: OutstandingByteBudget,
        private val listenerDeliveryLock: Any,
        private val claimTerminalDelivery: () -> Boolean,
    ) : Runnable {
        private val consumed = AtomicBoolean(false)
        private val reservedByteCount = event.ownedByteCount

        override fun run() {
            if (!consumed.compareAndSet(false, true)) {
                return
            }
            try {
                synchronized(listenerDeliveryLock) {
                    if (isGenerationActive(generation)) {
                        if (
                            event !is QuicTransportEvent.Closed ||
                            claimTerminalDelivery()
                        ) {
                            listener.onEvent(event)
                        }
                    }
                }
            } catch (failure: Throwable) {
                if (failure is VirtualMachineError || failure is ThreadDeath) {
                    throw failure
                }
                onListenerFailure(
                    failure,
                    event is QuicTransportEvent.Closed,
                )
            } finally {
                event.clear()
                byteBudget.release(reservedByteCount)
            }
        }

        /**
         * Clear an event removed from or rejected by the bounded queue.
         */
        fun discard() {
            if (consumed.compareAndSet(false, true)) {
                event.clear()
                byteBudget.release(reservedByteCount)
            }
        }
    }

    private companion object {
        const val DEFAULT_EVENT_QUEUE_CAPACITY = 64
        const val MAX_EVENT_QUEUE_CAPACITY = 1024
        val DEFAULT_EVENT_BYTE_BUDGET =
            VideoReceiveLimits.requiredPipelineBytes(
                VideoReceiveLimits.DEFAULT_ACCESS_UNIT_BYTES,
            )
        const val MIN_EVENT_BYTE_BUDGET = 64
        val MAX_EVENT_BYTE_BUDGET =
            Math.addExact(
                VideoReceiveLimits.CONTROL_CALLBACK_HEADROOM_BYTES,
                Math.multiplyExact(
                    2,
                    Math.addExact(
                        Math.multiplyExact(
                            VideoReceiveLimits.MAXIMUM_ACCESS_UNIT_BYTES,
                            VideoReceiveLimits.MAXIMUM_IN_FLIGHT_FRAMES,
                        ),
                        OpusAudioReceiveLimits.PIPELINE_BYTES,
                    ),
                ),
            )
        const val MAX_STREAM_CALLBACK_BYTES = 64 * 1024
        const val MAX_RESUMPTION_TICKET_BYTES = 16 * 1024
        const val MAX_STREAM_SEND_BYTES = MAX_STREAM_CALLBACK_BYTES + 24
        const val RELIABLE_CAPTURED_BUTTON_FRAME_BYTES = 56
        const val RELIABLE_POINTER_SCROLL_FRAME_BYTES = 58
        const val RELIABLE_POINTER_BUTTON_FRAME_BYTES = 60
        const val RELIABLE_POINTER_SCROLL_AT_FRAME_BYTES = 62
        const val RELIABLE_KEY_EDGE_FRAME_BYTES = 62
        const val RELIABLE_TOUCH_EDGE_FRAME_BYTES = 72
        const val POINTER_ABSOLUTE_DATAGRAM_BYTES = 28
        const val TOUCH_MOVE_DATAGRAM_BYTES = 40
        const val MIC_DATAGRAM_MIN_BYTES = 17
        const val MIC_DATAGRAM_MAX_BYTES = 1516
        const val AUDIO_PACKETS_PER_BLOCK = 4
        const val MAX_VIDEO_FRAME_ID = 0x7fff_ffffL
        const val UNSIGNED_INT_MAX = 0xffff_ffffL
        const val MAX_IN_FLIGHT_SEND_COUNT = 32
        const val MAX_IN_FLIGHT_SEND_BYTES = 512 * 1024
        const val SHA256_BYTES = 32
        const val FIRST_EVENT_SEQUENCE = 1L
        const val INVALID_GENERATION = 0L
        const val NATIVE_INPUT_TRANSITION_READY = 1
        const val NATIVE_INPUT_TRANSITION_RETIRING = 2
        const val DEFAULT_APP_CODE = 0x1000L
        const val PROTOCOL_FAILURE_APP_CODE = 0x1001L
        const val RESOURCE_LIMIT_APP_CODE = 0x1004L
        const val MAX_QUIC_VARINT = 0x3fff_ffff_ffff_ffffL
        val NEXT_GENERATION = AtomicLong(1)

        val defaultBindingsDelegate =
            lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
                JniNativeQuicBindings
            }

        fun defaultBindings(): NativeQuicBindings = defaultBindingsDelegate.value

        fun allocateGeneration(): Long {
            while (true) {
                val generation = NEXT_GENERATION.getAndIncrement()
                if (generation != INVALID_GENERATION) {
                    return generation
                }
            }
        }

        /**
         * Determine whether a native callback carries one defined stable status value.
         *
         * @param status Integer supplied by the native bridge.
         * @return Whether [status] belongs to [QuicNativeStatus].
         */
        fun isKnownNativeStatus(status: Int): Boolean = status in QuicNativeStatus.CANCELLED..QuicNativeStatus.SUCCESS

        @JvmStatic
        private external fun nativeCreate(
            callback: CallbackProxy,
            generation: Long,
        ): Long

        @JvmStatic
        private external fun nativeStart(
            handle: Long,
            host: String,
            port: Int,
            profile: Int,
            expectedHostSpkiSha256: ByteArray,
            resumptionTicket: ByteArray?,
            earlyHello: ByteArray?,
        ): Boolean

        @JvmStatic
        private external fun nativeSendStream0(
            handle: Long,
            data: ByteArray,
            fin: Boolean,
            tag: Long,
        ): Boolean

        @JvmStatic
        private external fun nativePromote(handle: Long): Boolean

        @JvmStatic
        private external fun nativeInstallInitialMediaReceiveGeneration(
            handle: Long,
            sessionWireId: Long,
            mediaEpoch: Long,
            completeDatagram: Int,
            videoShard: Int,
            codecConfigurationGeneration: Long,
            maximumVideoAccessUnitBytes: Int,
            maximumFecPercentage: Int,
            audioEnabled: Boolean,
            maximumAudioPacketBytes: Int,
        ): Boolean

        @JvmStatic
        private external fun nativePrepareMediaReceiveGeneration(
            handle: Long,
            sessionWireId: Long,
            mediaEpoch: Long,
            completeDatagram: Int,
            videoShard: Int,
            codecConfigurationGeneration: Long,
            maximumVideoAccessUnitBytes: Int,
            maximumFecPercentage: Int,
            audioEnabled: Boolean,
            maximumAudioPacketBytes: Int,
        ): Boolean

        @JvmStatic
        private external fun nativePromotePreparedMediaReceiveGeneration(
            handle: Long,
            sessionWireId: Long,
        ): Boolean

        @JvmStatic
        private external fun nativeCancelPreparedMediaReceiveGeneration(
            handle: Long,
            sessionWireId: Long,
        ): Boolean

        @JvmStatic
        private external fun nativeResetActiveMediaReceiveGeneration(
            handle: Long,
            sessionWireId: Long,
        ): Boolean

        @JvmStatic
        private external fun nativeConfigureDirectInputSender(
            handle: Long,
            sessionWireId: Long,
            realtimeInputEnabled: Boolean,
        ): Boolean

        @JvmStatic
        private external fun nativeReplaceDirectInputSender(
            handle: Long,
            predecessorSessionWireId: Long,
            successorSessionWireId: Long,
            realtimeInputEnabled: Boolean,
        ): Int

        @JvmStatic
        private external fun nativeSendDirectInputReliable(
            handle: Long,
            frame: ByteArray,
        ): Boolean

        @JvmStatic
        private external fun nativeSendDirectInputDatagram(
            handle: Long,
            datagram: ByteArray,
        ): Boolean

        @JvmStatic
        private external fun nativeSendDirectMicDatagram(
            handle: Long,
            datagram: ByteArray,
        ): Boolean

        @JvmStatic
        private external fun nativeFollowCurrentRoute(handle: Long): Boolean

        @JvmStatic
        private external fun nativeClose(
            handle: Long,
            appCode: Long,
        )

        @JvmStatic
        private external fun nativeRelease(handle: Long)

        /**
         * JNI-backed [NativeQuicBindings], initialized only by the public production constructor.
         */
        object JniNativeQuicBindings : NativeQuicBindings {
            init {
                System.loadLibrary("artemis-quic")
            }

            override fun create(
                callback: CallbackProxy,
                generation: Long,
            ): Long = nativeCreate(callback, generation)

            override fun start(
                handle: Long,
                host: String,
                port: Int,
                profile: Int,
                expectedHostSpkiSha256: ByteArray,
                resumptionTicket: ByteArray?,
                earlyHello: ByteArray?,
            ): Boolean =
                nativeStart(
                    handle,
                    host,
                    port,
                    profile,
                    expectedHostSpkiSha256,
                    resumptionTicket,
                    earlyHello,
                )

            override fun sendStream0(
                handle: Long,
                data: ByteArray,
                fin: Boolean,
                tag: Long,
            ): Boolean = nativeSendStream0(handle, data, fin, tag)

            override fun promote(handle: Long): Boolean = nativePromote(handle)

            override fun installInitialMediaReceiveGeneration(
                handle: Long,
                config: MediaReceiveGenerationConfig,
            ): Boolean =
                nativeInstallInitialMediaReceiveGeneration(
                    handle,
                    config.video.sessionWireId,
                    config.video.mediaEpoch,
                    config.video.completeDatagram,
                    config.video.videoShard,
                    config.video.codecConfigurationGeneration,
                    config.video.maximumVideoAccessUnitBytes,
                    config.video.maximumFecPercentage,
                    config.audio != null,
                    config.audio?.maximumPacketBytes ?: 0,
                )

            override fun prepareMediaReceiveGeneration(
                handle: Long,
                config: MediaReceiveGenerationConfig,
            ): Boolean =
                nativePrepareMediaReceiveGeneration(
                    handle,
                    config.video.sessionWireId,
                    config.video.mediaEpoch,
                    config.video.completeDatagram,
                    config.video.videoShard,
                    config.video.codecConfigurationGeneration,
                    config.video.maximumVideoAccessUnitBytes,
                    config.video.maximumFecPercentage,
                    config.audio != null,
                    config.audio?.maximumPacketBytes ?: 0,
                )

            override fun promotePreparedMediaReceiveGeneration(
                handle: Long,
                sessionWireId: Long,
            ): Boolean = nativePromotePreparedMediaReceiveGeneration(handle, sessionWireId)

            override fun cancelPreparedMediaReceiveGeneration(
                handle: Long,
                sessionWireId: Long,
            ): Boolean = nativeCancelPreparedMediaReceiveGeneration(handle, sessionWireId)

            override fun resetActiveMediaReceiveGeneration(
                handle: Long,
                sessionWireId: Long,
            ): Boolean = nativeResetActiveMediaReceiveGeneration(handle, sessionWireId)

            override fun configureDirectInputSender(
                handle: Long,
                config: DirectInputSendConfig,
            ): Boolean =
                nativeConfigureDirectInputSender(
                    handle,
                    config.sessionWireId,
                    config.realtimeInputEnabled,
                )

            override fun replaceDirectInputSender(
                handle: Long,
                predecessorSessionWireId: Long,
                config: DirectInputSendConfig,
            ): Int =
                nativeReplaceDirectInputSender(
                    handle,
                    predecessorSessionWireId,
                    config.sessionWireId,
                    config.realtimeInputEnabled,
                )

            override fun sendDirectInputReliable(
                handle: Long,
                frame: ByteArray,
            ): Boolean = nativeSendDirectInputReliable(handle, frame)

            override fun sendDirectInputDatagram(
                handle: Long,
                datagram: ByteArray,
            ): Boolean = nativeSendDirectInputDatagram(handle, datagram)

            override fun sendDirectMicDatagram(
                handle: Long,
                datagram: ByteArray,
            ): Boolean = nativeSendDirectMicDatagram(handle, datagram)

            override fun followCurrentRoute(handle: Long): Boolean =
                nativeFollowCurrentRoute(handle)

            override fun close(
                handle: Long,
                appCode: Long,
            ) {
                nativeClose(handle, appCode)
            }

            override fun release(handle: Long) {
                nativeRelease(handle)
            }
        }
    }
}

/**
 * Bounds byte-array payload retained by the callback executor, including its running event.
 *
 * @param maximumBytes Maximum outstanding payload bytes.
 */
internal class OutstandingByteBudget(
    maximumBytes: Long,
) {
    private val maximumBytes = AtomicLong(maximumBytes)
    private val outstandingBytes = AtomicLong(0)

    /**
     * Raise the immutable lifetime ceiling before a larger negotiated receiver becomes active.
     *
     * @param requestedMaximumBytes New positive ceiling.
     */
    fun raiseMaximum(requestedMaximumBytes: Long) {
        require(requestedMaximumBytes > 0) {
            "requestedMaximumBytes must be positive"
        }
        while (true) {
            val current = maximumBytes.get()
            if (requestedMaximumBytes <= current) {
                return
            }
            if (maximumBytes.compareAndSet(current, requestedMaximumBytes)) {
                return
            }
        }
    }

    /**
     * Reserve bytes before an event becomes visible to the executor.
     *
     * @param byteCount Nonnegative event payload size.
     * @return Whether the complete reservation fit.
     */
    fun tryReserve(byteCount: Int): Boolean {
        require(byteCount >= 0) {
            "byteCount must not be negative"
        }
        val requested = byteCount.toLong()
        while (true) {
            val current = outstandingBytes.get()
            val maximum = maximumBytes.get()
            if (requested > maximum - current) {
                return false
            }
            if (outstandingBytes.compareAndSet(current, current + requested)) {
                return true
            }
        }
    }

    /**
     * Release one successfully reserved event exactly once.
     *
     * @param byteCount Original reservation size.
     */
    fun release(byteCount: Int) {
        val remaining = outstandingBytes.addAndGet(-byteCount.toLong())
        check(remaining >= 0) {
            "callback byte budget released more than it reserved"
        }
    }
}

/**
 * Bounds native-owned reliable sends until their send-complete callbacks.
 *
 * @param maximumCount Maximum distinct in-flight send tags.
 * @param maximumBytes Maximum aggregate native-owned payload bytes.
 */
private class InFlightSendBudget(
    private val maximumCount: Int,
    private val maximumBytes: Int,
) {
    private val lock = Any()
    private val sizesByTag = HashMap<Long, Int>()
    private var outstandingBytes = 0

    /**
     * Reserve one unique tag and its complete payload before entering native code.
     *
     * @param tag Opaque send tag that must not already be in flight.
     * @param byteCount Payload bytes retained by native on acceptance.
     * @return Whether both count and byte bounds admitted the send.
     */
    fun tryReserve(
        tag: Long,
        byteCount: Int,
    ): Boolean =
        synchronized(lock) {
            if (
                sizesByTag.containsKey(tag) ||
                sizesByTag.size >= maximumCount ||
                byteCount > maximumBytes - outstandingBytes
            ) {
                return@synchronized false
            }
            sizesByTag[tag] = byteCount
            outstandingBytes += byteCount
            true
        }

    /**
     * Release one accepted or locally rejected send tag.
     *
     * @param tag Opaque send tag.
     * @return Whether the tag owned a reservation.
     */
    fun complete(tag: Long): Boolean =
        synchronized(lock) {
            val byteCount = sizesByTag.remove(tag) ?: return@synchronized false
            outstandingBytes -= byteCount
            check(outstandingBytes >= 0) {
                "in-flight send bytes became negative"
            }
            true
        }

    /**
     * Drop accounting when connection close transfers all remaining cleanup to native rundown.
     */
    fun clear() {
        synchronized(lock) {
            sizesByTag.clear()
            outstandingBytes = 0
        }
    }
}

/**
 * Creates daemon event threads with stable diagnostic names.
 */
private class NativeEventThreadFactory : ThreadFactory {
    private val nextId = AtomicLong(1)

    override fun newThread(runnable: Runnable): Thread =
        Thread(runnable, "Artemis-QUIC-Event-${nextId.getAndIncrement()}").apply {
            isDaemon = true
        }
}
