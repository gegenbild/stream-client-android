package com.limelight

import com.limelight.nvstream.jni.ProtocolV1Bridge
import com.limelight.nvstream.quic.HostInfoResponse
import com.limelight.nvstream.quic.PairedHostEndpoint
import com.limelight.nvstream.quic.QuicSecurityRuntime
import com.limelight.nvstream.quic.StreamingConnectionFailure
import com.limelight.nvstream.quic.StreamingSessionEvent
import com.limelight.nvstream.quic.StreamingSessionHandle
import com.limelight.nvstream.quic.StreamingSessionListener
import com.limelight.nvstream.quic.StreamingSessionStartResult
import com.limelight.nvstream.quic.StreamingSessionState
import java.io.Closeable
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.ArrayDeque
import java.util.Arrays
import java.util.LinkedHashMap
import java.util.UUID

/**
 * Presentation state for one paired Host's authenticated QUIC connection test.
 */
internal enum class PairedQuicHostConnectionState {
    /** No connection test is currently active. */
    NOT_TESTED,

    /** The authenticated Streaming admission is starting. */
    STARTING,

    /** Streaming admission succeeded and the control transport is ready. */
    READY,

    /** Admission, transport setup, or the promoted connection failed closed. */
    FAILED,
}

/**
 * Authentication state for the one empty GET_HOST_INFO request sent after admission.
 */
internal enum class PairedQuicHostInfoProbeState {
    /** No Host-information request has been attempted because the connection is not READY. */
    NOT_SENT,

    /** The READY handle accepted the request locally; no Host acknowledgement exists yet. */
    ACCEPTED_LOCALLY,

    /** The correlated Host response was validated and committed to durable security state. */
    AUTHENTICATED,

    /** The READY handle rejected the request before native completion and failed closed. */
    REJECTED_LOCALLY,
}

/**
 * Stable start or lifecycle failure category for a paired Host connection test.
 */
internal enum class PairedQuicHostFailure {
    /** The endpoint disappeared before the runtime could resolve it. */
    UNKNOWN_HOST,

    /** Another process-owned session already reserves this cryptographic Host ID. */
    ALREADY_ACTIVE,

    /** The process-wide Streaming-session budget is exhausted. */
    AT_CAPACITY,

    /** Binding lookup, actor construction, or actor start failed. */
    FAILED_TO_START,

    /** A started session published a sanitized terminal failure. */
    SESSION_FAILED,

    /** A started session closed before the Activity deliberately stopped it. */
    SESSION_CLOSED,

    /** The authenticated Host-information request was rejected or failed validation. */
    HOST_INFO_FAILED,

    /** A valid Host PING could not be echoed on the exact current READY handle. */
    CONTROL_PROBE_FAILED,
}

/**
 * Immutable UI model for one paired QUIC Host.
 *
 * @property hostId Canonical cryptographic Host UUID.
 * @property routeHost Current durable canonical routing host.
 * @property quicPort Current durable QUIC UDP port.
 * @property connectionState Current authenticated connection-test state.
 * @property hostInfoProbeState Authenticated Host-information request state.
 * @property hostInfoCorrelationId Correlation ID allocated locally when [hostInfoProbeState] is
 * [PairedQuicHostInfoProbeState.ACCEPTED_LOCALLY] or
 * [PairedQuicHostInfoProbeState.AUTHENTICATED].
 * @property hostInfo Persisted authenticated Host metadata only after a valid response.
 * @property failure Stable controller failure category when [connectionState] is
 * [PairedQuicHostConnectionState.FAILED].
 * @property transportFailure Sanitized transport failure when [failure] is
 * [PairedQuicHostFailure.SESSION_FAILED].
 */
internal data class PairedQuicHostModel(
    val hostId: String,
    val routeHost: String,
    val quicPort: Int,
    val connectionState: PairedQuicHostConnectionState,
    val hostInfoProbeState: PairedQuicHostInfoProbeState,
    val hostInfoCorrelationId: Long?,
    val hostInfo: HostInfoResponse?,
    val failure: PairedQuicHostFailure?,
    val transportFailure: StreamingConnectionFailure?,
)

/**
 * Immutable screen model for the paired QUIC Host directory.
 *
 * @property hosts Deterministically ordered Host rows.
 * @property loadFailed Whether the durable endpoint directory could not be read.
 */
internal data class PairedQuicHostsModel(
    val hosts: List<PairedQuicHostModel>,
    val loadFailed: Boolean,
)

/**
 * Narrow runtime boundary used by [PairedQuicHostsController].
 */
internal interface PairedQuicHostsGateway {
    /**
     * List the current durable paired endpoints.
     *
     * @return Deterministically bounded endpoint snapshot.
     */
    fun listPairedHostEndpoints(): List<PairedHostEndpoint>

    /**
     * Resolve the current durable endpoint and start authenticated Streaming admission.
     *
     * @param hostId Exact cryptographic Host ID.
     * @param listener Ordered runtime event listener.
     * @return Typed start disposition.
     */
    fun startStreamingSessionForPairedHost(
        hostId: ByteArray,
        listener: StreamingSessionListener,
    ): StreamingSessionStartResult
}

/**
 * Production [PairedQuicHostsGateway] backed by the application-owned security runtime.
 *
 * @property runtime Process-level QUIC security owner.
 */
internal class RuntimePairedQuicHostsGateway(
    private val runtime: QuicSecurityRuntime,
) : PairedQuicHostsGateway {
    override fun listPairedHostEndpoints(): List<PairedHostEndpoint> =
        runtime.listPairedHostEndpoints()

    override fun startStreamingSessionForPairedHost(
        hostId: ByteArray,
        listener: StreamingSessionListener,
    ): StreamingSessionStartResult =
        runtime.startStreamingSessionForPairedHost(hostId, listener)
}

/**
 * Lifecycle owner and Android-free presentation controller for paired QUIC connection tests.
 *
 * <p>Exactly one canonical empty GET_HOST_INFO request is queued after a session reaches READY.
 * Local queue acceptance remains a pending state. The controller publishes authenticated Host
 * metadata only from a correlated typed runtime event emitted after durable authorization
 * persistence. This probe does not start media streaming or replace the paired network route.
 *
 * @param gateway Runtime boundary.
 * @param onModelChanged Observer invoked with immutable screen snapshots.
 */
internal class PairedQuicHostsController(
    private val gateway: PairedQuicHostsGateway,
    private val onModelChanged: (PairedQuicHostsModel) -> Unit,
) : Closeable {
    /**
     * Mutable controller-owned state for one endpoint.
     *
     * @param hostId Exact cryptographic Host ID owned by this entry.
     * @param model Current immutable presentation state.
     */
    private class Entry(
        val hostId: ByteArray,
        var model: PairedQuicHostModel,
    ) {
        var attempt = 0L
        var handle: StreamingSessionHandle? = null
        var hostInfoAttempted = false
        var readyGeneration: Long? = null
        var deferredHostInfo: StreamingSessionEvent.HostInfoUpdated? = null
        val deferredHostPings = ArrayDeque<StreamingSessionEvent.HostPingRequest>()
    }

    private val lock = Any()

    /**
     * Serializes refresh publication with newer refresh, stop, and close lifecycle barriers.
     */
    private val refreshPublicationLock = Any()
    private val entries = LinkedHashMap<String, Entry>()
    private var closed = false
    private var nextAttempt = 1L
    private var refreshGeneration = 0L
    private var currentModel = PairedQuicHostsModel(emptyList(), loadFailed = false)

    /**
     * Return the most recently published immutable screen model.
     */
    val model: PairedQuicHostsModel
        get() =
            synchronized(lock) {
                currentModel
            }

    /**
     * Reload durable endpoints and reset every connection test.
     *
     * <p>Refreshing closes all existing handles before replacing their endpoint snapshots.
     */
    fun refresh() {
        val refresh: Refresh
        val oldHandles: List<StreamingSessionHandle>
        synchronized(refreshPublicationLock) {
            synchronized(lock) {
                if (closed) {
                    return
                }
                refreshGeneration = nextRefreshGenerationLocked()
                refresh = Refresh(refreshGeneration)
                oldHandles = detachAllLocked(resetModels = false)
            }
        }
        closeHandles(oldHandles)

        val endpoints =
            try {
                gateway.listPairedHostEndpoints()
            } catch (_: RuntimeException) {
                completeFailedRefresh(refresh)
                return
            }

        val replacements = LinkedHashMap<String, Entry>()
        try {
            for (endpoint in endpoints) {
                val hostId = endpoint.hostId
                var retained = false
                try {
                    val canonicalHostId = formatHostId(hostId)
                    check(!replacements.containsKey(canonicalHostId)) {
                        "Paired Host directory returned duplicate Host IDs"
                    }
                    replacements[canonicalHostId] =
                        Entry(
                            hostId,
                            PairedQuicHostModel(
                                canonicalHostId,
                                endpoint.routeHost,
                                endpoint.quicPort,
                                PairedQuicHostConnectionState.NOT_TESTED,
                                PairedQuicHostInfoProbeState.NOT_SENT,
                                null,
                                null,
                                null,
                                null,
                            ),
                        )
                    retained = true
                } finally {
                    if (!retained) {
                        Arrays.fill(hostId, 0.toByte())
                    }
                }
            }
        } catch (_: RuntimeException) {
            clearEntryMap(replacements)
            completeFailedRefresh(refresh)
            return
        }

        completeSuccessfulRefresh(refresh, replacements)
    }

    /**
     * Finish a current successful directory read without losing a concurrently started handle.
     *
     * <p>The first locked phase invalidates and removes every old entry, preventing another test
     * from attaching a handle while detached handles close outside [lock]. The second locked phase
     * adopts [replacements] only if no newer refresh or lifecycle stop superseded this result.
     *
     * @param refresh Exact refresh generation that produced [replacements].
     * @param replacements Fully validated replacement entries owned by this method.
     */
    private fun completeSuccessfulRefresh(
        refresh: Refresh,
        replacements: LinkedHashMap<String, Entry>,
    ) {
        val handles =
            synchronized(lock) {
                if (!isCurrentRefreshLocked(refresh)) {
                    null
                } else {
                    val detached = detachAllLocked(resetModels = false)
                    clearEntriesLocked()
                    detached
                }
            }
        if (handles == null) {
            clearEntryMap(replacements)
            return
        }
        closeHandles(handles)

        val published =
            synchronized(lock) {
                if (!isCurrentRefreshLocked(refresh)) {
                    null
                } else {
                    entries.putAll(replacements)
                    rebuildModelLocked(loadFailed = false)
                }
            }
        if (published == null) {
            clearEntryMap(replacements)
            return
        }
        publishRefreshIfCurrent(refresh, published)
    }

    /**
     * Finish a current failed directory read after closing any handle attached during the read.
     *
     * @param refresh Exact refresh generation that failed.
     */
    private fun completeFailedRefresh(refresh: Refresh) {
        val handles =
            synchronized(lock) {
                if (!isCurrentRefreshLocked(refresh)) {
                    null
                } else {
                    val detached = detachAllLocked(resetModels = false)
                    clearEntriesLocked()
                    detached
                }
            } ?: return
        closeHandles(handles)

        val published =
            synchronized(lock) {
                if (!isCurrentRefreshLocked(refresh)) {
                    null
                } else {
                    currentModel = PairedQuicHostsModel(emptyList(), loadFailed = true)
                    currentModel
                }
            } ?: return
        publishRefreshIfCurrent(refresh, published)
    }

    /**
     * Publish a refresh model only while it remains the controller's exact current snapshot.
     *
     * @param refresh Refresh generation that built [published].
     * @param published Immutable model produced by that refresh.
     */
    private fun publishRefreshIfCurrent(
        refresh: Refresh,
        published: PairedQuicHostsModel,
    ) {
        synchronized(refreshPublicationLock) {
            val stillCurrent =
                synchronized(lock) {
                    isCurrentRefreshLocked(refresh) && currentModel === published
                }
            if (stillCurrent) {
                onModelChanged(published)
            }
        }
    }

    /**
     * Check whether one directory result may still mutate or publish controller state.
     *
     * @param refresh Candidate refresh generation.
     * @return Whether no newer refresh, stop, or close superseded it.
     */
    private fun isCurrentRefreshLocked(refresh: Refresh): Boolean =
        !closed && refresh.generation == refreshGeneration

    /**
     * Allocate the next positive refresh generation without permitting wraparound reuse.
     *
     * @return Strictly increasing refresh generation.
     */
    private fun nextRefreshGenerationLocked(): Long {
        check(refreshGeneration < Long.MAX_VALUE) {
            "Paired Host refresh generation exhausted"
        }
        return refreshGeneration + 1L
    }

    /**
     * Invalidate every in-flight directory read.
     */
    private fun invalidateRefreshLocked() {
        refreshGeneration = nextRefreshGenerationLocked()
    }

    /**
     * Start or restart the authenticated connection test for one displayed Host.
     *
     * @param hostId Canonical Host UUID from [PairedQuicHostModel.hostId].
     * @return Whether a current row accepted the request.
     */
    fun testSecureConnection(hostId: String): Boolean {
        val start: Start
        val oldHandle: StreamingSessionHandle?
        val startingModel: PairedQuicHostsModel
        synchronized(lock) {
            if (closed) {
                return false
            }
            val entry = entries[hostId] ?: return false
            oldHandle = entry.handle
            entry.handle = null
            entry.attempt = nextAttempt++
            entry.hostInfoAttempted = false
            entry.readyGeneration = null
            entry.deferredHostInfo = null
            entry.deferredHostPings.clear()
            entry.model =
                entry.model.copy(
                    connectionState = PairedQuicHostConnectionState.STARTING,
                    hostInfoProbeState = PairedQuicHostInfoProbeState.NOT_SENT,
                    hostInfoCorrelationId = null,
                    hostInfo = null,
                    failure = null,
                    transportFailure = null,
                )
            start = Start(entry, entry.attempt, entry.hostId.clone())
            startingModel = rebuildModelLocked(loadFailed = false)
        }
        closeHandle(oldHandle)
        onModelChanged(startingModel)

        val result =
            try {
                gateway.startStreamingSessionForPairedHost(
                    start.hostId,
                    StreamingSessionListener { event ->
                        onStreamingEvent(start.entry, start.attempt, event)
                    },
                )
            } catch (_: RuntimeException) {
                StreamingSessionStartResult.FailedToStart
            } finally {
                Arrays.fill(start.hostId, 0.toByte())
            }
        acceptStartResult(start.entry, start.attempt, result)
        return true
    }

    /**
     * Close all connection handles when the Activity is no longer visible.
     */
    fun stop() {
        synchronized(refreshPublicationLock) {
            val handles: List<StreamingSessionHandle>
            val published: PairedQuicHostsModel
            synchronized(lock) {
                if (closed) {
                    return
                }
                invalidateRefreshLocked()
                handles = detachAllLocked(resetModels = true)
                published = rebuildModelLocked(loadFailed = currentModel.loadFailed)
            }
            closeHandles(handles)
            onModelChanged(published)
        }
    }

    /**
     * Permanently close the controller and every handle it owns.
     */
    override fun close() {
        synchronized(refreshPublicationLock) {
            val handles =
                synchronized(lock) {
                    if (closed) {
                        return
                    }
                    closed = true
                    val detached = detachAllLocked(resetModels = false)
                    clearEntriesLocked()
                    currentModel = PairedQuicHostsModel(emptyList(), loadFailed = false)
                    detached
                }
            closeHandles(handles)
        }
    }

    /**
     * Process one ordered runtime event for a specific connection attempt.
     *
     * @param entry Controller entry captured by the attempt.
     * @param attempt Monotonic attempt identifier.
     * @param event Sanitized runtime event.
     */
    private fun onStreamingEvent(
        entry: Entry,
        attempt: Long,
        event: StreamingSessionEvent,
    ) {
        when (event) {
            is StreamingSessionEvent.StateChanged -> {
                var handleToProbe: StreamingSessionHandle? = null
                val published =
                    synchronized(lock) {
                        if (!isCurrentLocked(entry, attempt)) {
                            return
                        }
                        when (event.snapshot.state) {
                            StreamingSessionState.STARTING -> {
                                entry.model =
                                    entry.model.copy(
                                        connectionState =
                                            PairedQuicHostConnectionState.STARTING,
                                    )
                            }

                            StreamingSessionState.READY -> {
                                entry.readyGeneration = event.snapshot.generation
                                entry.model =
                                    entry.model.copy(
                                        connectionState = PairedQuicHostConnectionState.READY,
                                        failure = null,
                                        transportFailure = null,
                                    )
                                if (!entry.hostInfoAttempted && entry.handle != null) {
                                    entry.hostInfoAttempted = true
                                    handleToProbe = entry.handle
                                }
                            }

                            StreamingSessionState.FAILED -> {
                                entry.handle = null
                                entry.readyGeneration = null
                                entry.deferredHostInfo = null
                                entry.deferredHostPings.clear()
                                entry.model =
                                    entry.model.copy(
                                        connectionState = PairedQuicHostConnectionState.FAILED,
                                        hostInfoProbeState = PairedQuicHostInfoProbeState.NOT_SENT,
                                        hostInfoCorrelationId = null,
                                        hostInfo = null,
                                        failure = PairedQuicHostFailure.SESSION_FAILED,
                                        transportFailure = event.snapshot.failure,
                                    )
                            }

                            StreamingSessionState.CLOSED -> {
                                entry.handle = null
                                entry.readyGeneration = null
                                entry.deferredHostInfo = null
                                entry.deferredHostPings.clear()
                                entry.model =
                                    entry.model.copy(
                                        connectionState = PairedQuicHostConnectionState.FAILED,
                                        hostInfoProbeState = PairedQuicHostInfoProbeState.NOT_SENT,
                                        hostInfoCorrelationId = null,
                                        hostInfo = null,
                                        failure = PairedQuicHostFailure.SESSION_CLOSED,
                                        transportFailure = null,
                                    )
                            }
                        }
                        rebuildModelLocked(loadFailed = false)
                    }
                onModelChanged(published)
                handleToProbe?.let {
                    queueEmptyHostInfo(entry, attempt, it)
                }
            }

            is StreamingSessionEvent.HostInfoUpdated -> {
                var handleToClose: StreamingSessionHandle? = null
                val published =
                    synchronized(lock) {
                        if (!isCurrentLocked(entry, attempt)) {
                            return
                        }
                        if (entry.hostInfoAttempted &&
                            entry.model.hostInfoCorrelationId == null
                        ) {
                            entry.deferredHostInfo = event
                            return
                        }
                        if (!acceptHostInfoLocked(entry, event)) {
                            handleToClose = failHostInfoLocked(entry)
                        }
                        rebuildModelLocked(loadFailed = false)
                    }
                closeHandle(handleToClose)
                onModelChanged(published)
            }

            is StreamingSessionEvent.HostPingRequest -> {
                echoHostPing(entry, attempt, event)
            }

            is StreamingSessionEvent.ControlData -> {
                Unit
            }
        }
    }

    /**
     * Retain a successful handle or translate a synchronous start disposition into FAILED.
     *
     * @param entry Controller entry captured by the attempt.
     * @param attempt Monotonic attempt identifier.
     * @param result Runtime start disposition.
     */
    private fun acceptStartResult(
        entry: Entry,
        attempt: Long,
        result: StreamingSessionStartResult,
    ) {
        var handleToClose: StreamingSessionHandle? = null
        var handleToProbe: StreamingSessionHandle? = null
        var hostPingsToEcho: List<StreamingSessionEvent.HostPingRequest> = emptyList()
        var published: PairedQuicHostsModel? = null
        synchronized(lock) {
            if (!isCurrentLocked(entry, attempt)) {
                if (result is StreamingSessionStartResult.Started) {
                    handleToClose = result.handle
                }
            } else {
                when (result) {
                    is StreamingSessionStartResult.Started -> {
                        entry.handle = result.handle
                        hostPingsToEcho = entry.deferredHostPings.toList()
                        entry.deferredHostPings.clear()
                        if (
                            entry.model.connectionState == PairedQuicHostConnectionState.READY &&
                            !entry.hostInfoAttempted
                        ) {
                            entry.hostInfoAttempted = true
                            handleToProbe = result.handle
                        }
                    }

                    StreamingSessionStartResult.UnknownHost -> {
                        markStartFailedLocked(entry, PairedQuicHostFailure.UNKNOWN_HOST)
                    }

                    StreamingSessionStartResult.AlreadyActive -> {
                        markStartFailedLocked(entry, PairedQuicHostFailure.ALREADY_ACTIVE)
                    }

                    StreamingSessionStartResult.AtCapacity -> {
                        markStartFailedLocked(entry, PairedQuicHostFailure.AT_CAPACITY)
                    }

                    StreamingSessionStartResult.FailedToStart -> {
                        markStartFailedLocked(entry, PairedQuicHostFailure.FAILED_TO_START)
                    }
                }
                published = rebuildModelLocked(loadFailed = false)
            }
        }
        closeHandle(handleToClose)
        published?.let(onModelChanged)
        handleToProbe?.let {
            queueEmptyHostInfo(entry, attempt, it)
        }
        for (hostPing in hostPingsToEcho) {
            echoHostPing(entry, attempt, hostPing)
        }
    }

    /**
     * Queue exactly one canonical empty protocol-v1 GET_HOST_INFO request.
     *
     * @param entry Controller entry captured by the attempt.
     * @param attempt Monotonic attempt identifier.
     * @param handle READY handle owned by [entry].
     */
    private fun queueEmptyHostInfo(
        entry: Entry,
        attempt: Long,
        handle: StreamingSessionHandle,
    ) {
        val correlationId =
            try {
                handle.sendControlRequest(
                    ProtocolV1Bridge.MESSAGE_GET_HOST_INFO,
                    ByteArray(0),
                )
            } catch (_: RuntimeException) {
                null
            }
        var handleToClose: StreamingSessionHandle? = null
        val published =
            synchronized(lock) {
                if (
                    !isCurrentLocked(entry, attempt) ||
                    entry.handle !== handle ||
                    entry.model.connectionState != PairedQuicHostConnectionState.READY
                ) {
                    return
                }
                if (correlationId == null) {
                    entry.model =
                        entry.model.copy(
                            hostInfoProbeState = PairedQuicHostInfoProbeState.REJECTED_LOCALLY,
                            hostInfoCorrelationId = null,
                            hostInfo = null,
                        )
                    handleToClose = failHostInfoLocked(entry, preserveRejectedState = true)
                } else {
                    entry.model =
                        entry.model.copy(
                            hostInfoProbeState = PairedQuicHostInfoProbeState.ACCEPTED_LOCALLY,
                            hostInfoCorrelationId = correlationId,
                            hostInfo = null,
                        )
                    val deferred = entry.deferredHostInfo
                    entry.deferredHostInfo = null
                    if (deferred != null && !acceptHostInfoLocked(entry, deferred)) {
                        handleToClose = failHostInfoLocked(entry)
                    }
                }
                rebuildModelLocked(loadFailed = false)
            }
        closeHandle(handleToClose)
        onModelChanged(published)
    }

    /**
     * Validate a typed GET_HOST_INFO acknowledgement against this exact READY attempt.
     *
     * @param entry Current controller entry.
     * @param event Runtime event published only after durable authorization persistence.
     * @return Whether generation, correlation, and cryptographic Host ID all match.
     */
    private fun acceptHostInfoLocked(
        entry: Entry,
        event: StreamingSessionEvent.HostInfoUpdated,
    ): Boolean {
        val responseHostId = event.response.hostId
        val valid =
            try {
                entry.model.connectionState == PairedQuicHostConnectionState.READY &&
                    entry.handle != null &&
                    entry.readyGeneration == event.generation &&
                    entry.model.hostInfoCorrelationId == event.response.correlationId &&
                    MessageDigest.isEqual(entry.hostId, responseHostId)
            } finally {
                Arrays.fill(responseHostId, 0.toByte())
            }
        if (valid) {
            entry.model =
                entry.model.copy(
                    hostInfoProbeState = PairedQuicHostInfoProbeState.AUTHENTICATED,
                    hostInfo = event.response,
                    failure = null,
                    transportFailure = null,
                )
        }
        return valid
    }

    /**
     * Echo one valid Host PING only through the exact current READY handle.
     *
     * <p>A PING coalesced with admission may arrive before the synchronous start call returns its
     * handle. At most eight such bounded events are deferred. Generation, runtime Host key, and
     * handle ownership are rechecked before every send. Any local rejection fails the attempt
     * closed.
     *
     * @param entry Controller entry captured by the attempt.
     * @param attempt Monotonic attempt identifier.
     * @param event Typed canonical Host PING request.
     */
    private fun echoHostPing(
        entry: Entry,
        attempt: Long,
        event: StreamingSessionEvent.HostPingRequest,
    ) {
        var handle: StreamingSessionHandle? = null
        var immediateFailureHandle: StreamingSessionHandle? = null
        var immediateFailureModel: PairedQuicHostsModel? = null
        synchronized(lock) {
            if (!isCurrentLocked(entry, attempt)) {
                return
            }
            val validContext =
                entry.model.connectionState == PairedQuicHostConnectionState.READY &&
                    entry.readyGeneration == event.generation &&
                    entry.model.hostId == event.hostId
            if (!validContext) {
                immediateFailureHandle =
                    failHostInfoLocked(
                        entry,
                        failure = PairedQuicHostFailure.CONTROL_PROBE_FAILED,
                    )
                immediateFailureModel = rebuildModelLocked(loadFailed = false)
            } else if (entry.handle == null) {
                if (entry.deferredHostPings.size >= MAXIMUM_DEFERRED_HOST_PINGS) {
                    immediateFailureHandle =
                        failHostInfoLocked(
                            entry,
                            failure = PairedQuicHostFailure.CONTROL_PROBE_FAILED,
                        )
                    immediateFailureModel = rebuildModelLocked(loadFailed = false)
                } else {
                    entry.deferredHostPings.addLast(event)
                }
            } else {
                handle = entry.handle
            }
        }
        if (immediateFailureModel != null) {
            closeHandle(immediateFailureHandle)
            onModelChanged(requireNotNull(immediateFailureModel))
            return
        }
        val currentHandle = handle ?: return
        val token = event.copyToken()
        val accepted =
            try {
                currentHandle.sendPingResponse(event.correlationId, token)
            } catch (_: RuntimeException) {
                false
            } finally {
                Arrays.fill(token, 0.toByte())
            }
        if (accepted) {
            return
        }

        var handleToClose: StreamingSessionHandle? = null
        val published =
            synchronized(lock) {
                if (!isCurrentLocked(entry, attempt) ||
                    entry.handle !== currentHandle ||
                    entry.readyGeneration != event.generation
                ) {
                    return
                }
                handleToClose =
                    failHostInfoLocked(
                        entry,
                        failure = PairedQuicHostFailure.CONTROL_PROBE_FAILED,
                    )
                rebuildModelLocked(loadFailed = false)
            }
        closeHandle(handleToClose)
        onModelChanged(published)
    }

    /**
     * Detach one invalid Host-information attempt and retain a stable FAILED row.
     *
     * @param entry Current entry.
     * @param preserveRejectedState Whether to retain local rejection in the probe sub-state.
     * @return Detached handle that must close outside [lock].
     */
    private fun failHostInfoLocked(
        entry: Entry,
        preserveRejectedState: Boolean = false,
        failure: PairedQuicHostFailure = PairedQuicHostFailure.HOST_INFO_FAILED,
    ): StreamingSessionHandle? {
        val handle = entry.handle
        entry.handle = null
        entry.readyGeneration = null
        entry.deferredHostInfo = null
        entry.deferredHostPings.clear()
        entry.attempt = nextAttempt++
        entry.model =
            entry.model.copy(
                connectionState = PairedQuicHostConnectionState.FAILED,
                hostInfoProbeState =
                    if (preserveRejectedState) {
                        PairedQuicHostInfoProbeState.REJECTED_LOCALLY
                    } else {
                        PairedQuicHostInfoProbeState.NOT_SENT
                    },
                hostInfoCorrelationId = null,
                hostInfo = null,
                failure = failure,
                transportFailure = StreamingConnectionFailure.PROTOCOL_FAILED,
            )
        return handle
    }

    /**
     * Mark a synchronous runtime start failure.
     *
     * @param entry Current entry.
     * @param failure Stable failure category.
     */
    private fun markStartFailedLocked(
        entry: Entry,
        failure: PairedQuicHostFailure,
    ) {
        entry.handle = null
        entry.readyGeneration = null
        entry.deferredHostInfo = null
        entry.deferredHostPings.clear()
        entry.model =
            entry.model.copy(
                connectionState = PairedQuicHostConnectionState.FAILED,
                hostInfoProbeState = PairedQuicHostInfoProbeState.NOT_SENT,
                hostInfoCorrelationId = null,
                hostInfo = null,
                failure = failure,
                transportFailure = null,
            )
    }

    /**
     * Check whether a callback still belongs to the displayed connection attempt.
     *
     * @param entry Captured entry.
     * @param attempt Captured attempt identifier.
     * @return Whether the entry remains current.
     */
    private fun isCurrentLocked(
        entry: Entry,
        attempt: Long,
    ): Boolean =
        !closed &&
            entries[entry.model.hostId] === entry &&
            entry.attempt == attempt

    /**
     * Detach handles and invalidate every callback attempt.
     *
     * @param resetModels Whether rows return to NOT_TESTED.
     * @return Detached handles to close outside [lock].
     */
    private fun detachAllLocked(resetModels: Boolean): List<StreamingSessionHandle> {
        val handles = ArrayList<StreamingSessionHandle>()
        for (entry in entries.values) {
            entry.attempt = nextAttempt++
            entry.handle?.let(handles::add)
            entry.handle = null
            entry.hostInfoAttempted = false
            entry.readyGeneration = null
            entry.deferredHostInfo = null
            entry.deferredHostPings.clear()
            if (resetModels) {
                entry.model =
                    entry.model.copy(
                        connectionState = PairedQuicHostConnectionState.NOT_TESTED,
                        hostInfoProbeState = PairedQuicHostInfoProbeState.NOT_SENT,
                        hostInfoCorrelationId = null,
                        hostInfo = null,
                        failure = null,
                        transportFailure = null,
                    )
            }
        }
        return handles
    }

    /**
     * Overwrite every retained Host ID and remove all rows.
     */
    private fun clearEntriesLocked() {
        clearEntryMap(entries)
    }

    /**
     * Overwrite every Host ID owned by an entry map before discarding its rows.
     *
     * @param entryMap Controller-owned entries to clear.
     */
    private fun clearEntryMap(entryMap: MutableMap<String, Entry>) {
        for (entry in entryMap.values) {
            Arrays.fill(entry.hostId, 0.toByte())
        }
        entryMap.clear()
    }

    /**
     * Rebuild and retain the immutable screen snapshot.
     *
     * @param loadFailed Whether endpoint loading failed.
     * @return Newly retained screen model.
     */
    private fun rebuildModelLocked(loadFailed: Boolean): PairedQuicHostsModel {
        currentModel =
            PairedQuicHostsModel(
                entries.values.map { it.model },
                loadFailed,
            )
        return currentModel
    }

    /**
     * Close a nullable handle while keeping runtime exceptions out of Activity lifecycle methods.
     *
     * @param handle Detached handle.
     */
    private fun closeHandle(handle: StreamingSessionHandle?) {
        try {
            handle?.close()
        } catch (_: RuntimeException) {
            // Runtime close is best-effort after ownership has already been detached.
        }
    }

    /**
     * Close all detached handles.
     *
     * @param handles Handles no longer reachable from controller state.
     */
    private fun closeHandles(handles: List<StreamingSessionHandle>) {
        for (handle in handles) {
            closeHandle(handle)
        }
    }

    /**
     * Immutable arguments retained while a runtime start call is outside [lock].
     *
     * @property entry Controller entry.
     * @property attempt Monotonic attempt identifier.
     * @property hostId Ephemeral exact Host ID copy.
     */
    private data class Start(
        val entry: Entry,
        val attempt: Long,
        val hostId: ByteArray,
    )

    /**
     * Immutable identity for one in-flight paired Host directory read.
     *
     * @property generation Strictly increasing controller generation.
     */
    private data class Refresh(
        val generation: Long,
    )

    private companion object {
        /**
         * Render an exact 16-byte Host ID in canonical UUID spelling.
         *
         * @param hostId Exact cryptographic Host ID.
         * @return Lowercase canonical UUID.
         */
        fun formatHostId(hostId: ByteArray): String {
            require(hostId.size == HOST_ID_BYTES) {
                "hostId must be exactly $HOST_ID_BYTES bytes"
            }
            val bytes = ByteBuffer.wrap(hostId)
            return UUID(bytes.long, bytes.long).toString()
        }

        const val HOST_ID_BYTES = 16
        const val MAXIMUM_DEFERRED_HOST_PINGS = 8
    }
}
