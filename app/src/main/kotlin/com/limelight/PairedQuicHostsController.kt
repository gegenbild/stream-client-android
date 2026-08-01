package com.limelight

import com.limelight.nvstream.jni.ProtocolV1Bridge
import com.limelight.nvstream.quic.AppListPage
import com.limelight.nvstream.quic.HostInfoResponse
import com.limelight.nvstream.quic.HostSecurityBinding
import com.limelight.nvstream.quic.PairedHostEndpoint
import com.limelight.nvstream.quic.ProtocolV1FailureStatus
import com.limelight.nvstream.quic.QuicApplication
import com.limelight.nvstream.quic.QuicDisplayTarget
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
import java.util.HashSet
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
 * Visible-catalog synchronization state for one authenticated paired Host.
 */
internal enum class PairedQuicAppListState {
    /** Host information is not authenticated, so no catalog request is legal. */
    NOT_REQUESTED,

    /** The authenticated Principal does not have VIEW_CATALOG permission. */
    NOT_AUTHORIZED,

    /** One bounded all-or-nothing catalog snapshot is being paged. */
    LOADING,

    /** Every page passed validation and the complete snapshot is visible. */
    COMPLETE,

    /** Catalog synchronization failed while any previously complete snapshot was retained. */
    FAILED,
}

/**
 * Display Catalog synchronization state for one authenticated paired Host.
 */
internal enum class PairedQuicDisplayCatalogState {
    /** Host information is not authenticated, so no Display request is legal. */
    NOT_REQUESTED,

    /** The authenticated Principal does not have VIEW_DISPLAYS permission. */
    NOT_AUTHORIZED,

    /** One bounded complete Display Catalog snapshot is being requested. */
    LOADING,

    /** The complete snapshot passed strict native and controller validation. */
    COMPLETE,

    /** Display Catalog synchronization failed. */
    FAILED,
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

    /** A catalog page violated correlation, ordering, cursor, or resource invariants. */
    APP_LIST_FAILED,

    /** The Display Catalog violated correlation, generation, or resource invariants. */
    DISPLAY_CATALOG_FAILED,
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
 * @property appListState Current all-or-nothing visible-catalog synchronization state.
 * @property appListCorrelationId Current or final GET_APP_LIST correlation.
 * @property appListFailureStatus Defined Host failure status when [appListState] is
 * [PairedQuicAppListState.FAILED] without a connection-level protocol failure.
 * @property applications Last fully validated catalog snapshot; partial pages are never exposed.
 * @property displayCatalogState Current complete Display Catalog synchronization state.
 * @property displayCatalogCorrelationId Current or final GET_DISPLAY_LIST correlation.
 * @property displayCatalogFailureStatus Defined Host failure status when the request failed.
 * @property displayCatalogRevision Nonzero opaque revision of [displays], or `null`.
 * @property displays Last fully validated Host Display snapshot.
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
    val appListState: PairedQuicAppListState = PairedQuicAppListState.NOT_REQUESTED,
    val appListCorrelationId: Long? = null,
    val appListFailureStatus: ProtocolV1FailureStatus? = null,
    val applications: List<QuicApplication> = emptyList(),
    val displayCatalogState: PairedQuicDisplayCatalogState =
        PairedQuicDisplayCatalogState.NOT_REQUESTED,
    val displayCatalogCorrelationId: Long? = null,
    val displayCatalogFailureStatus: ProtocolV1FailureStatus? = null,
    val displayCatalogRevision: Long? = null,
    val displays: List<QuicDisplayTarget> = emptyList(),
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
        var appListRequestInProgress = false
        var deferredAppListResult: StreamingSessionEvent? = null
        var appListPageCount = 0
        var appListConflictRestarts = 0
        val stagedApplications = ArrayList<QuicApplication>()
        val stagedApplicationIds = HashSet<String>()
        val observedAppListCursors = ArrayList<ByteArray>()
        var lastStagedApplicationId: ByteArray? = null
        var displayCatalogRequestInProgress = false
        var deferredDisplayCatalogResult: StreamingSessionEvent? = null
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
            clearAppListProgressLocked(entry)
            clearDisplayCatalogProgressLocked(entry)
            entry.model =
                entry.model.copy(
                    connectionState = PairedQuicHostConnectionState.STARTING,
                    hostInfoProbeState = PairedQuicHostInfoProbeState.NOT_SENT,
                    hostInfoCorrelationId = null,
                    hostInfo = null,
                    failure = null,
                    transportFailure = null,
                    appListState = PairedQuicAppListState.NOT_REQUESTED,
                    appListCorrelationId = null,
                    appListFailureStatus = null,
                    displayCatalogState = PairedQuicDisplayCatalogState.NOT_REQUESTED,
                    displayCatalogCorrelationId = null,
                    displayCatalogFailureStatus = null,
                    displayCatalogRevision = null,
                    displays = emptyList(),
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
     * Atomically hand one exact Display to a new direct-stream owner.
     *
     * <p>The current row must still be READY with a complete nonzero-revision catalog, and the
     * supplied opaque ID must exactly match a record in that snapshot. Under [lock], this method
     * copies only the canonical Host ID, opaque Display ID, and revision, detaches the picker
     * handle, and invalidates its callback attempt. It then synchronously closes the detached
     * handle before returning, so a destination Activity may reconnect without racing this
     * picker's Host reservation even if its `onStart()` precedes this Activity's `onStop()`.
     *
     * <p>Labels, primary flags, ordinals, geometry, routes, and credentials never enter the
     * returned handoff and can never act as a fallback selector.
     *
     * @param hostId Canonical Host UUID from [PairedQuicHostModel.hostId].
     * @param displayId Exact opaque ID copied from [QuicDisplayTarget.copyDisplayId].
     * @return Minimal launch target after synchronous picker-handle close, or `null` when stale.
     */
    fun prepareStreamLaunch(
        hostId: String,
        displayId: ByteArray,
    ): DirectDisplayLaunchTarget? {
        val detached: StreamingSessionHandle?
        val launchTarget: DirectDisplayLaunchTarget
        synchronized(lock) {
            if (closed ||
                displayId.size != QuicDisplayTarget.DISPLAY_ID_BYTES
            ) {
                return null
            }
            val entry = entries[hostId] ?: return null
            val revision = entry.model.displayCatalogRevision
            if (entry.model.connectionState != PairedQuicHostConnectionState.READY ||
                entry.model.displayCatalogState != PairedQuicDisplayCatalogState.COMPLETE ||
                revision == null ||
                revision == 0L ||
                entry.handle == null ||
                entry.readyGeneration == null
            ) {
                return null
            }
            val exactDisplay =
                entry.model.displays.firstOrNull { display ->
                    val candidateId = display.copyDisplayId()
                    try {
                        MessageDigest.isEqual(candidateId, displayId)
                    } finally {
                        Arrays.fill(candidateId, 0.toByte())
                    }
                } ?: return null
            val exactDisplayId = exactDisplay.copyDisplayId()
            launchTarget =
                try {
                    DirectDisplayLaunchTarget(
                        entry.model.hostId,
                        exactDisplayId,
                        revision,
                    )
                } finally {
                    Arrays.fill(exactDisplayId, 0.toByte())
                }
            detached = entry.handle
            entry.handle = null
            entry.attempt = nextAttempt++
            entry.hostInfoAttempted = false
            entry.readyGeneration = null
            entry.deferredHostInfo = null
            entry.deferredHostPings.clear()
            clearAppListProgressLocked(entry)
            clearDisplayCatalogProgressLocked(entry)
        }
        closeHandle(detached)
        return launchTarget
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
                                clearAppListProgressLocked(entry)
                                clearDisplayCatalogProgressLocked(entry)
                                entry.model =
                                    entry.model.copy(
                                        connectionState = PairedQuicHostConnectionState.FAILED,
                                        hostInfoProbeState = PairedQuicHostInfoProbeState.NOT_SENT,
                                        hostInfoCorrelationId = null,
                                        hostInfo = null,
                                        failure = PairedQuicHostFailure.SESSION_FAILED,
                                        transportFailure = event.snapshot.failure,
                                        appListState = PairedQuicAppListState.NOT_REQUESTED,
                                        appListCorrelationId = null,
                                        appListFailureStatus = null,
                                        applications = emptyList(),
                                        displayCatalogState =
                                            PairedQuicDisplayCatalogState.NOT_REQUESTED,
                                        displayCatalogCorrelationId = null,
                                        displayCatalogFailureStatus = null,
                                        displayCatalogRevision = null,
                                        displays = emptyList(),
                                    )
                            }

                            StreamingSessionState.CLOSED -> {
                                entry.handle = null
                                entry.readyGeneration = null
                                entry.deferredHostInfo = null
                                entry.deferredHostPings.clear()
                                clearAppListProgressLocked(entry)
                                clearDisplayCatalogProgressLocked(entry)
                                entry.model =
                                    entry.model.copy(
                                        connectionState = PairedQuicHostConnectionState.FAILED,
                                        hostInfoProbeState = PairedQuicHostInfoProbeState.NOT_SENT,
                                        hostInfoCorrelationId = null,
                                        hostInfo = null,
                                        failure = PairedQuicHostFailure.SESSION_CLOSED,
                                        transportFailure = null,
                                        appListState = PairedQuicAppListState.NOT_REQUESTED,
                                        appListCorrelationId = null,
                                        appListFailureStatus = null,
                                        applications = emptyList(),
                                        displayCatalogState =
                                            PairedQuicDisplayCatalogState.NOT_REQUESTED,
                                        displayCatalogCorrelationId = null,
                                        displayCatalogFailureStatus = null,
                                        displayCatalogRevision = null,
                                        displays = emptyList(),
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
                var displayRequest: DisplayCatalogRequest? = null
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
                        } else {
                            displayRequest =
                                prepareInitialDisplayCatalogLocked(
                                    entry,
                                    attempt,
                                )
                        }
                        rebuildModelLocked(loadFailed = false)
                    }
                closeHandle(handleToClose)
                onModelChanged(published)
                displayRequest?.let(::queueDisplayCatalogRequest)
            }

            is StreamingSessionEvent.AppListPageReceived,
            is StreamingSessionEvent.AppListRequestFailed,
            -> handleAppListResult(entry, attempt, event)

            is StreamingSessionEvent.DisplayCatalogReceived,
            is StreamingSessionEvent.DisplayCatalogRequestFailed,
            -> handleDisplayCatalogResult(entry, attempt, event)

            is StreamingSessionEvent.HostPingRequest -> {
                echoHostPing(entry, attempt, event)
            }

            is StreamingSessionEvent.ControlData -> {
                Unit
            }

            is StreamingSessionEvent.StartSessionSucceeded,
            is StreamingSessionEvent.StartSessionRequestFailed,
            is StreamingSessionEvent.SessionReadySucceeded,
            is StreamingSessionEvent.SessionReadyRequestFailed,
            is StreamingSessionEvent.RequestIdrSucceeded,
            is StreamingSessionEvent.RequestIdrRequestFailed,
            is StreamingSessionEvent.VideoAccessUnit,
            is StreamingSessionEvent.AudioPcmBlock,
            -> Unit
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
        var displayRequest: DisplayCatalogRequest? = null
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
                    if (deferred != null) {
                        if (!acceptHostInfoLocked(entry, deferred)) {
                            handleToClose = failHostInfoLocked(entry)
                        } else {
                            displayRequest =
                                prepareInitialDisplayCatalogLocked(
                                    entry,
                                    attempt,
                                )
                        }
                    }
                }
                rebuildModelLocked(loadFailed = false)
            }
        closeHandle(handleToClose)
        onModelChanged(published)
        displayRequest?.let(::queueDisplayCatalogRequest)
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
     * Begin Display Catalog synchronization only after authenticated Host information grants
     * VIEW_DISPLAYS.
     *
     * @param entry Current READY entry.
     * @param attempt Exact connection attempt.
     * @return Reserved request to issue outside [lock], or `null` without permission.
     */
    private fun prepareInitialDisplayCatalogLocked(
        entry: Entry,
        attempt: Long,
    ): DisplayCatalogRequest? {
        clearDisplayCatalogProgressLocked(entry)
        val hostInfo = requireNotNull(entry.model.hostInfo)
        if (hostInfo.aclPermissionBits and
            HostSecurityBinding.ACL_PERMISSION_VIEW_DISPLAYS == 0L
        ) {
            entry.model =
                entry.model.copy(
                    displayCatalogState = PairedQuicDisplayCatalogState.NOT_AUTHORIZED,
                    displayCatalogCorrelationId = null,
                    displayCatalogFailureStatus = null,
                    displayCatalogRevision = null,
                    displays = emptyList(),
                )
            return null
        }
        check(isCurrentLocked(entry, attempt)) {
            "Display Catalog request must belong to the current connection attempt"
        }
        val handle = checkNotNull(entry.handle) {
            "Display Catalog request requires a current READY handle"
        }
        val generation = checkNotNull(entry.readyGeneration) {
            "Display Catalog request requires a READY generation"
        }
        entry.displayCatalogRequestInProgress = true
        entry.model =
            entry.model.copy(
                displayCatalogState = PairedQuicDisplayCatalogState.LOADING,
                displayCatalogCorrelationId = null,
                displayCatalogFailureStatus = null,
                displayCatalogRevision = null,
                displays = emptyList(),
            )
        return DisplayCatalogRequest(entry, attempt, handle, generation)
    }

    /**
     * Submit one strict GET_DISPLAY_LIST request and reconcile a response coalesced with the send.
     *
     * @param request Controller-owned immutable request reservation.
     */
    private fun queueDisplayCatalogRequest(request: DisplayCatalogRequest) {
        val correlationId =
            try {
                request.handle.sendGetDisplayListRequest()
            } catch (_: RuntimeException) {
                null
            }
        var handleToClose: StreamingSessionHandle? = null
        var published: PairedQuicHostsModel? = null
        synchronized(lock) {
            if (!isCurrentLocked(request.entry, request.attempt) ||
                request.entry.handle !== request.handle ||
                request.entry.readyGeneration != request.generation ||
                request.entry.model.connectionState !=
                PairedQuicHostConnectionState.READY ||
                request.entry.model.displayCatalogState !=
                PairedQuicDisplayCatalogState.LOADING ||
                !request.entry.displayCatalogRequestInProgress
            ) {
                return
            }
            request.entry.displayCatalogRequestInProgress = false
            if (correlationId == null) {
                handleToClose = failDisplayCatalogLocked(request.entry)
            } else {
                request.entry.model =
                    request.entry.model.copy(
                        displayCatalogCorrelationId = correlationId,
                    )
                val deferred = request.entry.deferredDisplayCatalogResult
                request.entry.deferredDisplayCatalogResult = null
                if (deferred != null) {
                    handleToClose =
                        processDisplayCatalogResultLocked(
                            request.entry,
                            deferred,
                        )
                }
            }
            published = rebuildModelLocked(loadFailed = false)
        }
        closeHandle(handleToClose)
        published?.let(onModelChanged)
    }

    /**
     * Consume one typed Display Catalog snapshot or status on its exact attempt and generation.
     *
     * @param entry Entry captured by the runtime listener.
     * @param attempt Exact connection attempt.
     * @param event Typed snapshot or failure status.
     */
    private fun handleDisplayCatalogResult(
        entry: Entry,
        attempt: Long,
        event: StreamingSessionEvent,
    ) {
        var handleToClose: StreamingSessionHandle? = null
        var published: PairedQuicHostsModel? = null
        synchronized(lock) {
            if (!isCurrentLocked(entry, attempt)) {
                return
            }
            if (entry.displayCatalogRequestInProgress &&
                entry.model.displayCatalogCorrelationId == null
            ) {
                if (entry.deferredDisplayCatalogResult == null) {
                    entry.deferredDisplayCatalogResult = event
                    return
                }
                handleToClose = failDisplayCatalogLocked(entry)
            } else {
                handleToClose =
                    processDisplayCatalogResultLocked(
                        entry,
                        event,
                    )
            }
            published = rebuildModelLocked(loadFailed = false)
        }
        closeHandle(handleToClose)
        published?.let(onModelChanged)
    }

    /**
     * Apply one Display Catalog result or fail the connection on mismatched ownership.
     *
     * @param entry Current authenticated entry.
     * @param event Typed snapshot or failure status.
     * @return Detached protocol-invalid handle to close, if any.
     */
    private fun processDisplayCatalogResultLocked(
        entry: Entry,
        event: StreamingSessionEvent,
    ): StreamingSessionHandle? {
        val eventHostId: String
        val eventGeneration: Long
        val eventCorrelationId: Long
        when (event) {
            is StreamingSessionEvent.DisplayCatalogReceived -> {
                eventHostId = event.hostId
                eventGeneration = event.generation
                eventCorrelationId = event.snapshot.correlationId
            }

            is StreamingSessionEvent.DisplayCatalogRequestFailed -> {
                eventHostId = event.hostId
                eventGeneration = event.generation
                eventCorrelationId = event.correlationId
            }

            else -> return failDisplayCatalogLocked(entry)
        }

        val validContext =
            entry.model.connectionState == PairedQuicHostConnectionState.READY &&
                entry.model.hostInfoProbeState ==
                PairedQuicHostInfoProbeState.AUTHENTICATED &&
                entry.model.displayCatalogState ==
                PairedQuicDisplayCatalogState.LOADING &&
                entry.handle != null &&
                entry.readyGeneration == eventGeneration &&
                entry.model.hostId == eventHostId &&
                entry.model.displayCatalogCorrelationId == eventCorrelationId
        if (!validContext) {
            return failDisplayCatalogLocked(entry)
        }

        clearDisplayCatalogProgressLocked(entry)
        if (event is StreamingSessionEvent.DisplayCatalogRequestFailed) {
            entry.model =
                entry.model.copy(
                    displayCatalogState = PairedQuicDisplayCatalogState.FAILED,
                    displayCatalogCorrelationId = event.correlationId,
                    displayCatalogFailureStatus = event.status,
                )
            return null
        }
        val snapshot =
            (event as StreamingSessionEvent.DisplayCatalogReceived).snapshot
        entry.model =
            entry.model.copy(
                displayCatalogState = PairedQuicDisplayCatalogState.COMPLETE,
                displayCatalogCorrelationId = snapshot.correlationId,
                displayCatalogFailureStatus = null,
                displayCatalogRevision = snapshot.catalogRevision,
                displays = snapshot.displays,
            )
        return null
    }

    /**
     * Fail one Display Catalog protocol transaction closed.
     *
     * @param entry Current entry.
     * @return Detached handle that must close outside [lock].
     */
    private fun failDisplayCatalogLocked(entry: Entry): StreamingSessionHandle? {
        val handle = entry.handle
        entry.handle = null
        entry.readyGeneration = null
        entry.deferredHostInfo = null
        entry.deferredHostPings.clear()
        clearAppListProgressLocked(entry)
        clearDisplayCatalogProgressLocked(entry)
        entry.attempt = nextAttempt++
        entry.model =
            entry.model.copy(
                connectionState = PairedQuicHostConnectionState.FAILED,
                failure = PairedQuicHostFailure.DISPLAY_CATALOG_FAILED,
                transportFailure = StreamingConnectionFailure.PROTOCOL_FAILED,
                displayCatalogState = PairedQuicDisplayCatalogState.FAILED,
                displayCatalogCorrelationId = null,
                displayCatalogFailureStatus = null,
            )
        return handle
    }

    /**
     * Discard a controller-side Display Catalog request reservation.
     *
     * @param entry Entry whose pending result must not become visible.
     */
    private fun clearDisplayCatalogProgressLocked(entry: Entry) {
        entry.displayCatalogRequestInProgress = false
        entry.deferredDisplayCatalogResult = null
    }

    /**
     * Begin catalog synchronization only after authenticated Host information grants
     * VIEW_CATALOG.
     *
     * @param entry Current READY entry.
     * @param attempt Exact connection attempt.
     * @return First-page request to issue outside [lock], or `null` without permission.
     */
    private fun prepareInitialAppListLocked(
        entry: Entry,
        attempt: Long,
    ): CatalogRequest? {
        clearAppListProgressLocked(entry)
        val hostInfo = requireNotNull(entry.model.hostInfo)
        if (hostInfo.aclPermissionBits and
            HostSecurityBinding.ACL_PERMISSION_VIEW_CATALOG == 0L
        ) {
            entry.model =
                entry.model.copy(
                    appListState = PairedQuicAppListState.NOT_AUTHORIZED,
                    appListCorrelationId = null,
                    appListFailureStatus = null,
                    applications = emptyList(),
                )
            return null
        }
        entry.model =
            entry.model.copy(
                appListState = PairedQuicAppListState.LOADING,
                appListCorrelationId = null,
                appListFailureStatus = null,
            )
        return prepareAppListRequestLocked(entry, attempt, cursor = null)
    }

    /**
     * Reserve one controller-side catalog send while its correlation is not known yet.
     *
     * @param entry Current authenticated entry.
     * @param attempt Exact connection attempt.
     * @param cursor Absent first-page cursor or validated continuation cursor.
     * @return Immutable send arguments for use outside [lock].
     */
    private fun prepareAppListRequestLocked(
        entry: Entry,
        attempt: Long,
        cursor: ByteArray?,
    ): CatalogRequest {
        check(isCurrentLocked(entry, attempt)) {
            "Catalog request must belong to the current connection attempt"
        }
        val handle = checkNotNull(entry.handle) {
            "Catalog request requires a current READY handle"
        }
        val generation = checkNotNull(entry.readyGeneration) {
            "Catalog request requires a READY generation"
        }
        check(
            entry.model.connectionState == PairedQuicHostConnectionState.READY &&
                entry.model.hostInfoProbeState ==
                PairedQuicHostInfoProbeState.AUTHENTICATED &&
                entry.model.appListState == PairedQuicAppListState.LOADING &&
                !entry.appListRequestInProgress &&
                entry.model.appListCorrelationId == null,
        ) {
            "Catalog request requires one idle authenticated paging slot"
        }
        entry.appListRequestInProgress = true
        return CatalogRequest(
            entry,
            attempt,
            handle,
            generation,
            cursor?.clone(),
        )
    }

    /**
     * Submit one strict GET_APP_LIST request and reconcile a response coalesced with the send.
     *
     * @param request Controller-owned immutable request reservation.
     */
    private fun queueAppListRequest(request: CatalogRequest) {
        var correlationId: Long? = null
        var handleToClose: StreamingSessionHandle? = null
        var nextRequest: CatalogRequest? = null
        var published: PairedQuicHostsModel? = null
        try {
            correlationId =
                try {
                    request.handle.sendGetAppListRequest(
                        request.cursor,
                        APP_LIST_PAGE_SIZE,
                    )
                } catch (_: RuntimeException) {
                    null
                }

            synchronized(lock) {
                if (!isCurrentLocked(request.entry, request.attempt) ||
                    request.entry.handle !== request.handle ||
                    request.entry.readyGeneration != request.generation ||
                    request.entry.model.connectionState !=
                    PairedQuicHostConnectionState.READY ||
                    request.entry.model.appListState != PairedQuicAppListState.LOADING ||
                    !request.entry.appListRequestInProgress
                ) {
                    return
                }
                request.entry.appListRequestInProgress = false
                if (correlationId == null) {
                    handleToClose = failAppListLocked(request.entry)
                } else {
                    request.entry.model =
                        request.entry.model.copy(
                            appListCorrelationId = correlationId,
                        )
                    val deferred = request.entry.deferredAppListResult
                    request.entry.deferredAppListResult = null
                    if (deferred != null) {
                        val outcome =
                            processAppListResultLocked(
                                request.entry,
                                request.attempt,
                                deferred,
                            )
                        handleToClose = outcome.handleToClose
                        nextRequest = outcome.nextRequest
                    }
                }
                published = rebuildModelLocked(loadFailed = false)
            }
        } finally {
            request.cursor?.let { Arrays.fill(it, 0.toByte()) }
        }
        closeHandle(handleToClose)
        published?.let(onModelChanged)
        nextRequest?.let(::queueAppListRequest)
    }

    /**
     * Consume one typed catalog page or status on its exact attempt and generation.
     *
     * <p>A result may be delivered synchronously before [queueAppListRequest] learns the locally
     * allocated correlation. Exactly one such bounded result is deferred.
     *
     * @param entry Entry captured by the runtime listener.
     * @param attempt Exact connection attempt.
     * @param event Typed page or failure status.
     */
    private fun handleAppListResult(
        entry: Entry,
        attempt: Long,
        event: StreamingSessionEvent,
    ) {
        var handleToClose: StreamingSessionHandle? = null
        var nextRequest: CatalogRequest? = null
        var published: PairedQuicHostsModel? = null
        synchronized(lock) {
            if (!isCurrentLocked(entry, attempt)) {
                return
            }
            if (entry.appListRequestInProgress &&
                entry.model.appListCorrelationId == null
            ) {
                if (entry.deferredAppListResult == null) {
                    entry.deferredAppListResult = event
                    return
                }
                handleToClose = failAppListLocked(entry)
                published = rebuildModelLocked(loadFailed = false)
            } else {
                val outcome =
                    processAppListResultLocked(
                        entry,
                        attempt,
                        event,
                    )
                handleToClose = outcome.handleToClose
                nextRequest = outcome.nextRequest
                published = rebuildModelLocked(loadFailed = false)
            }
        }
        closeHandle(handleToClose)
        published?.let(onModelChanged)
        nextRequest?.let(::queueAppListRequest)
    }

    /**
     * Apply one catalog result to hidden staging or a stable visible status.
     *
     * @param entry Current controller entry.
     * @param attempt Exact connection attempt.
     * @param event Typed page or failure status.
     * @return Detached failure handle and/or the next reserved page request.
     */
    private fun processAppListResultLocked(
        entry: Entry,
        attempt: Long,
        event: StreamingSessionEvent,
    ): CatalogOutcome {
        val eventHostId: String
        val eventGeneration: Long
        val eventCorrelationId: Long
        when (event) {
            is StreamingSessionEvent.AppListPageReceived -> {
                eventHostId = event.hostId
                eventGeneration = event.generation
                eventCorrelationId = event.page.correlationId
            }

            is StreamingSessionEvent.AppListRequestFailed -> {
                eventHostId = event.hostId
                eventGeneration = event.generation
                eventCorrelationId = event.correlationId
            }

            else -> return CatalogOutcome(handleToClose = failAppListLocked(entry))
        }

        val validContext =
            entry.model.connectionState == PairedQuicHostConnectionState.READY &&
                entry.model.hostInfoProbeState ==
                PairedQuicHostInfoProbeState.AUTHENTICATED &&
                entry.model.appListState == PairedQuicAppListState.LOADING &&
                entry.handle != null &&
                entry.readyGeneration == eventGeneration &&
                entry.model.hostId == eventHostId &&
                entry.model.appListCorrelationId == eventCorrelationId
        if (!validContext) {
            return CatalogOutcome(handleToClose = failAppListLocked(entry))
        }

        if (event is StreamingSessionEvent.AppListRequestFailed) {
            return processAppListFailureLocked(
                entry,
                attempt,
                event,
            )
        }
        return processAppListPageLocked(
            entry,
            attempt,
            (event as StreamingSessionEvent.AppListPageReceived).page,
        )
    }

    /**
     * Apply a canonical Host error without exposing staged partial pages.
     *
     * @param entry Current authenticated entry.
     * @param attempt Exact connection attempt.
     * @param event Correlated defined failure status.
     * @return Optional bounded conflict restart.
     */
    private fun processAppListFailureLocked(
        entry: Entry,
        attempt: Long,
        event: StreamingSessionEvent.AppListRequestFailed,
    ): CatalogOutcome {
        val completeApplications = entry.model.applications
        val nextConflictRestart = entry.appListConflictRestarts + 1
        clearAppListProgressLocked(entry)
        if (event.status == ProtocolV1FailureStatus.CONFLICT &&
            nextConflictRestart <= MAXIMUM_APP_LIST_CONFLICT_RESTARTS
        ) {
            entry.appListConflictRestarts = nextConflictRestart
            entry.model =
                entry.model.copy(
                    appListState = PairedQuicAppListState.LOADING,
                    appListCorrelationId = null,
                    appListFailureStatus = null,
                    applications = completeApplications,
                )
            return CatalogOutcome(
                nextRequest =
                    prepareAppListRequestLocked(
                        entry,
                        attempt,
                        cursor = null,
                    ),
            )
        }
        entry.model =
            entry.model.copy(
                appListState = PairedQuicAppListState.FAILED,
                appListCorrelationId = event.correlationId,
                appListFailureStatus = event.status,
                applications = completeApplications,
            )
        return CatalogOutcome()
    }

    /**
     * Validate and stage one page, publishing only after the final page succeeds.
     *
     * @param entry Current authenticated entry.
     * @param attempt Exact connection attempt.
     * @param page Strict per-page value from the shared codec.
     * @return Next page reservation, final completion, or detached protocol-failure handle.
     */
    private fun processAppListPageLocked(
        entry: Entry,
        attempt: Long,
        page: AppListPage,
    ): CatalogOutcome {
        if (entry.appListPageCount >= MAXIMUM_APP_LIST_PAGES ||
            page.applications.size > APP_LIST_PAGE_SIZE ||
            page.applications.size >
            MAXIMUM_APP_LIST_APPLICATIONS - entry.stagedApplications.size ||
            (page.hasNextPage && page.applications.isEmpty())
        ) {
            return CatalogOutcome(handleToClose = failAppListLocked(entry))
        }

        val newIds = HashSet<String>()
        var previousId = entry.lastStagedApplicationId?.clone()
        for (application in page.applications) {
            val currentId = application.copyApplicationIdUtf8()
            val valid =
                (previousId == null ||
                    compareApplicationIds(previousId, currentId) < 0) &&
                    !entry.stagedApplicationIds.contains(application.applicationId) &&
                    newIds.add(application.applicationId)
            previousId?.let { Arrays.fill(it, 0.toByte()) }
            if (!valid) {
                Arrays.fill(currentId, 0.toByte())
                return CatalogOutcome(handleToClose = failAppListLocked(entry))
            }
            previousId = currentId
        }

        val nextCursor = page.copyNextCursor()
        val cursorValid =
            nextCursor == null ||
                (entry.appListPageCount + 1 < MAXIMUM_APP_LIST_PAGES &&
                    entry.observedAppListCursors.none {
                        MessageDigest.isEqual(it, nextCursor)
                    })
        if (!cursorValid) {
            previousId?.let { Arrays.fill(it, 0.toByte()) }
            nextCursor?.let { Arrays.fill(it, 0.toByte()) }
            return CatalogOutcome(handleToClose = failAppListLocked(entry))
        }

        entry.lastStagedApplicationId?.let { Arrays.fill(it, 0.toByte()) }
        entry.lastStagedApplicationId = previousId
        entry.stagedApplications.addAll(page.applications)
        entry.stagedApplicationIds.addAll(newIds)
        entry.appListPageCount += 1
        entry.model =
            entry.model.copy(
                appListCorrelationId = null,
            )

        if (nextCursor != null) {
            entry.observedAppListCursors.add(nextCursor.clone())
            val request =
                prepareAppListRequestLocked(
                    entry,
                    attempt,
                    nextCursor,
                )
            Arrays.fill(nextCursor, 0.toByte())
            return CatalogOutcome(nextRequest = request)
        }

        val completed = entry.stagedApplications.toList()
        clearAppListProgressLocked(entry)
        entry.model =
            entry.model.copy(
                appListState = PairedQuicAppListState.COMPLETE,
                appListCorrelationId = page.correlationId,
                appListFailureStatus = null,
                applications = completed,
            )
        return CatalogOutcome()
    }

    /**
     * Fail one catalog protocol transaction closed while retaining the last complete catalog.
     *
     * @param entry Current entry.
     * @return Detached handle that must close outside [lock].
     */
    private fun failAppListLocked(entry: Entry): StreamingSessionHandle? {
        val handle = entry.handle
        entry.handle = null
        entry.readyGeneration = null
        entry.deferredHostInfo = null
        entry.deferredHostPings.clear()
        clearAppListProgressLocked(entry)
        clearDisplayCatalogProgressLocked(entry)
        entry.attempt = nextAttempt++
        entry.model =
            entry.model.copy(
                connectionState = PairedQuicHostConnectionState.FAILED,
                failure = PairedQuicHostFailure.APP_LIST_FAILED,
                transportFailure = StreamingConnectionFailure.PROTOCOL_FAILED,
                appListState = PairedQuicAppListState.FAILED,
                appListCorrelationId = null,
                appListFailureStatus = null,
            )
        return handle
    }

    /**
     * Discard hidden catalog staging and every controller-side request reservation.
     *
     * @param entry Entry whose partial catalog must never become visible.
     */
    private fun clearAppListProgressLocked(entry: Entry) {
        entry.appListRequestInProgress = false
        entry.deferredAppListResult = null
        entry.appListPageCount = 0
        entry.appListConflictRestarts = 0
        entry.stagedApplications.clear()
        entry.stagedApplicationIds.clear()
        for (cursor in entry.observedAppListCursors) {
            Arrays.fill(cursor, 0.toByte())
        }
        entry.observedAppListCursors.clear()
        entry.lastStagedApplicationId?.let { Arrays.fill(it, 0.toByte()) }
        entry.lastStagedApplicationId = null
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
        clearAppListProgressLocked(entry)
        clearDisplayCatalogProgressLocked(entry)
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
                appListState = PairedQuicAppListState.NOT_REQUESTED,
                appListCorrelationId = null,
                appListFailureStatus = null,
                applications = emptyList(),
                displayCatalogState = PairedQuicDisplayCatalogState.NOT_REQUESTED,
                displayCatalogCorrelationId = null,
                displayCatalogFailureStatus = null,
                displayCatalogRevision = null,
                displays = emptyList(),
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
        clearAppListProgressLocked(entry)
        clearDisplayCatalogProgressLocked(entry)
        entry.model =
            entry.model.copy(
                connectionState = PairedQuicHostConnectionState.FAILED,
                hostInfoProbeState = PairedQuicHostInfoProbeState.NOT_SENT,
                hostInfoCorrelationId = null,
                hostInfo = null,
                failure = failure,
                transportFailure = null,
                appListState = PairedQuicAppListState.NOT_REQUESTED,
                appListCorrelationId = null,
                appListFailureStatus = null,
                applications = emptyList(),
                displayCatalogState = PairedQuicDisplayCatalogState.NOT_REQUESTED,
                displayCatalogCorrelationId = null,
                displayCatalogFailureStatus = null,
                displayCatalogRevision = null,
                displays = emptyList(),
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
            clearAppListProgressLocked(entry)
            clearDisplayCatalogProgressLocked(entry)
            if (resetModels) {
                entry.model =
                    entry.model.copy(
                        connectionState = PairedQuicHostConnectionState.NOT_TESTED,
                        hostInfoProbeState = PairedQuicHostInfoProbeState.NOT_SENT,
                        hostInfoCorrelationId = null,
                        hostInfo = null,
                        failure = null,
                        transportFailure = null,
                        appListState = PairedQuicAppListState.NOT_REQUESTED,
                        appListCorrelationId = null,
                        appListFailureStatus = null,
                        applications = emptyList(),
                        displayCatalogState = PairedQuicDisplayCatalogState.NOT_REQUESTED,
                        displayCatalogCorrelationId = null,
                        displayCatalogFailureStatus = null,
                        displayCatalogRevision = null,
                        displays = emptyList(),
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
     * One controller-reserved strict catalog send performed outside [lock].
     *
     * @property entry Exact controller entry.
     * @property attempt Exact connection attempt.
     * @property handle Exact READY handle.
     * @property generation Exact READY transport generation.
     * @property cursor Privately owned continuation cursor, or `null` for the first page.
     */
    private data class CatalogRequest(
        val entry: Entry,
        val attempt: Long,
        val handle: StreamingSessionHandle,
        val generation: Long,
        val cursor: ByteArray?,
    )

    /**
     * One controller-reserved strict Display Catalog send performed outside [lock].
     *
     * @property entry Exact controller entry.
     * @property attempt Exact connection attempt.
     * @property handle Exact READY handle.
     * @property generation Exact READY transport generation.
     */
    private data class DisplayCatalogRequest(
        val entry: Entry,
        val attempt: Long,
        val handle: StreamingSessionHandle,
        val generation: Long,
    )

    /**
     * Locked catalog processing side effects that must run after releasing [lock].
     *
     * @property handleToClose Protocol-invalid catalog handle to close.
     * @property nextRequest Next page or conflict-restart request.
     */
    private data class CatalogOutcome(
        val handleToClose: StreamingSessionHandle? = null,
        val nextRequest: CatalogRequest? = null,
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

        /**
         * Compare canonical UTF-8 application identifiers as unsigned raw bytes.
         *
         * @param left First application identifier.
         * @param right Second application identifier.
         * @return Negative, zero, or positive according to raw byte order.
         */
        fun compareApplicationIds(
            left: ByteArray,
            right: ByteArray,
        ): Int {
            val commonSize = minOf(left.size, right.size)
            for (index in 0 until commonSize) {
                val comparison =
                    Integer.compare(
                        left[index].toInt() and 0xff,
                        right[index].toInt() and 0xff,
                    )
                if (comparison != 0) {
                    return comparison
                }
            }
            return Integer.compare(left.size, right.size)
        }

        const val HOST_ID_BYTES = 16
        const val MAXIMUM_DEFERRED_HOST_PINGS = 8
        const val APP_LIST_PAGE_SIZE = AppListPage.DEFAULT_MAXIMUM_ENTRIES
        const val MAXIMUM_APP_LIST_PAGES = 64
        const val MAXIMUM_APP_LIST_APPLICATIONS = 4_096
        const val MAXIMUM_APP_LIST_CONFLICT_RESTARTS = 2
    }
}
