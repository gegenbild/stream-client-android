package com.limelight

import com.limelight.nvstream.jni.ProtocolV1Bridge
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
 * Local queue result for the one canonical empty PING request sent after admission.
 */
internal enum class PairedQuicHostPingState {
    /** No PING has been attempted because the connection is not READY. */
    NOT_SENT,

    /** The READY handle accepted the request into its bounded local send queue. */
    ACCEPTED_LOCALLY,

    /** The READY handle rejected the request before native completion. */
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
}

/**
 * Immutable UI model for one paired QUIC Host.
 *
 * @property hostId Canonical cryptographic Host UUID.
 * @property routeHost Current durable canonical routing host.
 * @property quicPort Current durable QUIC UDP port.
 * @property connectionState Current authenticated connection-test state.
 * @property pingState Local canonical empty-PING queue result.
 * @property pingCorrelationId Correlation ID allocated locally when [pingState] is
 * [PairedQuicHostPingState.ACCEPTED_LOCALLY].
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
    val pingState: PairedQuicHostPingState,
    val pingCorrelationId: Long?,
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
 * <p>Exactly one canonical empty PING request is queued after a session reaches READY. A non-null
 * correlation ID means only that the bounded local send path accepted the request; it is never
 * represented as a Host response or a media-stream result.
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
        var pingAttempted = false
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
                                PairedQuicHostPingState.NOT_SENT,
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
            entry.pingAttempted = false
            entry.model =
                entry.model.copy(
                    connectionState = PairedQuicHostConnectionState.STARTING,
                    pingState = PairedQuicHostPingState.NOT_SENT,
                    pingCorrelationId = null,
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
        if (event !is StreamingSessionEvent.StateChanged) {
            return
        }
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
                                connectionState = PairedQuicHostConnectionState.STARTING,
                            )
                    }

                    StreamingSessionState.READY -> {
                        entry.model =
                            entry.model.copy(
                                connectionState = PairedQuicHostConnectionState.READY,
                                failure = null,
                                transportFailure = null,
                            )
                        if (!entry.pingAttempted && entry.handle != null) {
                            entry.pingAttempted = true
                            handleToProbe = entry.handle
                        }
                    }

                    StreamingSessionState.FAILED -> {
                        entry.handle = null
                        entry.model =
                            entry.model.copy(
                                connectionState = PairedQuicHostConnectionState.FAILED,
                                pingState = PairedQuicHostPingState.NOT_SENT,
                                pingCorrelationId = null,
                                failure = PairedQuicHostFailure.SESSION_FAILED,
                                transportFailure = event.snapshot.failure,
                            )
                    }

                    StreamingSessionState.CLOSED -> {
                        entry.handle = null
                        entry.model =
                            entry.model.copy(
                                connectionState = PairedQuicHostConnectionState.FAILED,
                                pingState = PairedQuicHostPingState.NOT_SENT,
                                pingCorrelationId = null,
                                failure = PairedQuicHostFailure.SESSION_CLOSED,
                                transportFailure = null,
                            )
                    }
                }
                rebuildModelLocked(loadFailed = false)
            }
        onModelChanged(published)
        handleToProbe?.let {
            queueEmptyPing(entry, attempt, it)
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
                        if (
                            entry.model.connectionState == PairedQuicHostConnectionState.READY &&
                            !entry.pingAttempted
                        ) {
                            entry.pingAttempted = true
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
            queueEmptyPing(entry, attempt, it)
        }
    }

    /**
     * Queue exactly one canonical empty protocol-v1 PING request.
     *
     * @param entry Controller entry captured by the attempt.
     * @param attempt Monotonic attempt identifier.
     * @param handle READY handle owned by [entry].
     */
    private fun queueEmptyPing(
        entry: Entry,
        attempt: Long,
        handle: StreamingSessionHandle,
    ) {
        val correlationId =
            try {
                handle.sendControlRequest(
                    ProtocolV1Bridge.MESSAGE_PING,
                    ByteArray(0),
                )
            } catch (_: RuntimeException) {
                null
            }
        val published =
            synchronized(lock) {
                if (
                    !isCurrentLocked(entry, attempt) ||
                    entry.handle !== handle ||
                    entry.model.connectionState != PairedQuicHostConnectionState.READY
                ) {
                    return
                }
                entry.model =
                    entry.model.copy(
                        pingState =
                            if (correlationId != null) {
                                PairedQuicHostPingState.ACCEPTED_LOCALLY
                            } else {
                                PairedQuicHostPingState.REJECTED_LOCALLY
                            },
                        pingCorrelationId = correlationId,
                    )
                rebuildModelLocked(loadFailed = false)
            }
        onModelChanged(published)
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
        entry.model =
            entry.model.copy(
                connectionState = PairedQuicHostConnectionState.FAILED,
                pingState = PairedQuicHostPingState.NOT_SENT,
                pingCorrelationId = null,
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
            entry.pingAttempted = false
            if (resetModels) {
                entry.model =
                    entry.model.copy(
                        connectionState = PairedQuicHostConnectionState.NOT_TESTED,
                        pingState = PairedQuicHostPingState.NOT_SENT,
                        pingCorrelationId = null,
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
    }
}
