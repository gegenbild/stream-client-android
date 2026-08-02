package com.limelight

import com.limelight.nvstream.quic.HostRouteLocator
import com.limelight.nvstream.quic.HostRouteLocatorKind
import com.limelight.nvstream.quic.HostRouteSource
import com.limelight.nvstream.quic.HostSecurityStore
import com.limelight.nvstream.quic.PairedHostRoute
import com.limelight.nvstream.quic.QuicSecurityRuntime
import java.io.Closeable
import java.nio.ByteBuffer
import java.util.Arrays
import java.util.UUID

/**
 * User-editable fields for one Paired Host Route.
 *
 * <p>The owning Host identity and stable Route ID are deliberately absent. Editing connection
 * coordinates can therefore never mutate or substitute the cryptographic Host identity.
 *
 * @property address DNS name, IPv4 address, or non-link-local IPv6 address entered by the user.
 * @property port UDP port text entered by the user.
 * @property label Optional presentation-only label entered by the user.
 * @property enabled Whether new connection orchestration may attempt this Route.
 */
internal data class PairedHostRouteDraft(
    val address: String,
    val port: String,
    val label: String,
    val enabled: Boolean,
)

/** User-editable field that failed local domain validation. */
internal enum class PairedHostRouteField {
    /** DNS name or numeric IP address. */
    ADDRESS,

    /** Per-Route UDP port. */
    PORT,

    /** Optional display label. */
    LABEL,
}

/** Stable presentation category for a failed Route operation. */
internal enum class PairedHostRouteOperationError {
    /** Durable Routes could not be loaded. */
    LOAD_FAILED,

    /** A create or edit mutation failed at the application-owned store boundary. */
    SAVE_FAILED,

    /** The authoritative Route Set rejected another member at its fixed bound. */
    ROUTE_LIMIT_REACHED,

    /** The exact canonical locator and UDP port already belong to this Host. */
    DUPLICATE_ROUTE,

    /** A Route changed or disappeared after the displayed snapshot was published. */
    STALE_ROUTE,

    /** An enable or disable mutation failed. */
    STATUS_FAILED,

    /** An explicit priority mutation failed. */
    REORDER_FAILED,

    /** A delete mutation failed. */
    DELETE_FAILED,
}

/**
 * Immutable Route row rendered by the Route management surface.
 *
 * @property routeId Stable installation-local Route ID.
 * @property address Canonical DNS name or numeric IP address.
 * @property locatorKind Typed address family produced by the domain parser.
 * @property port Route-specific UDP port.
 * @property enabled Whether connection orchestration may attempt this Route.
 * @property priority Zero-based explicit preference order.
 * @property label Optional user-facing label.
 * @property source Durable provenance.
 * @property lastReadyAtEpochMillis Latest authenticated READY observation, if any.
 * @property readySequence Positive Host-local READY order, if authenticated on this Route.
 * @property coordinateGeneration Generation binding in-flight attempts to exact coordinates.
 * @property editRevision Optimistic-concurrency revision for user-editable fields.
 */
internal data class PairedHostRouteModel(
    val routeId: Long,
    val address: String,
    val locatorKind: HostRouteLocatorKind,
    val port: Int,
    val enabled: Boolean,
    val priority: Int,
    val label: String?,
    val source: HostRouteSource,
    val lastReadyAtEpochMillis: Long?,
    val readySequence: Long?,
    val coordinateGeneration: Long,
    val editRevision: Long,
)

/**
 * Complete immutable Route management snapshot for one cryptographic Paired Host.
 *
 * @property routes Authoritative Route order from highest to lowest preference.
 * @property loadFailed Whether no authoritative Route snapshot could be loaded.
 * @property operationError Most recent non-validation mutation failure, if any.
 */
internal data class PairedHostRoutesModel(
    val routes: List<PairedHostRouteModel>,
    val loadFailed: Boolean,
    val operationError: PairedHostRouteOperationError?,
) {
    /** Whether the fixed Route Set has room for another distinct Route. */
    val canAddRoute: Boolean
        get() = routes.size < HostSecurityStore.MAXIMUM_ROUTES_PER_HOST
}

/** Typed result of one create or edit request. */
internal sealed class PairedHostRouteEditResult {
    /**
     * The authoritative store accepted the Route mutation.
     *
     * @property routeId Stable ID of the created or edited Route.
     */
    data class Succeeded(
        val routeId: Long,
    ) : PairedHostRouteEditResult()

    /**
     * User-entered fields failed side-effect-free validation.
     *
     * @property fields Every invalid field in deterministic form order.
     */
    data class Invalid(
        val fields: Set<PairedHostRouteField>,
    ) : PairedHostRouteEditResult()

    /**
     * The authoritative store rejected or could not persist the mutation.
     *
     * @property error Stable presentation category.
     */
    data class Failed(
        val error: PairedHostRouteOperationError,
    ) : PairedHostRouteEditResult()
}

/** Direction of one explicit Route priority move. */
internal enum class PairedHostRouteMove {
    /** Move one position toward highest preference. */
    UP,

    /** Move one position toward lowest preference. */
    DOWN,
}

/**
 * Narrow application-owned persistence boundary for Route management.
 *
 * <p>Every method receives the exact cryptographic Host ID separately from mutable Route fields.
 * The production implementation delegates to the process-owned [com.limelight.nvstream.quic.QuicSecurityRuntime];
 * an Activity never constructs or owns a Host security store.
 */
internal interface PairedHostRoutesGateway {
    /** Load every Route owned by [hostId] in explicit priority order. */
    fun loadRoutes(hostId: ByteArray): List<PairedHostRoute>

    /** Append one manually entered Route to [hostId]. */
    fun addRoute(
        hostId: ByteArray,
        address: String,
        port: Int,
        enabled: Boolean,
        label: String?,
    ): PairedHostRoute

    /**
     * Update mutable fields of [routeId] without changing its owner or stable identity.
     *
     * <p>Changing canonical coordinates clears READY history and records manual provenance;
     * label-only and enabled-only updates preserve both.
     */
    fun updateRoute(
        hostId: ByteArray,
        routeId: Long,
        expectedEditRevision: Long,
        address: String,
        port: Int,
        enabled: Boolean,
        label: String?,
    ): PairedHostRoute

    /** Change only enabled state using the exact displayed edit revision. */
    fun setRouteEnabled(
        hostId: ByteArray,
        routeId: Long,
        expectedEditRevision: Long,
        enabled: Boolean,
    ): PairedHostRoute

    /** Replace the complete explicit priority order for [hostId]. */
    fun reorderRoutes(
        hostId: ByteArray,
        orderedRouteIds: List<Long>,
    ): List<PairedHostRoute>

    /** Delete [routeId] only when it belongs to [hostId]. */
    fun deleteRoute(
        hostId: ByteArray,
        routeId: Long,
        expectedEditRevision: Long,
    ): Boolean
}

/**
 * Production [PairedHostRoutesGateway] backed by the application-owned security runtime.
 *
 * @property runtime Process-level owner of the Host store and Route mutations.
 */
internal class RuntimePairedHostRoutesGateway(
    private val runtime: QuicSecurityRuntime,
) : PairedHostRoutesGateway {
    override fun loadRoutes(hostId: ByteArray): List<PairedHostRoute> = runtime.listPairedHostRoutes(hostId)

    override fun addRoute(
        hostId: ByteArray,
        address: String,
        port: Int,
        enabled: Boolean,
        label: String?,
    ): PairedHostRoute = runtime.addPairedHostRoute(hostId, address, port, enabled, label)

    override fun updateRoute(
        hostId: ByteArray,
        routeId: Long,
        expectedEditRevision: Long,
        address: String,
        port: Int,
        enabled: Boolean,
        label: String?,
    ): PairedHostRoute =
        runtime.updatePairedHostRoute(
            hostId,
            routeId,
            expectedEditRevision,
            address,
            port,
            enabled,
            label,
        )

    override fun setRouteEnabled(
        hostId: ByteArray,
        routeId: Long,
        expectedEditRevision: Long,
        enabled: Boolean,
    ): PairedHostRoute =
        runtime.setPairedHostRouteEnabled(
            hostId,
            routeId,
            expectedEditRevision,
            enabled,
        )

    override fun reorderRoutes(
        hostId: ByteArray,
        orderedRouteIds: List<Long>,
    ): List<PairedHostRoute> = runtime.reorderPairedHostRoutes(hostId, orderedRouteIds)

    override fun deleteRoute(
        hostId: ByteArray,
        routeId: Long,
        expectedEditRevision: Long,
    ): Boolean = runtime.deletePairedHostRoute(hostId, routeId, expectedEditRevision)
}

/**
 * Android-free serializer for editing the Route Set of one exact Paired Host.
 *
 * <p>User-entered locators are canonicalized exclusively by [HostRouteLocator]. The controller
 * carries the original Host ID beside every gateway operation, verifies the owner of every
 * returned Route, and never exposes an operation capable of changing Host identity. Store calls
 * are serialized and model callbacks occur outside controller locks.
 *
 * @param hostId Canonical lowercase UUID of the exact Paired Host.
 * @param gateway Application-owned persistence boundary.
 * @param onModelChanged Observer for immutable authoritative snapshots.
 */
internal class PairedHostRoutesController(
    hostId: String,
    private val gateway: PairedHostRoutesGateway,
    private val onModelChanged: (PairedHostRoutesModel) -> Unit,
) : Closeable {
    private sealed class DraftValidation {
        data class Valid(
            val draft: ValidatedDraft,
        ) : DraftValidation()

        data class Invalid(
            val fields: Set<PairedHostRouteField>,
        ) : DraftValidation()
    }

    private data class ValidatedDraft(
        val address: String,
        val port: Int,
        val label: String?,
        val enabled: Boolean,
    )

    private val operationLock = Any()
    private val retainedHostId = parseHostId(hostId)
    private var closed = false
    private var currentModel =
        PairedHostRoutesModel(
            routes = emptyList(),
            loadFailed = false,
            operationError = null,
        )

    /** Most recently published immutable snapshot. */
    val model: PairedHostRoutesModel
        get() = synchronized(operationLock) { currentModel }

    /** Load or reload the authoritative Route Set. */
    fun refresh(): Boolean {
        val published =
            synchronized(operationLock) {
                if (closed) {
                    return false
                }
                try {
                    publishRoutesLocked(callWithHostId(gateway::loadRoutes))
                } catch (_: RuntimeException) {
                    currentModel
                        .copy(
                            loadFailed = currentModel.routes.isEmpty(),
                            operationError = PairedHostRouteOperationError.LOAD_FAILED,
                        ).also { currentModel = it }
                }
            }
        onModelChanged(published)
        return !published.loadFailed &&
            published.operationError != PairedHostRouteOperationError.LOAD_FAILED
    }

    /**
     * Validate and append one manual Route.
     *
     * @param draft User-entered mutable fields.
     * @return Typed validation or persistence result.
     */
    fun addRoute(draft: PairedHostRouteDraft): PairedHostRouteEditResult {
        val validation = validateDraft(draft)
        if (validation is DraftValidation.Invalid) {
            return PairedHostRouteEditResult.Invalid(validation.fields)
        }
        val input = (validation as DraftValidation.Valid).draft
        var published: PairedHostRoutesModel? = null
        val result =
            synchronized(operationLock) {
                if (closed) {
                    return@synchronized PairedHostRouteEditResult.Failed(
                        PairedHostRouteOperationError.SAVE_FAILED,
                    )
                }
                if (
                    currentModel.routes.any { route ->
                        route.address == input.address && route.port == input.port
                    }
                ) {
                    published =
                        publishErrorLocked(PairedHostRouteOperationError.DUPLICATE_ROUTE)
                    return@synchronized PairedHostRouteEditResult.Failed(
                        PairedHostRouteOperationError.DUPLICATE_ROUTE,
                    )
                }
                try {
                    val route =
                        callWithHostId { exactHostId ->
                            gateway.addRoute(
                                exactHostId,
                                input.address,
                                input.port,
                                input.enabled,
                                input.label,
                            )
                        }
                    requireOwnedRoute(route)
                    if (route.enabled != input.enabled || route.label != input.label) {
                        published =
                            publishErrorLocked(PairedHostRouteOperationError.DUPLICATE_ROUTE)
                        return@synchronized PairedHostRouteEditResult.Failed(
                            PairedHostRouteOperationError.DUPLICATE_ROUTE,
                        )
                    }
                    val updated =
                        currentModel.routes
                            .filterNot { it.routeId == route.routeId }
                            .plus(route.toModel(route.priority))
                            .sortedWith(ROUTE_ORDER)
                            .mapIndexed { priority, model -> model.copy(priority = priority) }
                    published = publishModelsLocked(updated)
                    PairedHostRouteEditResult.Succeeded(route.routeId)
                } catch (failure: RuntimeException) {
                    val error =
                        if (
                            currentModel.routes.size >=
                            HostSecurityStore.MAXIMUM_ROUTES_PER_HOST
                        ) {
                            PairedHostRouteOperationError.ROUTE_LIMIT_REACHED
                        } else {
                            PairedHostRouteOperationError.SAVE_FAILED
                        }
                    published = publishErrorLocked(error)
                    PairedHostRouteEditResult.Failed(error)
                }
            }
        published?.let(onModelChanged)
        return result
    }

    /**
     * Validate and update one stable Route without changing its Host owner.
     *
     * <p>The authoritative gateway binds READY history to exact coordinates. A locator or port
     * edit therefore publishes cleared history and manual provenance, while presentation or status
     * edits preserve them.
     *
     * @param routeId Stable ID from the current model.
     * @param draft User-entered mutable fields.
     * @return Typed validation or persistence result.
     */
    fun updateRoute(
        routeId: Long,
        draft: PairedHostRouteDraft,
    ): PairedHostRouteEditResult {
        val validation = validateDraft(draft)
        if (validation is DraftValidation.Invalid) {
            return PairedHostRouteEditResult.Invalid(validation.fields)
        }
        val input = (validation as DraftValidation.Valid).draft
        var published: PairedHostRoutesModel? = null
        val result =
            synchronized(operationLock) {
                if (closed) {
                    return@synchronized PairedHostRouteEditResult.Failed(
                        PairedHostRouteOperationError.SAVE_FAILED,
                    )
                }
                val existing = currentModel.routes.firstOrNull { it.routeId == routeId }
                if (existing == null) {
                    published = publishErrorLocked(PairedHostRouteOperationError.STALE_ROUTE)
                    return@synchronized PairedHostRouteEditResult.Failed(
                        PairedHostRouteOperationError.STALE_ROUTE,
                    )
                }
                try {
                    val route =
                        callWithHostId { exactHostId ->
                            gateway.updateRoute(
                                exactHostId,
                                routeId,
                                existing.editRevision,
                                input.address,
                                input.port,
                                input.enabled,
                                input.label,
                            )
                        }
                    requireOwnedRoute(route)
                    check(route.routeId == routeId) {
                        "Route update changed its stable Route ID"
                    }
                    val updated =
                        currentModel.routes.map { model ->
                            if (model.routeId == routeId) {
                                route.toModel(existing.priority)
                            } else {
                                model
                            }
                        }
                    published = publishModelsLocked(updated)
                    PairedHostRouteEditResult.Succeeded(route.routeId)
                } catch (_: HostSecurityStore.StaleRouteRevisionException) {
                    published = reloadStaleRouteLocked()
                    PairedHostRouteEditResult.Failed(PairedHostRouteOperationError.STALE_ROUTE)
                } catch (_: RuntimeException) {
                    published = publishErrorLocked(PairedHostRouteOperationError.SAVE_FAILED)
                    PairedHostRouteEditResult.Failed(PairedHostRouteOperationError.SAVE_FAILED)
                }
            }
        published?.let(onModelChanged)
        return result
    }

    /**
     * Enable or disable one Route through a column-level optimistic mutation.
     *
     * @param routeId Stable ID from the current model.
     * @param enabled Requested attempt state.
     * @return Whether the authoritative store accepted the mutation.
     */
    fun setRouteEnabled(
        routeId: Long,
        enabled: Boolean,
    ): Boolean {
        var published: PairedHostRoutesModel? = null
        val succeeded =
            synchronized(operationLock) {
                if (closed) {
                    return@synchronized false
                }
                val route = currentModel.routes.firstOrNull { it.routeId == routeId }
                if (route == null) {
                    published = publishErrorLocked(PairedHostRouteOperationError.STALE_ROUTE)
                    return@synchronized false
                }
                if (route.enabled == enabled) {
                    return@synchronized true
                }
                try {
                    val updated =
                        callWithHostId { exactHostId ->
                            gateway.setRouteEnabled(
                                exactHostId,
                                routeId,
                                route.editRevision,
                                enabled,
                            )
                        }
                    requireOwnedRoute(updated)
                    check(updated.routeId == routeId) {
                        "Route status update changed its stable Route ID"
                    }
                    published =
                        publishModelsLocked(
                            currentModel.routes.map { model ->
                                if (model.routeId == routeId) {
                                    updated.toModel(model.priority)
                                } else {
                                    model
                                }
                            },
                        )
                    true
                } catch (_: HostSecurityStore.StaleRouteRevisionException) {
                    published = reloadStaleRouteLocked()
                    false
                } catch (_: RuntimeException) {
                    published = publishErrorLocked(PairedHostRouteOperationError.STATUS_FAILED)
                    false
                }
            }
        published?.let(onModelChanged)
        return succeeded
    }

    /**
     * Move one Route exactly one position in the explicit preference order.
     *
     * @param routeId Stable ID from the current model.
     * @param move Requested direction.
     * @return Whether a reorder was required and accepted.
     */
    fun moveRoute(
        routeId: Long,
        move: PairedHostRouteMove,
    ): Boolean {
        var published: PairedHostRoutesModel? = null
        val succeeded =
            synchronized(operationLock) {
                if (closed) {
                    return@synchronized false
                }
                val currentIndex = currentModel.routes.indexOfFirst { it.routeId == routeId }
                if (currentIndex < 0) {
                    published = publishErrorLocked(PairedHostRouteOperationError.STALE_ROUTE)
                    return@synchronized false
                }
                val targetIndex =
                    when (move) {
                        PairedHostRouteMove.UP -> currentIndex - 1
                        PairedHostRouteMove.DOWN -> currentIndex + 1
                    }
                if (targetIndex !in currentModel.routes.indices) {
                    return@synchronized false
                }
                val routeIds = currentModel.routes.map(PairedHostRouteModel::routeId).toMutableList()
                val moved = routeIds.removeAt(currentIndex)
                routeIds.add(targetIndex, moved)
                try {
                    val reordered =
                        callWithHostId { exactHostId ->
                            gateway.reorderRoutes(exactHostId, routeIds)
                        }
                    published = publishRoutesLocked(reordered)
                    true
                } catch (_: RuntimeException) {
                    published = publishErrorLocked(PairedHostRouteOperationError.REORDER_FAILED)
                    false
                }
            }
        published?.let(onModelChanged)
        return succeeded
    }

    /**
     * Delete one stable Route from the exact owning Host.
     *
     * @param routeId Stable ID from the current model.
     * @return Whether the authoritative store deleted the Route.
     */
    fun deleteRoute(routeId: Long): Boolean {
        var published: PairedHostRoutesModel? = null
        val succeeded =
            synchronized(operationLock) {
                if (closed) {
                    return@synchronized false
                }
                val existing = currentModel.routes.firstOrNull { it.routeId == routeId }
                if (existing == null) {
                    published = publishErrorLocked(PairedHostRouteOperationError.STALE_ROUTE)
                    return@synchronized false
                }
                try {
                    val deleted =
                        callWithHostId { exactHostId ->
                            gateway.deleteRoute(
                                exactHostId,
                                routeId,
                                existing.editRevision,
                            )
                        }
                    if (!deleted) {
                        published = reloadStaleRouteLocked()
                        return@synchronized false
                    }
                    val remaining =
                        currentModel.routes
                            .filterNot { it.routeId == routeId }
                            .mapIndexed { priority, route -> route.copy(priority = priority) }
                    published = publishModelsLocked(remaining)
                    true
                } catch (_: HostSecurityStore.StaleRouteRevisionException) {
                    published = reloadStaleRouteLocked()
                    false
                } catch (_: RuntimeException) {
                    published = publishErrorLocked(PairedHostRouteOperationError.DELETE_FAILED)
                    false
                }
            }
        published?.let(onModelChanged)
        return succeeded
    }

    /** Clear the most recent operation banner without mutating Route state. */
    fun clearOperationError() {
        val published =
            synchronized(operationLock) {
                if (closed || currentModel.operationError == null) {
                    return
                }
                currentModel.copy(operationError = null).also { currentModel = it }
            }
        onModelChanged(published)
    }

    /** Erase retained Host ID bytes and reject every subsequent operation. */
    override fun close() {
        synchronized(operationLock) {
            if (closed) {
                return
            }
            closed = true
            Arrays.fill(retainedHostId, 0.toByte())
        }
    }

    private fun validateDraft(draft: PairedHostRouteDraft): DraftValidation {
        val invalid = linkedSetOf<PairedHostRouteField>()
        val address = draft.address.trim()
        val locator =
            try {
                HostRouteLocator.parse(address)
            } catch (_: IllegalArgumentException) {
                invalid.add(PairedHostRouteField.ADDRESS)
                null
            }
        val port = draft.port.trim().toIntOrNull()
        if (port == null || port !in MINIMUM_PORT..MAXIMUM_PORT) {
            invalid.add(PairedHostRouteField.PORT)
        }
        val label = draft.label.trim().ifEmpty { null }
        if (
            label != null &&
            (
                label.length > MAXIMUM_LABEL_CHARACTERS ||
                    label.any { character -> character == '\u0000' || character.isISOControl() }
            )
        ) {
            invalid.add(PairedHostRouteField.LABEL)
        }
        if (invalid.isNotEmpty()) {
            return DraftValidation.Invalid(java.util.Collections.unmodifiableSet(invalid))
        }
        return DraftValidation.Valid(
            ValidatedDraft(
                checkNotNull(locator).value,
                checkNotNull(port),
                label,
                draft.enabled,
            ),
        )
    }

    private fun publishRoutesLocked(routes: List<PairedHostRoute>): PairedHostRoutesModel {
        val models =
            routes
                .onEach(::requireOwnedRoute)
                .sortedWith(compareBy(PairedHostRoute::priority, PairedHostRoute::routeId))
                .mapIndexed { priority, route -> route.toModel(priority) }
        check(models.map(PairedHostRouteModel::routeId).toSet().size == models.size) {
            "Route directory returned duplicate stable Route IDs"
        }
        check(models.size <= HostSecurityStore.MAXIMUM_ROUTES_PER_HOST) {
            "Route directory exceeded the fixed Route Set bound"
        }
        return publishModelsLocked(models)
    }

    private fun publishModelsLocked(routes: List<PairedHostRouteModel>): PairedHostRoutesModel =
        PairedHostRoutesModel(
            routes = java.util.Collections.unmodifiableList(routes.toList()),
            loadFailed = false,
            operationError = null,
        ).also { currentModel = it }

    private fun publishErrorLocked(error: PairedHostRouteOperationError): PairedHostRoutesModel =
        currentModel.copy(operationError = error).also { currentModel = it }

    private fun reloadStaleRouteLocked(): PairedHostRoutesModel {
        try {
            publishRoutesLocked(callWithHostId(gateway::loadRoutes))
        } catch (_: RuntimeException) {
            // Keep the last complete snapshot while still surfacing the stale mutation.
        }
        return publishErrorLocked(PairedHostRouteOperationError.STALE_ROUTE)
    }

    private fun requireOwnedRoute(route: PairedHostRoute) {
        val owner = route.hostId
        try {
            check(owner.contentEquals(retainedHostId)) {
                "Route directory returned a Route owned by another Host"
            }
        } finally {
            Arrays.fill(owner, 0.toByte())
        }
    }

    private fun <T> callWithHostId(block: (ByteArray) -> T): T {
        val exactHostId = retainedHostId.clone()
        return try {
            block(exactHostId)
        } finally {
            Arrays.fill(exactHostId, 0.toByte())
        }
    }

    private fun PairedHostRoute.toModel(priority: Int): PairedHostRouteModel =
        PairedHostRouteModel(
            routeId = routeId,
            address = routeHost,
            locatorKind = locatorKind,
            port = quicPort,
            enabled = enabled,
            priority = priority,
            label = label,
            source = source,
            lastReadyAtEpochMillis = lastReadyAtEpochMillis,
            readySequence = readySequence,
            coordinateGeneration = coordinateGeneration,
            editRevision = editRevision,
        )

    private companion object {
        val ROUTE_ORDER =
            compareBy<PairedHostRouteModel>(PairedHostRouteModel::priority)
                .thenBy(PairedHostRouteModel::routeId)

        /** Parse only canonical lowercase UUID text into exact network-order bytes. */
        fun parseHostId(hostId: String): ByteArray {
            val parsed = UUID.fromString(hostId)
            require(parsed.toString() == hostId) {
                "hostId must use canonical lowercase UUID spelling"
            }
            return ByteBuffer
                .allocate(HOST_ID_BYTES)
                .putLong(parsed.mostSignificantBits)
                .putLong(parsed.leastSignificantBits)
                .array()
        }

        const val HOST_ID_BYTES = 16
        const val MINIMUM_PORT = 1
        const val MAXIMUM_PORT = 65_535
        const val MAXIMUM_LABEL_CHARACTERS = 64
    }
}
