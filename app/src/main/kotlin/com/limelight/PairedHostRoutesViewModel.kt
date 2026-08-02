package com.limelight

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Configuration-retained owner for one Paired Host's Route management state.
 *
 * <p>The [PairedHostRoutesController] remains Android-free and carries the exact Host identity
 * beside every mutation. This ViewModel only exposes immutable snapshots to the current Activity
 * instance and never retains a View or Context.
 *
 * @param hostId Canonical lowercase UUID of the selected Paired Host.
 * @param gateway Application-owned Route persistence boundary.
 */
internal class PairedHostRoutesViewModel(
    hostId: String,
    gateway: PairedHostRoutesGateway,
) : ViewModel() {
    private val mutableModels =
        MutableStateFlow(
            PairedHostRoutesModel(
                routes = emptyList(),
                loadFailed = false,
                operationError = null,
            ),
        )
    private val controller =
        PairedHostRoutesController(hostId, gateway) { model ->
            mutableModels.value = model
        }

    /** Most recent immutable Route Set snapshot. */
    val models: StateFlow<PairedHostRoutesModel> = mutableModels.asStateFlow()

    /** Load or reload the authoritative Route Set. */
    fun refresh(): Boolean = controller.refresh()

    /** Validate and append one manually entered Route. */
    fun addRoute(draft: PairedHostRouteDraft): PairedHostRouteEditResult = controller.addRoute(draft)

    /** Validate and update one stable Route. */
    fun updateRoute(
        routeId: Long,
        draft: PairedHostRouteDraft,
    ): PairedHostRouteEditResult = controller.updateRoute(routeId, draft)

    /** Enable or disable one stable Route. */
    fun setRouteEnabled(
        routeId: Long,
        enabled: Boolean,
    ): Boolean = controller.setRouteEnabled(routeId, enabled)

    /** Move one stable Route exactly one position in explicit preference order. */
    fun moveRoute(
        routeId: Long,
        move: PairedHostRouteMove,
    ): Boolean = controller.moveRoute(routeId, move)

    /** Delete one stable Route from this exact Paired Host. */
    fun deleteRoute(routeId: Long): Boolean = controller.deleteRoute(routeId)

    /** Clear the most recent operation banner. */
    fun clearOperationError() = controller.clearOperationError()

    /** Erase controller-retained identity bytes when the Route scope is discarded. */
    override fun onCleared() {
        controller.close()
    }
}

/**
 * Create one exact [PairedHostRoutesViewModel] with its Host identity and runtime gateway.
 *
 * @property hostId Canonical lowercase UUID selected by the host directory.
 * @property gateway Process-runtime Route persistence boundary.
 */
internal class PairedHostRoutesViewModelFactory(
    private val hostId: String,
    private val gateway: PairedHostRoutesGateway,
) : ViewModelProvider.Factory {
    /** Create only the supported Route management ViewModel type. */
    override fun <T : ViewModel> create(modelClass: Class<T>): T {
        require(modelClass.isAssignableFrom(PairedHostRoutesViewModel::class.java)) {
            "Unsupported ViewModel type: ${modelClass.name}"
        }
        @Suppress("UNCHECKED_CAST")
        return PairedHostRoutesViewModel(hostId, gateway) as T
    }
}
