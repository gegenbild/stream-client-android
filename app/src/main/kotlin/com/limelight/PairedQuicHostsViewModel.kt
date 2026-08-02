package com.limelight

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Configuration-retained state and connection owner for the Screen Picker.
 *
 * <p>This owner deliberately contains no Activity, View, Context, or coroutine-based transport
 * work. The Android-free [PairedQuicHostsController] remains the sole serializer for Picker
 * Connection handles and protocol callbacks, while [models] provides a thread-safe immutable
 * snapshot stream for whichever Activity instance is currently started.
 *
 * @param gateway Process-runtime boundary used to construct the controller.
 */
internal class PairedQuicHostsViewModel(
    gateway: PairedQuicHostsGateway,
) : ViewModel() {
    private val visibilityLock = Any()
    private val mutableModels =
        MutableStateFlow(PairedQuicHostsModel(emptyList(), loadFailed = false))
    private val controller =
        PairedQuicHostsController(gateway) { model ->
            mutableModels.value = model
        }
    private var foregroundRetained = false

    /**
     * Most recent immutable Screen Picker model.
     *
     * <p>Native callbacks may publish from a transport thread. [StateFlow] safely retains the
     * newest value without retaining an obsolete Activity or View hierarchy.
     */
    val models: StateFlow<PairedQuicHostsModel> = mutableModels.asStateFlow()

    /**
     * Enter the foreground and refresh once for a new visible lifecycle.
     *
     * <p>A replacement Activity created for a configuration change reuses this ViewModel and
     * therefore does not close, duplicate, or refresh its existing Picker Connection.
     */
    fun enterForeground() {
        val shouldRefresh =
            synchronized(visibilityLock) {
                if (foregroundRetained) {
                    false
                } else {
                    foregroundRetained = true
                    true
                }
            }
        if (shouldRefresh) {
            controller.refresh()
        }
    }

    /**
     * Leave the foreground and close Picker Connections unless Android is replacing the Activity.
     *
     * @param retainForConfigurationChange Whether the current Activity is being replaced for a
     * configuration change and the next instance will reuse this ViewModel.
     */
    fun leaveForeground(retainForConfigurationChange: Boolean) {
        if (retainForConfigurationChange) {
            return
        }
        val shouldStop =
            synchronized(visibilityLock) {
                if (!foregroundRetained) {
                    false
                } else {
                    foregroundRetained = false
                    true
                }
            }
        if (shouldStop) {
            controller.stop()
        }
    }

    /**
     * Reload the durable Paired Host directory on explicit user request.
     */
    fun refresh() {
        controller.refresh()
    }

    /**
     * Start or restart the Picker Connection for one exact Paired Host.
     *
     * @param hostId Canonical cryptographic Host ID from the current model.
     * @return Whether the current directory accepted the request.
     */
    fun loadScreensForHost(hostId: String): Boolean = controller.loadScreensForHost(hostId)

    /**
     * Atomically retire the Picker Connection and produce one exact stream launch target.
     *
     * @param hostId Canonical cryptographic Host ID from the current model.
     * @param displayId Opaque Display ID copied from the selected catalog record.
     * @return Minimal direct-stream launch target, or `null` when the selection became stale.
     */
    fun prepareStreamLaunch(
        hostId: String,
        displayId: ByteArray,
    ): DirectDisplayLaunchTarget? = controller.prepareStreamLaunch(hostId, displayId)

    /**
     * Permanently close the controller when the retained screen scope is discarded.
     */
    override fun onCleared() {
        synchronized(visibilityLock) {
            foregroundRetained = false
        }
        controller.close()
    }
}

/**
 * Creates the Screen Picker ViewModel with its narrow application-runtime gateway.
 *
 * @param gateway Process-runtime boundary retained by the resulting ViewModel.
 */
internal class PairedQuicHostsViewModelFactory(
    private val gateway: PairedQuicHostsGateway,
) : ViewModelProvider.Factory {
    /**
     * Create the requested Screen Picker state owner.
     *
     * @param modelClass Framework-requested ViewModel type.
     * @return A new Screen Picker ViewModel.
     * @throws IllegalArgumentException when the factory is used for another type.
     */
    override fun <T : ViewModel> create(modelClass: Class<T>): T {
        require(modelClass.isAssignableFrom(PairedQuicHostsViewModel::class.java)) {
            "Unsupported ViewModel type: ${modelClass.name}"
        }
        @Suppress("UNCHECKED_CAST")
        return PairedQuicHostsViewModel(gateway) as T
    }
}
