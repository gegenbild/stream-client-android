package com.limelight

import android.Manifest
import android.content.Context
import android.content.DialogInterface
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.provider.Settings
import android.view.View
import android.view.WindowManager
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.StringRes
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import com.google.android.material.bottomsheet.BottomSheetBehavior
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.journeyapps.barcodescanner.ScanOptions
import com.limelight.databinding.ActivityPairedQuicHostsBinding
import com.limelight.databinding.DialogPairingInvitationPasteBinding
import com.limelight.databinding.SheetPairedQuicHostDisplaysBinding
import com.limelight.nvstream.quic.QuicDisplayTarget
import com.limelight.preferences.StreamSettings
import java.util.Arrays
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch

/**
 * Product home for pairing a Sunshine host and explicitly selecting one authenticated display.
 *
 * <p>Selecting a host resumes its last presented display when the authenticated catalog still
 * contains that ID. The screen button opens the full picker. QR scanning, pasted invitations,
 * and external links share [PairingInvitationIntake].
 * The retained [PairedQuicHostsViewModel] owns both connection and picker selection across
 * configuration replacement, while every View and dialog remains Activity-scoped.
 */
class PairedQuicHostsActivity : AppCompatActivity() {
    private var binding: ActivityPairedQuicHostsBinding? = null
    private var stateOwner: PairedQuicHostsViewModel? = null
    private lateinit var hostAdapter: PairedQuicHostAdapter
    private lateinit var displayAdapter: QuicDisplayAdapter
    private var displayPickerDialog: BottomSheetDialog? = null
    private var displayPickerBinding: SheetPairedQuicHostDisplaysBinding? = null
    private var suppressDisplayPickerDismiss = false
    private var displaySelectionStale = false
    private var pairingEntryStatus = NO_STATUS

    private val cameraPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            onCameraPermissionResult(granted)
        }
    private val qrScanLauncher =
        registerForActivityResult(SecurePairingScanContract()) { result ->
            onPairingQrScanResult(result)
        }

    /** Test seam for observing the action-scoped runtime permission request. */
    internal var cameraPermissionRequester: (() -> Unit)? = null

    /** Test seam for observing the QR scanner launch independently of camera hardware. */
    internal var pairingQrScannerLauncher: (() -> Unit)? = null

    /** Test seam for replacing only the strict invitation-ingress boundary. */
    internal var pairingInvitationIntake:
        ((String) -> PairingInvitationIntakeResult)? = null

    /** Activity-owned paste dialog exposed only for lifecycle and view-boundary tests. */
    internal var activePasteInvitationDialog: AlertDialog? = null
        private set

    /**
     * Narrow launch seam replaced by tests without exposing runtime or credential state.
     *
     * <p>The production callback atomically detaches and closes the picker connection before
     * returning a minimal launch target.
     */
    internal var streamLaunchPreparer:
        ((String, ByteArray) -> DirectDisplayLaunchTarget?)? = null

    /**
     * Inflate the host directory, install local UI adapters, and attach the QUIC runtime.
     *
     * @param savedInstanceState Framework state bundle.
     */
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val activityBinding = ActivityPairedQuicHostsBinding.inflate(layoutInflater)
        binding = activityBinding
        setContentView(activityBinding.root)

        hostAdapter =
            PairedQuicHostAdapter(
                { host ->
                    displaySelectionStale = false
                    stateOwner?.selectHost(host.hostId, LastStreamedDisplay(this).displayId(host.hostId))
                },
                ::openHostRouteManager,
                ::openHostDisplayPicker,
            )
        displayAdapter = QuicDisplayAdapter(::startSelectedDisplay)
        activityBinding.pairedQuicHostsContainer.layoutManager = LinearLayoutManager(this)
        activityBinding.pairedQuicHostsContainer.adapter = hostAdapter
        bindToolbar(activityBinding)
        bindPairingEntry(activityBinding)
        pairingEntryStatus = savedInstanceState?.getInt(STATE_PAIRING_ENTRY_STATUS) ?: NO_STATUS
        renderPairingEntryStatus()

        cameraPermissionRequester = {
            cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
        }
        pairingQrScannerLauncher = {
            qrScanLauncher.launch(pairingQrScanOptions())
        }

        val runtime =
            try {
                (application as ArtemisApplication).quicSecurityRuntime
            } catch (_: RuntimeException) {
                showUnavailable()
                return
            }
        pairingInvitationIntake = { invitationUri ->
            PairingInvitationIntake.open(runtime, invitationUri)
        }
        val owner =
            ViewModelProvider(
                this,
                PairedQuicHostsViewModelFactory(
                    RuntimePairedQuicHostsGateway(runtime),
                ),
            )[PairedQuicHostsViewModel::class.java]
        stateOwner = owner
        streamLaunchPreparer = owner::prepareStreamLaunch
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                owner.models
                    .combine(owner.selectedHostId) { model, selectedHostId ->
                        model to selectedHostId
                    }.collect { (model, selectedHostId) ->
                        render(model, selectedHostId)
                    }
            }
        }
    }

    /** Refresh durable endpoints whenever a new Activity foreground lifetime starts. */
    override fun onStart() {
        super.onStart()
        stateOwner?.enterForeground()
    }

    /**
     * Close active Picker Connections before a real background transition.
     *
     * <p>Configuration replacement retains the ViewModel-owned connection and selection so the
     * replacement Activity can recreate the current bottom sheet without reconnecting.
     */
    override fun onStop() {
        stateOwner?.leaveForeground(isChangingConfigurations)
        super.onStop()
    }

    /** Release Activity-owned adapters, dialogs, launch seams, and bindings. */
    override fun onDestroy() {
        activePasteInvitationDialog?.dismiss()
        activePasteInvitationDialog = null
        suppressDisplayPickerDismiss = true
        displayPickerDialog?.setOnDismissListener(null)
        displayPickerDialog?.dismiss()
        displayPickerDialog = null
        displayPickerBinding = null
        binding?.pairedQuicHostsContainer?.adapter = null
        streamLaunchPreparer = null
        cameraPermissionRequester = null
        pairingQrScannerLauncher = null
        pairingInvitationIntake = null
        stateOwner = null
        binding = null
        super.onDestroy()
    }

    /**
     * Persist only the non-sensitive invitation-entry disposition across recreation.
     *
     * @param outState Framework state bundle.
     */
    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt(STATE_PAIRING_ENTRY_STATUS, pairingEntryStatus)
    }

    /**
     * Install product-level toolbar actions without duplicating buttons in page content.
     *
     * @param activityBinding Current Activity binding.
     */
    private fun bindToolbar(activityBinding: ActivityPairedQuicHostsBinding) {
        activityBinding.pairedQuicHostsToolbar.setOnMenuItemClickListener { item ->
            when (item.itemId) {
                R.id.action_pair_host -> {
                    startPairingQrScan()
                    true
                }

                R.id.action_refresh_hosts -> {
                    displaySelectionStale = false
                    stateOwner?.refresh()
                    true
                }

                R.id.action_paste_invitation -> {
                    showPasteInvitationDialog()
                    true
                }

                R.id.action_keyboard_accessibility -> {
                    startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
                    true
                }

                R.id.action_stream_settings -> {
                    startActivity(Intent(this, StreamSettings::class.java))
                    true
                }

                else -> false
            }
        }
    }

    /**
     * Install invitation-only empty-state actions.
     *
     * @param activityBinding Current Activity binding.
     */
    private fun bindPairingEntry(activityBinding: ActivityPairedQuicHostsBinding) {
        activityBinding.pairingInvitationScanQr.setOnClickListener {
            startPairingQrScan()
        }
        activityBinding.pairingInvitationPaste.setOnClickListener {
            showPasteInvitationDialog()
        }
    }

    /** Request camera access only after the user chooses the QR action, or launch immediately. */
    private fun startPairingQrScan() {
        if (!packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)) {
            showPairingEntryStatus(R.string.pairing_invitation_camera_unavailable)
            return
        }
        if (
            ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            launchPairingQrScanner()
        } else {
            cameraPermissionRequester?.invoke()
        }
    }

    /**
     * Continue or reject the pending QR action after Android resolves camera permission.
     *
     * @param granted Whether the user granted camera access.
     */
    internal fun onCameraPermissionResult(granted: Boolean) {
        if (granted) {
            launchPairingQrScanner()
        } else {
            showPairingEntryStatus(R.string.pairing_invitation_camera_denied)
        }
    }

    /** Launch an unlocked, silent, QR-only scanner without barcode-image capture. */
    private fun launchPairingQrScanner() {
        pairingQrScannerLauncher?.invoke()
    }

    /**
     * Construct the bounded scanner contract configuration.
     *
     * @return QR-only scanner options.
     */
    internal fun pairingQrScanOptions(): ScanOptions =
        ScanOptions()
            .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
            .setPrompt(getString(R.string.pairing_invitation_scan_prompt))
            .setBeepEnabled(false)
            .setBarcodeImageEnabled(false)
            .setOrientationLocked(false)
            .setCaptureActivity(SecurePairingCaptureActivity::class.java)

    /**
     * Route one sanitized scanner result into the existing pairing review flow.
     *
     * @param result Non-sensitive result from the secure camera Activity.
     */
    internal fun onPairingQrScanResult(result: SecurePairingScanResult) {
        when (result) {
            is SecurePairingScanResult.Review -> launchPairingReview(result.sessionId)
            SecurePairingScanResult.Cancelled -> {
                showPairingEntryStatus(R.string.pairing_invitation_scan_cancelled)
            }
            SecurePairingScanResult.Invalid -> {
                showPairingEntryStatus(R.string.pairing_invitation_scanned_invalid)
            }
            SecurePairingScanResult.Unavailable -> {
                showPairingEntryStatus(R.string.pairing_invitation_intake_unavailable)
            }
        }
    }

    /**
     * Present a non-retained fallback field for pasting an exact invitation URI.
     *
     * <p>The dialog disables view-state saving and clears its text on every dismissal so a bearer
     * URI is not copied into Activity restoration state.
     */
    private fun showPasteInvitationDialog() {
        val dialogBinding = DialogPairingInvitationPasteBinding.inflate(layoutInflater)
        val input = dialogBinding.pairingInvitationPasteInput
        val dialog =
            MaterialAlertDialogBuilder(this)
                .setTitle(R.string.pairing_invitation_paste_title)
                .setView(dialogBinding.root)
                .setNegativeButton(R.string.pairing_invitation_cancel, null)
                .setPositiveButton(R.string.pairing_invitation_paste_open, null)
                .create()
        activePasteInvitationDialog = dialog
        dialog.setOnShowListener {
            dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            dialog.getButton(DialogInterface.BUTTON_POSITIVE).setOnClickListener {
                val invitationUri = input.text?.toString().orEmpty()
                input.text?.clear()
                dialog.dismiss()
                submitPairingInvitation(invitationUri)
            }
        }
        dialog.setOnDismissListener {
            input.text?.clear()
            if (activePasteInvitationDialog === dialog) {
                activePasteInvitationDialog = null
            }
        }
        dialog.show()
    }

    /**
     * Open one exact invitation and launch the sanitized review flow.
     *
     * @param invitationUri Exact QR or pasted text; whitespace is not normalized.
     */
    internal fun submitPairingInvitation(invitationUri: String) {
        when (
            val result =
                pairingInvitationIntake?.invoke(invitationUri)
                    ?: PairingInvitationIntakeResult.Unavailable
        ) {
            is PairingInvitationIntakeResult.Review -> launchPairingReview(result.sessionId)
            PairingInvitationIntakeResult.Invalid -> {
                showPairingEntryStatus(R.string.pairing_invitation_scanned_invalid)
            }
            PairingInvitationIntakeResult.Unavailable -> {
                showPairingEntryStatus(R.string.pairing_invitation_intake_unavailable)
            }
        }
    }

    /**
     * Launch the sanitized review contract for one retained invitation session.
     *
     * @param sessionId Opaque process-local review session identifier.
     */
    private fun launchPairingReview(sessionId: String) {
        showPairingEntryStatus(NO_STATUS)
        try {
            startActivity(PairingReviewContract.sessionIntent(this, sessionId))
        } catch (_: RuntimeException) {
            runtimeOrNull()?.let { runtime ->
                runtime.cancel(sessionId)
                runtime.dismissResult(sessionId)
            }
            showPairingEntryStatus(R.string.pairing_invitation_intake_unavailable)
        }
    }

    /** Resolve the process security runtime without retaining it in a View or dialog. */
    private fun runtimeOrNull() =
        try {
            (application as ArtemisApplication).quicSecurityRuntime
        } catch (_: RuntimeException) {
            null
        }

    /**
     * Render one non-sensitive invitation-entry disposition.
     *
     * @param statusString String resource, or [NO_STATUS] to clear the status.
     */
    private fun showPairingEntryStatus(
        @StringRes statusString: Int,
    ) {
        pairingEntryStatus = statusString
        renderPairingEntryStatus()
    }

    /** Render the retained invitation-entry disposition on the current view tree. */
    private fun renderPairingEntryStatus() {
        val activityBinding = binding ?: return
        if (pairingEntryStatus == NO_STATUS) {
            activityBinding.pairingInvitationEntryStatus.text = null
            activityBinding.pairingInvitationStatusCard.visibility = View.GONE
        } else {
            activityBinding.pairingInvitationEntryStatus.setText(pairingEntryStatus)
            activityBinding.pairingInvitationStatusCard.visibility = View.VISIBLE
        }
    }

    /**
     * Render the host directory and selected-host display panel from immutable state.
     *
     * @param model Current paired-host directory snapshot.
     * @param selectedHostId Selected host retained by the ViewModel, or `null`.
     */
    private fun render(
        model: PairedQuicHostsModel,
        selectedHostId: String?,
    ) {
        val activityBinding = binding
        if (activityBinding == null || isFinishing || isDestroyed) {
            return
        }
        val empty = !model.loadFailed && model.hosts.isEmpty()
        activityBinding.pairedQuicHostsErrorCard.visibility =
            if (model.loadFailed) View.VISIBLE else View.GONE
        activityBinding.pairingInvitationEntry.visibility =
            if (empty) View.VISIBLE else View.GONE
        activityBinding.pairedQuicHostsContainer.visibility =
            if (model.hosts.isEmpty()) View.GONE else View.VISIBLE
        hostAdapter.submitList(model.hosts.toList())

        val selectedHost = selectedHostId?.let { id -> model.hosts.firstOrNull { it.hostId == id } }
        if (selectedHost == null) {
            dismissDisplayPickerFromState()
        } else {
            if (selectedHost.displayCatalogState == PairedQuicDisplayCatalogState.COMPLETE) {
                val resumeId = stateOwner?.takeResumeDisplayId(selectedHost.hostId)
                if (resumeId != null && launchDisplay(selectedHost.hostId, resumeId, resume = true)) return
            }
            showOrUpdateDisplayPicker(selectedHost)
        }
    }

    /**
     * Open the full screen picker for one host.
     *
     * @param host Explicitly clicked host row.
     */
    private fun openHostDisplayPicker(host: PairedQuicHostModel) {
        displaySelectionStale = false
        stateOwner?.selectHost(host.hostId)
    }

    /** Open independent Route management without treating mutable coordinates as Host identity. */
    private fun openHostRouteManager(host: PairedQuicHostModel) {
        startActivity(
            PairedHostRoutesActivity.createIntent(
                this,
                host.hostId,
                PairedQuicHostAdapter.hostTitle(this, host),
            ),
        )
    }

    /**
     * Create the Activity-owned Material bottom sheet or update its selected-host state.
     *
     * @param host Current selected host model.
     */
    private fun showOrUpdateDisplayPicker(host: PairedQuicHostModel) {
        var pickerBinding = displayPickerBinding
        if (pickerBinding == null) {
            pickerBinding = SheetPairedQuicHostDisplaysBinding.inflate(layoutInflater)
            val dialog = BottomSheetDialog(this)
            dialog.setContentView(pickerBinding.root)
            pickerBinding.hostDisplayPickerScreens.layoutManager = LinearLayoutManager(this)
            pickerBinding.hostDisplayPickerScreens.adapter = displayAdapter
            pickerBinding.hostDisplayPickerClose.setOnClickListener {
                dialog.dismiss()
            }
            pickerBinding.hostDisplayPickerRetry.setOnClickListener {
                displaySelectionStale = false
                stateOwner?.retrySelectedHost()
            }
            dialog.setOnDismissListener {
                displayPickerDialog = null
                displayPickerBinding?.hostDisplayPickerScreens?.adapter = null
                displayPickerBinding = null
                displayAdapter.submitList(emptyList())
                if (!suppressDisplayPickerDismiss) {
                    displaySelectionStale = false
                    stateOwner?.clearHostSelection()
                }
            }
            displayPickerBinding = pickerBinding
            displayPickerDialog = dialog
            dialog.show()
            dialog.behavior.state = BottomSheetBehavior.STATE_EXPANDED
            dialog.behavior.skipCollapsed = true
        }

        pickerBinding.hostDisplayPickerTitle.text = PairedQuicHostAdapter.hostTitle(this, host)
        pickerBinding.hostDisplayPickerRoute.text = host.routeHost.orEmpty()
        val pickerState = displayPickerState(host)
        pickerBinding.hostDisplayPickerStatus.setText(pickerState.statusString)
        pickerBinding.hostDisplayPickerProgress.visibility =
            if (pickerState.showProgress) View.VISIBLE else View.GONE
        pickerBinding.hostDisplayPickerRetry.visibility =
            if (pickerState.showRetry) View.VISIBLE else View.GONE
        pickerBinding.hostDisplayPickerScreens.visibility =
            if (pickerState.showScreens) View.VISIBLE else View.INVISIBLE
        displayAdapter.submitList(
            if (pickerState.showScreens) host.displays.toList() else emptyList(),
        )
    }

    /** User-visible state for one selected-host bottom sheet render. */
    private data class DisplayPickerState(
        @param:StringRes val statusString: Int,
        val showProgress: Boolean,
        val showRetry: Boolean,
        val showScreens: Boolean,
    )

    /**
     * Reduce protocol state to actionable display-picker presentation.
     *
     * @param host Current selected host model.
     * @return Concise picker state without protocol diagnostics.
     */
    private fun displayPickerState(host: PairedQuicHostModel): DisplayPickerState {
        if (displaySelectionStale) {
            return DisplayPickerState(
                R.string.paired_quic_hosts_screen_picker_stale,
                showProgress = false,
                showRetry = true,
                showScreens = false,
            )
        }
        return when (host.connectionState) {
            PairedQuicHostConnectionState.IDLE,
            PairedQuicHostConnectionState.STARTING,
            -> DisplayPickerState(
                R.string.paired_quic_hosts_screen_picker_connecting,
                showProgress = true,
                showRetry = false,
                showScreens = false,
            )

            PairedQuicHostConnectionState.FAILED -> DisplayPickerState(
                R.string.paired_quic_hosts_screen_picker_failed,
                showProgress = false,
                showRetry = true,
                showScreens = false,
            )

            PairedQuicHostConnectionState.READY -> {
                when (host.displayCatalogState) {
                    PairedQuicDisplayCatalogState.NOT_REQUESTED,
                    PairedQuicDisplayCatalogState.LOADING,
                    -> DisplayPickerState(
                        R.string.paired_quic_hosts_screen_picker_loading,
                        showProgress = true,
                        showRetry = false,
                        showScreens = false,
                    )

                    PairedQuicDisplayCatalogState.NOT_AUTHORIZED -> DisplayPickerState(
                        R.string.paired_quic_hosts_screen_picker_denied,
                        showProgress = false,
                        showRetry = false,
                        showScreens = false,
                    )

                    PairedQuicDisplayCatalogState.FAILED -> DisplayPickerState(
                        R.string.paired_quic_hosts_screen_picker_catalog_failed,
                        showProgress = false,
                        showRetry = true,
                        showScreens = false,
                    )

                    PairedQuicDisplayCatalogState.COMPLETE -> DisplayPickerState(
                        if (host.displays.isEmpty()) {
                            R.string.paired_quic_hosts_screen_picker_empty
                        } else {
                            R.string.paired_quic_hosts_screen_picker_choose
                        },
                        showProgress = false,
                        showRetry = host.displays.isEmpty(),
                        showScreens = host.displays.isNotEmpty(),
                    )
                }
            }
        }
    }

    /**
     * Prepare and launch only the explicitly selected display.
     *
     * @param display Immutable authenticated display record from the current sheet.
     */
    private fun startSelectedDisplay(display: QuicDisplayTarget) {
        val owner = stateOwner ?: return
        val hostId = owner.selectedHostId.value ?: return
        val displayId = display.copyDisplayId()
        try {
            if (!launchDisplay(hostId, displayId, resume = false)) {
                displaySelectionStale = true
                owner.models.value.hosts.firstOrNull { it.hostId == hostId }?.let {
                    showOrUpdateDisplayPicker(it)
                }
            }
        } finally {
            Arrays.fill(displayId, 0.toByte())
        }
    }

    private fun launchDisplay(hostId: String, displayId: ByteArray, resume: Boolean): Boolean {
        val owner = stateOwner ?: return false
        val target = streamLaunchPreparer?.invoke(hostId, displayId) ?: return false
        owner.completeSelectionHandoff()
        dismissDisplayPickerFromState()
        startActivity(DirectDisplayStreamActivity.createIntent(this, if (resume) target.forResume() else target))
        return true
    }

    /** Dismiss a sheet because retained state no longer selects a host. */
    private fun dismissDisplayPickerFromState() {
        val dialog = displayPickerDialog ?: return
        suppressDisplayPickerDismiss = true
        try {
            dialog.dismiss()
        } finally {
            suppressDisplayPickerDismiss = false
        }
    }

    /** Render a local runtime-unavailable state without exposing transport details. */
    private fun showUnavailable() {
        val activityBinding = binding ?: return
        activityBinding.pairedQuicHostsToolbar.menu
            .findItem(R.id.action_refresh_hosts)
            ?.isEnabled = false
        activityBinding.pairedQuicHostsLoadError.setText(R.string.paired_quic_hosts_unavailable)
        activityBinding.pairedQuicHostsErrorCard.visibility = View.VISIBLE
        activityBinding.pairingInvitationEntry.visibility = View.GONE
        activityBinding.pairedQuicHostsContainer.visibility = View.GONE
    }

    companion object {
        private const val NO_STATUS = 0
        private const val STATE_PAIRING_ENTRY_STATUS = "pairing_entry_status"

        /**
         * Build an explicit in-app Intent for the paired-host product home.
         *
         * @param context Launching context.
         * @return Explicit Activity Intent.
         */
        @JvmStatic
        fun createIntent(context: Context): Intent = Intent(context, PairedQuicHostsActivity::class.java)
    }
}
