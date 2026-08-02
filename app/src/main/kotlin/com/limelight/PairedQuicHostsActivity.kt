package com.limelight

import android.Manifest
import android.content.Context
import android.content.DialogInterface
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.StringRes
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.limelight.databinding.ActivityPairedQuicHostsBinding
import com.limelight.databinding.DialogPairingInvitationPasteBinding
import com.limelight.databinding.ItemPairedQuicHostBinding
import com.limelight.nvstream.quic.HostSecurityBinding
import com.limelight.nvstream.quic.QuicDisplayTarget
import com.limelight.preferences.StreamSettings
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.journeyapps.barcodescanner.ScanOptions
import java.util.Arrays
import kotlinx.coroutines.launch

/**
 * Accepts strict pairing invitations and displays authenticated Host Display choices.
 *
 * <p>Selecting a Host first establishes an authenticated connection and retrieves its current
 * Display Catalog. A Display button always selects its opaque ID; labels are presentation-only.
 * QR scanning and paste fallback share [PairingInvitationIntake]. Views and invitation-entry
 * dialogs belong only to this Activity instance, while [PairedQuicHostsViewModel] retains the
 * controller and its Picker Connection across configuration replacement.
 */
class PairedQuicHostsActivity : AppCompatActivity() {
    private var binding: ActivityPairedQuicHostsBinding? = null
    private var stateOwner: PairedQuicHostsViewModel? = null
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
     * Inflate the paired Host directory and attach the application-owned QUIC runtime.
     *
     * @param savedInstanceState Framework state bundle.
     */
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val activityBinding = ActivityPairedQuicHostsBinding.inflate(layoutInflater)
        binding = activityBinding
        setContentView(activityBinding.root)
        bindNavigation(activityBinding)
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
        activityBinding.pairedQuicHostsRefresh.setOnClickListener {
            owner.refresh()
        }
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                owner.models.collect { model ->
                    render(model)
                }
            }
        }
    }

    /**
     * Refresh durable endpoints whenever the Activity becomes visible.
     */
    override fun onStart() {
        super.onStart()
        stateOwner?.enterForeground()
    }

    /**
     * Close every active Streaming handle before a real background transition.
     *
     * <p>Configuration replacement keeps the ViewModel-owned Picker Connection alive; the new
     * Activity instance resumes collection from the same immutable model.
     */
    override fun onStop() {
        stateOwner?.leaveForeground(isChangingConfigurations)
        super.onStop()
    }

    /**
     * Release only Activity-owned references.
     *
     * <p>The framework clears the ViewModel and closes its controller after the screen scope is
     * truly discarded, but retains it across configuration replacement.
     */
    override fun onDestroy() {
        activePasteInvitationDialog?.dismiss()
        activePasteInvitationDialog = null
        streamLaunchPreparer = null
        cameraPermissionRequester = null
        pairingQrScannerLauncher = null
        pairingInvitationIntake = null
        stateOwner = null
        binding = null
        super.onDestroy()
    }

    /**
     * Persist only the non-sensitive pairing-entry disposition across Activity recreation.
     *
     * @param outState Framework state bundle.
     */
    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt(STATE_PAIRING_ENTRY_STATUS, pairingEntryStatus)
    }

    /**
     * Install non-network navigation handlers on one Activity binding.
     *
     * @param activityBinding Current Activity view binding.
     */
    private fun bindNavigation(activityBinding: ActivityPairedQuicHostsBinding) {
        activityBinding.pairedQuicHostsClose.setOnClickListener {
            finish()
        }
        activityBinding.pairedQuicHostsSettings.setOnClickListener {
            startActivity(Intent(this, StreamSettings::class.java))
        }
    }

    /**
     * Install invitation-only pairing actions on the screen picker.
     *
     * @param activityBinding Current Activity view binding.
     */
    private fun bindPairingEntry(activityBinding: ActivityPairedQuicHostsBinding) {
        activityBinding.pairingInvitationScanQr.setOnClickListener {
            startPairingQrScan()
        }
        activityBinding.pairingInvitationPaste.setOnClickListener {
            showPasteInvitationDialog()
        }
    }

    /**
     * Request camera access only after the user chooses the QR action, or launch immediately.
     */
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

    /**
     * Launch an unlocked, silent, QR-only scanner without enabling barcode image capture.
     */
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
            is SecurePairingScanResult.Review -> {
                launchPairingReview(result.sessionId)
            }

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
     * Open one exact invitation and launch the existing sanitized review flow.
     *
     * @param invitationUri Exact QR or pasted text; whitespace is not normalized.
     */
    internal fun submitPairingInvitation(invitationUri: String) {
        val result =
            pairingInvitationIntake?.invoke(invitationUri)
                ?: PairingInvitationIntakeResult.Unavailable
        when (result) {
            is PairingInvitationIntakeResult.Review -> {
                launchPairingReview(result.sessionId)
            }

            PairingInvitationIntakeResult.Invalid -> {
                showPairingEntryStatus(R.string.pairing_invitation_scanned_invalid)
            }

            PairingInvitationIntakeResult.Unavailable -> {
                showPairingEntryStatus(R.string.pairing_invitation_intake_unavailable)
            }
        }
    }

    /**
     * Launch the existing sanitized review contract for one retained invitation session.
     *
     * @param sessionId Opaque process-local review session identifier.
     */
    private fun launchPairingReview(sessionId: String) {
        showPairingEntryStatus(NO_STATUS)
        try {
            startActivity(
                PairingReviewContract.sessionIntent(this, sessionId),
            )
        } catch (_: RuntimeException) {
            runtimeOrNull()?.let { runtime ->
                runtime.cancel(sessionId)
                runtime.dismissResult(sessionId)
            }
            showPairingEntryStatus(R.string.pairing_invitation_intake_unavailable)
        }
    }

    /**
     * Resolve the process security runtime without retaining it in a View or dialog.
     *
     * @return Runtime, or `null` when application initialization failed.
     */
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
        val status = binding?.pairingInvitationEntryStatus ?: return
        if (pairingEntryStatus == NO_STATUS) {
            status.text = null
            status.visibility = View.GONE
        } else {
            status.setText(pairingEntryStatus)
            status.visibility = View.VISIBLE
        }
    }

    /**
     * Rebuild Host rows from one immutable controller snapshot.
     *
     * @param model Immutable screen state.
     */
    private fun render(model: PairedQuicHostsModel) {
        val activityBinding = binding
        if (activityBinding == null || isFinishing || isDestroyed) {
            return
        }
        activityBinding.pairedQuicHostsLoadError.visibility =
            if (model.loadFailed) {
                View.VISIBLE
            } else {
                View.GONE
            }
        activityBinding.pairedQuicHostsEmpty.visibility =
            if (!model.loadFailed && model.hosts.isEmpty()) {
                View.VISIBLE
            } else {
                View.GONE
            }

        activityBinding.pairedQuicHostsContainer.removeAllViews()
        for (host in model.hosts) {
            val rowBinding =
                ItemPairedQuicHostBinding.inflate(
                    layoutInflater,
                    activityBinding.pairedQuicHostsContainer,
                    false,
                )
            bindHostRow(rowBinding, host)
            activityBinding.pairedQuicHostsContainer.addView(rowBinding.root)
        }
    }

    /**
     * Bind one Paired Host row and its screen-loading action.
     *
     * @param rowBinding Inflated Host-row binding.
     * @param host Immutable Host presentation model.
     */
    private fun bindHostRow(
        rowBinding: ItemPairedQuicHostBinding,
        host: PairedQuicHostModel,
    ) {
        rowBinding.pairedQuicHostId.text =
            getString(R.string.paired_quic_hosts_host_id, host.hostId)
        rowBinding.pairedQuicHostRoute.text =
            getString(R.string.paired_quic_hosts_route, host.routeHost)
        rowBinding.pairedQuicHostPort.text =
            getString(R.string.paired_quic_hosts_port, host.quicPort)
        rowBinding.pairedQuicHostState.text = connectionStateText(host)
        rowBinding.pairedQuicHostPing.text = hostInfoProbeText(host)
        rowBinding.pairedQuicHostDisplays.text = displayCatalogText(host)
        bindDisplayChoices(rowBinding.pairedQuicHostDisplayChoices, host)

        val canRefreshDisplays =
            host.connectionState != PairedQuicHostConnectionState.STARTING
        rowBinding.pairedQuicHostChooseScreen.isEnabled = canRefreshDisplays
        rowBinding.pairedQuicHostChooseScreen.setText(
            if (host.connectionState == PairedQuicHostConnectionState.IDLE) {
                R.string.paired_quic_hosts_choose_display
            } else {
                R.string.paired_quic_hosts_refresh_displays
            },
        )
        rowBinding.pairedQuicHostChooseScreen.setOnClickListener {
            if (canRefreshDisplays) {
                stateOwner?.loadScreensForHost(host.hostId)
            }
        }
        rowBinding.root.setOnClickListener {
            if (canRefreshDisplays) {
                stateOwner?.loadScreensForHost(host.hostId)
            }
        }
        // Installing a listener makes a View clickable, so apply the state last.
        rowBinding.root.isClickable = canRefreshDisplays
    }

    /**
     * Render one stable authenticated Picker Connection state.
     *
     * @param host Host presentation model.
     * @return Localized status text.
     */
    private fun connectionStateText(host: PairedQuicHostModel): String =
        when (host.connectionState) {
            PairedQuicHostConnectionState.IDLE -> {
                getString(R.string.paired_quic_hosts_state_idle)
            }

            PairedQuicHostConnectionState.STARTING -> {
                getString(R.string.paired_quic_hosts_state_starting)
            }

            PairedQuicHostConnectionState.READY -> {
                getString(R.string.paired_quic_hosts_state_ready)
            }

            PairedQuicHostConnectionState.FAILED -> {
                getString(
                    R.string.paired_quic_hosts_state_failed,
                    failureText(host),
                )
            }
        }

    /**
     * Render the authenticated Host-information probe disposition.
     *
     * @param host Host presentation model.
     * @return Localized probe text.
     */
    private fun hostInfoProbeText(host: PairedQuicHostModel): String =
        when (host.hostInfoProbeState) {
            PairedQuicHostInfoProbeState.NOT_SENT -> {
                getString(
                    if (host.connectionState == PairedQuicHostConnectionState.READY) {
                        R.string.paired_quic_hosts_ping_waiting
                    } else {
                        R.string.paired_quic_hosts_ping_not_sent
                    },
                )
            }

            PairedQuicHostInfoProbeState.ACCEPTED_LOCALLY -> {
                getString(
                    R.string.paired_quic_hosts_ping_accepted,
                    requireNotNull(host.hostInfoCorrelationId),
                )
            }

            PairedQuicHostInfoProbeState.AUTHENTICATED -> {
                val info = requireNotNull(host.hostInfo)
                getString(
                    R.string.paired_quic_hosts_ping_authenticated,
                    requireNotNull(host.hostInfoCorrelationId),
                    info.displayName,
                    info.softwareVersion,
                    info.configuredQuicPort,
                    info.availableStreamSessionSlots,
                    info.maximumActiveStreamSessions,
                    java.lang.Long.toUnsignedString(info.authorizationGeneration),
                    if (info.instanceVisibility ==
                        HostSecurityBinding.VISIBILITY_SHARED
                    ) {
                        getString(R.string.paired_quic_hosts_visibility_shared)
                    } else {
                        getString(R.string.paired_quic_hosts_visibility_owner_only)
                    },
                )
            }

            PairedQuicHostInfoProbeState.REJECTED_LOCALLY -> {
                getString(R.string.paired_quic_hosts_ping_rejected)
            }
        }

    /**
     * Render the current typed Display Catalog state.
     *
     * @param host Host presentation model.
     * @return Localized catalog status.
     */
    private fun displayCatalogText(host: PairedQuicHostModel): String =
        when (host.displayCatalogState) {
            PairedQuicDisplayCatalogState.NOT_REQUESTED -> {
                getString(R.string.paired_quic_hosts_displays_not_requested)
            }

            PairedQuicDisplayCatalogState.NOT_AUTHORIZED -> {
                getString(R.string.paired_quic_hosts_displays_not_authorized)
            }

            PairedQuicDisplayCatalogState.LOADING -> {
                getString(R.string.paired_quic_hosts_displays_loading)
            }

            PairedQuicDisplayCatalogState.COMPLETE -> {
                getString(
                    R.string.paired_quic_hosts_displays_choose,
                    host.displays.size,
                )
            }

            PairedQuicDisplayCatalogState.FAILED -> {
                getString(
                    R.string.paired_quic_hosts_displays_failed,
                    host.displayCatalogFailureStatus?.name
                        ?: getString(R.string.paired_quic_hosts_displays_protocol_failure),
                )
            }
        }

    /**
     * Build one button per validated Display and bind selection by opaque ID.
     *
     * @param container Host-row Display button container.
     * @param host Immutable Host presentation model.
     */
    private fun bindDisplayChoices(
        container: LinearLayout,
        host: PairedQuicHostModel,
    ) {
        container.removeAllViews()
        container.visibility =
            if (host.displayCatalogState == PairedQuicDisplayCatalogState.COMPLETE) {
                View.VISIBLE
            } else {
                View.GONE
            }
        for ((index, display) in host.displays.withIndex()) {
            val button = Button(this)
            button.isAllCaps = false
            button.text =
                displayChoiceText(
                    display,
                    index + 1,
                )
            button.setOnClickListener {
                val displayId = display.copyDisplayId()
                try {
                    val target =
                        streamLaunchPreparer?.invoke(
                            host.hostId,
                            displayId,
                        )
                    if (target != null) {
                        startActivity(
                            DirectDisplayStreamActivity.createIntent(
                                this,
                                target,
                            ),
                        )
                    }
                } finally {
                    Arrays.fill(displayId, 0.toByte())
                }
            }
            container.addView(button)
        }
    }

    /**
     * Format one Display choice without exposing its opaque ID.
     *
     * @param display Validated Display record.
     * @param ordinal One-based position in the immutable catalog snapshot.
     * @return Localized button label.
     */
    private fun displayChoiceText(
        display: QuicDisplayTarget,
        ordinal: Int,
    ): String {
        val metadataDetail =
            if (display.metadataKnown) {
                getString(
                    R.string.paired_quic_hosts_display_details,
                    display.label,
                    display.width,
                    display.height,
                    display.refreshRateNumerator.toDouble() /
                        display.refreshRateDenominator.toDouble(),
                    display.originX,
                    display.originY,
                )
            } else {
                display.label
            }
        val detail =
            getString(
                R.string.paired_quic_hosts_display_choice_numbered,
                ordinal,
                metadataDetail,
            )
        return detail
    }

    /**
     * Render a stable sanitized failure detail.
     *
     * @param host Failed Host model.
     * @return Localized or sanitized stable detail.
     */
    private fun failureText(host: PairedQuicHostModel): String =
        when (host.failure) {
            PairedQuicHostFailure.UNKNOWN_HOST -> {
                getString(R.string.paired_quic_hosts_failure_unknown_host)
            }

            PairedQuicHostFailure.ALREADY_ACTIVE -> {
                getString(R.string.paired_quic_hosts_failure_already_active)
            }

            PairedQuicHostFailure.AT_CAPACITY -> {
                getString(R.string.paired_quic_hosts_failure_at_capacity)
            }

            PairedQuicHostFailure.FAILED_TO_START -> {
                getString(R.string.paired_quic_hosts_failure_start)
            }

            PairedQuicHostFailure.SESSION_FAILED -> {
                host.transportFailure?.name
                    ?: getString(R.string.paired_quic_hosts_failure_session)
            }

            PairedQuicHostFailure.SESSION_CLOSED -> {
                getString(R.string.paired_quic_hosts_failure_closed)
            }

            PairedQuicHostFailure.HOST_INFO_FAILED -> {
                getString(R.string.paired_quic_hosts_failure_host_info)
            }

            PairedQuicHostFailure.CONTROL_PROBE_FAILED -> {
                getString(R.string.paired_quic_hosts_failure_control_probe)
            }

            PairedQuicHostFailure.DISPLAY_CATALOG_FAILED -> {
                getString(R.string.paired_quic_hosts_failure_display_catalog)
            }

            null -> {
                getString(R.string.paired_quic_hosts_failure_session)
            }
        }

    /**
     * Render a local runtime-unavailable state.
     */
    private fun showUnavailable() {
        val activityBinding = binding ?: return
        activityBinding.pairedQuicHostsRefresh.isEnabled = false
        activityBinding.pairedQuicHostsLoadError.setText(R.string.paired_quic_hosts_unavailable)
        activityBinding.pairedQuicHostsLoadError.visibility = View.VISIBLE
        activityBinding.pairedQuicHostsEmpty.visibility = View.GONE
    }

    companion object {
        private const val NO_STATUS = 0
        private const val STATE_PAIRING_ENTRY_STATUS = "pairing_entry_status"

        /**
         * Build an explicit in-app Intent for the paired QUIC Host directory.
         *
         * @param context Launching context.
         * @return Explicit Activity Intent.
         */
        @JvmStatic
        fun createIntent(context: Context): Intent = Intent(context, PairedQuicHostsActivity::class.java)
    }
}
