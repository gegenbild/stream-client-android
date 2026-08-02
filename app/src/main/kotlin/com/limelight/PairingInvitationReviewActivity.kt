package com.limelight

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import com.limelight.nvstream.quic.PairingRouteSource
import com.limelight.nvstream.quic.PairingSessionPhase
import com.limelight.nvstream.quic.PairingSessionSnapshot
import com.limelight.nvstream.quic.PairingSessionStartResult
import com.limelight.nvstream.quic.PairingSessionSubscription
import com.limelight.nvstream.quic.PairingSessionUpdate
import com.limelight.nvstream.quic.QuicSecurityRuntime
import java.nio.charset.StandardCharsets
import java.util.Arrays

/**
 * Non-exported review and confirmation UI for a protocol-v1 Sunshine pairing invitation.
 *
 * <p>[PairingInvitationIntake] transfers a deep-linked, scanned, or pasted invitation into the
 * process-level [QuicSecurityRuntime] before starting this Activity with only an opaque
 * process-local session identifier. This Activity performs no network work before the user presses
 * Confirm. Invitation hints and stored paired fallback routes remain manually replaceable, while a
 * trusted explicit in-app route is immutable.
 */
class PairingInvitationReviewActivity : Activity() {
    private lateinit var runtime: QuicSecurityRuntime
    private lateinit var hostIdView: TextView
    private lateinit var hostIdentityView: TextView
    private lateinit var portView: TextView
    private lateinit var routeView: TextView
    private lateinit var statusView: TextView
    private lateinit var manualRouteView: EditText
    private lateinit var confirmButton: Button
    private lateinit var cancelButton: Button
    private var sessionId: String? = null
    private var subscription: PairingSessionSubscription? = null
    private var terminalPresented = false
    private var pairingSucceeded = false

    /**
     * Consume a new invitation or restore a process-local session subscription.
     *
     * @param savedInstanceState Bundle containing only the non-sensitive session identifier.
     */
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setContentView(R.layout.activity_pairing_invitation)
        bindViews()

        runtime =
            try {
                (application as ArtemisApplication).quicSecurityRuntime
            } catch (_: RuntimeException) {
                showFatal(R.string.pairing_invitation_unavailable)
                return
            }

        val restoredSessionId = savedInstanceState?.getString(STATE_SESSION_ID)
        if (restoredSessionId != null) {
            intent
                .getStringExtra(PairingReviewContract.EXTRA_SESSION_ID)
                ?.takeIf { it != restoredSessionId }
                ?.let { rejectedSessionId ->
                    runtime.cancel(rejectedSessionId)
                    runtime.dismissResult(rejectedSessionId)
                }
            setIntent(PairingReviewContract.sessionIntent(this, restoredSessionId))
            sessionId = restoredSessionId
            showAwaitingRuntime()
        } else {
            consumeReviewIntent(intent)
        }
    }

    /**
     * Accept a transferred invitation only when no review is active.
     *
     * <p>A later external launch cannot replace a Host identity that the user is already reviewing
     * or interrupt a connecting actor. Any newly parsed replacement session is destroyed.
     *
     * @param intent New explicit internal review Intent.
     */
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        val currentSessionId = sessionId
        if (currentSessionId != null) {
            intent
                .getStringExtra(PairingReviewContract.EXTRA_SESSION_ID)
                ?.takeIf { it != currentSessionId }
                ?.let { rejectedSessionId ->
                    runtime.cancel(rejectedSessionId)
                    runtime.dismissResult(rejectedSessionId)
                }
            return
        }
        setIntent(intent)
        subscription?.close()
        subscription = null
        terminalPresented = false
        pairingSucceeded = false
        consumeReviewIntent(intent)
        subscribeToSession()
    }

    /**
     * Subscribe while this Activity can safely receive main-thread UI callbacks.
     */
    override fun onStart() {
        super.onStart()
        subscribeToSession()
    }

    /**
     * Detach the Activity observer without cancelling a pairing actor during rotation/background.
     */
    override fun onStop() {
        subscription?.close()
        subscription = null
        super.onStop()
    }

    /**
     * Persist only the opaque process-local session identifier.
     *
     * @param outState Framework state Bundle.
     */
    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.clear()
        sessionId?.let { outState.putString(STATE_SESSION_ID, it) }
    }

    /**
     * Clean up when the Activity is permanently finished, while preserving sessions on rotation.
     */
    override fun onDestroy() {
        if (isFinishing && !isChangingConfigurations) {
            sessionId?.let {
                runtime.cancel(it)
                runtime.dismissResult(it)
            }
            sessionId = null
        }
        super.onDestroy()
    }

    /**
     * Treat system Back as an explicit cancellation.
     */
    @Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
    override fun onBackPressed() {
        cancelAndFinish()
    }

    /**
     * Resolve all layout views and install confirmation/cancellation handlers.
     */
    private fun bindViews() {
        hostIdView = findViewById(R.id.pairing_invitation_host_id)
        hostIdentityView = findViewById(R.id.pairing_invitation_host_identity)
        portView = findViewById(R.id.pairing_invitation_port)
        routeView = findViewById(R.id.pairing_invitation_route)
        statusView = findViewById(R.id.pairing_invitation_status)
        manualRouteView = findViewById(R.id.pairing_invitation_manual_route)
        confirmButton = findViewById(R.id.pairing_invitation_confirm)
        cancelButton = findViewById(R.id.pairing_invitation_cancel)
        confirmButton.setOnClickListener {
            confirmPairing()
        }
        cancelButton.setOnClickListener {
            if (terminalPresented) {
                dismissAndFinish()
            } else {
                cancelAndFinish()
            }
        }
    }

    /**
     * Consume a sanitized explicit launch from the exported invitation trampoline.
     *
     * @param source Internal Intent containing only an opaque process-local session identifier or a
     * non-sensitive error category.
     */
    private fun consumeReviewIntent(source: Intent) {
        if (source.action != PairingReviewContract.ACTION_REVIEW) {
            showFatal(R.string.pairing_invitation_invalid)
            return
        }

        when (source.getIntExtra(PairingReviewContract.EXTRA_ERROR, PairingReviewContract.ERROR_NONE)) {
            PairingReviewContract.ERROR_INVALID -> {
                showFatal(R.string.pairing_invitation_invalid)
                return
            }

            PairingReviewContract.ERROR_UNAVAILABLE -> {
                showFatal(R.string.pairing_invitation_unavailable)
                return
            }
        }

        val transferredSessionId =
            source.getStringExtra(PairingReviewContract.EXTRA_SESSION_ID)
        if (transferredSessionId == null) {
            showFatal(R.string.pairing_invitation_reopen)
            return
        }
        val snapshot = runtime.getSnapshot(transferredSessionId)
        if (snapshot == null) {
            showFatal(R.string.pairing_invitation_reopen)
            return
        }
        sessionId = transferredSessionId
        showSnapshot(snapshot)
    }

    /**
     * Observe an active or terminal runtime entry for the retained session ID.
     */
    private fun subscribeToSession() {
        if (subscription != null) {
            return
        }
        val currentSessionId = sessionId ?: return
        subscription =
            runtime.subscribe(currentSessionId) { update ->
                if (sessionId == currentSessionId) {
                    handleUpdate(update)
                }
            }
    }

    /**
     * Render one runtime update. Production invokes this method on the Android main thread.
     *
     * @param update Sanitized session update.
     */
    private fun handleUpdate(update: PairingSessionUpdate) {
        if (isFinishing || isDestroyed) {
            return
        }
        when (update) {
            is PairingSessionUpdate.Active -> {
                showSnapshot(update.snapshot)
            }

            is PairingSessionUpdate.Succeeded -> {
                showSuccess(update.recoveredExisting)
            }

            is PairingSessionUpdate.Failed -> {
                showFailure()
            }

            PairingSessionUpdate.Missing -> {
                showFatal(R.string.pairing_invitation_reopen)
            }

            PairingSessionUpdate.Cancelled -> {
                if (!isFinishing) {
                    finish()
                }
            }
        }
    }

    /**
     * Render a review or connecting snapshot without exposing invitation secrets.
     *
     * @param snapshot Non-sensitive session state.
     */
    private fun showSnapshot(snapshot: PairingSessionSnapshot) {
        hostIdView.text =
            getString(
                R.string.pairing_invitation_host_id_value,
                snapshot.hostId,
            )
        hostIdentityView.text =
            getString(
                R.string.pairing_invitation_host_identity_value,
                snapshot.hostIdentityFingerprint,
            )
        portView.text =
            getString(
                R.string.pairing_invitation_port_value,
                snapshot.port,
            )
        if (snapshot.route == null) {
            routeView.text = getString(R.string.pairing_invitation_route_manual)
            manualRouteView.setHint(R.string.pairing_invitation_route_hint)
            manualRouteView.visibility = View.VISIBLE
        } else {
            routeView.text =
                getString(
                    R.string.pairing_invitation_route_value,
                    snapshot.route,
                    routeSourceLabel(snapshot.routeSource),
                )
            if (
                snapshot.routeSource == PairingRouteSource.INVITATION_HINT ||
                snapshot.routeSource == PairingRouteSource.PAIRED_ENDPOINT
            ) {
                manualRouteView.setHint(R.string.pairing_invitation_route_optional_hint)
                manualRouteView.visibility = View.VISIBLE
            } else {
                manualRouteView.visibility = View.GONE
            }
        }
        val connecting = snapshot.phase == PairingSessionPhase.CONNECTING
        statusView.text =
            getString(
                if (connecting) {
                    R.string.pairing_invitation_connecting
                } else {
                    R.string.pairing_invitation_review_warning
                },
            )
        confirmButton.isEnabled = !connecting
        confirmButton.visibility = View.VISIBLE
        manualRouteView.isEnabled = !connecting
        cancelButton.isEnabled = true
        cancelButton.visibility = View.VISIBLE
        cancelButton.setText(R.string.pairing_invitation_cancel)
    }

    /**
     * Map route provenance to a localized display label.
     *
     * @param source Selected route source.
     * @return Human-readable source.
     */
    private fun routeSourceLabel(source: PairingRouteSource?): String =
        getString(
            when (source) {
                PairingRouteSource.PAIRED_ENDPOINT -> {
                    R.string.pairing_invitation_route_source_paired
                }

                PairingRouteSource.EXPLICIT -> {
                    R.string.pairing_invitation_route_source_explicit
                }

                PairingRouteSource.INVITATION_HINT -> {
                    R.string.pairing_invitation_route_source_hint
                }

                PairingRouteSource.MANUAL -> {
                    R.string.pairing_invitation_route_source_manual
                }

                null -> {
                    R.string.pairing_invitation_route_source_manual
                }
            },
        )

    /**
     * Confirm the selected route and start Pairing exactly once.
     */
    @SuppressLint("UseKtx")
    private fun confirmPairing() {
        val currentSessionId = sessionId ?: return
        val manualRoute =
            manualRouteView
                .takeIf { it.visibility == View.VISIBLE }
                ?.text
                ?.toString()
        val clientName = CLIENT_NAME.toByteArray(StandardCharsets.UTF_8)
        val result =
            try {
                runtime.confirm(currentSessionId, manualRoute, clientName)
            } catch (_: IllegalArgumentException) {
                manualRouteView.error = getString(R.string.pairing_invitation_route_invalid)
                return
            } catch (_: RuntimeException) {
                showFailure()
                return
            } finally {
                Arrays.fill(clientName, 0.toByte())
            }
        when (result) {
            PairingSessionStartResult.STARTED,
            PairingSessionStartResult.ALREADY_STARTED,
            -> {
                Unit
            }

            PairingSessionStartResult.MISSING -> {
                showFatal(R.string.pairing_invitation_reopen)
            }

            PairingSessionStartResult.FAILED_TO_START -> {
                // The runtime publishes the sanitized failure through the existing subscription.
            }
        }
    }

    /**
     * Render durable activation success and wait for explicit acknowledgement.
     *
     * @param recoveredExisting Whether an exact prior activation was recovered.
     */
    private fun showSuccess(recoveredExisting: Boolean) {
        terminalPresented = true
        pairingSucceeded = true
        statusView.text =
            getString(
                if (recoveredExisting) {
                    R.string.pairing_invitation_success_existing
                } else {
                    R.string.pairing_invitation_success
                },
            )
        manualRouteView.visibility = View.GONE
        confirmButton.visibility = View.GONE
        cancelButton.setText(R.string.pairing_invitation_done)
    }

    /**
     * Render a generic failure without exposing actor diagnostics.
     */
    private fun showFailure() {
        terminalPresented = true
        pairingSucceeded = false
        statusView.text = getString(R.string.pairing_invitation_failed)
        manualRouteView.visibility = View.GONE
        confirmButton.visibility = View.GONE
        cancelButton.setText(R.string.pairing_invitation_done)
    }

    /**
     * Render an unrecoverable local state and offer only a close action.
     *
     * @param messageId Localized generic error.
     */
    private fun showFatal(messageId: Int) {
        terminalPresented = true
        pairingSucceeded = false
        statusView.text = getString(messageId)
        manualRouteView.visibility = View.GONE
        confirmButton.visibility = View.GONE
        cancelButton.setText(R.string.pairing_invitation_done)
    }

    /**
     * Render a neutral placeholder while a restored session subscription is attached.
     */
    private fun showAwaitingRuntime() {
        statusView.text = getString(R.string.pairing_invitation_restoring)
        manualRouteView.visibility = View.GONE
        confirmButton.isEnabled = false
    }

    /**
     * Cancel all runtime state before closing the Activity.
     */
    private fun cancelAndFinish() {
        subscription?.close()
        subscription = null
        sessionId?.let {
            runtime.cancel(it)
            runtime.dismissResult(it)
        }
        sessionId = null
        finish()
    }

    /**
     * Acknowledge a terminal result and close the Activity.
     */
    private fun dismissAndFinish() {
        val openPairedHosts = pairingSucceeded
        subscription?.close()
        subscription = null
        sessionId?.let {
            runtime.dismissResult(it)
        }
        sessionId = null
        if (openPairedHosts) {
            startActivity(PairedQuicHostsActivity.createIntent(this))
        }
        finish()
    }

    private companion object {
        const val STATE_SESSION_ID = "pairing_session_id"
        const val CLIENT_NAME = "Artemis"
    }
}
