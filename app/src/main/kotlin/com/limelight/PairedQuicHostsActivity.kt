package com.limelight

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.Looper
import android.view.LayoutInflater
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import com.limelight.nvstream.quic.HostSecurityBinding
import com.limelight.nvstream.quic.QuicApplication

/**
 * Displays durable paired QUIC endpoints and runs an authenticated control-channel probe.
 *
 * <p>This Activity does not start media streaming. READY means protocol-v1 Streaming admission
 * succeeded. Authenticated Host metadata is shown only after a correlated GET_HOST_INFO response
 * updated the durable authorization observation.
 */
class PairedQuicHostsActivity : AppCompatActivity() {
    private lateinit var hostContainer: LinearLayout
    private lateinit var emptyView: TextView
    private lateinit var loadErrorView: TextView
    private lateinit var refreshButton: Button
    private var controller: PairedQuicHostsController? = null

    /**
     * Inflate the paired Host directory and attach the application-owned QUIC runtime.
     *
     * @param savedInstanceState Framework state bundle.
     */
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_paired_quic_hosts)
        bindViews()

        if (!BuildConfig.QUIC_TRANSPORT) {
            showUnavailable()
            return
        }

        val runtime =
            try {
                (application as ArtemisApplication).quicSecurityRuntime
            } catch (_: RuntimeException) {
                showUnavailable()
                return
            }
        controller =
            PairedQuicHostsController(
                RuntimePairedQuicHostsGateway(runtime),
            ) { model ->
                publishModel(model)
            }
        refreshButton.setOnClickListener {
            controller?.refresh()
        }
    }

    /**
     * Refresh durable endpoints whenever the Activity becomes visible.
     */
    override fun onStart() {
        super.onStart()
        controller?.refresh()
    }

    /**
     * Close every active Streaming handle before the Activity leaves the foreground.
     */
    override fun onStop() {
        controller?.stop()
        super.onStop()
    }

    /**
     * Permanently release the controller.
     */
    override fun onDestroy() {
        controller?.close()
        controller = null
        super.onDestroy()
    }

    /**
     * Resolve layout views and install non-network navigation handlers.
     */
    private fun bindViews() {
        hostContainer = findViewById(R.id.paired_quic_hosts_container)
        emptyView = findViewById(R.id.paired_quic_hosts_empty)
        loadErrorView = findViewById(R.id.paired_quic_hosts_load_error)
        refreshButton = findViewById(R.id.paired_quic_hosts_refresh)
        findViewById<Button>(R.id.paired_quic_hosts_close).setOnClickListener {
            finish()
        }
    }

    /**
     * Publish a controller model on the Android main thread.
     *
     * @param model Immutable screen state.
     */
    private fun publishModel(model: PairedQuicHostsModel) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            render(model)
        } else {
            runOnUiThread {
                render(model)
            }
        }
    }

    /**
     * Rebuild Host rows from one immutable controller snapshot.
     *
     * @param model Immutable screen state.
     */
    private fun render(model: PairedQuicHostsModel) {
        if (isFinishing || isDestroyed) {
            return
        }
        loadErrorView.visibility =
            if (model.loadFailed) {
                View.VISIBLE
            } else {
                View.GONE
            }
        emptyView.visibility =
            if (!model.loadFailed && model.hosts.isEmpty()) {
                View.VISIBLE
            } else {
                View.GONE
            }

        hostContainer.removeAllViews()
        val inflater = LayoutInflater.from(this)
        for (host in model.hosts) {
            val row =
                inflater.inflate(
                    R.layout.item_paired_quic_host,
                    hostContainer,
                    false,
                )
            bindHostRow(row, host)
            hostContainer.addView(row)
        }
    }

    /**
     * Bind one paired Host row and its connection-test action.
     *
     * @param row Inflated row root.
     * @param host Immutable Host presentation model.
     */
    private fun bindHostRow(
        row: View,
        host: PairedQuicHostModel,
    ) {
        row.findViewById<TextView>(R.id.paired_quic_host_id).text =
            getString(R.string.paired_quic_hosts_host_id, host.hostId)
        row.findViewById<TextView>(R.id.paired_quic_host_route).text =
            getString(R.string.paired_quic_hosts_route, host.routeHost)
        row.findViewById<TextView>(R.id.paired_quic_host_port).text =
            getString(R.string.paired_quic_hosts_port, host.quicPort)
        row.findViewById<TextView>(R.id.paired_quic_host_state).text =
            connectionStateText(host)
        row.findViewById<TextView>(R.id.paired_quic_host_ping).text =
            hostInfoProbeText(host)
        row.findViewById<TextView>(R.id.paired_quic_host_applications).text =
            appListText(host)

        val testButton =
            row.findViewById<Button>(R.id.paired_quic_host_test_connection)
        testButton.isEnabled =
            host.connectionState != PairedQuicHostConnectionState.STARTING
        testButton.setText(
            if (host.connectionState == PairedQuicHostConnectionState.NOT_TESTED) {
                R.string.paired_quic_hosts_test_connection
            } else {
                R.string.paired_quic_hosts_retest_connection
            },
        )
        testButton.setOnClickListener {
            controller?.testSecureConnection(host.hostId)
        }
    }

    /**
     * Render one stable authenticated connection-test state.
     *
     * @param host Host presentation model.
     * @return Localized status text.
     */
    private fun connectionStateText(host: PairedQuicHostModel): String =
        when (host.connectionState) {
            PairedQuicHostConnectionState.NOT_TESTED -> {
                getString(R.string.paired_quic_hosts_state_not_tested)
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
     * Render only a fully validated typed QUIC application catalog.
     *
     * @param host Host presentation model.
     * @return Localized catalog status or application identifiers and names.
     */
    private fun appListText(host: PairedQuicHostModel): String =
        when (host.appListState) {
            PairedQuicAppListState.NOT_REQUESTED -> {
                getString(R.string.paired_quic_hosts_apps_not_requested)
            }

            PairedQuicAppListState.NOT_AUTHORIZED -> {
                getString(R.string.paired_quic_hosts_apps_not_authorized)
            }

            PairedQuicAppListState.LOADING -> {
                getString(R.string.paired_quic_hosts_apps_loading)
            }

            PairedQuicAppListState.COMPLETE -> {
                getString(
                    R.string.paired_quic_hosts_apps_complete,
                    host.applications.size,
                    applicationRows(host.applications),
                )
            }

            PairedQuicAppListState.FAILED -> {
                val failure =
                    host.appListFailureStatus?.name
                        ?: getString(R.string.paired_quic_hosts_apps_protocol_failure)
                if (host.applications.isEmpty()) {
                    getString(R.string.paired_quic_hosts_apps_failed, failure)
                } else {
                    getString(
                        R.string.paired_quic_hosts_apps_failed_with_previous,
                        failure,
                        applicationRows(host.applications),
                    )
                }
            }
        }

    /**
     * Render a bounded application preview for the single Host-row TextView.
     *
     * <p>The complete catalog remains available in the controller model, while the main thread
     * formats at most [MAXIMUM_VISIBLE_APPLICATION_ROWS] records and one omitted-count summary.
     *
     * @param applications Complete validated application catalog.
     * @return Bounded localized preview.
     */
    private fun applicationRows(applications: List<QuicApplication>): String =
        buildString {
            val visibleCount =
                minOf(
                    applications.size,
                    MAXIMUM_VISIBLE_APPLICATION_ROWS,
                )
            for (index in 0 until visibleCount) {
                if (isNotEmpty()) {
                    append('\n')
                }
                val application = applications[index]
                append(
                    getString(
                        R.string.paired_quic_hosts_apps_item,
                        application.applicationId,
                        application.displayName,
                    ),
                )
            }
            val hiddenCount = applications.size - visibleCount
            if (hiddenCount > 0) {
                if (isNotEmpty()) {
                    append('\n')
                }
                append(
                    getString(
                        R.string.paired_quic_hosts_apps_more,
                        hiddenCount,
                    ),
                )
            }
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

            PairedQuicHostFailure.APP_LIST_FAILED -> {
                getString(R.string.paired_quic_hosts_failure_app_list)
            }

            null -> {
                getString(R.string.paired_quic_hosts_failure_session)
            }
        }

    /**
     * Render a local runtime-unavailable state.
     */
    private fun showUnavailable() {
        refreshButton.isEnabled = false
        loadErrorView.setText(R.string.paired_quic_hosts_unavailable)
        loadErrorView.visibility = View.VISIBLE
        emptyView.visibility = View.GONE
    }

    companion object {
        /** Maximum application records formatted into one Host-row TextView. */
        internal const val MAXIMUM_VISIBLE_APPLICATION_ROWS = 32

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
