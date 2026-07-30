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
import com.limelight.nvstream.quic.QuicDisplayTarget
import java.util.Arrays

/**
 * Displays durable paired QUIC endpoints and their authenticated Host Display choices.
 *
 * <p>Selecting a Host first establishes an authenticated connection and retrieves its current
 * Display Catalog. A Display button always selects its opaque ID; labels are presentation-only.
 */
class PairedQuicHostsActivity : AppCompatActivity() {
    private lateinit var hostContainer: LinearLayout
    private lateinit var emptyView: TextView
    private lateinit var loadErrorView: TextView
    private lateinit var refreshButton: Button
    private var controller: PairedQuicHostsController? = null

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
        streamLaunchPreparer = controller?.let { owner -> owner::prepareStreamLaunch }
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
        streamLaunchPreparer = null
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
        row.findViewById<TextView>(R.id.paired_quic_host_displays).text =
            displayCatalogText(host)
        bindDisplayChoices(
            row.findViewById(R.id.paired_quic_host_display_choices),
            host,
        )

        val testButton =
            row.findViewById<Button>(R.id.paired_quic_host_test_connection)
        val canRefreshDisplays =
            host.connectionState != PairedQuicHostConnectionState.STARTING
        testButton.isEnabled = canRefreshDisplays
        testButton.setText(
            if (host.connectionState == PairedQuicHostConnectionState.NOT_TESTED) {
                R.string.paired_quic_hosts_choose_display
            } else {
                R.string.paired_quic_hosts_refresh_displays
            },
        )
        testButton.setOnClickListener {
            if (canRefreshDisplays) {
                controller?.testSecureConnection(host.hostId)
            }
        }
        row.setOnClickListener {
            if (canRefreshDisplays) {
                controller?.testSecureConnection(host.hostId)
            }
        }
        // Installing a listener makes a View clickable, so apply the state last.
        row.isClickable = canRefreshDisplays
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

            PairedQuicHostFailure.APP_LIST_FAILED -> {
                getString(R.string.paired_quic_hosts_failure_app_list)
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
        refreshButton.isEnabled = false
        loadErrorView.setText(R.string.paired_quic_hosts_unavailable)
        loadErrorView.visibility = View.VISIBLE
        emptyView.visibility = View.GONE
    }

    companion object {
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
