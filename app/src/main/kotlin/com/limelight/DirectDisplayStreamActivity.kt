package com.limelight

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.Looper
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import com.limelight.preferences.PreferenceConfiguration

/**
 * Owns one direct stream for the exact opaque screen selected in the paired-Host picker.
 *
 * <p>This Activity never trusts picker metadata. It reconnects through the durable Host ID,
 * retrieves a fresh Display Catalog, and lets [DirectDisplayStreamController] require exact
 * revision and opaque-ID equality before START_SESSION. There is no application launch RPC and
 * no Desktop, primary, label, ordinal, geometry, or index fallback.
 */
class DirectDisplayStreamActivity : AppCompatActivity() {
    private lateinit var statusView: TextView
    private lateinit var screenView: TextView
    private lateinit var videoPlaceholder: View
    private var controller: DirectDisplayStreamController? = null
    private var failureShown = false

    /**
     * Decode the minimal launch target, bind the runtime, and prepare the stream shell.
     *
     * @param savedInstanceState Framework state bundle.
     */
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_direct_display_stream)
        statusView = findViewById(R.id.direct_display_stream_status)
        screenView = findViewById(R.id.direct_display_stream_screen)
        videoPlaceholder = findViewById(R.id.direct_display_stream_video)
        findViewById<Button>(R.id.direct_display_stream_close).setOnClickListener {
            finish()
        }
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)

        if (!BuildConfig.QUIC_TRANSPORT) {
            failCreation(R.string.direct_display_stream_unavailable)
            return
        }
        val target = decodeLaunchTarget(intent)
        if (target == null) {
            failCreation(R.string.direct_display_stream_invalid_selection)
            return
        }
        val runtime =
            try {
                (application as ArtemisApplication).quicSecurityRuntime
            } catch (_: RuntimeException) {
                failCreation(R.string.direct_display_stream_unavailable)
                return
            }
        val videoPreferences =
            try {
                val preferences = PreferenceConfiguration.readPreferences(this)
                val frameRate =
                    DirectDisplayVideoPreferences.frameRateRational(
                        preferences.fps,
                    )
                DirectDisplayVideoPreferences(
                    preferences.width,
                    preferences.height,
                    frameRate.first,
                    frameRate.second,
                    preferences.bitrate.toLong(),
                )
            } catch (_: RuntimeException) {
                failCreation(R.string.direct_display_stream_invalid_preferences)
                return
            }
        controller =
            DirectDisplayStreamController(
                RuntimePairedQuicHostsGateway(runtime),
                target,
                videoPreferences,
            ) { model ->
                publishModel(model)
            }
    }

    /**
     * Reconnect whenever this Activity becomes visible.
     */
    override fun onStart() {
        super.onStart()
        controller?.start()
    }

    /**
     * Synchronously release the exact Host reservation before leaving the foreground.
     */
    override fun onStop() {
        controller?.stop()
        super.onStop()
    }

    /**
     * Permanently release controller ownership.
     */
    override fun onDestroy() {
        controller?.close()
        controller = null
        super.onDestroy()
    }

    /**
     * Render one immutable controller model on the main thread.
     *
     * @param model Current direct-stream model.
     */
    private fun publishModel(model: DirectDisplayStreamModel) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            render(model)
        } else {
            runOnUiThread {
                render(model)
            }
        }
    }

    /**
     * Render stream progress without displaying opaque identifiers.
     *
     * @param model Current direct-stream model.
     */
    private fun render(model: DirectDisplayStreamModel) {
        if (isDestroyed) {
            return
        }
        statusView.text =
            when (model.state) {
                DirectDisplayStreamState.STOPPED -> {
                    getString(R.string.direct_display_stream_status_stopped)
                }

                DirectDisplayStreamState.CONNECTING -> {
                    getString(R.string.direct_display_stream_status_connecting)
                }

                DirectDisplayStreamState.VERIFYING_SCREEN -> {
                    getString(R.string.direct_display_stream_status_verifying)
                }

                DirectDisplayStreamState.NEGOTIATING_SESSION -> {
                    getString(R.string.direct_display_stream_status_negotiating)
                }

                DirectDisplayStreamState.CONFIRMING_SESSION -> {
                    getString(R.string.direct_display_stream_status_confirming)
                }

                DirectDisplayStreamState.STREAMING -> {
                    getString(R.string.direct_display_stream_status_streaming)
                }

                DirectDisplayStreamState.FAILED -> {
                    getString(
                        R.string.direct_display_stream_status_failed,
                        failureText(model),
                    )
                }
            }
        screenView.visibility =
            if (model.screenLabel == null) {
                View.GONE
            } else {
                View.VISIBLE
            }
        model.screenLabel?.let {
            screenView.text =
                getString(
                    R.string.direct_display_stream_verified_screen,
                    it,
                )
        }
        videoPlaceholder.visibility =
            if (model.state == DirectDisplayStreamState.STREAMING) {
                View.VISIBLE
            } else {
                View.INVISIBLE
            }
        if (model.state == DirectDisplayStreamState.FAILED && !failureShown) {
            failureShown = true
            Toast
                .makeText(
                    this,
                    getString(
                        R.string.direct_display_stream_launch_failed,
                        failureText(model),
                    ),
                    Toast.LENGTH_LONG,
                ).show()
            finish()
        }
    }

    /**
     * Convert one stable controller failure to localized presentation text.
     *
     * @param model Failed direct-stream model.
     * @return Localized failure detail.
     */
    private fun failureText(model: DirectDisplayStreamModel): String =
        when (model.failure) {
            DirectDisplayStreamFailure.UNKNOWN_HOST -> {
                getString(R.string.direct_display_stream_failure_unknown_host)
            }

            DirectDisplayStreamFailure.ALREADY_ACTIVE -> {
                getString(R.string.direct_display_stream_failure_already_active)
            }

            DirectDisplayStreamFailure.AT_CAPACITY -> {
                getString(R.string.direct_display_stream_failure_at_capacity)
            }

            DirectDisplayStreamFailure.FAILED_TO_START -> {
                getString(R.string.direct_display_stream_failure_start)
            }

            DirectDisplayStreamFailure.CONNECTION_FAILED -> {
                model.transportFailure?.name
                    ?: getString(R.string.direct_display_stream_failure_connection)
            }

            DirectDisplayStreamFailure.CONNECTION_CLOSED -> {
                getString(R.string.direct_display_stream_failure_closed)
            }

            DirectDisplayStreamFailure.SCREEN_CATALOG_CHANGED -> {
                getString(R.string.direct_display_stream_failure_catalog_changed)
            }

            DirectDisplayStreamFailure.SCREEN_UNAVAILABLE -> {
                getString(R.string.direct_display_stream_failure_screen_missing)
            }

            DirectDisplayStreamFailure.DISPLAY_CATALOG_REJECTED -> {
                getString(
                    R.string.direct_display_stream_failure_catalog_rejected,
                    model.protocolStatus?.name ?: "PROTOCOL",
                )
            }

            DirectDisplayStreamFailure.START_SESSION_REJECTED -> {
                getString(
                    R.string.direct_display_stream_failure_start_rejected,
                    model.protocolStatus?.name ?: "PROTOCOL",
                )
            }

            DirectDisplayStreamFailure.SESSION_READY_REJECTED -> {
                getString(
                    R.string.direct_display_stream_failure_ready_rejected,
                    model.protocolStatus?.name ?: "PROTOCOL",
                )
            }

            DirectDisplayStreamFailure.LOCAL_REQUEST_REJECTED -> {
                getString(R.string.direct_display_stream_failure_local_queue)
            }

            DirectDisplayStreamFailure.PROTOCOL_FAILED,
            null,
            -> {
                getString(R.string.direct_display_stream_failure_protocol)
            }
        }

    /**
     * Show an Activity-construction failure and return to the picker.
     *
     * @param messageRes Localized failure resource.
     */
    private fun failCreation(messageRes: Int) {
        Toast.makeText(this, messageRes, Toast.LENGTH_LONG).show()
        finish()
    }

    companion object {
        private const val EXTRA_HOST_ID = "com.limelight.direct_stream.HOST_ID"
        private const val EXTRA_DISPLAY_ID = "com.limelight.direct_stream.DISPLAY_ID"
        private const val EXTRA_CATALOG_REVISION =
            "com.limelight.direct_stream.CATALOG_REVISION"

        /**
         * Build an explicit internal Intent containing only canonical selection identity.
         *
         * @param context Launching context.
         * @param target Minimal exact-screen picker handoff.
         * @return Explicit internal Activity Intent.
         */
        internal fun createIntent(
            context: Context,
            target: DirectDisplayLaunchTarget,
        ): Intent =
            Intent(context, DirectDisplayStreamActivity::class.java)
                .putExtra(EXTRA_HOST_ID, target.hostId)
                .putExtra(EXTRA_DISPLAY_ID, target.copyDisplayId())
                .putExtra(EXTRA_CATALOG_REVISION, target.catalogRevision)

        /**
         * Strictly decode the three-field internal handoff.
         *
         * @param intent Activity Intent.
         * @return Validated target, or `null` without any fallback.
         */
        internal fun decodeLaunchTarget(intent: Intent): DirectDisplayLaunchTarget? {
            val hostId = intent.getStringExtra(EXTRA_HOST_ID) ?: return null
            val displayId = intent.getByteArrayExtra(EXTRA_DISPLAY_ID) ?: return null
            val revision =
                if (intent.hasExtra(EXTRA_CATALOG_REVISION)) {
                    intent.getLongExtra(EXTRA_CATALOG_REVISION, 0L)
                } else {
                    return null
                }
            return try {
                DirectDisplayLaunchTarget(hostId, displayId, revision)
            } catch (_: IllegalArgumentException) {
                null
            }
        }
    }
}
