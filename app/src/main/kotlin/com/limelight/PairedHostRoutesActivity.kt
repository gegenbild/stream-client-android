package com.limelight

import android.content.Context
import android.content.Intent
import android.graphics.Rect
import android.os.Bundle
import android.view.View
import androidx.annotation.StringRes
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.limelight.databinding.ActivityPairedHostRoutesBinding
import com.limelight.databinding.DialogPairedHostRouteBinding
import kotlinx.coroutines.launch

/**
 * Material Route management surface for one exact cryptographically Paired Host.
 *
 * <p>The Activity receives only the canonical Host ID selected by the internal Host directory.
 * It never opens a database and delegates every mutation through the process-owned security
 * runtime. Route address, port, label, enabled state, and priority are independently editable;
 * no UI action can replace the Host identity or pairing state.
 */
class PairedHostRoutesActivity : AppCompatActivity() {
    private var binding: ActivityPairedHostRoutesBinding? = null
    private var stateOwner: PairedHostRoutesViewModel? = null
    private lateinit var routeAdapter: PairedHostRouteAdapter

    /** Activity-owned editor exposed only for lifecycle and view-boundary tests. */
    internal var activeEditor: AlertDialog? = null
        private set
    private var activeDeleteConfirmation: AlertDialog? = null

    /** Inflate the Route directory and attach its exact process-runtime gateway. */
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val activityBinding = ActivityPairedHostRoutesBinding.inflate(layoutInflater)
        binding = activityBinding
        setContentView(activityBinding.root)

        val hostId = intent.getStringExtra(EXTRA_HOST_ID)
        val hostTitle = intent.getStringExtra(EXTRA_HOST_TITLE)
        if (hostId == null || hostTitle == null || !isSafeHostTitle(hostTitle)) {
            finish()
            return
        }

        routeAdapter =
            PairedHostRouteAdapter(
                onEnabledChanged = ::setRouteEnabled,
                onMove = ::moveRoute,
                onEdit = ::showRouteEditor,
                onDelete = ::showDeleteConfirmation,
            )
        activityBinding.pairedHostRoutesContainer.layoutManager = LinearLayoutManager(this)
        activityBinding.pairedHostRoutesContainer.adapter = routeAdapter
        activityBinding.pairedHostRoutesToolbar.subtitle = hostTitle
        activityBinding.pairedHostRoutesToolbar.setNavigationOnClickListener { finish() }
        activityBinding.pairedHostRoutesErrorCard.setOnClickListener {
            val owner = stateOwner ?: return@setOnClickListener
            if (owner.models.value.loadFailed) {
                owner.refresh()
            } else {
                owner.clearOperationError()
            }
        }
        activityBinding.pairedHostRoutesToolbar.setOnMenuItemClickListener { item ->
            when (item.itemId) {
                R.id.action_add_host_route -> {
                    showRouteEditor(null)
                    true
                }

                R.id.action_refresh_host_routes -> {
                    stateOwner?.refresh()
                    true
                }

                else -> {
                    false
                }
            }
        }

        val runtime =
            try {
                (application as ArtemisApplication).quicSecurityRuntime
            } catch (_: RuntimeException) {
                showUnavailable(activityBinding)
                return
            }
        val owner =
            try {
                ViewModelProvider(
                    this,
                    PairedHostRoutesViewModelFactory(
                        hostId,
                        RuntimePairedHostRoutesGateway(runtime),
                    ),
                )[PairedHostRoutesViewModel::class.java]
            } catch (_: IllegalArgumentException) {
                finish()
                return
            }
        stateOwner = owner
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                owner.models.collect(::render)
            }
        }
    }

    /** Refresh Route history and externally changed coordinates on every foreground entry. */
    override fun onStart() {
        super.onStart()
        stateOwner?.refresh()
    }

    /** Release Activity-owned dialogs, adapter, bindings, and ViewModel reference. */
    override fun onDestroy() {
        activeEditor?.dismiss()
        activeEditor = null
        activeDeleteConfirmation?.dismiss()
        activeDeleteConfirmation = null
        binding?.pairedHostRoutesContainer?.adapter = null
        stateOwner = null
        binding = null
        super.onDestroy()
    }

    private fun render(model: PairedHostRoutesModel) {
        val activityBinding = binding ?: return
        routeAdapter.submitList(model.routes)
        activityBinding.pairedHostRoutesEmpty.visibility =
            if (model.routes.isEmpty() && !model.loadFailed) View.VISIBLE else View.GONE
        val error = model.operationError
        activityBinding.pairedHostRoutesErrorCard.visibility =
            if (error == null) View.GONE else View.VISIBLE
        if (error != null) {
            activityBinding.pairedHostRoutesError.setText(errorText(error))
        }
        activityBinding.pairedHostRoutesToolbar.menu
            .findItem(R.id.action_add_host_route)
            ?.isEnabled = model.canAddRoute && !model.loadFailed
    }

    private fun setRouteEnabled(
        route: PairedHostRouteModel,
        enabled: Boolean,
    ) {
        val accepted = stateOwner?.setRouteEnabled(route.routeId, enabled) == true
        if (!accepted) {
            val position = routeAdapter.currentList.indexOfFirst { it.routeId == route.routeId }
            if (position >= 0) {
                routeAdapter.notifyItemChanged(position)
            }
        }
    }

    private fun moveRoute(
        route: PairedHostRouteModel,
        move: PairedHostRouteMove,
    ) {
        stateOwner?.moveRoute(route.routeId, move)
    }

    private fun showRouteEditor(route: PairedHostRouteModel?) {
        val owner = stateOwner ?: return
        if (route == null && !owner.models.value.canAddRoute) {
            return
        }
        activeEditor?.dismiss()
        val form = DialogPairedHostRouteBinding.inflate(layoutInflater)
        form.pairedHostRouteAddressInput.setText(route?.address.orEmpty())
        form.pairedHostRoutePortInput.setText(
            getString(
                R.string.paired_host_routes_port_input_value,
                route?.port
                    ?: owner.models.value.routes
                        .firstOrNull()
                        ?.port
                    ?: DEFAULT_QUIC_PORT,
            ),
        )
        form.pairedHostRouteLabelInput.setText(route?.label.orEmpty())
        form.pairedHostRouteEnabledInput.isChecked = route?.enabled ?: true

        val dialog =
            MaterialAlertDialogBuilder(this)
                .setTitle(
                    if (route == null) {
                        R.string.paired_host_routes_add_title
                    } else {
                        R.string.paired_host_routes_edit_title
                    },
                ).setView(form.root)
                .setNegativeButton(R.string.paired_host_routes_cancel, null)
                .setPositiveButton(R.string.paired_host_routes_save, null)
                .create()
        dialog.setOnDismissListener {
            if (activeEditor === dialog) {
                activeEditor = null
            }
        }
        activeEditor = dialog
        dialog.show()
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
            clearFormErrors(form)
            val draft =
                PairedHostRouteDraft(
                    address =
                        form.pairedHostRouteAddressInput.text
                            ?.toString()
                            .orEmpty(),
                    port =
                        form.pairedHostRoutePortInput.text
                            ?.toString()
                            .orEmpty(),
                    label =
                        form.pairedHostRouteLabelInput.text
                            ?.toString()
                            .orEmpty(),
                    enabled = form.pairedHostRouteEnabledInput.isChecked,
                )
            val result =
                if (route == null) {
                    owner.addRoute(draft)
                } else {
                    owner.updateRoute(route.routeId, draft)
                }
            when (result) {
                is PairedHostRouteEditResult.Succeeded -> {
                    dialog.dismiss()
                }

                is PairedHostRouteEditResult.Invalid -> {
                    showFormErrors(form, result.fields)
                }

                is PairedHostRouteEditResult.Failed -> {
                    form.pairedHostRouteFormError.setText(errorText(result.error))
                    form.pairedHostRouteFormError.visibility = View.VISIBLE
                }
            }
        }
    }

    private fun showDeleteConfirmation(route: PairedHostRouteModel) {
        activeDeleteConfirmation?.dismiss()
        val routeName =
            route.label
                ?: getString(
                    R.string.paired_host_routes_default_label,
                    route.priority + 1,
                )
        val dialog =
            MaterialAlertDialogBuilder(this)
                .setTitle(R.string.paired_host_routes_delete_title)
                .setMessage(getString(R.string.paired_host_routes_delete_message, routeName))
                .setNegativeButton(R.string.paired_host_routes_cancel, null)
                .setPositiveButton(R.string.paired_host_routes_delete) { _, _ ->
                    stateOwner?.deleteRoute(route.routeId)
                }.create()
        dialog.setOnDismissListener {
            if (activeDeleteConfirmation === dialog) {
                activeDeleteConfirmation = null
            }
        }
        activeDeleteConfirmation = dialog
        dialog.show()
    }

    private fun showFormErrors(
        form: DialogPairedHostRouteBinding,
        fields: Set<PairedHostRouteField>,
    ) {
        if (PairedHostRouteField.ADDRESS in fields) {
            form.pairedHostRouteAddressLayout.error =
                getString(R.string.paired_host_routes_address_invalid)
        }
        if (PairedHostRouteField.PORT in fields) {
            form.pairedHostRoutePortLayout.error =
                getString(R.string.paired_host_routes_port_invalid)
        }
        if (PairedHostRouteField.LABEL in fields) {
            form.pairedHostRouteLabelLayout.error =
                getString(R.string.paired_host_routes_label_invalid)
        }
        val firstInvalidInput =
            when {
                PairedHostRouteField.ADDRESS in fields -> form.pairedHostRouteAddressInput
                PairedHostRouteField.PORT in fields -> form.pairedHostRoutePortInput
                PairedHostRouteField.LABEL in fields -> form.pairedHostRouteLabelInput
                else -> null
            }
        firstInvalidInput?.let { input ->
            form.root.post {
                if (!input.requestFocus()) {
                    input.requestFocusFromTouch()
                }
                val bounds = Rect()
                input.getDrawingRect(bounds)
                form.root.offsetDescendantRectToMyCoords(input, bounds)
                form.root.smoothScrollTo(0, bounds.top)
            }
        }
    }

    private fun clearFormErrors(form: DialogPairedHostRouteBinding) {
        form.pairedHostRouteAddressLayout.error = null
        form.pairedHostRoutePortLayout.error = null
        form.pairedHostRouteLabelLayout.error = null
        form.pairedHostRouteFormError.visibility = View.GONE
    }

    @StringRes
    private fun errorText(error: PairedHostRouteOperationError): Int =
        when (error) {
            PairedHostRouteOperationError.LOAD_FAILED -> {
                R.string.paired_host_routes_error_load
            }

            PairedHostRouteOperationError.SAVE_FAILED -> {
                R.string.paired_host_routes_error_save
            }

            PairedHostRouteOperationError.ROUTE_LIMIT_REACHED -> {
                R.string.paired_host_routes_error_limit
            }

            PairedHostRouteOperationError.DUPLICATE_ROUTE -> {
                R.string.paired_host_routes_error_duplicate
            }

            PairedHostRouteOperationError.STALE_ROUTE -> {
                R.string.paired_host_routes_error_stale
            }

            PairedHostRouteOperationError.STATUS_FAILED -> {
                R.string.paired_host_routes_error_status
            }

            PairedHostRouteOperationError.REORDER_FAILED -> {
                R.string.paired_host_routes_error_reorder
            }

            PairedHostRouteOperationError.DELETE_FAILED -> {
                R.string.paired_host_routes_error_delete
            }
        }

    private fun showUnavailable(activityBinding: ActivityPairedHostRoutesBinding) {
        activityBinding.pairedHostRoutesError.setText(R.string.paired_quic_hosts_unavailable)
        activityBinding.pairedHostRoutesErrorCard.visibility = View.VISIBLE
        activityBinding.pairedHostRoutesToolbar.menu
            .findItem(R.id.action_add_host_route)
            ?.isEnabled = false
    }

    companion object {
        private const val EXTRA_HOST_ID = "com.limelight.extra.PAIRED_HOST_ROUTE_HOST_ID"
        private const val EXTRA_HOST_TITLE = "com.limelight.extra.PAIRED_HOST_ROUTE_HOST_TITLE"
        private const val DEFAULT_QUIC_PORT = 47_989
        private const val MAXIMUM_HOST_TITLE_CHARACTERS = 253

        /** Accept only short single-line presentation text copied from the internal host model. */
        private fun isSafeHostTitle(title: String): Boolean =
            title.isNotBlank() &&
                title.length <= MAXIMUM_HOST_TITLE_CHARACTERS &&
                title.none { it == '\u0000' || it.isISOControl() }

        /**
         * Create an internal launch intent for one exact Paired Host.
         *
         * @param context Launching context.
         * @param hostId Canonical lowercase cryptographic Host UUID.
         * @param hostTitle Authenticated name or current Route fallback shown as toolbar context.
         * @return Explicit non-exported Activity intent.
         */
        fun createIntent(
            context: Context,
            hostId: String,
            hostTitle: String,
        ): Intent =
            Intent(context, PairedHostRoutesActivity::class.java)
                .putExtra(EXTRA_HOST_ID, hostId)
                .putExtra(EXTRA_HOST_TITLE, hostTitle)
    }
}
