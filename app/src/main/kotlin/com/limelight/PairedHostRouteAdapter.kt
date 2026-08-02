package com.limelight

import android.content.Context
import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.limelight.databinding.ItemPairedHostRouteBinding
import com.limelight.nvstream.quic.HostRouteLocatorKind
import com.limelight.nvstream.quic.HostRouteSource
import java.text.DateFormat
import java.util.Date

/**
 * Diff-backed list of independently editable connection Routes for one Paired Host.
 *
 * @param onEnabledChanged Explicit Route attempt-state change.
 * @param onMove Explicit one-position priority change.
 * @param onEdit Edit request for one stable Route.
 * @param onDelete Delete request for one stable Route.
 */
internal class PairedHostRouteAdapter(
    private val onEnabledChanged: (PairedHostRouteModel, Boolean) -> Unit,
    private val onMove: (PairedHostRouteModel, PairedHostRouteMove) -> Unit,
    private val onEdit: (PairedHostRouteModel) -> Unit,
    private val onDelete: (PairedHostRouteModel) -> Unit,
) : ListAdapter<PairedHostRouteModel, PairedHostRouteAdapter.RouteViewHolder>(DIFF_CALLBACK) {
    /** Inflate one Material Route card. */
    override fun onCreateViewHolder(
        parent: ViewGroup,
        viewType: Int,
    ): RouteViewHolder =
        RouteViewHolder(
            ItemPairedHostRouteBinding.inflate(
                LayoutInflater.from(parent.context),
                parent,
                false,
            ),
            onEnabledChanged,
            onMove,
            onEdit,
            onDelete,
        )

    /** Bind one immutable Route snapshot and its current order boundaries. */
    override fun onBindViewHolder(
        holder: RouteViewHolder,
        position: Int,
    ) {
        holder.bind(getItem(position), itemCount)
    }

    /** Own one Route card and its explicit independent actions. */
    internal class RouteViewHolder(
        private val binding: ItemPairedHostRouteBinding,
        private val onEnabledChanged: (PairedHostRouteModel, Boolean) -> Unit,
        private val onMove: (PairedHostRouteModel, PairedHostRouteMove) -> Unit,
        private val onEdit: (PairedHostRouteModel) -> Unit,
        private val onDelete: (PairedHostRouteModel) -> Unit,
    ) : RecyclerView.ViewHolder(binding.root) {
        /** Render one Route without exposing its owning cryptographic Host ID. */
        fun bind(
            route: PairedHostRouteModel,
            routeCount: Int,
        ) {
            val context = binding.root.context
            val title =
                route.label
                    ?: context.getString(
                        R.string.paired_host_routes_default_label,
                        route.priority + 1,
                    )
            val status =
                context.getString(
                    if (route.enabled) {
                        R.string.paired_host_routes_enabled
                    } else {
                        R.string.paired_host_routes_disabled
                    },
                )
            binding.pairedHostRouteLabel.text = title
            binding.pairedHostRouteAddress.text = endpointText(context, route)
            binding.pairedHostRouteMetadata.text =
                context.getString(
                    R.string.paired_host_routes_metadata,
                    route.priority + 1,
                    kindText(context, route.locatorKind),
                    sourceText(context, route.source),
                )
            binding.pairedHostRouteLastReady.text = lastReadyText(context, route)
            binding.pairedHostRouteEnabled.setOnCheckedChangeListener(null)
            binding.pairedHostRouteEnabled.isChecked = route.enabled
            binding.pairedHostRouteEnabled.text = status
            binding.pairedHostRouteEnabled.contentDescription =
                context.getString(
                    R.string.paired_host_routes_status_description,
                    title,
                    status,
                )
            binding.pairedHostRouteEnabled.setOnCheckedChangeListener { _, enabled ->
                onEnabledChanged(route, enabled)
            }
            binding.pairedHostRouteMoveUp.isEnabled = route.priority > 0
            binding.pairedHostRouteMoveDown.isEnabled = route.priority + 1 < routeCount
            binding.pairedHostRouteMoveUp.setOnClickListener {
                onMove(route, PairedHostRouteMove.UP)
            }
            binding.pairedHostRouteMoveDown.setOnClickListener {
                onMove(route, PairedHostRouteMove.DOWN)
            }
            binding.pairedHostRouteEdit.setOnClickListener { onEdit(route) }
            binding.pairedHostRouteDelete.setOnClickListener { onDelete(route) }
            binding.root.contentDescription =
                listOf(
                    title,
                    endpointText(context, route),
                    status,
                    binding.pairedHostRouteMetadata.text,
                    binding.pairedHostRouteLastReady.text,
                ).joinToString(". ")
        }
    }

    internal companion object {
        private val DIFF_CALLBACK =
            object : DiffUtil.ItemCallback<PairedHostRouteModel>() {
                override fun areItemsTheSame(
                    oldItem: PairedHostRouteModel,
                    newItem: PairedHostRouteModel,
                ): Boolean = oldItem.routeId == newItem.routeId

                override fun areContentsTheSame(
                    oldItem: PairedHostRouteModel,
                    newItem: PairedHostRouteModel,
                ): Boolean = oldItem == newItem
            }

        /** Format one endpoint with unambiguous IPv6 brackets. */
        fun endpointText(
            context: Context,
            route: PairedHostRouteModel,
        ): String =
            context.getString(
                if (route.locatorKind == HostRouteLocatorKind.IPV6) {
                    R.string.paired_host_routes_endpoint_ipv6
                } else {
                    R.string.paired_host_routes_endpoint
                },
                route.address,
                route.port,
            )

        /** Map one typed Route locator family to presentation text. */
        fun kindText(
            context: Context,
            kind: HostRouteLocatorKind,
        ): String =
            context.getString(
                when (kind) {
                    HostRouteLocatorKind.DNS -> R.string.paired_host_routes_kind_dns
                    HostRouteLocatorKind.IPV4 -> R.string.paired_host_routes_kind_ipv4
                    HostRouteLocatorKind.IPV6 -> R.string.paired_host_routes_kind_ipv6
                },
            )

        /** Map durable provenance to concise presentation text. */
        fun sourceText(
            context: Context,
            source: HostRouteSource,
        ): String =
            context.getString(
                when (source) {
                    HostRouteSource.PAIRING -> R.string.paired_host_routes_source_pairing
                    HostRouteSource.MANUAL -> R.string.paired_host_routes_source_manual
                    HostRouteSource.MIGRATED -> R.string.paired_host_routes_source_migrated
                },
            )

        /** Format latest authenticated READY history without implying current reachability. */
        fun lastReadyText(
            context: Context,
            route: PairedHostRouteModel,
        ): String {
            val readyAt =
                route.lastReadyAtEpochMillis
                    ?: return context.getString(R.string.paired_host_routes_never_ready)
            return context.getString(
                R.string.paired_host_routes_last_ready,
                DateFormat
                    .getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
                    .format(Date(readyAt)),
            )
        }
    }
}
