package com.limelight

import android.content.Context
import android.content.res.ColorStateList
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.limelight.databinding.ItemPairedQuicHostBinding

/**
 * Diff-backed directory of paired hosts.
 *
 * <p>The row deliberately presents only decision-making information. Full cryptographic
 * identifiers, protocol correlations, authorization generations, and transport enum names stay
 * outside the primary streaming journey. An unnamed Route-less Host uses only a short Host-ID
 * suffix as non-authoritative visual disambiguation.
 *
 * @param onHostSelected Invoked when the user taps the host card to connect.
 * @param onRoutesSelected Invoked only from the independent Route management action.
 */
internal class PairedQuicHostAdapter(
    private val onHostSelected: (PairedQuicHostModel) -> Unit,
    private val onRoutesSelected: (PairedQuicHostModel) -> Unit = {},
    private val onScreensSelected: (PairedQuicHostModel) -> Unit = onHostSelected,
) : ListAdapter<PairedQuicHostModel, PairedQuicHostAdapter.HostViewHolder>(DIFF_CALLBACK) {
    /** Create one host-card holder. */
    override fun onCreateViewHolder(
        parent: ViewGroup,
        viewType: Int,
    ): HostViewHolder =
        HostViewHolder(
            ItemPairedQuicHostBinding.inflate(
                LayoutInflater.from(parent.context),
                parent,
                false,
            ),
            onRoutesSelected,
            onScreensSelected,
            onHostSelected,
        )

    /** Bind the current immutable host snapshot. */
    override fun onBindViewHolder(
        holder: HostViewHolder,
        position: Int,
    ) {
        holder.bind(getItem(position))
    }

    /** Owns the host card and its independent screen and route actions. */
    internal class HostViewHolder(
        private val binding: ItemPairedQuicHostBinding,
        private val onRoutesSelected: (PairedQuicHostModel) -> Unit = {},
        private val onScreensSelected: (PairedQuicHostModel) -> Unit = {},
        private val onHostSelected: (PairedQuicHostModel) -> Unit,
    ) : RecyclerView.ViewHolder(binding.root) {
        /** Render one host without exposing protocol diagnostics. */
        fun bind(host: PairedQuicHostModel) {
            val context = binding.root.context
            val title = hostTitle(context, host)
            val badge = hostBadge(context, host)
            val supporting = hostSupportingText(context, host)
            val progressVisible = hostShowsProgress(host)
            val canOpen =
                host.routeHost != null &&
                    host.quicPort != null &&
                    host.connectionState != PairedQuicHostConnectionState.STARTING

            binding.pairedQuicHostName.text = title
            binding.pairedQuicHostRoute.text =
                if (host.routeHost == null) {
                    context.getString(R.string.paired_quic_hosts_no_enabled_route)
                } else if (title == host.routeHost) {
                    context.getString(R.string.paired_quic_hosts_securely_paired)
                } else {
                    host.routeHost
                }
            binding.pairedQuicHostState.text = badge.text
            binding.pairedQuicHostState.chipBackgroundColor =
                ColorStateList.valueOf(ContextCompat.getColor(context, badge.backgroundColor))
            binding.pairedQuicHostState.setTextColor(
                ContextCompat.getColor(context, badge.textColor),
            )
            binding.pairedQuicHostSupporting.text = supporting
            binding.pairedQuicHostProgress.visibility =
                if (progressVisible) View.VISIBLE else View.GONE
            binding.pairedQuicHostDisclosure.visibility =
                if (canOpen) View.VISIBLE else View.INVISIBLE
            binding.pairedQuicHostDisclosure.setOnClickListener {
                if (canOpen) onScreensSelected(host)
            }
            binding.root.isEnabled = canOpen
            binding.root.contentDescription =
                context.getString(
                    R.string.paired_quic_hosts_host_content_description,
                    title,
                    badge.text,
                    supporting,
                )
            binding.root.setOnClickListener {
                if (canOpen) {
                    onHostSelected(host)
                }
            }
            binding.pairedQuicHostRoutes.contentDescription =
                context.getString(
                    R.string.paired_quic_hosts_manage_routes_description,
                    title,
                )
            binding.pairedQuicHostRoutes.text =
                if (host.routeCount == 0) {
                    context.getString(R.string.paired_quic_hosts_add_route)
                } else {
                    context.getString(
                        R.string.paired_quic_hosts_route_count,
                        host.routeCount,
                    )
                }
            binding.pairedQuicHostRoutes.setOnClickListener {
                onRoutesSelected(host)
            }
        }
    }

    /** User-visible compact status badge. */
    private data class HostBadge(
        val text: String,
        val backgroundColor: Int,
        val textColor: Int,
    )

    internal companion object {
        private val DIFF_CALLBACK =
            object : DiffUtil.ItemCallback<PairedQuicHostModel>() {
                override fun areItemsTheSame(
                    oldItem: PairedQuicHostModel,
                    newItem: PairedQuicHostModel,
                ): Boolean = oldItem.hostId == newItem.hostId

                override fun areContentsTheSame(
                    oldItem: PairedQuicHostModel,
                    newItem: PairedQuicHostModel,
                ): Boolean = oldItem == newItem
            }

        /**
         * Prefer authenticated host metadata, with the durable route as a safe fallback.
         *
         * <p>If neither exists, a short suffix of the already-canonical Host ID distinguishes rows
         * for presentation only. It is never used as a Host identity or Route substitute.
         */
        fun hostTitle(
            context: Context,
            host: PairedQuicHostModel,
        ): String =
            host.lastAuthenticatedDisplayName
                ?: if (host.hostInfoProbeState == PairedQuicHostInfoProbeState.AUTHENTICATED) {
                    host.hostInfo?.displayName ?: host.routeHost
                } else {
                    host.routeHost
                }
                ?: context.getString(
                    R.string.paired_quic_hosts_unnamed_host_with_suffix,
                    host.hostId.takeLast(HOST_ID_DISPLAY_SUFFIX_CHARACTERS),
                )

        /** Return whether the row is waiting on connection or catalog work. */
        fun hostShowsProgress(host: PairedQuicHostModel): Boolean =
            host.connectionState == PairedQuicHostConnectionState.STARTING ||
                host.displayCatalogState == PairedQuicDisplayCatalogState.LOADING ||
                (
                    host.connectionState == PairedQuicHostConnectionState.READY &&
                        host.hostInfoProbeState != PairedQuicHostInfoProbeState.AUTHENTICATED
                )

        /** Map internal state to one concise supporting sentence. */
        fun hostSupportingText(
            context: Context,
            host: PairedQuicHostModel,
        ): String =
            when (host.connectionState) {
                PairedQuicHostConnectionState.IDLE -> {
                    if (host.routeHost == null) {
                        context.getString(R.string.paired_quic_hosts_add_route_hint)
                    } else {
                        context.getString(R.string.paired_quic_hosts_open_hint)
                    }
                }

                PairedQuicHostConnectionState.STARTING -> {
                    context.getString(R.string.paired_quic_hosts_connecting_hint)
                }

                PairedQuicHostConnectionState.FAILED -> {
                    context.getString(R.string.paired_quic_hosts_retry_hint)
                }

                PairedQuicHostConnectionState.READY -> {
                    when (host.displayCatalogState) {
                        PairedQuicDisplayCatalogState.NOT_AUTHORIZED -> {
                            context.getString(R.string.paired_quic_hosts_no_permission_hint)
                        }

                        PairedQuicDisplayCatalogState.LOADING,
                        PairedQuicDisplayCatalogState.NOT_REQUESTED,
                        -> {
                            context.getString(R.string.paired_quic_hosts_loading_screens_hint)
                        }

                        PairedQuicDisplayCatalogState.COMPLETE -> {
                            if (host.displays.isEmpty()) {
                                context.getString(R.string.paired_quic_hosts_no_screens_hint)
                            } else {
                                context.getString(R.string.paired_quic_hosts_choose_screen_hint)
                            }
                        }

                        PairedQuicDisplayCatalogState.FAILED -> {
                            context.getString(R.string.paired_quic_hosts_retry_hint)
                        }
                    }
                }
            }

        /** Map internal state to a semantic status chip. */
        private fun hostBadge(
            context: Context,
            host: PairedQuicHostModel,
        ): HostBadge =
            when (host.connectionState) {
                PairedQuicHostConnectionState.IDLE -> {
                    if (host.routeHost == null) {
                        HostBadge(
                            context.getString(R.string.paired_quic_hosts_no_route_short),
                            R.color.artemis_surface_container_high,
                            R.color.artemis_warning,
                        )
                    } else {
                        HostBadge(
                            context.getString(R.string.paired_quic_hosts_paired),
                            R.color.artemis_surface_container_high,
                            R.color.artemis_text_secondary,
                        )
                    }
                }

                PairedQuicHostConnectionState.STARTING -> {
                    HostBadge(
                        context.getString(R.string.paired_quic_hosts_connecting),
                        R.color.artemis_primary_container,
                        R.color.artemis_primary,
                    )
                }

                PairedQuicHostConnectionState.FAILED -> {
                    HostBadge(
                        context.getString(R.string.paired_quic_hosts_unavailable_short),
                        R.color.artemis_surface_container_high,
                        R.color.artemis_error,
                    )
                }

                PairedQuicHostConnectionState.READY -> {
                    when (host.displayCatalogState) {
                        PairedQuicDisplayCatalogState.NOT_AUTHORIZED -> {
                            HostBadge(
                                context.getString(R.string.paired_quic_hosts_access_limited),
                                R.color.artemis_surface_container_high,
                                R.color.artemis_warning,
                            )
                        }

                        PairedQuicDisplayCatalogState.COMPLETE -> {
                            HostBadge(
                                context.resources.getQuantityString(
                                    R.plurals.paired_quic_hosts_screen_count,
                                    host.displays.size,
                                    host.displays.size,
                                ),
                                R.color.artemis_primary_container,
                                R.color.artemis_success,
                            )
                        }

                        else -> {
                            HostBadge(
                                context.getString(R.string.paired_quic_hosts_connected),
                                R.color.artemis_primary_container,
                                R.color.artemis_success,
                            )
                        }
                    }
                }
            }

        private const val HOST_ID_DISPLAY_SUFFIX_CHARACTERS = 8
    }
}
