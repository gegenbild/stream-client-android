package com.limelight

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.limelight.databinding.ItemQuicDisplayBinding
import com.limelight.nvstream.quic.QuicDisplayTarget

/**
 * Diff-backed list of authenticated display choices for one selected host.
 *
 * <p>Labels and metadata are presentation-only. The click callback receives the immutable record
 * so the caller can copy and submit only its opaque display identifier.
 *
 * @param onDisplaySelected Invoked only after an explicit display-card click.
 */
internal class QuicDisplayAdapter(
    private val onDisplaySelected: (QuicDisplayTarget) -> Unit,
) : ListAdapter<QuicDisplayTarget, QuicDisplayAdapter.DisplayViewHolder>(DIFF_CALLBACK) {
    /** Create one display-card holder. */
    override fun onCreateViewHolder(
        parent: ViewGroup,
        viewType: Int,
    ): DisplayViewHolder =
        DisplayViewHolder(
            ItemQuicDisplayBinding.inflate(
                LayoutInflater.from(parent.context),
                parent,
                false,
            ),
            onDisplaySelected,
        )

    /** Bind one immutable display record. */
    override fun onBindViewHolder(
        holder: DisplayViewHolder,
        position: Int,
    ) {
        holder.bind(getItem(position))
    }

    /** Owns one display card and its explicit stream-launch action. */
    internal class DisplayViewHolder(
        private val binding: ItemQuicDisplayBinding,
        private val onDisplaySelected: (QuicDisplayTarget) -> Unit,
    ) : RecyclerView.ViewHolder(binding.root) {
        /** Render a display label, human metadata, and optional Primary marker. */
        fun bind(display: QuicDisplayTarget) {
            val context = binding.root.context
            val details =
                if (display.metadataKnown) {
                    context.getString(
                        R.string.paired_quic_hosts_display_metadata,
                        display.width,
                        display.height,
                        display.refreshRateNumerator.toDouble() /
                            display.refreshRateDenominator.toDouble(),
                    )
                } else {
                    context.getString(
                        R.string.paired_quic_hosts_display_metadata_unknown,
                    )
                }
            binding.quicDisplayName.text = display.label
            binding.quicDisplayDetails.text = details
            binding.quicDisplayPrimary.visibility =
                if (display.primary) View.VISIBLE else View.GONE
            binding.root.contentDescription =
                context.getString(
                    R.string.paired_quic_hosts_display_content_description,
                    display.label,
                    details,
                )
            binding.root.setOnClickListener {
                onDisplaySelected(display)
            }
        }
    }

    private companion object {
        val DIFF_CALLBACK =
            object : DiffUtil.ItemCallback<QuicDisplayTarget>() {
                override fun areItemsTheSame(
                    oldItem: QuicDisplayTarget,
                    newItem: QuicDisplayTarget,
                ): Boolean {
                    val oldId = oldItem.copyDisplayId()
                    val newId = newItem.copyDisplayId()
                    return try {
                        java.security.MessageDigest.isEqual(oldId, newId)
                    } finally {
                        java.util.Arrays.fill(oldId, 0.toByte())
                        java.util.Arrays.fill(newId, 0.toByte())
                    }
                }

                override fun areContentsTheSame(
                    oldItem: QuicDisplayTarget,
                    newItem: QuicDisplayTarget,
                ): Boolean = oldItem == newItem
            }
    }
}
