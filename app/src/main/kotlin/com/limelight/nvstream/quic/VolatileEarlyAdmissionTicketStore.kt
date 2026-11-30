package com.limelight.nvstream.quic

import java.io.Closeable
import java.security.MessageDigest
import java.util.Arrays
import java.util.LinkedHashMap
import java.util.concurrent.TimeUnit

/**
 * Fixed process-local limits for opaque TLS Early Admission tickets.
 */
internal object EarlyAdmissionTicketLimits {
    /** Largest opaque quiche ticket retained by Artemis. */
    const val MAXIMUM_TICKET_BYTES = 16 * 1024

    /** Maximum number of distinct Host/Principal/Credential tuples. */
    const val MAXIMUM_TUPLES = 32

    /** Local ticket lifetime cap, independent of the TLS ticket's shorter lifetime. */
    val MAXIMUM_LIFETIME_NANOS: Long = TimeUnit.MINUTES.toNanos(10)
}

/**
 * Move-only process-memory owner for one already-burned Early Admission ticket.
 *
 * <p>The ticket has already been atomically removed from its store. Closing this value or taking
 * its bytes is terminal; no path can return it to the store.
 */
internal class VolatileEarlyAdmissionTicket internal constructor(
    private var ticketBytes: ByteArray,
) : Closeable {
    private var closed = false

    /** Number of opaque ticket bytes still owned by this value. */
    val size: Int
        @Synchronized get() = ticketBytes.size

    /**
     * Transfer the sole byte-array owner to one native connection attempt.
     *
     * @return Original opaque ticket bytes, or an empty array after a prior transfer or close.
     */
    @Synchronized
    fun takeBytes(): ByteArray {
        if (closed) {
            return ByteArray(0)
        }
        closed = true
        val owned = ticketBytes
        ticketBytes = ByteArray(0)
        return owned
    }

    /** Permanently overwrite any ticket bytes not transferred to native startup. */
    @Synchronized
    override fun close() {
        if (!closed) {
            closed = true
            Arrays.fill(ticketBytes, 0.toByte())
            ticketBytes = ByteArray(0)
        }
    }
}

/**
 * Volatile ticket boundary used by one Streaming actor.
 */
internal interface EarlyAdmissionTicketStore : Closeable {
    /**
     * Atomically remove and return one unexpired ticket for [binding].
     *
     * @param binding Exact durable Host/Principal/Credential tuple.
     * @return Burned ticket owner, or `null` when no current ticket exists.
     */
    fun take(binding: HostSecurityBinding): VolatileEarlyAdmissionTicket?

    /**
     * Replace the tuple's ticket after complete local Streaming admission.
     *
     * <p>Ownership of [ticket] transfers for every return value. The input is overwritten before
     * return after the store has made its private bounded copy.
     *
     * @param binding Exact authenticated Host/Principal/Credential tuple.
     * @param ticket Nonempty bounded opaque TLS ticket.
     * @return Whether the new ticket became the tuple's sole current ticket.
     */
    fun replace(
        binding: HostSecurityBinding,
        ticket: ByteArray,
    ): Boolean
}

/**
 * Prevent ticket consumption while retaining authenticated lower-level READY replacement.
 *
 * <p>This non-owning view is injected only into fallback Route Attempts. A fallback that reaches
 * its own authenticated READY may replace the Host-tuple ticket even if another simultaneous
 * attempt becomes the outer session winner; ticket replacement grants no session authority.
 * Closing this view never closes the process-owned delegate.
 *
 * @param delegate Process-owned ticket store receiving post-READY replacements.
 */
internal class OneRttEarlyAdmissionTicketStore(
    private val delegate: EarlyAdmissionTicketStore,
) : EarlyAdmissionTicketStore {
    override fun take(binding: HostSecurityBinding): VolatileEarlyAdmissionTicket? = null

    override fun replace(
        binding: HostSecurityBinding,
        ticket: ByteArray,
    ): Boolean = delegate.replace(binding, ticket)

    override fun close() = Unit
}

/**
 * Process-owned, bounded, single-use Early Admission ticket store.
 *
 * <p>Nothing in this type is durable. It owns at most one opaque ticket for each exact Host ID,
 * Host Identity, Principal, credential scheme/SPKI digest, and credential epoch tuple, with a
 * hard 32-tuple process ceiling and a ten-minute local lifetime. [take] removes an entry before
 * exposing bytes, so native setup failure, TLS rejection, racing attempts, and cancellation all
 * burn the ticket. Replacement, expiry, eviction, and close overwrite every owned byte array.
 *
 * @param maximumTuples Hard global tuple ceiling.
 * @param maximumLifetimeNanos Local monotonic lifetime ceiling.
 * @param monotonicNanos Injectable monotonic clock.
 */
internal class VolatileEarlyAdmissionTicketStore(
    private val maximumTuples: Int = EarlyAdmissionTicketLimits.MAXIMUM_TUPLES,
    private val maximumLifetimeNanos: Long =
        EarlyAdmissionTicketLimits.MAXIMUM_LIFETIME_NANOS,
    private val monotonicNanos: () -> Long = System::nanoTime,
) : EarlyAdmissionTicketStore {
    private class BindingKey private constructor(
        private val hostId: ByteArray,
        private val hostIdentity: ByteArray,
        private val principalId: ByteArray,
        private val credentialScheme: CredentialScheme,
        private val credentialDigest: ByteArray,
        private val credentialEpoch: Long,
    ) : Closeable {
        private val stableHash =
            (
                (
                    (
                        (
                            (Arrays.hashCode(hostId) * 31 + Arrays.hashCode(hostIdentity)) * 31 +
                                Arrays.hashCode(principalId)
                        ) * 31 + credentialScheme.hashCode()
                    ) * 31 +
                        Arrays.hashCode(credentialDigest)
                ) * 31 + credentialEpoch.hashCode()
            )

        override fun hashCode(): Int = stableHash

        override fun equals(other: Any?): Boolean =
            other is BindingKey &&
                credentialScheme == other.credentialScheme &&
                credentialEpoch == other.credentialEpoch &&
                MessageDigest.isEqual(hostId, other.hostId) &&
                MessageDigest.isEqual(hostIdentity, other.hostIdentity) &&
                MessageDigest.isEqual(principalId, other.principalId) &&
                MessageDigest.isEqual(credentialDigest, other.credentialDigest)

        override fun close() {
            Arrays.fill(hostId, 0.toByte())
            Arrays.fill(hostIdentity, 0.toByte())
            Arrays.fill(principalId, 0.toByte())
            Arrays.fill(credentialDigest, 0.toByte())
        }

        companion object {
            /** Create an independently owned exact tuple key. */
            fun from(binding: HostSecurityBinding): BindingKey =
                BindingKey(
                    binding.hostId,
                    binding.hostIdentity,
                    binding.principalId,
                    binding.credentialScheme,
                    binding.credentialDigest,
                    binding.credentialEpoch,
                )
        }
    }

    private class Entry(
        val key: BindingKey,
        var ticket: ByteArray,
        val insertedAtNanos: Long,
        val minor: Int,
        val authorizationGeneration: Long,
    ) : Closeable {
        override fun close() {
            key.close()
            Arrays.fill(ticket, 0.toByte())
            ticket = ByteArray(0)
        }

        /** Move ticket ownership out after map removal. */
        fun takeTicket(): ByteArray {
            val owned = ticket
            ticket = ByteArray(0)
            key.close()
            return owned
        }
    }

    private val entries = LinkedHashMap<BindingKey, Entry>(16, 0.75f, true)
    private var closed = false

    init {
        require(maximumTuples in 1..EarlyAdmissionTicketLimits.MAXIMUM_TUPLES) {
            "maximumTuples must be between 1 and ${EarlyAdmissionTicketLimits.MAXIMUM_TUPLES}"
        }
        require(
            maximumLifetimeNanos in 1..EarlyAdmissionTicketLimits.MAXIMUM_LIFETIME_NANOS,
        ) {
            "maximumLifetimeNanos must be positive and no more than ten minutes"
        }
    }

    /** Non-owning view of the same bounded cache for one exact Streaming minor. */
    fun forMinor(minor: Int): EarlyAdmissionTicketStore {
        require(minor == 1 || minor == 2)
        return object : EarlyAdmissionTicketStore {
            override fun take(binding: HostSecurityBinding) = takeForMinor(binding, minor)

            override fun replace(binding: HostSecurityBinding, ticket: ByteArray) =
                replaceForMinor(binding, ticket, minor)

            override fun close() = Unit
        }
    }

    override fun take(binding: HostSecurityBinding) = takeForMinor(binding, 1)

    @Synchronized
    private fun takeForMinor(binding: HostSecurityBinding, minor: Int): VolatileEarlyAdmissionTicket? {
        if (closed) {
            return null
        }
        val now = monotonicNanos()
        purgeExpired(now)
        val lookup = BindingKey.from(binding)
        val entry =
            try {
                if (entries[lookup]?.minor != minor) return null
                entries.remove(lookup)
            } finally {
                lookup.close()
            } ?: return null
        if (entry.authorizationGeneration != binding.observedAuthorizationGeneration || hasExpired(entry, now)) {
            entry.close()
            return null
        }
        return VolatileEarlyAdmissionTicket(entry.takeTicket())
    }

    override fun replace(binding: HostSecurityBinding, ticket: ByteArray) =
        replaceForMinor(binding, ticket, 1)

    @Synchronized
    private fun replaceForMinor(
        binding: HostSecurityBinding,
        ticket: ByteArray,
        minor: Int,
    ): Boolean {
        var unownedCopy: ByteArray? = null
        var replacement: Entry? = null
        var installed = false
        try {
            if (closed || ticket.isEmpty() ||
                ticket.size > EarlyAdmissionTicketLimits.MAXIMUM_TICKET_BYTES
            ) {
                return false
            }
            val now = monotonicNanos()
            purgeExpired(now)
            val owned = ticket.clone()
            unownedCopy = owned
            val key = BindingKey.from(binding)
            val candidate = Entry(key, owned, now, minor, binding.observedAuthorizationGeneration)
            replacement = candidate
            unownedCopy = null
            val previous = entries.remove(candidate.key)
            previous?.close()
            entries[candidate.key] = candidate
            installed = true
            while (entries.size > maximumTuples) {
                val eldest = entries.entries.iterator()
                if (!eldest.hasNext()) {
                    break
                }
                val evicted = eldest.next().value
                eldest.remove()
                evicted.close()
            }
            return true
        } finally {
            unownedCopy?.let { Arrays.fill(it, 0.toByte()) }
            if (!installed) {
                replacement?.close()
            }
            Arrays.fill(ticket, 0.toByte())
        }
    }

    @Synchronized
    override fun close() {
        if (closed) {
            return
        }
        closed = true
        entries.values.forEach(Entry::close)
        entries.clear()
    }

    /** Remove every expired entry using signed monotonic elapsed-time arithmetic. */
    private fun purgeExpired(now: Long) {
        val iterator = entries.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next().value
            if (hasExpired(entry, now)) {
                iterator.remove()
                entry.close()
            }
        }
    }

    /** Test the local lifetime without constructing an overflow-prone absolute deadline. */
    private fun hasExpired(
        entry: Entry,
        now: Long,
    ): Boolean = now - entry.insertedAtNanos >= maximumLifetimeNanos
}

/** Ticket sink used when a Streaming actor is constructed without process runtime wiring. */
internal object UnavailableEarlyAdmissionTicketStore : EarlyAdmissionTicketStore {
    override fun take(binding: HostSecurityBinding): VolatileEarlyAdmissionTicket? = null

    override fun replace(
        binding: HostSecurityBinding,
        ticket: ByteArray,
    ): Boolean {
        Arrays.fill(ticket, 0.toByte())
        return false
    }

    override fun close() = Unit
}
