package com.limelight.nvstream.quic

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Arrays
import java.util.concurrent.atomic.AtomicLong

/**
 * Exercises the process-only, exact-binding ownership rules for Early Admission tickets.
 */
class VolatileEarlyAdmissionTicketStoreTest {
    /**
     * Verifies a stored ticket is removed before use and every caller input is overwritten.
     */
    @Test
    fun takeIsOneShotAndReplaceConsumesCallerBytes() {
        val store = VolatileEarlyAdmissionTicketStore()
        val binding = binding(1)
        val input = byteArrayOf(1, 2, 3, 4)
        try {
            assertTrue(store.replace(binding, input))
            assertArrayEquals(ByteArray(4), input)

            val ticket = store.take(binding)
            assertEquals(4, ticket?.size)
            assertNull(store.take(binding))
            val bytes = requireNotNull(ticket).takeBytes()
            try {
                assertArrayEquals(byteArrayOf(1, 2, 3, 4), bytes)
                assertEquals(0, ticket.size)
                assertArrayEquals(ByteArray(0), ticket.takeBytes())
            } finally {
                Arrays.fill(bytes, 0.toByte())
                ticket.close()
            }
        } finally {
            store.close()
        }
    }

    /**
     * Verifies replacement keeps only the newest value and expiration uses the monotonic cap.
     */
    @Test
    fun replacementAndExpiryDiscardOlderTickets() {
        val now = AtomicLong(100)
        val store =
            VolatileEarlyAdmissionTicketStore(
                maximumLifetimeNanos = 10,
                monotonicNanos = now::get,
            )
        val binding = binding(2)
        val first = byteArrayOf(5, 6)
        val second = byteArrayOf(7, 8, 9)
        try {
            assertTrue(store.replace(binding, first))
            assertTrue(store.replace(binding, second))
            assertArrayEquals(ByteArray(2), first)
            assertArrayEquals(ByteArray(3), second)

            now.set(109)
            val current = requireNotNull(store.take(binding))
            val currentBytes = current.takeBytes()
            try {
                assertArrayEquals(byteArrayOf(7, 8, 9), currentBytes)
            } finally {
                Arrays.fill(currentBytes, 0.toByte())
                current.close()
            }

            val expiring = byteArrayOf(10, 11)
            assertTrue(store.replace(binding, expiring))
            now.set(119)
            assertNull(store.take(binding))
        } finally {
            store.close()
        }
    }

    /**
     * Verifies every cryptographic tuple component participates in lookup and capacity eviction.
     */
    @Test
    fun exactBindingAndGlobalCapacityAreEnforced() {
        val store = VolatileEarlyAdmissionTicketStore(maximumTuples = 2)
        val first = binding(3)
        val second = binding(4)
        val third = binding(5)
        try {
            assertTrue(store.replace(first, byteArrayOf(1)))
            assertTrue(store.replace(second, byteArrayOf(2)))
            assertTrue(store.replace(third, byteArrayOf(3)))
            assertNull(store.take(first))

            val secondTicket = requireNotNull(store.take(second))
            val secondBytes = secondTicket.takeBytes()
            val thirdTicket = requireNotNull(store.take(third))
            val thirdBytes = thirdTicket.takeBytes()
            try {
                assertArrayEquals(byteArrayOf(2), secondBytes)
                assertArrayEquals(byteArrayOf(3), thirdBytes)
            } finally {
                Arrays.fill(secondBytes, 0.toByte())
                Arrays.fill(thirdBytes, 0.toByte())
                secondTicket.close()
                thirdTicket.close()
            }
        } finally {
            store.close()
        }
    }

    /**
     * Verifies rejection and direct owner destruction overwrite all still-owned bytes.
     */
    @Test
    fun rejectionAndOwnerCloseAlwaysZeroize() {
        val store = VolatileEarlyAdmissionTicketStore()
        val oversized =
            ByteArray(EarlyAdmissionTicketLimits.MAXIMUM_TICKET_BYTES + 1) { 12 }
        val directlyOwned = byteArrayOf(13, 14, 15)
        val owner = VolatileEarlyAdmissionTicket(directlyOwned)
        try {
            assertFalse(store.replace(binding(6), oversized))
            assertArrayEquals(ByteArray(oversized.size), oversized)
            owner.close()
            assertArrayEquals(ByteArray(3), directlyOwned)
            assertEquals(0, owner.size)
        } finally {
            owner.close()
            store.close()
        }
    }

    /**
     * Verifies replacement and store destruction overwrite the actual private retained arrays.
     */
    @Test
    fun replacementAndStoreCloseZeroizeRetainedCopies() {
        val store = VolatileEarlyAdmissionTicketStore()
        val binding = binding(7)
        try {
            assertTrue(store.replace(binding, byteArrayOf(1, 3, 5)))
            val replacedReference = retainedTicketReference(store)
            assertArrayEquals(byteArrayOf(1, 3, 5), replacedReference)

            assertTrue(store.replace(binding, byteArrayOf(2, 4, 6, 8)))
            assertArrayEquals(ByteArray(3), replacedReference)
            val closedReference = retainedTicketReference(store)
            assertArrayEquals(byteArrayOf(2, 4, 6, 8), closedReference)

            store.close()
            assertArrayEquals(ByteArray(4), closedReference)
        } finally {
            store.close()
        }
    }

    /** Create one valid binding with independently varied cryptographic tuple bytes. */
    @Test
    fun onlyTheIssuingMinorMayConsumeTheCurrentTicket() {
        VolatileEarlyAdmissionTicketStore().use { store ->
            val legacy = store.forMinor(1)
            val current = store.forMinor(2)
            val host = binding(2)
            assertTrue(legacy.replace(host, byteArrayOf(1)))
            assertNull(current.take(host))
            assertTrue(current.replace(host, byteArrayOf(2)))
            assertNull(legacy.take(host))
            assertArrayEquals(byteArrayOf(2), requireNotNull(current.take(host)).takeBytes())
            assertNull(current.take(host))
        }
    }

    private fun binding(seed: Int): HostSecurityBinding =
        HostSecurityBinding(
            ByteArray(16) { (seed + it).toByte() },
            ByteArray(32) { (seed + 32 + it).toByte() },
            ByteArray(16) { (seed + 64 + it).toByte() },
            "ticket-test-$seed",
            CredentialScheme.ECDSA_P256_SHA256,
            ByteArray(32) { (seed + 96 + it).toByte() },
            seed.toLong(),
            1,
            HostSecurityBinding.ACL_PERMISSION_MASK,
            HostSecurityBinding.VISIBILITY_OWNER_ONLY,
            null,
        )

    /** Return the current private ticket reference solely to verify destructive cleanup. */
    @Suppress("UNCHECKED_CAST")
    private fun retainedTicketReference(store: VolatileEarlyAdmissionTicketStore): ByteArray {
        val entriesField = store.javaClass.getDeclaredField("entries")
        entriesField.isAccessible = true
        val entries = entriesField.get(store) as Map<Any, Any>
        val entry = entries.values.single()
        val ticketField = entry.javaClass.getDeclaredField("ticket")
        ticketField.isAccessible = true
        return ticketField.get(entry) as ByteArray
    }
}
