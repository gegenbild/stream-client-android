package com.limelight.nvstream.quic;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import androidx.test.core.app.ApplicationProvider;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

/**
 * Tests fail-closed durable Host security storage.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 31)
public class HostSecurityStoreTest {
    private Context context;
    private HostSecurityStore store;

    /**
     * Creates a fresh dedicated database for each test.
     */
    @Before
    public void setUp() {
        context = ApplicationProvider.getApplicationContext();
        context.deleteDatabase(HostSecurityStore.DATABASE_NAME);
        store = new HostSecurityStore(context);
    }

    /**
     * Closes and removes the test database.
     */
    @After
    public void tearDown() {
        store.close();
        context.deleteDatabase(HostSecurityStore.DATABASE_NAME);
    }

    /**
     * Verifies complete unsigned values round trip and exact retries are idempotent.
     */
    @Test
    public void activatesAndLoadsCompleteBindingIdempotently() {
        HostSecurityBinding binding = binding(
                1,
                "alias-one",
                Long.MIN_VALUE,
                -1L,
                0x7f,
                HostSecurityBinding.VISIBILITY_SHARED);
        store.activatePairing(binding);
        store.activatePairing(binding);

        HostSecurityBinding loaded = store.loadByHostId(binding.getHostId());
        assertNotNull(loaded);
        assertTrue(binding.contentEquals(loaded));
        assertEquals(Long.MIN_VALUE, loaded.getCredentialEpoch());
        assertEquals(-1L, loaded.getObservedAuthorizationGeneration());
        assertNull(store.loadByHostId(new byte[16]));
    }

    /**
     * Verifies an existing Host ID cannot be silently rebound or replaced.
     */
    @Test
    public void rejectsConflictingActivation() {
        HostSecurityBinding original = binding(
                2,
                "alias-two",
                1,
                1,
                0x10,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(original);
        HostSecurityBinding conflict = binding(
                2,
                "different-alias",
                1,
                1,
                0x10,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);

        assertThrows(IllegalStateException.class, () ->
                store.activatePairing(conflict));
        assertTrue(original.contentEquals(store.loadByHostId(original.getHostId())));
    }

    /**
     * Verifies unsigned generation ordering and same-generation consistency.
     */
    @Test
    public void preventsAuthorizationRollbackAndSplitSnapshot() {
        HostSecurityBinding original = binding(
                3,
                "alias-three",
                1,
                Long.MAX_VALUE,
                0x10,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(original);

        HostSecurityBinding highBit = store.updateObservedAuthorization(
                original.getHostId(),
                Long.MIN_VALUE,
                0x30,
                HostSecurityBinding.VISIBILITY_SHARED);
        assertEquals(Long.MIN_VALUE, highBit.getObservedAuthorizationGeneration());
        HostSecurityBinding maximum = store.updateObservedAuthorization(
                original.getHostId(),
                -1L,
                0x7f,
                HostSecurityBinding.VISIBILITY_SHARED);
        assertEquals(-1L, maximum.getObservedAuthorizationGeneration());

        HostSecurityBinding retry = store.updateObservedAuthorization(
                original.getHostId(),
                -1L,
                0x7f,
                HostSecurityBinding.VISIBILITY_SHARED);
        assertTrue(maximum.contentEquals(retry));
        assertThrows(IllegalStateException.class, () ->
                store.updateObservedAuthorization(
                        original.getHostId(),
                        -1L,
                        0x01,
                        HostSecurityBinding.VISIBILITY_SHARED));
        assertThrows(IllegalStateException.class, () ->
                store.updateObservedAuthorization(
                        original.getHostId(),
                        Long.MAX_VALUE,
                        0x7f,
                        HostSecurityBinding.VISIBILITY_SHARED));
    }

    /**
     * Verifies deletion returns the alias owner and removes authority before key cleanup.
     */
    @Test
    public void deletesBindingBeforeCredentialCleanup() {
        HostSecurityBinding binding = binding(
                4,
                "alias-four",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(binding);
        HostSecurityBinding deleted = store.deleteBinding(binding.getHostId());
        assertNotNull(deleted);
        assertEquals("alias-four", deleted.getKeyAlias());
        assertNull(store.loadByHostId(binding.getHostId()));
        assertNull(store.deleteBinding(binding.getHostId()));
    }

    private static HostSecurityBinding binding(
            int seed,
            String alias,
            long epoch,
            long generation,
            long acl,
            int visibility) {
        return new HostSecurityBinding(
                QuicTestData.pattern(16, seed),
                QuicTestData.pattern(32, seed + 0x20),
                QuicTestData.pattern(16, seed + 0x50),
                alias,
                CredentialScheme.ECDSA_P256_SHA256,
                QuicTestData.pattern(32, seed + 0x70),
                epoch,
                generation,
                acl,
                visibility,
                "legacy-" + seed);
    }
}
