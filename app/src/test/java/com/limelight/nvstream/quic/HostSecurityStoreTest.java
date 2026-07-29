package com.limelight.nvstream.quic;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.database.sqlite.SQLiteDatabase;

import androidx.test.core.app.ApplicationProvider;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.util.List;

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
        PairedHostEndpoint endpoint =
                new PairedHostEndpoint(binding.getHostId(), "Example.COM", 47989);
        store.activatePairing(binding, endpoint);
        store.activatePairing(binding, endpoint);

        HostSecurityBinding loaded = store.loadByHostId(binding.getHostId());
        assertNotNull(loaded);
        assertTrue(binding.contentEquals(loaded));
        assertEquals(Long.MIN_VALUE, loaded.getCredentialEpoch());
        assertEquals(-1L, loaded.getObservedAuthorizationGeneration());
        assertEquals(
                "example.com",
                store.loadEndpointByHostId(binding.getHostId()).getRouteHost());
        assertEquals(47989, store.loadEndpointByHostId(binding.getHostId()).getQuicPort());
        assertNull(store.loadByHostId(new byte[16]));
        assertNull(store.loadEndpointByHostId(new byte[16]));
    }

    /**
     * Verifies security state cannot be rebound while exact retries may refresh routing.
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
        PairedHostEndpoint endpoint = endpoint(original, "original.local", 47989);
        store.activatePairing(original, endpoint);
        HostSecurityBinding conflict = binding(
                2,
                "different-alias",
                1,
                1,
                0x10,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);

        assertThrows(IllegalStateException.class, () ->
                store.activatePairing(conflict, endpoint));
        PairedHostEndpoint replacement = endpoint(original, "replacement.local", 48000);
        store.activatePairing(original, replacement);
        store.activatePairing(original, replacement);
        assertThrows(IllegalArgumentException.class, () ->
                store.activatePairing(
                        original,
                        new PairedHostEndpoint(new byte[16], "original.local", 47989)));
        assertTrue(original.contentEquals(store.loadByHostId(original.getHostId())));
        assertTrue(replacement.contentEquals(store.loadEndpointByHostId(original.getHostId())));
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
        store.activatePairing(original, endpoint(original, "auth.local", 47989));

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
        assertEquals(
                "auth.local",
                store.loadEndpointByHostId(original.getHostId()).getRouteHost());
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
        store.activatePairing(binding, endpoint(binding, "delete.local", 47989));
        HostSecurityBinding deleted = store.deleteBinding(binding.getHostId());
        assertNotNull(deleted);
        assertEquals("alias-four", deleted.getKeyAlias());
        assertNull(store.loadByHostId(binding.getHostId()));
        assertNull(store.deleteBinding(binding.getHostId()));
    }

    /**
     * Verifies paired endpoints survive store recreation and all returned Host IDs are defensive.
     */
    @Test
    public void endpointSurvivesRestartAndReturnsDefensiveValues() {
        HostSecurityBinding first = binding(
                6,
                "alias-six",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        HostSecurityBinding second = binding(
                7,
                "alias-seven",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        byte[] suppliedHostId = first.getHostId();
        PairedHostEndpoint firstEndpoint =
                new PairedHostEndpoint(suppliedHostId, "[2001:DB8::7]", 48001);
        store.activatePairing(first, firstEndpoint);
        store.activatePairing(second, endpoint(second, "second.local", 48002));
        suppliedHostId[0] ^= 1;

        store.close();
        store = new HostSecurityStore(context);

        PairedHostEndpoint loaded = store.loadEndpointByHostId(first.getHostId());
        assertNotNull(loaded);
        assertEquals("2001:db8::7", loaded.getRouteHost());
        assertEquals(48001, loaded.getQuicPort());
        assertArrayEquals(first.getHostId(), loaded.getHostId());
        byte[] returnedHostId = loaded.getHostId();
        returnedHostId[0] ^= 1;
        assertFalse(java.util.Arrays.equals(returnedHostId, loaded.getHostId()));

        List<PairedHostEndpoint> endpoints = store.listEndpoints(1);
        assertEquals(1, endpoints.size());
        assertArrayEquals(first.getHostId(), endpoints.get(0).getHostId());
        assertThrows(UnsupportedOperationException.class, () ->
                endpoints.add(endpoint(first, "forbidden.local", 1)));
        assertThrows(IllegalArgumentException.class, () -> store.listEndpoints(0));
        assertThrows(IllegalArgumentException.class, () ->
                store.listEndpoints(HostSecurityStore.MAXIMUM_ENDPOINT_RESULTS + 1));
    }

    /**
     * Verifies a cross-row uniqueness failure rolls back the complete binding and endpoint row.
     */
    @Test
    public void failedActivationLeavesNoPartialEndpoint() {
        HostSecurityBinding first = binding(
                8,
                "shared-alias",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        HostSecurityBinding second = binding(
                9,
                "shared-alias",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(first, endpoint(first, "first.local", 47989));

        assertThrows(RuntimeException.class, () ->
                store.activatePairing(second, endpoint(second, "second.local", 47990)));
        assertNull(store.loadByHostId(second.getHostId()));
        assertNull(store.loadEndpointByHostId(second.getHostId()));
        assertEquals(1, store.listEndpoints(10).size());
    }

    /**
     * Verifies noncanonical current rows and every unsupported older schema fail closed.
     */
    @Test
    public void rejectsCorruptAndOldSchema() {
        HostSecurityBinding binding = binding(
                10,
                "alias-ten",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(binding, endpoint(binding, "canonical.local", 47989));
        store.getWritableDatabase().execSQL(
                "UPDATE HostBindings SET RouteHost='NONCANONICAL.LOCAL'");
        assertThrows(
                IllegalStateException.class,
                () -> store.loadEndpointByHostId(binding.getHostId()));

        store.close();
        context.deleteDatabase(HostSecurityStore.DATABASE_NAME);
        SQLiteDatabase oldDatabase = SQLiteDatabase.openOrCreateDatabase(
                context.getDatabasePath(HostSecurityStore.DATABASE_NAME),
                null);
        oldDatabase.setVersion(1);
        oldDatabase.close();
        store = new HostSecurityStore(context);
        assertThrows(IllegalStateException.class, store::getWritableDatabase);
    }

    private static PairedHostEndpoint endpoint(
            HostSecurityBinding binding,
            String route,
            int port) {
        return new PairedHostEndpoint(binding.getHostId(), route, port);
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
