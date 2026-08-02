package com.limelight.nvstream.quic;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;

import androidx.test.core.app.ApplicationProvider;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Tests fail-closed durable Host security and independent Route storage.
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
     * Verifies complete unsigned bindings and their first Route round trip idempotently.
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
        PairedHostEndpoint selected = store.loadEndpointByHostId(binding.getHostId());
        assertEquals("example.com", selected.getRouteHost());
        assertEquals(47989, selected.getQuicPort());

        List<PairedHostRoute> routes = store.loadRoutesByHostId(binding.getHostId());
        assertEquals(1, routes.size());
        PairedHostRoute route = routes.get(0);
        assertTrue(route.getRouteId() > 0);
        assertArrayEquals(binding.getHostId(), route.getHostId());
        assertEquals(HostRouteLocatorKind.DNS, route.getLocatorKind());
        assertTrue(route.getEnabled());
        assertEquals(0, route.getPriority());
        assertNull(route.getLabel());
        assertEquals(HostRouteSource.PAIRING, route.getSource());
        assertNull(route.getLastReadyAtEpochMillis());
        assertThrows(UnsupportedOperationException.class, () -> routes.add(route));

        assertNull(store.loadByHostId(new byte[16]));
        assertNull(store.loadEndpointByHostId(new byte[16]));
        assertTrue(store.loadRoutesByHostId(new byte[16]).isEmpty());
    }

    /**
     * Verifies an authenticated new locator is appended without rewriting earlier Routes.
     */
    @Test
    public void exactPairingRetryAddsAndDeduplicatesRoutes() {
        HostSecurityBinding binding = binding(
                2,
                "alias-two",
                1,
                1,
                0x10,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        PairedHostEndpoint first = endpoint(binding, "LAN.EXAMPLE", 47989);
        PairedHostEndpoint second = endpoint(
                binding,
                "[2001:0DB8:0:0:0:0:0:5]",
                62000);

        store.activatePairing(binding, first);
        store.activatePairing(binding, endpoint(binding, "lan.example", 47989));
        store.activatePairing(binding, second);
        store.activatePairing(binding, endpoint(binding, "2001:db8::5", 62000));

        List<PairedHostRoute> routes = store.loadRoutesByHostId(binding.getHostId());
        assertEquals(2, routes.size());
        assertEquals("lan.example", routes.get(0).getRouteHost());
        assertEquals(47989, routes.get(0).getQuicPort());
        assertEquals("2001:db8::5", routes.get(1).getRouteHost());
        assertEquals(62000, routes.get(1).getQuicPort());
        assertEquals("lan.example", store.loadEndpointByHostId(binding.getHostId()).getRouteHost());
    }

    /**
     * Verifies network Routes never permit conflicting cryptographic state to rebind a Host ID.
     */
    @Test
    public void rejectsConflictingSecurityActivationAndHostMismatch() {
        HostSecurityBinding original = binding(
                3,
                "alias-three",
                1,
                1,
                0x10,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(original, endpoint(original, "original.local", 47989));
        HostSecurityBinding conflict = binding(
                3,
                "different-alias",
                1,
                1,
                0x10,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);

        assertThrows(IllegalStateException.class, () ->
                store.activatePairing(conflict, endpoint(original, "new.local", 48000)));
        assertThrows(IllegalArgumentException.class, () ->
                store.activatePairing(
                        original,
                        new PairedHostEndpoint(new byte[16], "original.local", 47989)));
        assertThrows(IllegalArgumentException.class, () -> store.activatePairing(null, null));
        assertTrue(original.contentEquals(store.loadByHostId(original.getHostId())));
        assertEquals(1, store.loadRoutesByHostId(original.getHostId()).size());
    }

    /**
     * Verifies independent Route CRUD, stable IDs, ordering, metadata, and per-Route ports.
     */
    @Test
    public void managesIndependentRoutesWithoutChangingHostIdentity() {
        HostSecurityBinding binding = binding(
                4,
                "alias-four",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(binding, endpoint(binding, "tunnel.example", 62000));
        PairedHostRoute external = store.loadRoutesByHostId(binding.getHostId()).get(0);
        PairedHostRoute configuredPort = store.addRoute(
                binding.getHostId(),
                "TUNNEL.EXAMPLE",
                47989,
                true,
                "Host default",
                HostRouteSource.MANUAL);
        PairedHostRoute ipv6 = store.addRoute(
                binding.getHostId(),
                "[2001:0DB8:0:0:0:0:0:9]",
                47989,
                true,
                "Public IPv6",
                HostRouteSource.MANUAL);

        assertEquals(3, store.loadRoutesByHostId(binding.getHostId()).size());
        assertEquals(62000, external.getQuicPort());
        assertEquals(47989, configuredPort.getQuicPort());
        assertFalse(external.getRouteId() == configuredPort.getRouteId());
        assertThrows(RuntimeException.class, () ->
                store.getWritableDatabase().execSQL(
                        "UPDATE HostRoutes SET RouteId=RouteId+1000 WHERE RouteId=" +
                                external.getRouteId()));
        assertEquals(
                external.getRouteId(),
                store.loadRoutesByHostId(binding.getHostId()).get(0).getRouteId());

        PairedHostRoute updatedIpv6 = store.updateRoute(
                binding.getHostId(),
                ipv6.getRouteId(),
                "2001:db8::10",
                63000,
                false,
                "Backup IPv6");
        assertEquals(ipv6.getRouteId(), updatedIpv6.getRouteId());
        assertEquals(HostRouteSource.MANUAL, updatedIpv6.getSource());
        assertEquals("2001:db8::10", updatedIpv6.getRouteHost());
        assertEquals(63000, updatedIpv6.getQuicPort());
        assertFalse(updatedIpv6.getEnabled());
        assertEquals("Backup IPv6", updatedIpv6.getLabel());

        PairedHostRoute ready = store.recordRouteReady(
                binding.getHostId(), configuredPort.getRouteId(), 123456789L);
        assertEquals(123456789L, ready.getLastReadyAtEpochMillis().longValue());
        List<PairedHostRoute> reordered = store.reorderRoutes(
                binding.getHostId(),
                Arrays.asList(
                        configuredPort.getRouteId(),
                        ipv6.getRouteId(),
                        external.getRouteId()));
        assertEquals(configuredPort.getRouteId(), reordered.get(0).getRouteId());
        assertEquals(0, reordered.get(0).getPriority());
        assertEquals(1, reordered.get(1).getPriority());
        assertEquals(2, reordered.get(2).getPriority());
        assertEquals(47989, store.loadEndpointByHostId(binding.getHostId()).getQuicPort());

        store.close();
        store = new HostSecurityStore(context);
        List<PairedHostRoute> restarted = store.loadRoutesByHostId(binding.getHostId());
        assertEquals(configuredPort.getRouteId(), restarted.get(0).getRouteId());
        assertEquals(123456789L, restarted.get(0).getLastReadyAtEpochMillis().longValue());
        assertEquals(62000, restarted.get(2).getQuicPort());

        assertTrue(store.deleteRoute(binding.getHostId(), restarted.get(1).getRouteId()));
        assertFalse(store.deleteRoute(binding.getHostId(), restarted.get(1).getRouteId()));
        List<PairedHostRoute> compacted = store.loadRoutesByHostId(binding.getHostId());
        assertEquals(2, compacted.size());
        assertEquals(0, compacted.get(0).getPriority());
        assertEquals(1, compacted.get(1).getPriority());
        assertTrue(binding.contentEquals(store.loadByHostId(binding.getHostId())));
    }

    /**
     * Verifies disabled Routes are never selected, including when every Route is disabled.
     */
    @Test
    public void selectsOnlyEnabledRoutesWithoutHiddenFallback() {
        HostSecurityBinding binding = binding(
                5,
                "alias-five",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(binding, endpoint(binding, "primary.local", 47989));
        PairedHostRoute primary = store.loadRoutesByHostId(binding.getHostId()).get(0);
        PairedHostRoute backup = store.addRoute(
                binding.getHostId(),
                "backup.local",
                48000,
                true,
                null,
                HostRouteSource.MANUAL);

        store.updateRoute(
                binding.getHostId(), primary.getRouteId(), "primary.local", 47989, false, null);
        assertEquals("backup.local", store.loadEndpointByHostId(binding.getHostId()).getRouteHost());
        assertEquals(1, store.listEndpoints(10).size());

        store.updateRoute(
                binding.getHostId(), backup.getRouteId(), "backup.local", 48000, false, null);
        assertNull(store.loadEndpointByHostId(binding.getHostId()));
        assertTrue(store.listEndpoints(10).isEmpty());
        assertNotNull(store.loadByHostId(binding.getHostId()));
        assertEquals(2, store.loadRoutesByHostId(binding.getHostId()).size());
    }

    /**
     * Verifies canonical duplicate suppression and both API and schema Route Set bounds.
     */
    @Test
    public void boundsEachRouteSetAtEightEntries() {
        HostSecurityBinding binding = binding(
                6,
                "alias-six",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(
                binding,
                endpoint(binding, "2001:0db8:0:0:0:0:0:1", 47989));
        PairedHostRoute first = store.loadRoutesByHostId(binding.getHostId()).get(0);
        PairedHostRoute duplicate = store.addRoute(
                binding.getHostId(),
                "[2001:DB8::1]",
                47989,
                false,
                "Ignored duplicate metadata",
                HostRouteSource.MANUAL);
        assertEquals(first.getRouteId(), duplicate.getRouteId());
        assertTrue(duplicate.getEnabled());
        assertNull(duplicate.getLabel());

        for (int index = 1; index < HostSecurityStore.MAXIMUM_ROUTES_PER_HOST; ++index) {
            store.addRoute(
                    binding.getHostId(),
                    "route-" + index + ".example",
                    48000 + index,
                    true,
                    null,
                    HostRouteSource.MANUAL);
        }
        assertEquals(
                HostSecurityStore.MAXIMUM_ROUTES_PER_HOST,
                store.loadRoutesByHostId(binding.getHostId()).size());
        assertThrows(IllegalStateException.class, () ->
                store.addRoute(
                        binding.getHostId(),
                        "ninth.example",
                        49000,
                        true,
                        null,
                        HostRouteSource.MANUAL));

        ContentValues ninth = new ContentValues();
        ninth.put("HostId", binding.getHostId());
        ninth.put("LocatorKind", HostRouteLocatorKind.DNS.getStorageValue());
        ninth.put("RouteHost", "schema-ninth.example");
        ninth.put("QuicPort", 49001);
        ninth.put("Enabled", 1);
        ninth.put("Priority", 7);
        ninth.put("Source", HostRouteSource.MANUAL.getStorageValue());
        assertThrows(RuntimeException.class, () ->
                store.getWritableDatabase().insertOrThrow("HostRoutes", null, ninth));
        assertEquals(
                HostSecurityStore.MAXIMUM_ROUTES_PER_HOST,
                store.loadRoutesByHostId(binding.getHostId()).size());
    }

    /**
     * Verifies complete Route reorder validation rolls back every malformed order.
     */
    @Test
    public void rejectsIncompleteDuplicateAndForeignRouteOrders() {
        HostSecurityBinding firstBinding = binding(
                7,
                "alias-seven",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        HostSecurityBinding secondBinding = binding(
                8,
                "alias-eight",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(firstBinding, endpoint(firstBinding, "one.local", 47989));
        PairedHostRoute second = store.addRoute(
                firstBinding.getHostId(),
                "two.local",
                47990,
                true,
                null,
                HostRouteSource.MANUAL);
        store.activatePairing(secondBinding, endpoint(secondBinding, "foreign.local", 47989));
        long firstId = store.loadRoutesByHostId(firstBinding.getHostId()).get(0).getRouteId();
        long foreignId = store.loadRoutesByHostId(secondBinding.getHostId()).get(0).getRouteId();

        assertThrows(IllegalArgumentException.class, () ->
                store.reorderRoutes(firstBinding.getHostId(), Collections.singletonList(firstId)));
        assertThrows(IllegalArgumentException.class, () ->
                store.reorderRoutes(firstBinding.getHostId(), Arrays.asList(firstId, firstId)));
        assertThrows(IllegalArgumentException.class, () ->
                store.reorderRoutes(firstBinding.getHostId(), Arrays.asList(firstId, null)));
        assertThrows(IllegalStateException.class, () ->
                store.reorderRoutes(firstBinding.getHostId(), Arrays.asList(firstId, foreignId)));
        assertThrows(IllegalArgumentException.class, () ->
                store.reorderRoutes(firstBinding.getHostId(), null));
        assertThrows(IllegalStateException.class, () ->
                store.reorderRoutes(new byte[16], Collections.emptyList()));

        List<PairedHostRoute> unchanged = store.loadRoutesByHostId(firstBinding.getHostId());
        assertEquals(firstId, unchanged.get(0).getRouteId());
        assertEquals(second.getRouteId(), unchanged.get(1).getRouteId());
        assertEquals(0, unchanged.get(0).getPriority());
        assertEquals(1, unchanged.get(1).getPriority());
    }

    /**
     * Verifies malformed Route mutations and unknown owners fail closed.
     */
    @Test
    public void rejectsMalformedOrUnownedRouteMutations() {
        HostSecurityBinding binding = binding(
                9,
                "alias-nine",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(binding, endpoint(binding, "valid.local", 47989));
        long routeId = store.loadRoutesByHostId(binding.getHostId()).get(0).getRouteId();
        byte[] unknownHost = new byte[16];

        assertThrows(IllegalStateException.class, () ->
                store.addRoute(
                        unknownHost,
                        "unknown.local",
                        47989,
                        true,
                        null,
                        HostRouteSource.MANUAL));
        assertThrows(IllegalArgumentException.class, () ->
                store.addRoute(
                        binding.getHostId(),
                        "fe80::1",
                        47989,
                        true,
                        null,
                        HostRouteSource.MANUAL));
        assertThrows(IllegalArgumentException.class, () ->
                store.addRoute(
                        binding.getHostId(),
                        "valid.local",
                        0,
                        true,
                        null,
                        HostRouteSource.MANUAL));
        assertThrows(IllegalArgumentException.class, () ->
                store.addRoute(
                        binding.getHostId(),
                        "valid.local",
                        47989,
                        true,
                        " bad ",
                        HostRouteSource.MANUAL));
        assertThrows(IllegalArgumentException.class, () ->
                store.addRoute(
                        binding.getHostId(),
                        "valid.local",
                        47989,
                        true,
                        "bad\nlabel",
                        HostRouteSource.MANUAL));
        assertThrows(IllegalArgumentException.class, () ->
                store.addRoute(
                        binding.getHostId(),
                        "valid.local",
                        47989,
                        true,
                        null,
                        null));
        assertThrows(IllegalArgumentException.class, () -> store.deleteRoute(binding.getHostId(), 0));
        assertThrows(IllegalStateException.class, () ->
                store.updateRoute(unknownHost, routeId, "valid.local", 47989, true, null));
        assertThrows(IllegalArgumentException.class, () ->
                store.recordRouteReady(binding.getHostId(), routeId, -1));
        assertThrows(IllegalStateException.class, () ->
                store.recordRouteReady(unknownHost, routeId, 1));
    }

    /**
     * Verifies unsigned generation ordering and same-generation consistency leave Routes intact.
     */
    @Test
    public void preventsAuthorizationRollbackAndSplitSnapshot() {
        HostSecurityBinding original = binding(
                10,
                "alias-ten",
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
        assertThrows(IllegalStateException.class, () ->
                store.updateObservedAuthorization(
                        new byte[16],
                        1,
                        0,
                        HostSecurityBinding.VISIBILITY_OWNER_ONLY));
        assertEquals("auth.local", store.loadEndpointByHostId(original.getHostId()).getRouteHost());
    }

    /**
     * Verifies binding deletion cascades Routes before Keystore credential cleanup.
     */
    @Test
    public void deletesBindingAndRoutesBeforeCredentialCleanup() {
        HostSecurityBinding binding = binding(
                11,
                "alias-eleven",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(binding, endpoint(binding, "delete.local", 47989));
        store.addRoute(
                binding.getHostId(),
                "delete-backup.local",
                48000,
                true,
                null,
                HostRouteSource.MANUAL);

        HostSecurityBinding deleted = store.deleteBinding(binding.getHostId());
        assertNotNull(deleted);
        assertEquals("alias-eleven", deleted.getKeyAlias());
        assertNull(store.loadByHostId(binding.getHostId()));
        assertTrue(store.loadRoutesByHostId(binding.getHostId()).isEmpty());
        assertNull(store.deleteBinding(binding.getHostId()));
    }

    /**
     * Verifies endpoint listing is bounded, immutable, ordered, and excludes disabled-only Hosts.
     */
    @Test
    public void listsOneEnabledRoutePerHostDeterministically() {
        HostSecurityBinding first = binding(
                12,
                "alias-twelve",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        HostSecurityBinding second = binding(
                13,
                "alias-thirteen",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(first, endpoint(first, "first.local", 47989));
        store.activatePairing(second, endpoint(second, "second.local", 48000));
        PairedHostRoute secondRoute = store.loadRoutesByHostId(second.getHostId()).get(0);
        store.updateRoute(
                second.getHostId(),
                secondRoute.getRouteId(),
                "second.local",
                48000,
                false,
                null);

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
     * Verifies a cross-row uniqueness failure rolls back both identity and Route insertion.
     */
    @Test
    public void failedActivationLeavesNoPartialRouteSet() {
        HostSecurityBinding first = binding(
                14,
                "shared-alias",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        HostSecurityBinding second = binding(
                15,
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
        assertTrue(store.loadRoutesByHostId(second.getHostId()).isEmpty());
        assertEquals(1, store.listEndpoints(10).size());
    }

    /**
     * Verifies version-two bindings migrate atomically into a typed first Route without port loss.
     */
    @Test
    public void migratesVersionTwoEndpointIntoFirstRoute() {
        HostSecurityBinding binding = binding(
                16,
                "alias-sixteen",
                Long.MIN_VALUE,
                -1L,
                0x7f,
                HostSecurityBinding.VISIBILITY_SHARED);
        createVersionTwoDatabase(binding, "2001:0db8:0:0:0:0:0:7", 62000);

        HostSecurityBinding loaded = store.loadByHostId(binding.getHostId());
        assertTrue(binding.contentEquals(loaded));
        List<PairedHostRoute> routes = store.loadRoutesByHostId(binding.getHostId());
        assertEquals(1, routes.size());
        PairedHostRoute migrated = routes.get(0);
        assertTrue(migrated.getRouteId() > 0);
        assertEquals("2001:db8::7", migrated.getRouteHost());
        assertEquals(HostRouteLocatorKind.IPV6, migrated.getLocatorKind());
        assertEquals(62000, migrated.getQuicPort());
        assertTrue(migrated.getEnabled());
        assertEquals(0, migrated.getPriority());
        assertEquals(HostRouteSource.MIGRATED, migrated.getSource());
        assertEquals(62000, store.loadEndpointByHostId(binding.getHostId()).getQuicPort());

        Set<String> bindingColumns = tableColumns(store.getReadableDatabase(), "HostBindings");
        assertFalse(bindingColumns.contains("RouteHost"));
        assertFalse(bindingColumns.contains("QuicPort"));
        assertTrue(tableColumns(store.getReadableDatabase(), "HostRoutes").contains("RouteId"));

        long stableRouteId = migrated.getRouteId();
        store.close();
        store = new HostSecurityStore(context);
        assertEquals(
                stableRouteId,
                store.loadRoutesByHostId(binding.getHostId()).get(0).getRouteId());
    }

    /**
     * Verifies malformed current rows and every unsupported migration fail closed.
     */
    @Test
    public void rejectsCorruptRoutesAndUnsupportedSchemas() {
        HostSecurityBinding binding = binding(
                17,
                "alias-seventeen",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(binding, endpoint(binding, "canonical.local", 47989));
        store.getWritableDatabase().execSQL(
                "UPDATE HostRoutes SET RouteHost='NONCANONICAL.LOCAL'");
        assertThrows(
                IllegalStateException.class,
                () -> store.loadRoutesByHostId(binding.getHostId()));

        store.getWritableDatabase().execSQL(
                "UPDATE HostRoutes SET RouteHost='canonical.local',LocatorKind=3");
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

    /**
     * Verifies a disallowed legacy link-local address rolls its complete migration back.
     */
    @Test
    public void rollsBackMalformedVersionTwoMigration() {
        HostSecurityBinding binding = binding(
                18,
                "alias-eighteen",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        createVersionTwoDatabase(binding, "fe80::1", 47989);

        assertThrows(IllegalStateException.class, store::getWritableDatabase);
        store.close();
        SQLiteDatabase rolledBack = SQLiteDatabase.openDatabase(
                context.getDatabasePath(HostSecurityStore.DATABASE_NAME).getAbsolutePath(),
                null,
                SQLiteDatabase.OPEN_READONLY);
        try {
            assertEquals(2, rolledBack.getVersion());
            assertTrue(tableColumns(rolledBack, "HostBindings").contains("RouteHost"));
            assertFalse(tableColumns(rolledBack, "HostRoutes").contains("RouteId"));
        } finally {
            rolledBack.close();
        }
        store = new HostSecurityStore(context);
    }

    private void createVersionTwoDatabase(
            HostSecurityBinding binding,
            String routeHost,
            int quicPort) {
        store.close();
        context.deleteDatabase(HostSecurityStore.DATABASE_NAME);
        SQLiteDatabase database = SQLiteDatabase.openOrCreateDatabase(
                context.getDatabasePath(HostSecurityStore.DATABASE_NAME),
                null);
        database.execSQL(
                "CREATE TABLE HostBindings(" +
                        "HostId BLOB PRIMARY KEY NOT NULL CHECK(length(HostId)=16)," +
                        "HostIdentity BLOB NOT NULL CHECK(length(HostIdentity)=32)," +
                        "PrincipalId BLOB NOT NULL CHECK(length(PrincipalId)=16)," +
                        "KeyAlias TEXT NOT NULL UNIQUE CHECK(length(KeyAlias)>0)," +
                        "CredentialScheme INTEGER NOT NULL CHECK(CredentialScheme IN (1,2))," +
                        "CredentialDigest BLOB NOT NULL UNIQUE CHECK(length(CredentialDigest)=32)," +
                        "CredentialEpoch BLOB NOT NULL CHECK(length(CredentialEpoch)=8)," +
                        "ObservedAuthGeneration BLOB NOT NULL CHECK(length(ObservedAuthGeneration)=8)," +
                        "ObservedAcl BLOB NOT NULL CHECK(length(ObservedAcl)=8)," +
                        "InstanceVisibility INTEGER NOT NULL CHECK(InstanceVisibility IN (1,2))," +
                        "LegacyRouteUuid TEXT UNIQUE," +
                        "RouteHost TEXT NOT NULL CHECK(length(RouteHost) BETWEEN 1 AND 253)," +
                        "QuicPort INTEGER NOT NULL CHECK(QuicPort BETWEEN 1 AND 65535))");
        ContentValues values = new ContentValues();
        values.put("HostId", binding.getHostId());
        values.put("HostIdentity", binding.getHostIdentity());
        values.put("PrincipalId", binding.getPrincipalId());
        values.put("KeyAlias", binding.getKeyAlias());
        values.put("CredentialScheme", binding.getCredentialScheme().getWireValue());
        values.put("CredentialDigest", binding.getCredentialDigest());
        values.put("CredentialEpoch", unsignedLongBytes(binding.getCredentialEpoch()));
        values.put(
                "ObservedAuthGeneration",
                unsignedLongBytes(binding.getObservedAuthorizationGeneration()));
        values.put("ObservedAcl", unsignedLongBytes(binding.getObservedAcl()));
        values.put("InstanceVisibility", binding.getInstanceVisibility());
        values.put("LegacyRouteUuid", binding.getLegacyRouteUuid());
        values.put("RouteHost", routeHost);
        values.put("QuicPort", quicPort);
        assertTrue(database.insertOrThrow("HostBindings", null, values) > 0);
        database.setVersion(2);
        database.close();
        store = new HostSecurityStore(context);
    }

    private static Set<String> tableColumns(SQLiteDatabase database, String table) {
        Set<String> columns = new HashSet<>();
        try (Cursor cursor = database.rawQuery("PRAGMA table_info(" + table + ")", null)) {
            while (cursor.moveToNext()) {
                columns.add(cursor.getString(cursor.getColumnIndexOrThrow("name")));
            }
        }
        return columns;
    }

    private static byte[] unsignedLongBytes(long value) {
        return ByteBuffer.allocate(Long.BYTES)
                .order(ByteOrder.BIG_ENDIAN)
                .putLong(value)
                .array();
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
