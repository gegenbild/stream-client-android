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
        assertNull(route.getReadySequence());
        assertEquals(1L, route.getCoordinateGeneration());
        assertEquals(1L, route.getEditRevision());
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
                ipv6.getEditRevision(),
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
                binding.getHostId(),
                configuredPort.getRouteId(),
                configuredPort.getCoordinateGeneration(),
                configuredPort.getRouteHost(),
                configuredPort.getQuicPort(),
                123456789L);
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

        PairedHostRoute deleted = restarted.get(1);
        assertTrue(store.deleteRoute(
                binding.getHostId(), deleted.getRouteId(), deleted.getEditRevision()));
        assertFalse(store.deleteRoute(
                binding.getHostId(), deleted.getRouteId(), deleted.getEditRevision()));
        List<PairedHostRoute> compacted = store.loadRoutesByHostId(binding.getHostId());
        assertEquals(2, compacted.size());
        assertEquals(0, compacted.get(0).getPriority());
        assertEquals(1, compacted.get(1).getPriority());
        assertTrue(binding.contentEquals(store.loadByHostId(binding.getHostId())));
    }

    /**
     * Verifies revisions reject ABA READY races while presentation edits preserve READY history.
     */
    @Test
    public void coordinateUpdatesInvalidateOnlyMatchingReadyHistory() {
        HostSecurityBinding binding = binding(
                25,
                "alias-twenty-five",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(binding, endpoint(binding, "ready.example", 47989));
        PairedHostRoute route = store.loadRoutesByHostId(binding.getHostId()).get(0);
        long originalGeneration = route.getCoordinateGeneration();
        route = store.recordRouteReady(
                binding.getHostId(),
                route.getRouteId(),
                originalGeneration,
                route.getRouteHost(),
                route.getQuicPort(),
                111L);
        assertEquals(1L, route.getReadySequence().longValue());
        assertEquals(1L, route.getEditRevision());

        route = store.updateRoute(
                binding.getHostId(),
                route.getRouteId(),
                route.getEditRevision(),
                "READY.EXAMPLE",
                route.getQuicPort(),
                false,
                "Renamed");
        assertEquals(111L, route.getLastReadyAtEpochMillis().longValue());
        assertEquals(1L, route.getReadySequence().longValue());
        assertEquals(originalGeneration, route.getCoordinateGeneration());
        assertEquals(2L, route.getEditRevision());
        assertEquals(HostRouteSource.PAIRING, route.getSource());

        PairedHostRoute moved = store.updateRoute(
                binding.getHostId(),
                route.getRouteId(),
                route.getEditRevision(),
                "new.example",
                route.getQuicPort(),
                route.getEnabled(),
                route.getLabel());
        assertNull(moved.getLastReadyAtEpochMillis());
        assertNull(moved.getReadySequence());
        assertEquals(originalGeneration + 1, moved.getCoordinateGeneration());
        assertEquals(3L, moved.getEditRevision());
        assertEquals(HostRouteSource.MANUAL, moved.getSource());

        PairedHostRoute returned = store.updateRoute(
                binding.getHostId(),
                moved.getRouteId(),
                moved.getEditRevision(),
                route.getRouteHost(),
                route.getQuicPort(),
                moved.getEnabled(),
                moved.getLabel());
        assertEquals(originalGeneration + 2, returned.getCoordinateGeneration());
        assertEquals(4L, returned.getEditRevision());
        assertNull(returned.getReadySequence());

        PairedHostRoute staleAddressReady = store.recordRouteReady(
                binding.getHostId(),
                returned.getRouteId(),
                originalGeneration,
                route.getRouteHost(),
                route.getQuicPort(),
                222L);
        assertNull(staleAddressReady.getLastReadyAtEpochMillis());

        PairedHostRoute readyOnReturnedAddress = store.recordRouteReady(
                binding.getHostId(),
                returned.getRouteId(),
                returned.getCoordinateGeneration(),
                returned.getRouteHost(),
                returned.getQuicPort(),
                333L);
        assertEquals(333L, readyOnReturnedAddress.getLastReadyAtEpochMillis().longValue());
        assertEquals(1L, readyOnReturnedAddress.getReadySequence().longValue());
        PairedHostRoute movedPort = store.updateRoute(
                binding.getHostId(),
                readyOnReturnedAddress.getRouteId(),
                readyOnReturnedAddress.getEditRevision(),
                readyOnReturnedAddress.getRouteHost(),
                48000,
                true,
                null);
        assertNull(movedPort.getLastReadyAtEpochMillis());
        assertNull(movedPort.getReadySequence());
        assertEquals(originalGeneration + 3, movedPort.getCoordinateGeneration());
        assertEquals(HostRouteSource.MANUAL, movedPort.getSource());
        PairedHostRoute stalePortReady = store.recordRouteReady(
                binding.getHostId(),
                movedPort.getRouteId(),
                readyOnReturnedAddress.getCoordinateGeneration(),
                movedPort.getRouteHost(),
                readyOnReturnedAddress.getQuicPort(),
                444L);
        assertNull(stalePortReady.getLastReadyAtEpochMillis());
        assertNull(
                store.loadRoutesByHostId(binding.getHostId()).get(0)
                        .getLastReadyAtEpochMillis());
    }

    /**
     * Verifies edit compare-and-set rejects stale windows without overwriting newer fields.
     */
    @Test
    public void routeEditRevisionRejectsStaleMutationsAndSkipsNoOps() {
        HostSecurityBinding binding = binding(
                26,
                "alias-twenty-six",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(binding, endpoint(binding, "revision.example", 47989));
        PairedHostRoute original = store.loadRoutesByHostId(binding.getHostId()).get(0);

        PairedHostRoute edited = store.updateRoute(
                binding.getHostId(),
                original.getRouteId(),
                original.getEditRevision(),
                original.getRouteHost(),
                original.getQuicPort(),
                original.getEnabled(),
                "Concurrent label");
        assertEquals(2L, edited.getEditRevision());
        assertEquals(original.getCoordinateGeneration(), edited.getCoordinateGeneration());

        assertThrows(HostSecurityStore.StaleRouteRevisionException.class, () ->
                store.updateRoute(
                        binding.getHostId(),
                        original.getRouteId(),
                        original.getEditRevision(),
                        "stale.example",
                        48000,
                        false,
                        "Stale overwrite"));
        assertThrows(HostSecurityStore.StaleRouteRevisionException.class, () ->
                store.setRouteEnabled(
                        binding.getHostId(),
                        original.getRouteId(),
                        original.getEditRevision(),
                        false));
        assertThrows(HostSecurityStore.StaleRouteRevisionException.class, () ->
                store.deleteRoute(
                        binding.getHostId(),
                        original.getRouteId(),
                        original.getEditRevision()));

        PairedHostRoute unchanged = store.loadRoutesByHostId(binding.getHostId()).get(0);
        assertEquals("revision.example", unchanged.getRouteHost());
        assertEquals("Concurrent label", unchanged.getLabel());
        assertTrue(unchanged.getEnabled());
        assertEquals(2L, unchanged.getEditRevision());

        PairedHostRoute fullNoOp = store.updateRoute(
                binding.getHostId(),
                unchanged.getRouteId(),
                unchanged.getEditRevision(),
                unchanged.getRouteHost(),
                unchanged.getQuicPort(),
                unchanged.getEnabled(),
                unchanged.getLabel());
        assertEquals(unchanged.getEditRevision(), fullNoOp.getEditRevision());
        PairedHostRoute enabledNoOp = store.setRouteEnabled(
                binding.getHostId(),
                fullNoOp.getRouteId(),
                fullNoOp.getEditRevision(),
                fullNoOp.getEnabled());
        assertEquals(fullNoOp.getEditRevision(), enabledNoOp.getEditRevision());

        PairedHostRoute disabled = store.setRouteEnabled(
                binding.getHostId(),
                enabledNoOp.getRouteId(),
                enabledNoOp.getEditRevision(),
                false);
        assertFalse(disabled.getEnabled());
        assertEquals(3L, disabled.getEditRevision());
        assertEquals(enabledNoOp.getCoordinateGeneration(), disabled.getCoordinateGeneration());
        assertEquals("Concurrent label", disabled.getLabel());
    }

    /**
     * Verifies per-Host READY ordering is independent from wall-clock rollback.
     */
    @Test
    public void readySequenceAdvancesWhenWallClockMovesBackward() {
        HostSecurityBinding binding = binding(
                27,
                "alias-twenty-seven",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(binding, endpoint(binding, "first-ready.example", 47989));
        PairedHostRoute second = store.addRoute(
                binding.getHostId(),
                "second-ready.example",
                47990,
                true,
                null,
                HostRouteSource.MANUAL);
        PairedHostRoute first = store.loadRoutesByHostId(binding.getHostId()).get(0);

        first = store.recordRouteReady(
                binding.getHostId(),
                first.getRouteId(),
                first.getCoordinateGeneration(),
                first.getRouteHost(),
                first.getQuicPort(),
                1_000L);
        second = store.recordRouteReady(
                binding.getHostId(),
                second.getRouteId(),
                second.getCoordinateGeneration(),
                second.getRouteHost(),
                second.getQuicPort(),
                500L);
        first = store.recordRouteReady(
                binding.getHostId(),
                first.getRouteId(),
                first.getCoordinateGeneration(),
                first.getRouteHost(),
                first.getQuicPort(),
                100L);

        assertEquals(3L, first.getReadySequence().longValue());
        assertEquals(100L, first.getLastReadyAtEpochMillis().longValue());
        assertEquals(2L, second.getReadySequence().longValue());
        assertEquals(500L, second.getLastReadyAtEpochMillis().longValue());
        assertEquals(1L, first.getEditRevision());
        assertEquals(1L, second.getEditRevision());
    }

    /**
     * Verifies positive revision and Host-local READY sequence invariants at the schema boundary.
     */
    @Test
    public void schemaRejectsInvalidRevisionsAndReadySequences() {
        HostSecurityBinding firstBinding = binding(
                28,
                "alias-twenty-eight",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        HostSecurityBinding secondBinding = binding(
                29,
                "alias-twenty-nine",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(firstBinding, endpoint(firstBinding, "schema-one.example", 47989));
        PairedHostRoute first = store.loadRoutesByHostId(firstBinding.getHostId()).get(0);
        PairedHostRoute second = store.addRoute(
                firstBinding.getHostId(),
                "schema-two.example",
                47990,
                true,
                null,
                HostRouteSource.MANUAL);
        store.activatePairing(secondBinding, endpoint(secondBinding, "schema-three.example", 47991));
        PairedHostRoute third = store.loadRoutesByHostId(secondBinding.getHostId()).get(0);
        first = recordReady(firstBinding, first, 10L);
        second = recordReady(firstBinding, second, 20L);
        third = recordReady(secondBinding, third, 30L);

        SQLiteDatabase database = store.getWritableDatabase();
        long firstRouteId = first.getRouteId();
        long secondRouteId = second.getRouteId();
        assertThrows(RuntimeException.class, () -> database.execSQL(
                "UPDATE HostRoutes SET CoordinateGeneration=0 WHERE RouteId=" + firstRouteId));
        assertThrows(RuntimeException.class, () -> database.execSQL(
                "UPDATE HostRoutes SET EditRevision=0 WHERE RouteId=" + firstRouteId));
        assertThrows(RuntimeException.class, () -> database.execSQL(
                "UPDATE HostRoutes SET ReadySequence=0 WHERE RouteId=" + firstRouteId));
        assertThrows(RuntimeException.class, () -> database.execSQL(
                "UPDATE HostRoutes SET ReadySequence=1 WHERE RouteId=" + secondRouteId));
        assertEquals(1L, third.getReadySequence().longValue());

        database.execSQL(
                "UPDATE HostRoutes SET LastReadyAtEpochMillis=NULL WHERE RouteId=" + firstRouteId);
        assertThrows(
                IllegalStateException.class,
                () -> store.loadRoutesByHostId(firstBinding.getHostId()));
        database.execSQL(
                "UPDATE HostRoutes SET LastReadyAtEpochMillis=10 WHERE RouteId=" + firstRouteId);
        database.execSQL(
                "UPDATE HostRoutes SET ReadySequence=NULL WHERE RouteId=" + firstRouteId);
        assertThrows(
                IllegalStateException.class,
                () -> store.loadRoutesByHostId(firstBinding.getHostId()));
    }

    /**
     * Verifies revision, coordinate generation, and READY sequence exhaustion fail closed.
     */
    @Test
    public void failsClosedWhenRouteCountersAreExhausted() {
        HostSecurityBinding binding = binding(
                30,
                "alias-thirty",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(binding, endpoint(binding, "overflow.example", 47989));
        PairedHostRoute route = store.loadRoutesByHostId(binding.getHostId()).get(0);
        SQLiteDatabase database = store.getWritableDatabase();

        database.execSQL(
                "UPDATE HostRoutes SET EditRevision=" + Long.MAX_VALUE +
                        " WHERE RouteId=" + route.getRouteId());
        assertThrows(IllegalStateException.class, () -> store.setRouteEnabled(
                binding.getHostId(), route.getRouteId(), Long.MAX_VALUE, false));
        assertTrue(store.loadRoutesByHostId(binding.getHostId()).get(0).getEnabled());

        database.execSQL(
                "UPDATE HostRoutes SET EditRevision=1,CoordinateGeneration=" + Long.MAX_VALUE +
                        " WHERE RouteId=" + route.getRouteId());
        assertThrows(IllegalStateException.class, () -> store.updateRoute(
                binding.getHostId(),
                route.getRouteId(),
                1,
                "moved-overflow.example",
                47989,
                true,
                null));
        PairedHostRoute generationExhausted =
                store.loadRoutesByHostId(binding.getHostId()).get(0);
        assertEquals(Long.MAX_VALUE, generationExhausted.getCoordinateGeneration());
        assertEquals(1L, generationExhausted.getEditRevision());
        assertEquals("overflow.example", generationExhausted.getRouteHost());

        PairedHostRoute ready = recordReady(binding, generationExhausted, 41L);
        database.execSQL(
                "UPDATE HostRoutes SET ReadySequence=" + Long.MAX_VALUE +
                        " WHERE RouteId=" + ready.getRouteId());
        assertThrows(IllegalStateException.class, () -> store.recordRouteReady(
                binding.getHostId(),
                ready.getRouteId(),
                ready.getCoordinateGeneration(),
                ready.getRouteHost(),
                ready.getQuicPort(),
                42L));
        PairedHostRoute unchanged = store.loadRoutesByHostId(binding.getHostId()).get(0);
        assertEquals(41L, unchanged.getLastReadyAtEpochMillis().longValue());
        assertEquals(Long.MAX_VALUE, unchanged.getReadySequence().longValue());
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
                binding.getHostId(),
                primary.getRouteId(),
                primary.getEditRevision(),
                "primary.local",
                47989,
                false,
                null);
        assertEquals("backup.local", store.loadEndpointByHostId(binding.getHostId()).getRouteHost());
        assertEquals(1, store.listEndpoints(10).size());

        store.updateRoute(
                binding.getHostId(),
                backup.getRouteId(),
                backup.getEditRevision(),
                "backup.local",
                48000,
                false,
                null);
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
        ninth.put("CoordinateGeneration", 1);
        ninth.put("EditRevision", 1);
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
        assertThrows(IllegalArgumentException.class, () ->
                store.deleteRoute(binding.getHostId(), 0, 1));
        assertThrows(IllegalStateException.class, () ->
                store.updateRoute(
                        unknownHost, routeId, 1, "valid.local", 47989, true, null));
        assertThrows(IllegalArgumentException.class, () ->
                store.recordRouteReady(
                        binding.getHostId(), routeId, 1, "valid.local", 47989, -1));
        assertThrows(IllegalStateException.class, () ->
                store.recordRouteReady(
                        unknownHost, routeId, 1, "valid.local", 47989, 1));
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
                secondRoute.getEditRevision(),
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
     * Verifies every selected-Route view follows READY order and excludes disabled history.
     */
    @Test
    public void preferredRouteUsesLatestEnabledReadySequenceWithPriorityFallback() {
        HostSecurityBinding binding = binding(
                30,
                "alias-thirty",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(binding, endpoint(binding, "priority.example", 47989));
        PairedHostRoute latest = store.addRoute(
                binding.getHostId(),
                "latest.example",
                48000,
                true,
                null,
                HostRouteSource.MANUAL);
        PairedHostRoute priority = store.loadRoutesByHostId(binding.getHostId()).get(0);

        assertPreferredRoute(binding, priority);

        priority = recordReady(binding, priority, 1_000L);
        latest = recordReady(binding, latest, 500L);
        assertEquals(1L, priority.getReadySequence().longValue());
        assertEquals(2L, latest.getReadySequence().longValue());
        assertPreferredRoute(binding, latest);

        latest = store.setRouteEnabled(
                binding.getHostId(),
                latest.getRouteId(),
                latest.getEditRevision(),
                false);
        assertFalse(latest.getEnabled());
        assertPreferredRoute(binding, priority);
    }

    /**
     * Verifies identity summaries retain Hosts with disabled-only or empty Route Sets.
     */
    @Test
    public void listsPairedHostIdentitiesIndependentlyFromEnabledRoutes() {
        HostSecurityBinding enabled = binding(
                22,
                "alias-twenty-two",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        HostSecurityBinding disabled = binding(
                23,
                "alias-twenty-three",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        HostSecurityBinding empty = binding(
                24,
                "alias-twenty-four",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        store.activatePairing(enabled, endpoint(enabled, "enabled.local", 47989));
        store.addRoute(
                enabled.getHostId(),
                "backup.local",
                48000,
                false,
                null,
                HostRouteSource.MANUAL);
        store.activatePairing(disabled, endpoint(disabled, "disabled.local", 48001));
        PairedHostRoute disabledRoute =
                store.loadRoutesByHostId(disabled.getHostId()).get(0);
        store.updateRoute(
                disabled.getHostId(),
                disabledRoute.getRouteId(),
                disabledRoute.getEditRevision(),
                disabledRoute.getRouteHost(),
                disabledRoute.getQuicPort(),
                false,
                null);
        store.activatePairing(empty, endpoint(empty, "removed.local", 48002));
        PairedHostRoute removedRoute = store.loadRoutesByHostId(empty.getHostId()).get(0);
        assertTrue(store.deleteRoute(
                empty.getHostId(),
                removedRoute.getRouteId(),
                removedRoute.getEditRevision()));

        List<PairedHostSummary> hosts = store.listPairedHosts(10);

        assertEquals(3, hosts.size());
        PairedHostSummary enabledSummary = hosts.get(0);
        assertArrayEquals(enabled.getHostId(), enabledSummary.getHostId());
        assertEquals(2, enabledSummary.getRouteCount());
        assertEquals(1, enabledSummary.getEnabledRouteCount());
        assertEquals("enabled.local", enabledSummary.getRouteHost());
        assertEquals(Integer.valueOf(47989), enabledSummary.getQuicPort());
        PairedHostSummary disabledSummary = hosts.get(1);
        assertArrayEquals(disabled.getHostId(), disabledSummary.getHostId());
        assertEquals(1, disabledSummary.getRouteCount());
        assertEquals(0, disabledSummary.getEnabledRouteCount());
        assertNull(disabledSummary.getRouteHost());
        assertNull(disabledSummary.getQuicPort());
        PairedHostSummary emptySummary = hosts.get(2);
        assertArrayEquals(empty.getHostId(), emptySummary.getHostId());
        assertEquals(0, emptySummary.getRouteCount());
        assertEquals(0, emptySummary.getEnabledRouteCount());
        assertNull(emptySummary.getRouteHost());
        assertNull(emptySummary.getQuicPort());
        assertThrows(UnsupportedOperationException.class, () -> hosts.add(enabledSummary));
        assertThrows(IllegalArgumentException.class, () -> store.listPairedHosts(0));
        assertThrows(IllegalArgumentException.class, () ->
                store.listPairedHosts(HostSecurityStore.MAXIMUM_ENDPOINT_RESULTS + 1));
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
        assertNull(migrated.getReadySequence());
        assertEquals(1L, migrated.getCoordinateGeneration());
        assertEquals(1L, migrated.getEditRevision());
        assertEquals(62000, store.loadEndpointByHostId(binding.getHostId()).getQuicPort());

        Set<String> bindingColumns = tableColumns(store.getReadableDatabase(), "HostBindings");
        assertFalse(bindingColumns.contains("RouteHost"));
        assertFalse(bindingColumns.contains("QuicPort"));
        assertTrue(tableColumns(store.getReadableDatabase(), "HostRoutes").contains("RouteId"));
        assertEquals(
                "1",
                tableColumnDefault(
                        store.getReadableDatabase(),
                        "HostRoutes",
                        "CoordinateGeneration"));
        assertEquals(
                "1",
                tableColumnDefault(store.getReadableDatabase(), "HostRoutes", "EditRevision"));

        long stableRouteId = migrated.getRouteId();
        store.close();
        store = new HostSecurityStore(context);
        assertEquals(
                stableRouteId,
                store.loadRoutesByHostId(binding.getHostId()).get(0).getRouteId());
    }

    /**
     * Verifies version-three READY history receives deterministic Host-local ordering.
     */
    @Test
    public void migratesVersionThreeReadyHistoryByHostEpochAndRouteId() {
        HostSecurityBinding first = binding(
                31,
                "alias-thirty-one",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        HostSecurityBinding second = binding(
                32,
                "alias-thirty-two",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        createVersionThreeDatabase(first, second, false);

        List<PairedHostRoute> firstRoutes = store.loadRoutesByHostId(first.getHostId());
        assertEquals(4, firstRoutes.size());
        assertEquals("late-first.example", firstRoutes.get(0).getRouteHost());
        assertEquals(3L, firstRoutes.get(0).getReadySequence().longValue());
        assertEquals(200L, firstRoutes.get(0).getLastReadyAtEpochMillis().longValue());
        assertEquals("tie-first.example", firstRoutes.get(1).getRouteHost());
        assertEquals(1L, firstRoutes.get(1).getReadySequence().longValue());
        assertEquals("tie-second.example", firstRoutes.get(2).getRouteHost());
        assertEquals(2L, firstRoutes.get(2).getReadySequence().longValue());
        assertNull(firstRoutes.get(3).getLastReadyAtEpochMillis());
        assertNull(firstRoutes.get(3).getReadySequence());
        for (PairedHostRoute route : firstRoutes) {
            assertEquals(1L, route.getCoordinateGeneration());
            assertEquals(1L, route.getEditRevision());
        }

        List<PairedHostRoute> secondRoutes = store.loadRoutesByHostId(second.getHostId());
        assertEquals(2, secondRoutes.size());
        assertEquals(1L, secondRoutes.get(0).getReadySequence().longValue());
        assertEquals(50L, secondRoutes.get(0).getLastReadyAtEpochMillis().longValue());
        assertNull(secondRoutes.get(1).getLastReadyAtEpochMillis());
        assertNull(secondRoutes.get(1).getReadySequence());
        assertEquals(4, store.getReadableDatabase().getVersion());
        assertEquals(
                "1",
                tableColumnDefault(
                        store.getReadableDatabase(),
                        "HostRoutes",
                        "CoordinateGeneration"));
        assertEquals(
                "1",
                tableColumnDefault(store.getReadableDatabase(), "HostRoutes", "EditRevision"));
    }

    /**
     * Verifies failure in the final version-three migration step rolls back schema and data.
     */
    @Test
    public void rollsBackCompleteVersionThreeMigrationWhenReadyIndexCreationFails() {
        HostSecurityBinding first = binding(
                33,
                "alias-thirty-three",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        HostSecurityBinding second = binding(
                34,
                "alias-thirty-four",
                1,
                1,
                0,
                HostSecurityBinding.VISIBILITY_OWNER_ONLY);
        createVersionThreeDatabase(first, second, true);

        assertThrows(RuntimeException.class, store::getWritableDatabase);
        store.close();
        SQLiteDatabase rolledBack = SQLiteDatabase.openDatabase(
                context.getDatabasePath(HostSecurityStore.DATABASE_NAME).getAbsolutePath(),
                null,
                SQLiteDatabase.OPEN_READONLY);
        try {
            assertEquals(3, rolledBack.getVersion());
            Set<String> routeColumns = tableColumns(rolledBack, "HostRoutes");
            assertFalse(routeColumns.contains("CoordinateGeneration"));
            assertFalse(routeColumns.contains("EditRevision"));
            assertFalse(routeColumns.contains("ReadySequence"));
            assertEquals(6, querySingleLong(rolledBack, "SELECT count(*) FROM HostRoutes"));
            assertEquals(
                    4,
                    querySingleLong(
                            rolledBack,
                            "SELECT count(*) FROM HostRoutes " +
                                    "WHERE LastReadyAtEpochMillis IS NOT NULL"));
            assertTrue(indexExists(rolledBack, "HostRoutesReadySequence"));
        } finally {
            rolledBack.close();
        }
        store = new HostSecurityStore(context);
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

    private PairedHostRoute recordReady(
            HostSecurityBinding binding,
            PairedHostRoute route,
            long readyAtEpochMillis) {
        return store.recordRouteReady(
                binding.getHostId(),
                route.getRouteId(),
                route.getCoordinateGeneration(),
                route.getRouteHost(),
                route.getQuicPort(),
                readyAtEpochMillis);
    }

    /**
     * Assert that compatibility endpoint and Host-summary queries select the same Route.
     *
     * @param binding Host identity being queried.
     * @param expected Expected preferred enabled Route.
     */
    private void assertPreferredRoute(
            HostSecurityBinding binding,
            PairedHostRoute expected) {
        PairedHostEndpoint loaded = store.loadEndpointByHostId(binding.getHostId());
        assertNotNull(loaded);
        assertEquals(expected.getRouteHost(), loaded.getRouteHost());
        assertEquals(expected.getQuicPort(), loaded.getQuicPort());

        List<PairedHostEndpoint> endpoints = store.listEndpoints(10);
        assertEquals(1, endpoints.size());
        assertEquals(expected.getRouteHost(), endpoints.get(0).getRouteHost());
        assertEquals(expected.getQuicPort(), endpoints.get(0).getQuicPort());

        List<PairedHostSummary> hosts = store.listPairedHosts(10);
        assertEquals(1, hosts.size());
        assertEquals(expected.getRouteHost(), hosts.get(0).getRouteHost());
        assertEquals(Integer.valueOf(expected.getQuicPort()), hosts.get(0).getQuicPort());
    }

    private void createVersionThreeDatabase(
            HostSecurityBinding first,
            HostSecurityBinding second,
            boolean conflictingReadySequenceIndex) {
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
                        "CredentialDigest BLOB NOT NULL UNIQUE " +
                        "CHECK(length(CredentialDigest)=32)," +
                        "CredentialEpoch BLOB NOT NULL CHECK(length(CredentialEpoch)=8)," +
                        "ObservedAuthGeneration BLOB NOT NULL " +
                        "CHECK(length(ObservedAuthGeneration)=8)," +
                        "ObservedAcl BLOB NOT NULL CHECK(length(ObservedAcl)=8)," +
                        "InstanceVisibility INTEGER NOT NULL " +
                        "CHECK(InstanceVisibility IN (1,2))," +
                        "LegacyRouteUuid TEXT UNIQUE)");
        database.execSQL(
                "CREATE TABLE HostRoutes(" +
                        "RouteId INTEGER PRIMARY KEY AUTOINCREMENT," +
                        "HostId BLOB NOT NULL CHECK(length(HostId)=16) REFERENCES " +
                        "HostBindings(HostId) ON DELETE CASCADE," +
                        "LocatorKind INTEGER NOT NULL CHECK(LocatorKind IN (1,2,3))," +
                        "RouteHost TEXT NOT NULL CHECK(length(RouteHost) BETWEEN 1 AND 253)," +
                        "QuicPort INTEGER NOT NULL CHECK(QuicPort BETWEEN 1 AND 65535)," +
                        "Enabled INTEGER NOT NULL CHECK(Enabled IN (0,1))," +
                        "Priority INTEGER NOT NULL CHECK(Priority BETWEEN 0 AND 7)," +
                        "Label TEXT CHECK(Label IS NULL OR (length(Label) BETWEEN 1 AND 64 " +
                        "AND trim(Label)=Label))," +
                        "Source INTEGER NOT NULL CHECK(Source IN (1,2,3))," +
                        "LastReadyAtEpochMillis INTEGER CHECK(LastReadyAtEpochMillis IS NULL OR " +
                        "LastReadyAtEpochMillis>=0)," +
                        "UNIQUE(HostId,RouteHost,QuicPort))");
        database.execSQL(
                "CREATE INDEX HostRoutesByHost ON HostRoutes(HostId,Priority,RouteId)");
        database.execSQL(
                "CREATE TRIGGER HostRoutesLimit BEFORE INSERT ON HostRoutes " +
                        "WHEN (SELECT count(*) FROM HostRoutes WHERE HostId=NEW.HostId)>=8 " +
                        "BEGIN SELECT RAISE(ABORT,'Host Route Set limit exceeded'); END");
        database.execSQL(
                "CREATE TRIGGER HostRouteIdentityImmutable BEFORE UPDATE OF HostId,RouteId " +
                        "ON HostRoutes WHEN NEW.HostId!=OLD.HostId OR NEW.RouteId!=OLD.RouteId " +
                        "BEGIN SELECT RAISE(ABORT,'Host Route identity is immutable'); END");
        assertTrue(database.insertOrThrow(
                "HostBindings", null, bindingValues(first)) > 0);
        assertTrue(database.insertOrThrow(
                "HostBindings", null, bindingValues(second)) > 0);
        insertVersionThreeRoute(database, first, "late-first.example", 47989, 0, 200L);
        insertVersionThreeRoute(database, first, "tie-first.example", 47990, 1, 100L);
        insertVersionThreeRoute(database, first, "tie-second.example", 47991, 2, 100L);
        insertVersionThreeRoute(database, first, "never-first.example", 47992, 3, null);
        insertVersionThreeRoute(database, second, "ready-second.example", 48000, 0, 50L);
        insertVersionThreeRoute(database, second, "never-second.example", 48001, 1, null);
        if (conflictingReadySequenceIndex) {
            database.execSQL(
                    "CREATE INDEX HostRoutesReadySequence ON HostRoutes(RouteId)");
        }
        database.setVersion(3);
        database.close();
        store = new HostSecurityStore(context);
    }

    private static long insertVersionThreeRoute(
            SQLiteDatabase database,
            HostSecurityBinding binding,
            String routeHost,
            int quicPort,
            int priority,
            Long lastReadyAtEpochMillis) {
        ContentValues values = new ContentValues();
        values.put("HostId", binding.getHostId());
        values.put("LocatorKind", HostRouteLocatorKind.DNS.getStorageValue());
        values.put("RouteHost", routeHost);
        values.put("QuicPort", quicPort);
        values.put("Enabled", 1);
        values.put("Priority", priority);
        values.put("Source", HostRouteSource.MANUAL.getStorageValue());
        if (lastReadyAtEpochMillis == null) {
            values.putNull("LastReadyAtEpochMillis");
        } else {
            values.put("LastReadyAtEpochMillis", lastReadyAtEpochMillis);
        }
        long routeId = database.insertOrThrow("HostRoutes", null, values);
        assertTrue(routeId > 0);
        return routeId;
    }

    private static ContentValues bindingValues(HostSecurityBinding binding) {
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
        return values;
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

    private static String tableColumnDefault(
            SQLiteDatabase database,
            String table,
            String column) {
        try (Cursor cursor = database.rawQuery("PRAGMA table_info(" + table + ")", null)) {
            while (cursor.moveToNext()) {
                if (column.equals(cursor.getString(cursor.getColumnIndexOrThrow("name")))) {
                    return cursor.getString(cursor.getColumnIndexOrThrow("dflt_value"));
                }
            }
        }
        throw new AssertionError("Missing column " + table + "." + column);
    }

    private static boolean indexExists(SQLiteDatabase database, String index) {
        try (Cursor cursor = database.rawQuery(
                "SELECT count(*) FROM sqlite_master WHERE type='index' AND name=?",
                new String[]{index})) {
            assertTrue(cursor.moveToFirst());
            return cursor.getLong(0) == 1;
        }
    }

    private static long querySingleLong(SQLiteDatabase database, String sql) {
        try (Cursor cursor = database.rawQuery(sql, null)) {
            assertTrue(cursor.moveToFirst());
            assertTrue(cursor.isLast());
            return cursor.getLong(0);
        }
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
