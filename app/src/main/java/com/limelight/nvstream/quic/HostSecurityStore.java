package com.limelight.nvstream.quic;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Versioned fail-closed store for protocol-v1 Host security bindings and independent Routes.
 *
 * <p>Cryptographic identity is stored only in {@code HostBindings}. Mutable DNS names, IP
 * addresses, and per-Route UDP ports are stored only in {@code HostRoutes}; in particular, a Host
 * information response cannot overwrite an external or tunnel Route's port.
 */
public final class HostSecurityStore extends SQLiteOpenHelper {
    /**
     * Database filename excluded from Android backup because its opaque Keystore key cannot be
     * restored with ordinary app data.
     */
    public static final String DATABASE_NAME = "host-security-v1.db";

    /**
     * Hard upper bound for one endpoint directory query.
     */
    public static final int MAXIMUM_ENDPOINT_RESULTS = 256;

    /**
     * Maximum number of mutable Routes owned by one Paired Host.
     */
    public static final int MAXIMUM_ROUTES_PER_HOST = 8;

    private static final int DATABASE_VERSION = 3;
    private static final int UNSIGNED_LONG_SIZE = 8;
    private static final String BINDINGS_TABLE = "HostBindings";
    private static final String ROUTES_TABLE = "HostRoutes";
    private static final String VERSION_TWO_BINDINGS_TABLE = "HostBindingsVersion2";
    private static final String ROUTE_LIMIT_TRIGGER = "HostRoutesLimit";
    private static final String ROUTE_IDENTITY_TRIGGER = "HostRouteIdentityImmutable";
    private static final String ROUTE_HOST_INDEX = "HostRoutesByHost";
    private static final String HOST_ID = "HostId";
    private static final String HOST_IDENTITY = "HostIdentity";
    private static final String PRINCIPAL_ID = "PrincipalId";
    private static final String KEY_ALIAS = "KeyAlias";
    private static final String CREDENTIAL_SCHEME = "CredentialScheme";
    private static final String CREDENTIAL_DIGEST = "CredentialDigest";
    private static final String CREDENTIAL_EPOCH = "CredentialEpoch";
    private static final String OBSERVED_AUTH_GENERATION = "ObservedAuthGeneration";
    private static final String OBSERVED_ACL = "ObservedAcl";
    private static final String INSTANCE_VISIBILITY = "InstanceVisibility";
    private static final String LEGACY_ROUTE_UUID = "LegacyRouteUuid";
    private static final String ROUTE_ID = "RouteId";
    private static final String LOCATOR_KIND = "LocatorKind";
    private static final String ROUTE_HOST = "RouteHost";
    private static final String QUIC_PORT = "QuicPort";
    private static final String ENABLED = "Enabled";
    private static final String PRIORITY = "Priority";
    private static final String LABEL = "Label";
    private static final String SOURCE = "Source";
    private static final String LAST_READY_AT = "LastReadyAtEpochMillis";
    private static final String[] BINDING_COLUMNS = {
            HOST_ID,
            HOST_IDENTITY,
            PRINCIPAL_ID,
            KEY_ALIAS,
            CREDENTIAL_SCHEME,
            CREDENTIAL_DIGEST,
            CREDENTIAL_EPOCH,
            OBSERVED_AUTH_GENERATION,
            OBSERVED_ACL,
            INSTANCE_VISIBILITY,
            LEGACY_ROUTE_UUID
    };
    private static final String[] ROUTE_COLUMNS = {
            ROUTE_ID,
            HOST_ID,
            LOCATOR_KIND,
            ROUTE_HOST,
            QUIC_PORT,
            ENABLED,
            PRIORITY,
            LABEL,
            SOURCE,
            LAST_READY_AT
    };

    /**
     * Open the dedicated Host security database.
     *
     * @param context Application context.
     */
    public HostSecurityStore(Context context) {
        super(context.getApplicationContext(), DATABASE_NAME, null, DATABASE_VERSION);
    }

    /**
     * Enable the foreign-key boundary between Route state and Host identity.
     *
     * @param database Database being configured.
     */
    @Override
    public void onConfigure(SQLiteDatabase database) {
        super.onConfigure(database);
        database.setForeignKeyConstraintsEnabled(true);
    }

    /**
     * Create the strict protocol-v1 security and Route schemas.
     *
     * @param database Writable database.
     */
    @Override
    public void onCreate(SQLiteDatabase database) {
        createBindingsTable(database);
        createRoutesTable(database);
    }

    /**
     * Migrate the former single reconnect endpoint into the Host's first independent Route.
     *
     * <p>Only the exact version-two schema is accepted. Unknown migrations fail closed without
     * deleting or partially importing security state.
     *
     * @param database Writable database.
     * @param oldVersion Existing schema version.
     * @param newVersion Requested schema version.
     */
    @Override
    public void onUpgrade(SQLiteDatabase database, int oldVersion, int newVersion) {
        if (oldVersion != 2 || newVersion != DATABASE_VERSION) {
            throw new IllegalStateException(
                    "No Host security database migration from " + oldVersion + " to " +
                            newVersion);
        }
        migrateVersionTwo(database);
    }

    /**
     * Atomically activate a complete pairing result and retain its authenticated Route.
     *
     * <p>An exact security-binding retry is idempotent. A newly authenticated locator is appended
     * to the same Host's Route Set instead of replacing any existing Route. Any conflicting Host
     * pin, Principal, alias, credential, or authorization snapshot is rejected and never
     * overwritten.
     *
     * @param binding Complete pairing result.
     * @param endpoint Canonical Route selected for the successful pairing transaction.
     * @throws IllegalArgumentException If the endpoint belongs to another Host ID.
     * @throws IllegalStateException If this Host ID is already bound differently or its Route Set
     * is full.
     */
    public synchronized void activatePairing(
            HostSecurityBinding binding,
            PairedHostEndpoint endpoint) {
        requireMatchingHost(binding, endpoint);

        SQLiteDatabase database = getWritableDatabase();
        database.beginTransaction();
        try {
            HostSecurityBinding existing = loadBindingByHostId(database, binding.getHostId());
            if (existing != null) {
                if (!existing.contentEquals(binding)) {
                    throw new IllegalStateException(
                            "Host ID is already bound to different security state");
                }
            } else {
                long rowId = database.insertOrThrow(
                        BINDINGS_TABLE,
                        null,
                        toBindingContentValues(binding));
                if (rowId < 0) {
                    throw new IllegalStateException("Failed to activate Host security binding");
                }
            }

            addRouteInTransaction(
                    database,
                    binding.getHostId(),
                    endpoint.getRouteHost(),
                    endpoint.getQuicPort(),
                    true,
                    null,
                    HostRouteSource.PAIRING);
            database.setTransactionSuccessful();
        } finally {
            database.endTransaction();
        }
    }

    /**
     * Load a complete binding by cryptographic Host ID.
     *
     * @param hostId Exact 16-byte Host ID.
     * @return Binding, or {@code null} when not paired.
     */
    public synchronized HostSecurityBinding loadByHostId(byte[] hostId) {
        ClientProofTranscript.requireLength(hostId, 16, "hostId");
        return loadBindingByHostId(getReadableDatabase(), hostId);
    }

    /**
     * Load the highest-priority enabled Route as a compatibility endpoint.
     *
     * <p>A Paired Host with no enabled Route returns {@code null}; disabled Routes are never used
     * as a hidden fallback.
     *
     * @param hostId Exact 16-byte cryptographic Host ID.
     * @return Immutable endpoint for the first enabled Route, or {@code null} when unavailable.
     */
    public synchronized PairedHostEndpoint loadEndpointByHostId(byte[] hostId) {
        ClientProofTranscript.requireLength(hostId, 16, "hostId");
        SQLiteDatabase database = getReadableDatabase();
        if (loadBindingByHostId(database, hostId) == null) {
            return null;
        }
        PairedHostRoute route = loadSelectedRoute(database, hostId);
        return route == null
                ? null
                : new PairedHostEndpoint(route.getHostId(), route.getRouteHost(), route.getQuicPort());
    }

    /**
     * List a bounded deterministic prefix of paired Hosts that have an enabled Route.
     *
     * <p>Each Host contributes only its highest-priority enabled Route. Hosts and Routes are
     * ordered deterministically by Host ID, priority, and stable local Route ID.
     *
     * @param maximumResults Maximum number of endpoints to return.
     * @return Unmodifiable endpoint list containing at most {@code maximumResults} entries.
     * @throws IllegalArgumentException If the requested bound is outside the supported range.
     */
    public synchronized List<PairedHostEndpoint> listEndpoints(int maximumResults) {
        if (maximumResults < 1 || maximumResults > MAXIMUM_ENDPOINT_RESULTS) {
            throw new IllegalArgumentException(
                    "maximumResults must be between 1 and " + MAXIMUM_ENDPOINT_RESULTS);
        }
        String sql =
                "SELECT " + joinedColumns("binding", BINDING_COLUMNS) + "," +
                        joinedColumns("route", ROUTE_COLUMNS) +
                        " FROM " + ROUTES_TABLE + " route INNER JOIN " + BINDINGS_TABLE +
                        " binding ON binding." + HOST_ID + "=route." + HOST_ID +
                        " WHERE route." + ENABLED + "=1 AND route." + ROUTE_ID + "=(" +
                        "SELECT candidate." + ROUTE_ID + " FROM " + ROUTES_TABLE +
                        " candidate WHERE candidate." + HOST_ID + "=route." + HOST_ID +
                        " AND candidate." + ENABLED + "=1 ORDER BY candidate." + PRIORITY +
                        " ASC,candidate." + ROUTE_ID + " ASC LIMIT 1)" +
                        " ORDER BY hex(route." + HOST_ID + ") ASC LIMIT ?";
        ArrayList<PairedHostEndpoint> endpoints = new ArrayList<>(maximumResults);
        try (Cursor cursor = getReadableDatabase().rawQuery(
                sql,
                new String[]{Integer.toString(maximumResults)})) {
            while (cursor.moveToNext()) {
                HostSecurityBinding binding = bindingFromCursor(cursor);
                PairedHostRoute route = routeFromCursor(cursor, BINDING_COLUMNS.length);
                requireSameHostId(binding, route);
                endpoints.add(new PairedHostEndpoint(
                        route.getHostId(), route.getRouteHost(), route.getQuicPort()));
            }
        }
        return Collections.unmodifiableList(endpoints);
    }

    /**
     * Load every Route owned by one Paired Host.
     *
     * @param hostId Exact 16-byte cryptographic Host ID.
     * @return Unmodifiable Route list ordered by priority and stable local Route ID.
     */
    public synchronized List<PairedHostRoute> loadRoutesByHostId(byte[] hostId) {
        ClientProofTranscript.requireLength(hostId, 16, "hostId");
        return loadRoutesByHostId(getReadableDatabase(), hostId);
    }

    /**
     * Append one canonical Route to an existing Paired Host.
     *
     * <p>Canonical duplicates with the same per-Route UDP port are idempotent and return the
     * existing stable Route. A different port is a distinct Route and is never replaced by a
     * Host-wide configured port.
     *
     * @param hostId Exact 16-byte cryptographic Host ID.
     * @param routeHost Candidate DNS name or numeric IP address.
     * @param quicPort UDP port owned by this Route.
     * @param enabled Whether orchestration may attempt the Route.
     * @param label Optional trimmed user-facing label.
     * @param source Durable Route provenance.
     * @return Existing duplicate or newly persisted immutable Route.
     * @throws IllegalStateException If the Host is not paired or already owns eight Routes.
     */
    public synchronized PairedHostRoute addRoute(
            byte[] hostId,
            String routeHost,
            int quicPort,
            boolean enabled,
            String label,
            HostRouteSource source) {
        validateRouteInput(hostId, routeHost, quicPort, label);
        requireRouteSource(source);
        SQLiteDatabase database = getWritableDatabase();
        database.beginTransaction();
        try {
            if (loadBindingByHostId(database, hostId) == null) {
                throw new IllegalStateException("Host is not paired");
            }
            PairedHostRoute route = addRouteInTransaction(
                    database,
                    hostId,
                    routeHost,
                    quicPort,
                    enabled,
                    label,
                    source);
            database.setTransactionSuccessful();
            return route;
        } finally {
            database.endTransaction();
        }
    }

    /**
     * Update mutable connection fields of one stable Route without changing its provenance,
     * priority, or latest READY observation.
     *
     * @param hostId Exact 16-byte cryptographic Host ID.
     * @param routeId Stable positive local Route ID.
     * @param routeHost Candidate DNS name or numeric IP address.
     * @param quicPort UDP port owned by this Route.
     * @param enabled Whether orchestration may attempt the Route.
     * @param label Optional trimmed user-facing label.
     * @return Updated immutable Route.
     * @throws IllegalStateException If the Route does not belong to the Host.
     */
    public synchronized PairedHostRoute updateRoute(
            byte[] hostId,
            long routeId,
            String routeHost,
            int quicPort,
            boolean enabled,
            String label) {
        validateRouteInput(hostId, routeHost, quicPort, label);
        requireRouteId(routeId);
        HostRouteLocator locator = HostRouteLocator.parse(routeHost);
        SQLiteDatabase database = getWritableDatabase();
        database.beginTransaction();
        try {
            requireOwnedRoute(database, hostId, routeId);
            ContentValues values = new ContentValues();
            values.put(LOCATOR_KIND, locator.getKind().getStorageValue());
            values.put(ROUTE_HOST, locator.getValue());
            values.put(QUIC_PORT, quicPort);
            values.put(ENABLED, enabled ? 1 : 0);
            if (label == null) {
                values.putNull(LABEL);
            } else {
                values.put(LABEL, label);
            }
            int updatedRows = database.update(
                    ROUTES_TABLE,
                    values,
                    routeSelection(),
                    routeSelectionArguments(hostId, routeId));
            if (updatedRows != 1) {
                throw new IllegalStateException("Host Route update lost its stable Route ID");
            }
            PairedHostRoute updated = requireOwnedRoute(database, hostId, routeId);
            database.setTransactionSuccessful();
            return updated;
        } finally {
            database.endTransaction();
        }
    }

    /**
     * Persist the latest authenticated READY time for one Route.
     *
     * @param hostId Exact 16-byte cryptographic Host ID.
     * @param routeId Stable positive local Route ID.
     * @param readyAtEpochMillis Nonnegative wall-clock epoch time.
     * @return Updated immutable Route.
     * @throws IllegalStateException If the Route does not belong to the Host.
     */
    public synchronized PairedHostRoute recordRouteReady(
            byte[] hostId,
            long routeId,
            long readyAtEpochMillis) {
        ClientProofTranscript.requireLength(hostId, 16, "hostId");
        requireRouteId(routeId);
        if (readyAtEpochMillis < 0) {
            throw new IllegalArgumentException("readyAtEpochMillis must be nonnegative");
        }
        SQLiteDatabase database = getWritableDatabase();
        database.beginTransaction();
        try {
            requireOwnedRoute(database, hostId, routeId);
            ContentValues values = new ContentValues();
            values.put(LAST_READY_AT, readyAtEpochMillis);
            int updatedRows = database.update(
                    ROUTES_TABLE,
                    values,
                    routeSelection(),
                    routeSelectionArguments(hostId, routeId));
            if (updatedRows != 1) {
                throw new IllegalStateException("Host Route READY update lost its stable Route ID");
            }
            PairedHostRoute updated = requireOwnedRoute(database, hostId, routeId);
            database.setTransactionSuccessful();
            return updated;
        } finally {
            database.endTransaction();
        }
    }

    /**
     * Atomically replace the complete priority order of one Host's Route Set.
     *
     * @param hostId Exact 16-byte cryptographic Host ID.
     * @param orderedRouteIds Every current Route ID exactly once, from highest to lowest priority.
     * @return Unmodifiable Routes in their new order.
     * @throws IllegalArgumentException If the IDs are duplicated or incomplete.
     * @throws IllegalStateException If any Route does not belong to the Host.
     */
    public synchronized List<PairedHostRoute> reorderRoutes(
            byte[] hostId,
            List<Long> orderedRouteIds) {
        ClientProofTranscript.requireLength(hostId, 16, "hostId");
        if (orderedRouteIds == null) {
            throw new IllegalArgumentException("orderedRouteIds is required");
        }
        SQLiteDatabase database = getWritableDatabase();
        database.beginTransaction();
        try {
            List<PairedHostRoute> existing = loadRoutesByHostId(database, hostId);
            if (loadBindingByHostId(database, hostId) == null) {
                throw new IllegalStateException("Host is not paired");
            }
            if (existing.size() != orderedRouteIds.size()) {
                throw new IllegalArgumentException(
                        "orderedRouteIds must contain the complete Route Set");
            }
            Set<Long> expected = new HashSet<>(existing.size());
            for (PairedHostRoute route : existing) {
                expected.add(route.getRouteId());
            }
            Set<Long> supplied = new HashSet<>(orderedRouteIds.size());
            for (Long routeId : orderedRouteIds) {
                if (routeId == null || routeId <= 0 || !supplied.add(routeId)) {
                    throw new IllegalArgumentException(
                            "orderedRouteIds must contain unique positive IDs");
                }
            }
            if (!expected.equals(supplied)) {
                throw new IllegalStateException("A Route does not belong to the selected Host");
            }
            for (int priority = 0; priority < orderedRouteIds.size(); ++priority) {
                ContentValues values = new ContentValues();
                values.put(PRIORITY, priority);
                int updatedRows = database.update(
                        ROUTES_TABLE,
                        values,
                        routeSelection(),
                        routeSelectionArguments(hostId, orderedRouteIds.get(priority)));
                if (updatedRows != 1) {
                    throw new IllegalStateException("Host Route reorder lost a stable Route ID");
                }
            }
            List<PairedHostRoute> reordered = loadRoutesByHostId(database, hostId);
            database.setTransactionSuccessful();
            return reordered;
        } finally {
            database.endTransaction();
        }
    }

    /**
     * Delete one mutable Route without changing its owning Host security binding.
     *
     * @param hostId Exact 16-byte cryptographic Host ID.
     * @param routeId Stable positive local Route ID.
     * @return Whether the Route existed and was deleted.
     */
    public synchronized boolean deleteRoute(byte[] hostId, long routeId) {
        ClientProofTranscript.requireLength(hostId, 16, "hostId");
        requireRouteId(routeId);
        SQLiteDatabase database = getWritableDatabase();
        database.beginTransaction();
        try {
            int deletedRows = database.delete(
                    ROUTES_TABLE,
                    routeSelection(),
                    routeSelectionArguments(hostId, routeId));
            if (deletedRows > 1) {
                throw new IllegalStateException("Duplicate stable Host Route IDs");
            }
            if (deletedRows == 1) {
                compactRoutePriorities(database, hostId);
            }
            database.setTransactionSuccessful();
            return deletedRows == 1;
        } finally {
            database.endTransaction();
        }
    }

    /**
     * Atomically update the observed authorization snapshot without allowing unsigned rollback.
     *
     * <p>An identical same-generation replay is idempotent. A same-generation value with
     * different ACL data and every unsigned-lower generation are rejected.
     *
     * @param hostId Exact 16-byte Host ID.
     * @param generation Nonzero unsigned authorization generation bits.
     * @param acl Defined ACL bits.
     * @param visibility Owner-only or shared visibility.
     * @return Updated immutable binding.
     */
    public synchronized HostSecurityBinding updateObservedAuthorization(
            byte[] hostId,
            long generation,
            long acl,
            int visibility) {
        ClientProofTranscript.requireLength(hostId, 16, "hostId");
        SQLiteDatabase database = getWritableDatabase();
        database.beginTransaction();
        try {
            HostSecurityBinding existing = loadBindingByHostId(database, hostId);
            if (existing == null) {
                throw new IllegalStateException("Host is not paired");
            }

            HostSecurityBinding updated =
                    existing.withObservedAuthorization(generation, acl, visibility);
            int ordering = Long.compareUnsigned(
                    generation, existing.getObservedAuthorizationGeneration());
            if (ordering < 0) {
                throw new IllegalStateException("Authorization generation rollback");
            }
            if (ordering == 0) {
                if (!existing.contentEquals(updated)) {
                    throw new IllegalStateException(
                            "Authorization changed without a generation change");
                }
                database.setTransactionSuccessful();
                return existing;
            }

            ContentValues values = new ContentValues();
            values.put(OBSERVED_AUTH_GENERATION, unsignedLongToBytes(generation));
            values.put(OBSERVED_ACL, unsignedLongToBytes(acl));
            values.put(INSTANCE_VISIBILITY, visibility);
            int updatedRows = database.update(
                    BINDINGS_TABLE,
                    values,
                    "hex(" + HOST_ID + ")=?",
                    new String[]{toHex(hostId)});
            if (updatedRows != 1) {
                throw new IllegalStateException("Host authorization update lost its binding");
            }
            database.setTransactionSuccessful();
            return updated;
        } finally {
            database.endTransaction();
        }
    }

    /**
     * Delete one durable binding before the caller deletes its now-unreferenced Keystore alias.
     *
     * <p>Foreign-key cascading removes the mutable Route Set in the same transaction.
     *
     * @param hostId Exact 16-byte Host ID.
     * @return Deleted binding, or {@code null} when absent.
     */
    public synchronized HostSecurityBinding deleteBinding(byte[] hostId) {
        ClientProofTranscript.requireLength(hostId, 16, "hostId");
        SQLiteDatabase database = getWritableDatabase();
        database.beginTransaction();
        try {
            HostSecurityBinding existing = loadBindingByHostId(database, hostId);
            if (existing == null) {
                database.setTransactionSuccessful();
                return null;
            }
            int deletedRows = database.delete(
                    BINDINGS_TABLE,
                    "hex(" + HOST_ID + ")=?",
                    new String[]{toHex(hostId)});
            if (deletedRows != 1) {
                throw new IllegalStateException("Host binding deletion was not atomic");
            }
            if (!loadRoutesByHostId(database, hostId).isEmpty()) {
                throw new IllegalStateException("Host Route cascade did not complete atomically");
            }
            database.setTransactionSuccessful();
            return existing;
        } finally {
            database.endTransaction();
        }
    }

    private static void createBindingsTable(SQLiteDatabase database) {
        database.execSQL(
                "CREATE TABLE " + BINDINGS_TABLE + "(" +
                        HOST_ID + " BLOB PRIMARY KEY NOT NULL CHECK(length(" + HOST_ID + ")=16)," +
                        HOST_IDENTITY + " BLOB NOT NULL CHECK(length(" + HOST_IDENTITY + ")=32)," +
                        PRINCIPAL_ID + " BLOB NOT NULL CHECK(length(" + PRINCIPAL_ID + ")=16)," +
                        KEY_ALIAS + " TEXT NOT NULL UNIQUE CHECK(length(" + KEY_ALIAS + ")>0)," +
                        CREDENTIAL_SCHEME + " INTEGER NOT NULL CHECK(" +
                        CREDENTIAL_SCHEME + " IN (1,2))," +
                        CREDENTIAL_DIGEST + " BLOB NOT NULL UNIQUE CHECK(length(" +
                        CREDENTIAL_DIGEST + ")=32)," +
                        CREDENTIAL_EPOCH + " BLOB NOT NULL CHECK(length(" +
                        CREDENTIAL_EPOCH + ")=8)," +
                        OBSERVED_AUTH_GENERATION + " BLOB NOT NULL CHECK(length(" +
                        OBSERVED_AUTH_GENERATION + ")=8)," +
                        OBSERVED_ACL + " BLOB NOT NULL CHECK(length(" + OBSERVED_ACL + ")=8)," +
                        INSTANCE_VISIBILITY + " INTEGER NOT NULL CHECK(" +
                        INSTANCE_VISIBILITY + " IN (1,2))," +
                        LEGACY_ROUTE_UUID + " TEXT UNIQUE" +
                        ")");
    }

    private static void createRoutesTable(SQLiteDatabase database) {
        database.execSQL(
                "CREATE TABLE " + ROUTES_TABLE + "(" +
                        ROUTE_ID + " INTEGER PRIMARY KEY AUTOINCREMENT," +
                        HOST_ID + " BLOB NOT NULL CHECK(length(" + HOST_ID + ")=16) REFERENCES " +
                        BINDINGS_TABLE + "(" + HOST_ID + ") ON DELETE CASCADE," +
                        LOCATOR_KIND + " INTEGER NOT NULL CHECK(" + LOCATOR_KIND + " IN (1,2,3))," +
                        ROUTE_HOST + " TEXT NOT NULL CHECK(length(" + ROUTE_HOST +
                        ") BETWEEN 1 AND 253)," +
                        QUIC_PORT + " INTEGER NOT NULL CHECK(" + QUIC_PORT +
                        " BETWEEN 1 AND 65535)," +
                        ENABLED + " INTEGER NOT NULL CHECK(" + ENABLED + " IN (0,1))," +
                        PRIORITY + " INTEGER NOT NULL CHECK(" + PRIORITY + " BETWEEN 0 AND 7)," +
                        LABEL + " TEXT CHECK(" + LABEL + " IS NULL OR (length(" + LABEL +
                        ") BETWEEN 1 AND 64 AND trim(" + LABEL + ")=" + LABEL + "))," +
                        SOURCE + " INTEGER NOT NULL CHECK(" + SOURCE + " IN (1,2,3))," +
                        LAST_READY_AT + " INTEGER CHECK(" + LAST_READY_AT + " IS NULL OR " +
                        LAST_READY_AT + ">=0)," +
                        "UNIQUE(" + HOST_ID + "," + ROUTE_HOST + "," + QUIC_PORT + ")" +
                        ")");
        database.execSQL(
                "CREATE INDEX " + ROUTE_HOST_INDEX + " ON " + ROUTES_TABLE + "(" + HOST_ID +
                        "," + PRIORITY + "," + ROUTE_ID + ")");
        database.execSQL(
                "CREATE TRIGGER " + ROUTE_LIMIT_TRIGGER + " BEFORE INSERT ON " + ROUTES_TABLE +
                        " WHEN (SELECT count(*) FROM " + ROUTES_TABLE + " WHERE " + HOST_ID +
                        "=NEW." + HOST_ID + ")>=" + MAXIMUM_ROUTES_PER_HOST +
                        " BEGIN SELECT RAISE(ABORT,'Host Route Set limit exceeded'); END");
        database.execSQL(
                "CREATE TRIGGER " + ROUTE_IDENTITY_TRIGGER + " BEFORE UPDATE OF " + HOST_ID +
                        "," + ROUTE_ID + " ON " + ROUTES_TABLE + " WHEN NEW." + HOST_ID +
                        "!=OLD." + HOST_ID + " OR NEW." + ROUTE_ID + "!=OLD." + ROUTE_ID +
                        " BEGIN SELECT RAISE(ABORT,'Host Route identity is immutable'); END");
    }

    private static void migrateVersionTwo(SQLiteDatabase database) {
        database.execSQL(
                "ALTER TABLE " + BINDINGS_TABLE + " RENAME TO " +
                        VERSION_TWO_BINDINGS_TABLE);
        createBindingsTable(database);
        createRoutesTable(database);
        database.execSQL(
                "INSERT INTO " + BINDINGS_TABLE + "(" + joinedColumns(null, BINDING_COLUMNS) +
                        ") SELECT " + joinedColumns(null, BINDING_COLUMNS) + " FROM " +
                        VERSION_TWO_BINDINGS_TABLE);

        try (Cursor cursor = database.query(
                VERSION_TWO_BINDINGS_TABLE,
                new String[]{HOST_ID, ROUTE_HOST, QUIC_PORT},
                null,
                null,
                null,
                null,
                "hex(" + HOST_ID + ") ASC")) {
            while (cursor.moveToNext()) {
                byte[] hostId = cursor.getBlob(0);
                String storedRoute = cursor.getString(1);
                HostRouteLocator locator = HostRouteLocator.parse(storedRoute);
                if (!storedRoute.equals(storedRoute.toLowerCase(Locale.ROOT)) ||
                        storedRoute.indexOf('[') >= 0 || storedRoute.indexOf(']') >= 0 ||
                        (storedRoute.indexOf(':') < 0 &&
                                !storedRoute.equals(locator.getValue()))) {
                    throw new IllegalStateException("Legacy Host Route is not canonical");
                }
                ContentValues values = routeContentValues(
                        hostId,
                        locator,
                        cursor.getInt(2),
                        true,
                        0,
                        null,
                        HostRouteSource.MIGRATED,
                        null);
                long routeId = database.insertOrThrow(ROUTES_TABLE, null, values);
                if (routeId <= 0) {
                    throw new IllegalStateException("Failed to migrate a legacy Host Route");
                }
            }
        } catch (IllegalArgumentException failure) {
            throw new IllegalStateException("Malformed legacy Host Route", failure);
        }
        database.execSQL("DROP TABLE " + VERSION_TWO_BINDINGS_TABLE);
    }

    private static void requireMatchingHost(
            HostSecurityBinding binding,
            PairedHostEndpoint endpoint) {
        if (binding == null) {
            throw new IllegalArgumentException("binding is required");
        }
        if (endpoint == null) {
            throw new IllegalArgumentException("endpoint is required");
        }
        byte[] bindingHostId = binding.getHostId();
        byte[] endpointHostId = endpoint.getHostId();
        try {
            if (!MessageDigest.isEqual(bindingHostId, endpointHostId)) {
                throw new IllegalArgumentException(
                        "binding and endpoint must have the same Host ID");
            }
        } finally {
            java.util.Arrays.fill(bindingHostId, (byte) 0);
            java.util.Arrays.fill(endpointHostId, (byte) 0);
        }
    }

    private static void requireSameHostId(
            HostSecurityBinding binding,
            PairedHostRoute route) {
        byte[] bindingHostId = binding.getHostId();
        byte[] routeHostId = route.getHostId();
        try {
            if (!MessageDigest.isEqual(bindingHostId, routeHostId)) {
                throw new IllegalStateException("Host Route escaped its security identity owner");
            }
        } finally {
            java.util.Arrays.fill(bindingHostId, (byte) 0);
            java.util.Arrays.fill(routeHostId, (byte) 0);
        }
    }

    private static void validateRouteInput(
            byte[] hostId,
            String routeHost,
            int quicPort,
            String label) {
        ClientProofTranscript.requireLength(hostId, 16, "hostId");
        HostRouteLocator.parse(routeHost);
        if (quicPort < 1 || quicPort > 65535) {
            throw new IllegalArgumentException("quicPort must be between 1 and 65535");
        }
        if (label != null &&
                (label.length() < 1 || label.length() > 64 || !label.trim().equals(label))) {
            throw new IllegalArgumentException("label must be null or a trimmed value");
        }
        if (label != null) {
            for (int index = 0; index < label.length(); ++index) {
                char character = label.charAt(index);
                if (character == 0 || Character.isISOControl(character)) {
                    throw new IllegalArgumentException("label must not contain control characters");
                }
            }
        }
    }

    private static void requireRouteSource(HostRouteSource source) {
        if (source == null) {
            throw new IllegalArgumentException("source is required");
        }
    }

    private static PairedHostRoute addRouteInTransaction(
            SQLiteDatabase database,
            byte[] hostId,
            String routeHost,
            int quicPort,
            boolean enabled,
            String label,
            HostRouteSource source) {
        validateRouteInput(hostId, routeHost, quicPort, label);
        requireRouteSource(source);
        HostRouteLocator locator = HostRouteLocator.parse(routeHost);
        PairedHostRoute duplicate = loadRouteByLocator(
                database, hostId, locator.getValue(), quicPort);
        if (duplicate != null) {
            return duplicate;
        }
        int routeCount = countRoutes(database, hostId);
        if (routeCount >= MAXIMUM_ROUTES_PER_HOST) {
            throw new IllegalStateException(
                    "A Paired Host cannot own more than " + MAXIMUM_ROUTES_PER_HOST + " Routes");
        }
        ContentValues values = routeContentValues(
                hostId,
                locator,
                quicPort,
                enabled,
                routeCount,
                label,
                source,
                null);
        long routeId = database.insertOrThrow(ROUTES_TABLE, null, values);
        if (routeId <= 0) {
            throw new IllegalStateException("Failed to persist Host Route");
        }
        return requireOwnedRoute(database, hostId, routeId);
    }

    private static HostSecurityBinding loadBindingByHostId(
            SQLiteDatabase database,
            byte[] hostId) {
        ClientProofTranscript.requireLength(hostId, 16, "hostId");
        try (Cursor cursor = database.query(
                BINDINGS_TABLE,
                BINDING_COLUMNS,
                "hex(" + HOST_ID + ")=?",
                new String[]{toHex(hostId)},
                null,
                null,
                null)) {
            if (!cursor.moveToFirst()) {
                return null;
            }
            if (!cursor.isLast()) {
                throw new IllegalStateException("Duplicate Host security bindings");
            }
            return bindingFromCursor(cursor);
        }
    }

    private static PairedHostRoute loadSelectedRoute(
            SQLiteDatabase database,
            byte[] hostId) {
        try (Cursor cursor = database.query(
                ROUTES_TABLE,
                ROUTE_COLUMNS,
                "hex(" + HOST_ID + ")=? AND " + ENABLED + "=1",
                new String[]{toHex(hostId)},
                null,
                null,
                PRIORITY + " ASC," + ROUTE_ID + " ASC",
                "1")) {
            return cursor.moveToFirst() ? routeFromCursor(cursor) : null;
        }
    }

    private static List<PairedHostRoute> loadRoutesByHostId(
            SQLiteDatabase database,
            byte[] hostId) {
        ArrayList<PairedHostRoute> routes = new ArrayList<>(MAXIMUM_ROUTES_PER_HOST);
        try (Cursor cursor = database.query(
                ROUTES_TABLE,
                ROUTE_COLUMNS,
                "hex(" + HOST_ID + ")=?",
                new String[]{toHex(hostId)},
                null,
                null,
                PRIORITY + " ASC," + ROUTE_ID + " ASC")) {
            while (cursor.moveToNext()) {
                routes.add(routeFromCursor(cursor));
            }
        }
        if (routes.size() > MAXIMUM_ROUTES_PER_HOST) {
            throw new IllegalStateException("Stored Host Route Set exceeds its hard bound");
        }
        return Collections.unmodifiableList(routes);
    }

    private static PairedHostRoute loadRouteByLocator(
            SQLiteDatabase database,
            byte[] hostId,
            String routeHost,
            int quicPort) {
        try (Cursor cursor = database.query(
                ROUTES_TABLE,
                ROUTE_COLUMNS,
                "hex(" + HOST_ID + ")=? AND " + ROUTE_HOST + "=? AND " + QUIC_PORT + "=?",
                new String[]{toHex(hostId), routeHost, Integer.toString(quicPort)},
                null,
                null,
                null)) {
            if (!cursor.moveToFirst()) {
                return null;
            }
            if (!cursor.isLast()) {
                throw new IllegalStateException("Duplicate canonical Host Routes");
            }
            return routeFromCursor(cursor);
        }
    }

    private static PairedHostRoute requireOwnedRoute(
            SQLiteDatabase database,
            byte[] hostId,
            long routeId) {
        try (Cursor cursor = database.query(
                ROUTES_TABLE,
                ROUTE_COLUMNS,
                routeSelection(),
                routeSelectionArguments(hostId, routeId),
                null,
                null,
                null)) {
            if (!cursor.moveToFirst()) {
                throw new IllegalStateException("Route does not belong to the selected Host");
            }
            if (!cursor.isLast()) {
                throw new IllegalStateException("Duplicate stable Host Route IDs");
            }
            return routeFromCursor(cursor);
        }
    }

    private static int countRoutes(SQLiteDatabase database, byte[] hostId) {
        try (Cursor cursor = database.rawQuery(
                "SELECT count(*) FROM " + ROUTES_TABLE + " WHERE hex(" + HOST_ID + ")=?",
                new String[]{toHex(hostId)})) {
            if (!cursor.moveToFirst() || !cursor.isLast()) {
                throw new IllegalStateException("Failed to count the Host Route Set");
            }
            return cursor.getInt(0);
        }
    }

    private static void compactRoutePriorities(SQLiteDatabase database, byte[] hostId) {
        List<PairedHostRoute> routes = loadRoutesByHostId(database, hostId);
        for (int priority = 0; priority < routes.size(); ++priority) {
            ContentValues values = new ContentValues();
            values.put(PRIORITY, priority);
            int updatedRows = database.update(
                    ROUTES_TABLE,
                    values,
                    routeSelection(),
                    routeSelectionArguments(hostId, routes.get(priority).getRouteId()));
            if (updatedRows != 1) {
                throw new IllegalStateException("Host Route compaction lost a stable Route ID");
            }
        }
    }

    private static HostSecurityBinding bindingFromCursor(Cursor cursor) {
        try {
            return new HostSecurityBinding(
                    cursor.getBlob(0),
                    cursor.getBlob(1),
                    cursor.getBlob(2),
                    cursor.getString(3),
                    CredentialScheme.fromWireValue(cursor.getInt(4)),
                    cursor.getBlob(5),
                    bytesToUnsignedLong(cursor.getBlob(6), CREDENTIAL_EPOCH),
                    bytesToUnsignedLong(cursor.getBlob(7), OBSERVED_AUTH_GENERATION),
                    bytesToUnsignedLong(cursor.getBlob(8), OBSERVED_ACL),
                    cursor.getInt(9),
                    cursor.isNull(10) ? null : cursor.getString(10));
        } catch (IllegalArgumentException failure) {
            throw new IllegalStateException("Malformed paired Host security binding", failure);
        }
    }

    private static PairedHostRoute routeFromCursor(Cursor cursor) {
        return routeFromCursor(cursor, 0);
    }

    private static PairedHostRoute routeFromCursor(Cursor cursor, int offset) {
        try {
            long routeId = cursor.getLong(offset);
            byte[] hostId = cursor.getBlob(offset + 1);
            HostRouteLocatorKind storedKind =
                    HostRouteLocatorKind.fromStorageValue(cursor.getInt(offset + 2));
            String storedRoute = cursor.getString(offset + 3);
            int storedEnabled = cursor.getInt(offset + 5);
            if (storedEnabled != 0 && storedEnabled != 1) {
                throw new IllegalStateException("Stored Host Route enabled state is undefined");
            }
            PairedHostRoute route = new PairedHostRoute(
                    hostId,
                    routeId,
                    storedRoute,
                    cursor.getInt(offset + 4),
                    storedEnabled == 1,
                    cursor.getInt(offset + 6),
                    cursor.isNull(offset + 7) ? null : cursor.getString(offset + 7),
                    HostRouteSource.fromStorageValue(cursor.getInt(offset + 8)),
                    cursor.isNull(offset + 9) ? null : cursor.getLong(offset + 9));
            if (route.getLocatorKind() != storedKind ||
                    !route.getRouteHost().equals(storedRoute)) {
                throw new IllegalStateException("Stored Host Route is not canonical and typed");
            }
            return route;
        } catch (IllegalArgumentException failure) {
            throw new IllegalStateException("Malformed paired Host Route", failure);
        }
    }

    private static ContentValues toBindingContentValues(HostSecurityBinding binding) {
        ContentValues values = new ContentValues();
        values.put(HOST_ID, binding.getHostId());
        values.put(HOST_IDENTITY, binding.getHostIdentity());
        values.put(PRINCIPAL_ID, binding.getPrincipalId());
        values.put(KEY_ALIAS, binding.getKeyAlias());
        values.put(CREDENTIAL_SCHEME, binding.getCredentialScheme().getWireValue());
        values.put(CREDENTIAL_DIGEST, binding.getCredentialDigest());
        values.put(CREDENTIAL_EPOCH, unsignedLongToBytes(binding.getCredentialEpoch()));
        values.put(
                OBSERVED_AUTH_GENERATION,
                unsignedLongToBytes(binding.getObservedAuthorizationGeneration()));
        values.put(OBSERVED_ACL, unsignedLongToBytes(binding.getObservedAcl()));
        values.put(INSTANCE_VISIBILITY, binding.getInstanceVisibility());
        values.put(LEGACY_ROUTE_UUID, binding.getLegacyRouteUuid());
        return values;
    }

    private static ContentValues routeContentValues(
            byte[] hostId,
            HostRouteLocator locator,
            int quicPort,
            boolean enabled,
            int priority,
            String label,
            HostRouteSource source,
            Long lastReadyAtEpochMillis) {
        ContentValues values = new ContentValues();
        values.put(HOST_ID, hostId);
        values.put(LOCATOR_KIND, locator.getKind().getStorageValue());
        values.put(ROUTE_HOST, locator.getValue());
        values.put(QUIC_PORT, quicPort);
        values.put(ENABLED, enabled ? 1 : 0);
        values.put(PRIORITY, priority);
        if (label == null) {
            values.putNull(LABEL);
        } else {
            values.put(LABEL, label);
        }
        values.put(SOURCE, source.getStorageValue());
        if (lastReadyAtEpochMillis == null) {
            values.putNull(LAST_READY_AT);
        } else {
            values.put(LAST_READY_AT, lastReadyAtEpochMillis);
        }
        return values;
    }

    private static void requireRouteId(long routeId) {
        if (routeId <= 0) {
            throw new IllegalArgumentException("routeId must be positive");
        }
    }

    private static String routeSelection() {
        return "hex(" + HOST_ID + ")=? AND " + ROUTE_ID + "=?";
    }

    private static String[] routeSelectionArguments(byte[] hostId, long routeId) {
        return new String[]{toHex(hostId), Long.toString(routeId)};
    }

    private static String joinedColumns(String qualifier, String[] columns) {
        StringBuilder joined = new StringBuilder();
        for (int index = 0; index < columns.length; ++index) {
            if (index > 0) {
                joined.append(',');
            }
            if (qualifier != null) {
                joined.append(qualifier).append('.');
            }
            joined.append(columns[index]);
        }
        return joined.toString();
    }

    private static byte[] unsignedLongToBytes(long value) {
        return ByteBuffer.allocate(UNSIGNED_LONG_SIZE)
                .order(ByteOrder.BIG_ENDIAN)
                .putLong(value)
                .array();
    }

    private static long bytesToUnsignedLong(byte[] value, String fieldName) {
        if (value == null || value.length != UNSIGNED_LONG_SIZE) {
            throw new IllegalStateException(fieldName + " is not an exact u64");
        }
        return ByteBuffer.wrap(value).order(ByteOrder.BIG_ENDIAN).getLong();
    }

    private static String toHex(byte[] value) {
        char[] encoded = new char[value.length * 2];
        char[] alphabet = "0123456789ABCDEF".toCharArray();
        for (int index = 0; index < value.length; ++index) {
            int unsigned = value[index] & 0xff;
            encoded[index * 2] = alphabet[unsigned >>> 4];
            encoded[index * 2 + 1] = alphabet[unsigned & 0x0f];
        }
        return new String(encoded);
    }
}
