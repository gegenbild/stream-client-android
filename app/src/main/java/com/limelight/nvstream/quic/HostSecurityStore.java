package com.limelight.nvstream.quic;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Versioned fail-closed store for protocol-v1 Host security bindings.
 */
public final class HostSecurityStore extends SQLiteOpenHelper {
    /**
     * Database filename excluded from Android backup because its opaque Keystore key cannot be
     * restored with ordinary app data.
     */
    public static final String DATABASE_NAME = "host-security-v1.db";

    private static final int DATABASE_VERSION = 1;
    private static final int UNSIGNED_LONG_SIZE = 8;
    private static final String TABLE = "HostBindings";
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
    private static final String[] ALL_COLUMNS = {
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

    /**
     * Open the dedicated Host security database.
     *
     * @param context Application context.
     */
    public HostSecurityStore(Context context) {
        super(context.getApplicationContext(), DATABASE_NAME, null, DATABASE_VERSION);
    }

    /**
     * Create the strict protocol-v1 security schema.
     *
     * @param database Writable database.
     */
    @Override
    public void onCreate(SQLiteDatabase database) {
        database.execSQL(
                "CREATE TABLE " + TABLE + "(" +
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

    /**
     * Refuse unknown migrations instead of deleting or partially importing security state.
     *
     * @param database Writable database.
     * @param oldVersion Existing schema version.
     * @param newVersion Requested schema version.
     */
    @Override
    public void onUpgrade(SQLiteDatabase database, int oldVersion, int newVersion) {
        throw new IllegalStateException(
                "No Host security database migration from " + oldVersion + " to " + newVersion);
    }

    /**
     * Atomically activate a complete pairing result.
     *
     * <p>An exact retry is idempotent. Any conflicting Host pin, Principal, alias, credential, or
     * authorization snapshot is rejected and never overwritten.
     *
     * @param binding Complete pairing result.
     * @throws IllegalStateException If this Host ID is already bound differently.
     */
    public synchronized void activatePairing(HostSecurityBinding binding) {
        if (binding == null) {
            throw new IllegalArgumentException("binding is required");
        }

        SQLiteDatabase database = getWritableDatabase();
        database.beginTransaction();
        try {
            HostSecurityBinding existing = loadByHostId(database, binding.getHostId());
            if (existing != null) {
                if (!existing.contentEquals(binding)) {
                    throw new IllegalStateException(
                            "Host ID is already bound to different security state");
                }
                database.setTransactionSuccessful();
                return;
            }

            long rowId = database.insertOrThrow(TABLE, null, toContentValues(binding));
            if (rowId < 0) {
                throw new IllegalStateException("Failed to activate Host security binding");
            }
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
        return loadByHostId(getReadableDatabase(), hostId);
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
            HostSecurityBinding existing = loadByHostId(database, hostId);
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
                    TABLE,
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
     * @param hostId Exact 16-byte Host ID.
     * @return Deleted binding, or {@code null} when absent.
     */
    public synchronized HostSecurityBinding deleteBinding(byte[] hostId) {
        ClientProofTranscript.requireLength(hostId, 16, "hostId");
        SQLiteDatabase database = getWritableDatabase();
        database.beginTransaction();
        try {
            HostSecurityBinding existing = loadByHostId(database, hostId);
            if (existing == null) {
                database.setTransactionSuccessful();
                return null;
            }
            int deletedRows = database.delete(
                    TABLE,
                    "hex(" + HOST_ID + ")=?",
                    new String[]{toHex(hostId)});
            if (deletedRows != 1) {
                throw new IllegalStateException("Host binding deletion was not atomic");
            }
            database.setTransactionSuccessful();
            return existing;
        } finally {
            database.endTransaction();
        }
    }

    private static HostSecurityBinding loadByHostId(SQLiteDatabase database, byte[] hostId) {
        ClientProofTranscript.requireLength(hostId, 16, "hostId");
        try (Cursor cursor = database.query(
                TABLE,
                ALL_COLUMNS,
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
            return fromCursor(cursor);
        }
    }

    private static HostSecurityBinding fromCursor(Cursor cursor) {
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
    }

    private static ContentValues toContentValues(HostSecurityBinding binding) {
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
