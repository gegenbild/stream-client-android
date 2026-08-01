package com.limelight.nvstream.quic;

import java.security.MessageDigest;
import java.util.Objects;

/**
 * Immutable durable security binding for one protocol-v1 Host.
 *
 * <p>Legacy discovery UUIDs, addresses, names, and certificates are routing or UI values only.
 * They never replace the Host ID or Host Identity in this value.
 */
public final class HostSecurityBinding {
    /**
     * Owner-only instance visibility.
     */
    public static final int VISIBILITY_OWNER_ONLY = 1;

    /**
     * Shared instance visibility.
     */
    public static final int VISIBILITY_SHARED = 2;

    /**
     * Mask of every protocol-v1 ACL permission bit.
     */
    public static final long ACL_PERMISSION_MASK = 0x7fL;

    /**
     * ACL permission required to create a connection-scoped Stream Session.
     */
    public static final long ACL_PERMISSION_START_STREAM_SESSION = 0x01L;

    /**
     * ACL permission required to send input to an owned Stream Session.
     */
    public static final long ACL_PERMISSION_SEND_INPUT = 0x08L;

    /**
     * ACL permission required to read the available Host Display catalog.
     */
    public static final long ACL_PERMISSION_VIEW_DISPLAYS = 0x10L;

    /**
     * ACL permission required to read the visible application catalog.
     */
    public static final long ACL_PERMISSION_VIEW_CATALOG = 0x10L;

    private final byte[] hostId;
    private final byte[] hostIdentity;
    private final byte[] principalId;
    private final String keyAlias;
    private final CredentialScheme credentialScheme;
    private final byte[] credentialDigest;
    private final long credentialEpoch;
    private final long observedAuthorizationGeneration;
    private final long observedAcl;
    private final int instanceVisibility;
    private final String legacyRouteUuid;

    /**
     * Construct and validate a complete paired Host binding.
     *
     * <p>The {@code long} epoch, generation, and ACL parameters retain unsigned 64-bit wire bits.
     * Epoch and generation are invalid only when all bits are zero.
     *
     * @param hostId Exact 16-byte Host ID.
     * @param hostIdentity Exact 32-byte Host SPKI SHA-256 pin.
     * @param principalId Exact 16-byte Host-assigned Client Principal ID.
     * @param keyAlias Opaque per-Host Android Keystore alias.
     * @param credentialScheme Fixed credential scheme.
     * @param credentialDigest SHA-256 of the exact canonical Client Credential SPKI.
     * @param credentialEpoch Nonzero unsigned credential epoch bits.
     * @param observedAuthorizationGeneration Nonzero unsigned authorization generation bits.
     * @param observedAcl Defined ACL permission bits.
     * @param instanceVisibility Owner-only or shared visibility.
     * @param legacyRouteUuid Optional non-authoritative legacy routing UUID.
     */
    public HostSecurityBinding(
            byte[] hostId,
            byte[] hostIdentity,
            byte[] principalId,
            String keyAlias,
            CredentialScheme credentialScheme,
            byte[] credentialDigest,
            long credentialEpoch,
            long observedAuthorizationGeneration,
            long observedAcl,
            int instanceVisibility,
            String legacyRouteUuid) {
        ClientProofTranscript.requireLength(hostId, 16, "hostId");
        ClientProofTranscript.requireLength(hostIdentity, 32, "hostIdentity");
        ClientProofTranscript.requireLength(principalId, 16, "principalId");
        if (keyAlias == null || keyAlias.isEmpty()) {
            throw new IllegalArgumentException("keyAlias is required");
        }
        if (credentialScheme == null) {
            throw new IllegalArgumentException("credentialScheme is required");
        }
        ClientProofTranscript.requireLength(credentialDigest, 32, "credentialDigest");
        if (credentialEpoch == 0) {
            throw new IllegalArgumentException("credentialEpoch must be nonzero");
        }
        if (observedAuthorizationGeneration == 0) {
            throw new IllegalArgumentException(
                    "observedAuthorizationGeneration must be nonzero");
        }
        if ((observedAcl & ~ACL_PERMISSION_MASK) != 0) {
            throw new IllegalArgumentException("observedAcl contains undefined permission bits");
        }
        if (instanceVisibility != VISIBILITY_OWNER_ONLY &&
                instanceVisibility != VISIBILITY_SHARED) {
            throw new IllegalArgumentException("Unknown instance visibility");
        }
        if (legacyRouteUuid != null && legacyRouteUuid.isEmpty()) {
            throw new IllegalArgumentException("legacyRouteUuid cannot be empty");
        }

        this.hostId = hostId.clone();
        this.hostIdentity = hostIdentity.clone();
        this.principalId = principalId.clone();
        this.keyAlias = keyAlias;
        this.credentialScheme = credentialScheme;
        this.credentialDigest = credentialDigest.clone();
        this.credentialEpoch = credentialEpoch;
        this.observedAuthorizationGeneration = observedAuthorizationGeneration;
        this.observedAcl = observedAcl;
        this.instanceVisibility = instanceVisibility;
        this.legacyRouteUuid = legacyRouteUuid;
    }

    /**
     * Get the Host ID.
     *
     * @return Defensive 16-byte copy.
     */
    public byte[] getHostId() {
        return hostId.clone();
    }

    /**
     * Get the exact expected Host Identity pin.
     *
     * @return Defensive 32-byte copy.
     */
    public byte[] getHostIdentity() {
        return hostIdentity.clone();
    }

    /**
     * Get the Host-local Client Principal ID.
     *
     * @return Defensive 16-byte copy.
     */
    public byte[] getPrincipalId() {
        return principalId.clone();
    }

    /**
     * Get the opaque Android Keystore alias.
     *
     * @return Key alias.
     */
    public String getKeyAlias() {
        return keyAlias;
    }

    /**
     * Get the fixed credential scheme.
     *
     * @return Credential scheme.
     */
    public CredentialScheme getCredentialScheme() {
        return credentialScheme;
    }

    /**
     * Get the exact Client Credential SPKI digest.
     *
     * @return Defensive 32-byte copy.
     */
    public byte[] getCredentialDigest() {
        return credentialDigest.clone();
    }

    /**
     * Get unsigned credential epoch bits.
     *
     * @return Credential epoch wire bits.
     */
    public long getCredentialEpoch() {
        return credentialEpoch;
    }

    /**
     * Get unsigned last observed authorization generation bits.
     *
     * @return Authorization generation wire bits.
     */
    public long getObservedAuthorizationGeneration() {
        return observedAuthorizationGeneration;
    }

    /**
     * Get observed ACL permission bits.
     *
     * @return ACL bits.
     */
    public long getObservedAcl() {
        return observedAcl;
    }

    /**
     * Get observed instance visibility.
     *
     * @return One of the {@code VISIBILITY_} constants.
     */
    public int getInstanceVisibility() {
        return instanceVisibility;
    }

    /**
     * Get the optional non-authoritative legacy routing UUID.
     *
     * @return Legacy UUID, or {@code null}.
     */
    public String getLegacyRouteUuid() {
        return legacyRouteUuid;
    }

    /**
     * Create an updated immutable authorization snapshot for a strictly newer generation.
     *
     * @param generation Nonzero unsigned authorization generation.
     * @param acl Defined ACL permission bits.
     * @param visibility Owner-only or shared visibility.
     * @return Updated binding.
     */
    public HostSecurityBinding withObservedAuthorization(
            long generation,
            long acl,
            int visibility) {
        return new HostSecurityBinding(
                hostId,
                hostIdentity,
                principalId,
                keyAlias,
                credentialScheme,
                credentialDigest,
                credentialEpoch,
                generation,
                acl,
                visibility,
                legacyRouteUuid);
    }

    /**
     * Compare every security and routing field.
     *
     * @param other Other value.
     * @return Whether every field is identical.
     */
    public boolean contentEquals(HostSecurityBinding other) {
        return other != null &&
                MessageDigest.isEqual(hostId, other.hostId) &&
                MessageDigest.isEqual(hostIdentity, other.hostIdentity) &&
                MessageDigest.isEqual(principalId, other.principalId) &&
                keyAlias.equals(other.keyAlias) &&
                credentialScheme == other.credentialScheme &&
                MessageDigest.isEqual(credentialDigest, other.credentialDigest) &&
                credentialEpoch == other.credentialEpoch &&
                observedAuthorizationGeneration == other.observedAuthorizationGeneration &&
                observedAcl == other.observedAcl &&
                instanceVisibility == other.instanceVisibility &&
                Objects.equals(legacyRouteUuid, other.legacyRouteUuid);
    }
}
