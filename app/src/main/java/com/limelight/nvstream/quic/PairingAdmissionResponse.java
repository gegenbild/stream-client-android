package com.limelight.nvstream.quic;

/**
 * Immutable successful protocol-v1 Pairing admission result.
 */
public final class PairingAdmissionResponse {
    private final byte[] principalId;
    private final byte[] hostId;
    private final long grantedAcl;
    private final long authorizationGeneration;
    private final long credentialEpoch;
    private final int instanceVisibility;

    /**
     * Construct a result already validated by the shared native codec.
     *
     * @param principalId Exact Host-assigned Client Principal ID.
     * @param hostId Exact paired Host ID.
     * @param grantedAcl Granted protocol-v1 ACL bits.
     * @param authorizationGeneration Nonzero unsigned authorization generation bits.
     * @param credentialEpoch Initial credential epoch, exactly one.
     * @param instanceVisibility Owner-only or shared visibility.
     */
    public PairingAdmissionResponse(
            byte[] principalId,
            byte[] hostId,
            long grantedAcl,
            long authorizationGeneration,
            long credentialEpoch,
            int instanceVisibility) {
        ClientProofTranscript.requireLength(principalId, 16, "principalId");
        ClientProofTranscript.requireLength(hostId, 16, "hostId");
        if ((grantedAcl & ~HostSecurityBinding.ACL_PERMISSION_MASK) != 0) {
            throw new IllegalArgumentException("grantedAcl contains undefined permission bits");
        }
        if (authorizationGeneration == 0) {
            throw new IllegalArgumentException("authorizationGeneration must be nonzero");
        }
        if (credentialEpoch != 1) {
            throw new IllegalArgumentException("Initial credentialEpoch must equal one");
        }
        if (instanceVisibility != HostSecurityBinding.VISIBILITY_OWNER_ONLY &&
                instanceVisibility != HostSecurityBinding.VISIBILITY_SHARED) {
            throw new IllegalArgumentException("Unknown instance visibility");
        }
        this.principalId = principalId.clone();
        this.hostId = hostId.clone();
        this.grantedAcl = grantedAcl;
        this.authorizationGeneration = authorizationGeneration;
        this.credentialEpoch = credentialEpoch;
        this.instanceVisibility = instanceVisibility;
    }

    /**
     * Get the Host-assigned Client Principal ID.
     *
     * @return Defensive 16-byte copy.
     */
    public byte[] getPrincipalId() {
        return principalId.clone();
    }

    /**
     * Get the paired Host ID.
     *
     * @return Defensive 16-byte copy.
     */
    public byte[] getHostId() {
        return hostId.clone();
    }

    /**
     * Get granted ACL bits.
     *
     * @return Unsigned protocol-v1 ACL bits.
     */
    public long getGrantedAcl() {
        return grantedAcl;
    }

    /**
     * Get the initial authorization generation.
     *
     * @return Unsigned nonzero generation bits.
     */
    public long getAuthorizationGeneration() {
        return authorizationGeneration;
    }

    /**
     * Get the initial Client Credential epoch.
     *
     * @return Exactly one.
     */
    public long getCredentialEpoch() {
        return credentialEpoch;
    }

    /**
     * Get the Principal instance-visibility policy.
     *
     * @return One of the {@code VISIBILITY_} constants.
     */
    public int getInstanceVisibility() {
        return instanceVisibility;
    }
}
