package com.limelight.nvstream.quic;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/**
 * Immutable successful protocol-v1 GET_HOST_INFO response.
 *
 * <p>The shared native codec validates the complete response frame before constructing this
 * value. The constructor repeats the security-relevant bounds so independently constructed
 * instances cannot bypass the same application-layer invariants.
 */
public final class HostInfoResponse {
    /**
     * First Client request correlation available after proof-first admission.
     */
    public static final long FIRST_POST_READY_CORRELATION_ID = 3;

    /**
     * Maximum Host display-name UTF-8 byte count.
     */
    public static final int MAXIMUM_DISPLAY_NAME_BYTES = 128;

    /**
     * Maximum Host software-version UTF-8 byte count.
     */
    public static final int MAXIMUM_SOFTWARE_VERSION_BYTES = 64;

    /**
     * Protocol-v1 process-wide active Stream Session ceiling.
     */
    public static final int MAXIMUM_ACTIVE_STREAM_SESSIONS = 8;

    private final long correlationId;
    private final byte[] hostId;
    private final String displayName;
    private final String softwareVersion;
    private final int configuredQuicPort;
    private final long capabilityBits;
    private final int maximumActiveStreamSessions;
    private final int availableStreamSessionSlots;
    private final long aclPermissionBits;
    private final long authorizationGeneration;
    private final int instanceVisibility;

    /**
     * Construct a result already validated by the shared native codec.
     *
     * @param correlationId Positive Client request correlation greater than reserved IDs 1 and 2.
     * @param hostId Exact nonzero authenticated Host ID.
     * @param displayNameUtf8 Canonical 1-128 byte Host display name.
     * @param softwareVersionUtf8 Canonical 1-64 byte Host software version.
     * @param configuredQuicPort Configured nonzero QUIC UDP port.
     * @param capabilityBits Defined negotiated Host capability bits.
     * @param maximumActiveStreamSessions Process-wide limit from 1 through 8.
     * @param availableStreamSessionSlots Available slots from zero through the maximum.
     * @param aclPermissionBits Current defined Actor ACL permission bits.
     * @param authorizationGeneration Current nonzero unsigned authorization generation bits.
     * @param instanceVisibility Owner-only or shared visibility.
     */
    public HostInfoResponse(
            long correlationId,
            byte[] hostId,
            byte[] displayNameUtf8,
            byte[] softwareVersionUtf8,
            int configuredQuicPort,
            long capabilityBits,
            int maximumActiveStreamSessions,
            int availableStreamSessionSlots,
            long aclPermissionBits,
            long authorizationGeneration,
            int instanceVisibility) {
        if (correlationId < FIRST_POST_READY_CORRELATION_ID) {
            throw new IllegalArgumentException(
                    "correlationId must be greater than reserved IDs 1 and 2");
        }
        ClientProofTranscript.requireLength(hostId, 16, "hostId");
        int combinedHostId = 0;
        for (byte value : hostId) {
            combinedHostId |= value;
        }
        if (combinedHostId == 0) {
            throw new IllegalArgumentException("hostId must not be the all-zero UUID");
        }
        if (configuredQuicPort < 1 || configuredQuicPort > 65535) {
            throw new IllegalArgumentException("configuredQuicPort is outside protocol limits");
        }
        if ((capabilityBits & ~StreamingAdmissionResponse.CAPABILITY_MASK) != 0) {
            throw new IllegalArgumentException("capabilityBits contains undefined bits");
        }
        if (maximumActiveStreamSessions < 1 ||
                maximumActiveStreamSessions > MAXIMUM_ACTIVE_STREAM_SESSIONS) {
            throw new IllegalArgumentException(
                    "maximumActiveStreamSessions is outside protocol limits");
        }
        if (availableStreamSessionSlots < 0 ||
                availableStreamSessionSlots > maximumActiveStreamSessions) {
            throw new IllegalArgumentException(
                    "availableStreamSessionSlots is outside protocol limits");
        }
        if ((aclPermissionBits & ~HostSecurityBinding.ACL_PERMISSION_MASK) != 0) {
            throw new IllegalArgumentException("aclPermissionBits contains undefined bits");
        }
        if (authorizationGeneration == 0) {
            throw new IllegalArgumentException("authorizationGeneration must be nonzero");
        }
        if (instanceVisibility != HostSecurityBinding.VISIBILITY_OWNER_ONLY &&
                instanceVisibility != HostSecurityBinding.VISIBILITY_SHARED) {
            throw new IllegalArgumentException("Unknown instance visibility");
        }

        this.correlationId = correlationId;
        this.hostId = hostId.clone();
        this.displayName = decodeCanonicalUtf8(
                displayNameUtf8,
                MAXIMUM_DISPLAY_NAME_BYTES,
                "displayNameUtf8");
        this.softwareVersion = decodeCanonicalUtf8(
                softwareVersionUtf8,
                MAXIMUM_SOFTWARE_VERSION_BYTES,
                "softwareVersionUtf8");
        this.configuredQuicPort = configuredQuicPort;
        this.capabilityBits = capabilityBits;
        this.maximumActiveStreamSessions = maximumActiveStreamSessions;
        this.availableStreamSessionSlots = availableStreamSessionSlots;
        this.aclPermissionBits = aclPermissionBits;
        this.authorizationGeneration = authorizationGeneration;
        this.instanceVisibility = instanceVisibility;
    }

    /**
     * Get the echoed Client request correlation.
     *
     * @return Positive post-READY correlation ID.
     */
    public long getCorrelationId() {
        return correlationId;
    }

    /**
     * Get the authenticated Host ID.
     *
     * @return Defensive 16-byte copy.
     */
    public byte[] getHostId() {
        return hostId.clone();
    }

    /**
     * Get the decoded Host display name.
     *
     * @return Immutable Unicode display name.
     */
    public String getDisplayName() {
        return displayName;
    }

    /**
     * Get the decoded Host software version.
     *
     * @return Immutable Unicode software version.
     */
    public String getSoftwareVersion() {
        return softwareVersion;
    }

    /**
     * Get the configured QUIC UDP port.
     *
     * @return Port from 1 through 65535.
     */
    public int getConfiguredQuicPort() {
        return configuredQuicPort;
    }

    /**
     * Get negotiated Host capability bits.
     *
     * @return Defined protocol-v1 capability bits.
     */
    public long getCapabilityBits() {
        return capabilityBits;
    }

    /**
     * Get the process-wide active Stream Session limit.
     *
     * @return Session count from 1 through 8.
     */
    public int getMaximumActiveStreamSessions() {
        return maximumActiveStreamSessions;
    }

    /**
     * Get currently available Stream Session slots.
     *
     * @return Count from zero through the maximum.
     */
    public int getAvailableStreamSessionSlots() {
        return availableStreamSessionSlots;
    }

    /**
     * Get current Actor ACL permission bits.
     *
     * @return Defined protocol-v1 ACL bits.
     */
    public long getAclPermissionBits() {
        return aclPermissionBits;
    }

    /**
     * Get the current authorization generation.
     *
     * @return Nonzero unsigned generation bits.
     */
    public long getAuthorizationGeneration() {
        return authorizationGeneration;
    }

    /**
     * Get the Principal instance-visibility policy.
     *
     * @return One of the {@code VISIBILITY_} constants.
     */
    public int getInstanceVisibility() {
        return instanceVisibility;
    }

    /**
     * Decode exact canonical UTF-8 without replacement or embedded NUL.
     *
     * @param encoded Required input bytes.
     * @param maximumBytes Maximum accepted byte count.
     * @param fieldName Stable field name for exceptions.
     * @return Immutable decoded text.
     */
    private static String decodeCanonicalUtf8(
            byte[] encoded,
            int maximumBytes,
            String fieldName) {
        if (encoded == null || encoded.length < 1 || encoded.length > maximumBytes) {
            throw new IllegalArgumentException(fieldName + " is outside protocol limits");
        }
        try {
            String decoded = StandardCharsets.UTF_8
                    .newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(encoded))
                    .toString();
            if (decoded.indexOf('\0') >= 0) {
                throw new IllegalArgumentException(fieldName + " contains NUL");
            }
            return decoded;
        } catch (CharacterCodingException failure) {
            throw new IllegalArgumentException(fieldName + " is not canonical UTF-8", failure);
        }
    }
}
