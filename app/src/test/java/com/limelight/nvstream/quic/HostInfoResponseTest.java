package com.limelight.nvstream.quic;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.fail;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * JVM tests for immutable validated GET_HOST_INFO response values.
 */
public final class HostInfoResponseTest {
    /**
     * Verifies every field and defensive Host-ID ownership.
     */
    @Test
    public void validResponseIsImmutableAndRetainsUnsignedBits() {
        byte[] hostId = hostId();
        HostInfoResponse response = response(hostId);

        assertEquals(0x0102030405060708L, response.getCorrelationId());
        assertArrayEquals(hostId(), response.getHostId());
        assertEquals("Sunshine 🌞", response.getDisplayName());
        assertEquals("2026.7.30", response.getSoftwareVersion());
        assertEquals(47989, response.getConfiguredQuicPort());
        assertEquals(StreamingAdmissionResponse.CAPABILITY_MASK, response.getCapabilityBits());
        assertEquals(8, response.getMaximumActiveStreamSessions());
        assertEquals(3, response.getAvailableStreamSessionSlots());
        assertEquals(HostSecurityBinding.ACL_PERMISSION_MASK, response.getAclPermissionBits());
        assertEquals(0x8112131415161718L, response.getAuthorizationGeneration());
        assertEquals(
                HostSecurityBinding.VISIBILITY_SHARED,
                response.getInstanceVisibility());

        Arrays.fill(hostId, (byte) 0);
        byte[] firstCopy = response.getHostId();
        byte[] secondCopy = response.getHostId();
        assertArrayEquals(hostId(), firstCopy);
        assertArrayEquals(hostId(), secondCopy);
        assertNotSame(firstCopy, secondCopy);
        Arrays.fill(firstCopy, (byte) 0);
        assertArrayEquals(hostId(), response.getHostId());
    }

    /**
     * Verifies identifiers, correlations, integer ranges, masks, and visibility fail closed.
     */
    @Test
    public void scalarAndIdentifierBoundsAreStrict() {
        for (long correlation : new long[]{Long.MIN_VALUE, -1, 0, 1, 2}) {
            expectIllegalArgument(() -> response(
                    correlation,
                    hostId(),
                    displayName(),
                    softwareVersion(),
                    47989,
                    StreamingAdmissionResponse.CAPABILITY_MASK,
                    8,
                    3,
                    0x7f,
                    1,
                    2));
        }
        expectIllegalArgument(() -> response(new byte[16]));
        expectIllegalArgument(() -> response(new byte[15]));
        expectIllegalArgument(() -> responseWithPort(0));
        expectIllegalArgument(() -> responseWithPort(65536));
        expectIllegalArgument(() -> responseWithCapabilities(0x2000));
        expectIllegalArgument(() -> responseWithSessions(0, 0));
        expectIllegalArgument(() -> responseWithSessions(9, 0));
        expectIllegalArgument(() -> responseWithSessions(8, -1));
        expectIllegalArgument(() -> responseWithSessions(8, 9));
        expectIllegalArgument(() -> responseWithAcl(0x80));
        expectIllegalArgument(() -> responseWithGeneration(0));
        expectIllegalArgument(() -> responseWithVisibility(0));
        expectIllegalArgument(() -> responseWithVisibility(3));
    }

    /**
     * Verifies text inputs are bounded strict UTF-8 without embedded NUL.
     */
    @Test
    public void textBoundsAndCanonicalUtf8AreStrict() {
        expectIllegalArgument(() -> responseWithText(null, softwareVersion()));
        expectIllegalArgument(() -> responseWithText(new byte[0], softwareVersion()));
        expectIllegalArgument(() -> responseWithText(new byte[129], softwareVersion()));
        expectIllegalArgument(() -> responseWithText(displayName(), null));
        expectIllegalArgument(() -> responseWithText(displayName(), new byte[0]));
        expectIllegalArgument(() -> responseWithText(displayName(), new byte[65]));
        expectIllegalArgument(() -> responseWithText(new byte[]{0}, softwareVersion()));
        expectIllegalArgument(() -> responseWithText(displayName(), new byte[]{'1', 0}));
        expectIllegalArgument(() -> responseWithText(new byte[]{(byte) 0x80}, softwareVersion()));
        expectIllegalArgument(() -> responseWithText(
                displayName(),
                new byte[]{(byte) 0xf4, (byte) 0x90, (byte) 0x80, (byte) 0x80}));
    }

    private static HostInfoResponse response(byte[] hostId) {
        return response(
                0x0102030405060708L,
                hostId,
                displayName(),
                softwareVersion(),
                47989,
                StreamingAdmissionResponse.CAPABILITY_MASK,
                8,
                3,
                0x7f,
                0x8112131415161718L,
                HostSecurityBinding.VISIBILITY_SHARED);
    }

    private static HostInfoResponse response(
            long correlationId,
            byte[] hostId,
            byte[] displayName,
            byte[] softwareVersion,
            int port,
            long capabilities,
            int maximumSessions,
            int availableSlots,
            long acl,
            long authorizationGeneration,
            int visibility) {
        return new HostInfoResponse(
                correlationId,
                hostId,
                displayName,
                softwareVersion,
                port,
                capabilities,
                maximumSessions,
                availableSlots,
                acl,
                authorizationGeneration,
                visibility);
    }

    private static HostInfoResponse responseWithPort(int port) {
        return response(
                3, hostId(), displayName(), softwareVersion(), port,
                StreamingAdmissionResponse.CAPABILITY_MASK, 8, 3, 0x7f, 1, 2);
    }

    private static HostInfoResponse responseWithCapabilities(long capabilities) {
        return response(
                3, hostId(), displayName(), softwareVersion(), 47989,
                capabilities, 8, 3, 0x7f, 1, 2);
    }

    private static HostInfoResponse responseWithSessions(int maximum, int available) {
        return response(
                3, hostId(), displayName(), softwareVersion(), 47989,
                StreamingAdmissionResponse.CAPABILITY_MASK, maximum, available, 0x7f, 1, 2);
    }

    private static HostInfoResponse responseWithAcl(long acl) {
        return response(
                3, hostId(), displayName(), softwareVersion(), 47989,
                StreamingAdmissionResponse.CAPABILITY_MASK, 8, 3, acl, 1, 2);
    }

    private static HostInfoResponse responseWithGeneration(long generation) {
        return response(
                3, hostId(), displayName(), softwareVersion(), 47989,
                StreamingAdmissionResponse.CAPABILITY_MASK, 8, 3, 0x7f, generation, 2);
    }

    private static HostInfoResponse responseWithVisibility(int visibility) {
        return response(
                3, hostId(), displayName(), softwareVersion(), 47989,
                StreamingAdmissionResponse.CAPABILITY_MASK, 8, 3, 0x7f, 1, visibility);
    }

    private static HostInfoResponse responseWithText(
            byte[] displayName,
            byte[] softwareVersion) {
        return response(
                3, hostId(), displayName, softwareVersion, 47989,
                StreamingAdmissionResponse.CAPABILITY_MASK, 8, 3, 0x7f, 1, 2);
    }

    private static byte[] hostId() {
        byte[] hostId = new byte[16];
        for (int index = 0; index < hostId.length; ++index) {
            hostId[index] = (byte) index;
        }
        return hostId;
    }

    private static byte[] displayName() {
        return "Sunshine 🌞".getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] softwareVersion() {
        return "2026.7.30".getBytes(StandardCharsets.UTF_8);
    }

    private static void expectIllegalArgument(ThrowingRunnable runnable) {
        try {
            runnable.run();
            fail("Expected IllegalArgumentException");
        } catch (IllegalArgumentException expected) {
            // Expected.
        }
    }

    /**
     * Operation expected to reject invalid input.
     */
    @FunctionalInterface
    private interface ThrowingRunnable {
        /**
         * Invoke the operation.
         */
        void run();
    }
}
