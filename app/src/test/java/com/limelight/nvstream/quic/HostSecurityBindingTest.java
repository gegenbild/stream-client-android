package com.limelight.nvstream.quic;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;

import org.junit.Test;

/**
 * Tests immutable Host security-binding invariants.
 */
public class HostSecurityBindingTest {
    /**
     * Verifies fixed-width values are copied and unsigned u64 bit patterns are retained.
     */
    @Test
    public void retainsImmutableUnsignedSecurityState() {
        byte[] hostId = QuicTestData.pattern(16, 1);
        byte[] hostIdentity = QuicTestData.pattern(32, 0x20);
        byte[] principalId = QuicTestData.pattern(16, 0x50);
        byte[] digest = QuicTestData.pattern(32, 0x70);
        HostSecurityBinding binding = new HostSecurityBinding(
                hostId,
                hostIdentity,
                principalId,
                "alias",
                CredentialScheme.ECDSA_P256_SHA256,
                digest,
                Long.MIN_VALUE,
                -1L,
                0x7f,
                HostSecurityBinding.VISIBILITY_SHARED,
                "legacy-route");

        hostId[0] ^= 1;
        hostIdentity[0] ^= 1;
        principalId[0] ^= 1;
        digest[0] ^= 1;
        assertArrayEquals(QuicTestData.pattern(16, 1), binding.getHostId());
        assertArrayEquals(QuicTestData.pattern(32, 0x20), binding.getHostIdentity());
        assertArrayEquals(QuicTestData.pattern(16, 0x50), binding.getPrincipalId());
        assertArrayEquals(QuicTestData.pattern(32, 0x70), binding.getCredentialDigest());
        assertEquals(Long.MIN_VALUE, binding.getCredentialEpoch());
        assertEquals(-1L, binding.getObservedAuthorizationGeneration());
        assertEquals(0x7f, binding.getObservedAcl());

        byte[] returned = binding.getHostId();
        returned[0] ^= 1;
        assertFalse(java.util.Arrays.equals(returned, binding.getHostId()));
    }

    /**
     * Verifies malformed, zero, undefined, and partial bindings are rejected.
     */
    @Test
    public void rejectsIncompleteOrUndefinedState() {
        byte[] id = new byte[16];
        byte[] digest = new byte[32];
        assertThrows(IllegalArgumentException.class, () ->
                binding(new byte[15], digest, id, "alias", 1, 1, 0, 1));
        assertThrows(IllegalArgumentException.class, () ->
                binding(id, new byte[31], id, "alias", 1, 1, 0, 1));
        assertThrows(IllegalArgumentException.class, () ->
                binding(id, digest, id, "", 1, 1, 0, 1));
        assertThrows(IllegalArgumentException.class, () ->
                binding(id, digest, id, "alias", 0, 1, 0, 1));
        assertThrows(IllegalArgumentException.class, () ->
                binding(id, digest, id, "alias", 1, 0, 0, 1));
        assertThrows(IllegalArgumentException.class, () ->
                binding(id, digest, id, "alias", 1, 1, 0x80, 1));
        assertThrows(IllegalArgumentException.class, () ->
                binding(id, digest, id, "alias", 1, 1, 0, 3));
    }

    private static HostSecurityBinding binding(
            byte[] hostId,
            byte[] hostIdentity,
            byte[] principalId,
            String alias,
            long epoch,
            long generation,
            long acl,
            int visibility) {
        return new HostSecurityBinding(
                hostId,
                hostIdentity,
                principalId,
                alias,
                CredentialScheme.ECDSA_P256_SHA256,
                new byte[32],
                epoch,
                generation,
                acl,
                visibility,
                null);
    }
}
