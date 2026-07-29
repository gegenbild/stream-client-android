package com.limelight.nvstream.quic;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertThrows;

import org.junit.Test;

/**
 * Tests pure per-Host alias derivation independently from Android Keystore.
 */
public class ClientCredentialManagerTest {
    /**
     * Verifies aliases are deterministic, lowercase, and isolated by both Host ID and pin.
     */
    @Test
    public void derivesStablePerHostAndPerIdentityAliases() {
        byte[] hostId = QuicTestData.pattern(16, 1);
        byte[] hostIdentity = QuicTestData.pattern(32, 0x20);
        String first = ClientCredentialManager.aliasFor(hostId, hostIdentity);
        String second = ClientCredentialManager.aliasFor(hostId, hostIdentity);
        assertEquals(first, second);
        assertEquals(84, first.length());
        assertEquals(first.toLowerCase(java.util.Locale.ROOT), first);

        byte[] differentHost = hostId.clone();
        differentHost[0] ^= 1;
        byte[] differentIdentity = hostIdentity.clone();
        differentIdentity[31] ^= 1;
        assertNotEquals(
                first,
                ClientCredentialManager.aliasFor(differentHost, hostIdentity));
        assertNotEquals(
                first,
                ClientCredentialManager.aliasFor(hostId, differentIdentity));
    }

    /**
     * Verifies alias derivation enforces fixed Host field sizes.
     */
    @Test
    public void rejectsMalformedAliasInputs() {
        assertThrows(IllegalArgumentException.class, () ->
                ClientCredentialManager.aliasFor(new byte[15], new byte[32]));
        assertThrows(IllegalArgumentException.class, () ->
                ClientCredentialManager.aliasFor(new byte[16], new byte[31]));
    }
}
