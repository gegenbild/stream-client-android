package com.limelight.nvstream.quic;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import org.junit.Test;

/**
 * Tests exact credential-scheme policy.
 */
public class CredentialSchemeTest {
    /**
     * Verifies wire parsing and Android API selection boundaries.
     */
    @Test
    public void parsesWireValuesAndSelectsMandatoryAndroidScheme() {
        assertEquals(
                CredentialScheme.ECDSA_P256_SHA256,
                CredentialScheme.fromWireValue(1));
        assertEquals(
                CredentialScheme.RSA2048_PKCS1_SHA256_COMPAT,
                CredentialScheme.fromWireValue(2));
        assertThrows(IllegalArgumentException.class, () ->
                CredentialScheme.fromWireValue(0));
        assertThrows(IllegalArgumentException.class, () ->
                CredentialScheme.fromWireValue(3));

        assertThrows(IllegalArgumentException.class, () ->
                CredentialScheme.forAndroidApi(20));
        assertEquals(
                CredentialScheme.RSA2048_PKCS1_SHA256_COMPAT,
                CredentialScheme.forAndroidApi(21));
        assertEquals(
                CredentialScheme.RSA2048_PKCS1_SHA256_COMPAT,
                CredentialScheme.forAndroidApi(22));
        assertEquals(
                CredentialScheme.ECDSA_P256_SHA256,
                CredentialScheme.forAndroidApi(23));
        assertEquals(
                CredentialScheme.ECDSA_P256_SHA256,
                CredentialScheme.forAndroidApi(36));
    }
}
