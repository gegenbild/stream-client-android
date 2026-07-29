package com.limelight.nvstream.quic;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;

import org.junit.Test;

/**
 * Tests exact canonical Client Credential SPKI validation.
 */
public class ClientCredentialValidatorTest {
    /**
     * Verifies a generated P-256 key has the one accepted SPKI and round trips exactly.
     */
    @Test
    public void validatesCanonicalP256Spki() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pair = generator.generateKeyPair();
        byte[] encoded = pair.getPublic().getEncoded();

        assertEquals(91, encoded.length);
        PublicKey imported = ClientCredentialValidator.validate(
                CredentialScheme.ECDSA_P256_SHA256, encoded);
        assertArrayEquals(encoded, imported.getEncoded());

        byte[] wrongAlgorithmIdentifier = encoded.clone();
        wrongAlgorithmIdentifier[10] ^= 1;
        assertThrows(IllegalArgumentException.class, () ->
                ClientCredentialValidator.validate(
                        CredentialScheme.ECDSA_P256_SHA256,
                        wrongAlgorithmIdentifier));

        byte[] invalidPoint = encoded.clone();
        for (int index = 27; index < invalidPoint.length; ++index) {
            invalidPoint[index] = 0;
        }
        assertThrows(IllegalArgumentException.class, () ->
                ClientCredentialValidator.validate(
                        CredentialScheme.ECDSA_P256_SHA256,
                        invalidPoint));
    }

    /**
     * Verifies a generated RSA-2048/F4 key has the one accepted SPKI and round trips exactly.
     */
    @Test
    public void validatesCanonicalRsa2048Spki() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(new RSAKeyGenParameterSpec(
                2048, RSAKeyGenParameterSpec.F4));
        KeyPair pair = generator.generateKeyPair();
        byte[] encoded = pair.getPublic().getEncoded();

        assertEquals(294, encoded.length);
        PublicKey imported = ClientCredentialValidator.validate(
                CredentialScheme.RSA2048_PKCS1_SHA256_COMPAT, encoded);
        assertArrayEquals(encoded, imported.getEncoded());

        byte[] wrongExponent = encoded.clone();
        wrongExponent[wrongExponent.length - 1] = 3;
        assertThrows(IllegalArgumentException.class, () ->
                ClientCredentialValidator.validate(
                        CredentialScheme.RSA2048_PKCS1_SHA256_COMPAT,
                        wrongExponent));

        byte[] shortSpki = new byte[293];
        assertThrows(IllegalArgumentException.class, () ->
                ClientCredentialValidator.validate(
                        CredentialScheme.RSA2048_PKCS1_SHA256_COMPAT,
                        shortSpki));
    }

    /**
     * Verifies wrong-scheme and null inputs are rejected before provider import.
     */
    @Test
    public void rejectsWrongSchemeAndNullInputs() {
        assertThrows(IllegalArgumentException.class, () ->
                ClientCredentialValidator.validate(null, new byte[91]));
        assertThrows(IllegalArgumentException.class, () ->
                ClientCredentialValidator.validate(
                        CredentialScheme.ECDSA_P256_SHA256,
                        null));
        assertThrows(IllegalArgumentException.class, () ->
                ClientCredentialValidator.validate(
                        CredentialScheme.ECDSA_P256_SHA256,
                        new byte[294]));
    }
}
