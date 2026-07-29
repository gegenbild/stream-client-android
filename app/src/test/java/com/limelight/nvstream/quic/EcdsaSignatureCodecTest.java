package com.limelight.nvstream.quic;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;

import org.junit.Test;

/**
 * Tests strict DER decoding and deterministic P-256 low-S normalization.
 */
public class EcdsaSignatureCodecTest {
    private static final BigInteger P256_ORDER =
            new BigInteger(
                    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
                    16);

    /**
     * Verifies low-S inputs are stable and high-S inputs map to the unique low-S form.
     */
    @Test
    public void normalizesHighSAndIsIdempotent() {
        BigInteger r = BigInteger.valueOf(7);
        BigInteger lowS = BigInteger.valueOf(2);
        byte[] low = encode(r, lowS);
        byte[] high = encode(r, P256_ORDER.subtract(lowS));

        assertArrayEquals(low, EcdsaSignatureCodec.normalizeP256(low));
        assertArrayEquals(low, EcdsaSignatureCodec.normalizeP256(high));
        assertArrayEquals(
                low,
                EcdsaSignatureCodec.normalizeP256(
                        EcdsaSignatureCodec.normalizeP256(high)));
        EcdsaSignatureCodec.validateP256(low);
        assertThrows(
                IllegalArgumentException.class,
                () -> EcdsaSignatureCodec.validateP256(high));
    }

    /**
     * Verifies normalized provider signatures still verify against the original transcript.
     */
    @Test
    public void normalizesRealJcaSignaturesWithoutChangingMeaning() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pair = generator.generateKeyPair();
        byte[] transcript = QuicTestData.pattern(226, 0x41);

        for (int iteration = 0; iteration < 32; ++iteration) {
            Signature signer = Signature.getInstance("SHA256withECDSA");
            signer.initSign(pair.getPrivate());
            signer.update(transcript);
            byte[] normalized = EcdsaSignatureCodec.normalizeP256(signer.sign());
            EcdsaSignatureCodec.validateP256(normalized);

            Signature verifier = Signature.getInstance("SHA256withECDSA");
            verifier.initVerify(pair.getPublic());
            verifier.update(transcript);
            assertTrue(verifier.verify(normalized));
        }
    }

    /**
     * Verifies malformed, ambiguous, out-of-range, and non-DER representations are rejected.
     */
    @Test
    public void rejectsEveryNonCanonicalShape() {
        byte[] valid = encode(BigInteger.ONE, BigInteger.ONE);
        assertThrows(IllegalArgumentException.class, () ->
                EcdsaSignatureCodec.normalizeP256(null));
        assertThrows(IllegalArgumentException.class, () ->
                EcdsaSignatureCodec.normalizeP256(new byte[64]));
        assertThrows(IllegalArgumentException.class, () ->
                EcdsaSignatureCodec.normalizeP256(new byte[]{0x31, 0x06, 2, 1, 1, 2, 1, 1}));
        assertThrows(IllegalArgumentException.class, () ->
                EcdsaSignatureCodec.normalizeP256(
                        new byte[]{0x30, (byte) 0x81, 0x06, 2, 1, 1, 2, 1, 1}));

        byte[] lengthMismatch = valid.clone();
        lengthMismatch[1] = 5;
        assertThrows(IllegalArgumentException.class, () ->
                EcdsaSignatureCodec.normalizeP256(lengthMismatch));

        byte[] trailing = Arrays.copyOf(valid, valid.length + 1);
        trailing[1] = (byte) (trailing.length - 2);
        assertThrows(IllegalArgumentException.class, () ->
                EcdsaSignatureCodec.normalizeP256(trailing));
        assertThrows(IllegalArgumentException.class, () ->
                EcdsaSignatureCodec.normalizeP256(
                        new byte[]{0x30, 0x06, 2, 1, (byte) 0x80, 2, 1, 1}));
        assertThrows(IllegalArgumentException.class, () ->
                EcdsaSignatureCodec.normalizeP256(
                        new byte[]{0x30, 0x07, 2, 2, 0, 1, 2, 1, 1}));
        assertThrows(IllegalArgumentException.class, () ->
                EcdsaSignatureCodec.normalizeP256(
                        new byte[]{0x30, 0x06, 2, 1, 0, 2, 1, 1}));
        assertThrows(IllegalArgumentException.class, () ->
                EcdsaSignatureCodec.normalizeP256(
                        encode(P256_ORDER, BigInteger.ONE)));
        assertThrows(IllegalArgumentException.class, () ->
                EcdsaSignatureCodec.normalizeP256(
                        encode(BigInteger.ONE, P256_ORDER)));
    }

    private static byte[] encode(BigInteger r, BigInteger s) {
        byte[] encodedR = r.toByteArray();
        byte[] encodedS = s.toByteArray();
        int sequenceLength = 2 + encodedR.length + 2 + encodedS.length;
        byte[] output = new byte[sequenceLength + 2];
        int offset = 0;
        output[offset++] = 0x30;
        output[offset++] = (byte) sequenceLength;
        output[offset++] = 0x02;
        output[offset++] = (byte) encodedR.length;
        System.arraycopy(encodedR, 0, output, offset, encodedR.length);
        offset += encodedR.length;
        output[offset++] = 0x02;
        output[offset++] = (byte) encodedS.length;
        System.arraycopy(encodedS, 0, output, offset, encodedS.length);
        return output;
    }
}
