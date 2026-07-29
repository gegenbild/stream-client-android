package com.limelight.nvstream.quic;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/**
 * Exact canonical SPKI and public-key policy validation for Client Credentials.
 */
public final class ClientCredentialValidator {
    private static final byte[] P256_SPKI_PREFIX = decodeHex(
            "3059301306072a8648ce3d020106082a8648ce3d03010703420004");
    private static final byte[] RSA2048_SPKI_PREFIX = decodeHex(
            "30820122300d06092a864886f70d01010105000382010f003082010a0282010100");
    private static final byte[] RSA2048_SPKI_SUFFIX = decodeHex("0203010001");

    private static final BigInteger P256_FIELD_PRIME =
            new BigInteger(
                    "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
                    16);
    private static final BigInteger P256_CURVE_B =
            new BigInteger(
                    "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B",
                    16);
    private static final BigInteger P256_ORDER =
            new BigInteger(
                    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
                    16);
    private static final BigInteger RSA_PUBLIC_EXPONENT = BigInteger.valueOf(65537);

    private ClientCredentialValidator() {
    }

    /**
     * Validate the exact DER template, key parameters, and provider round trip.
     *
     * @param scheme Fixed credential scheme.
     * @param subjectPublicKeyInfo Complete canonical DER SubjectPublicKeyInfo.
     * @return Imported public key.
     * @throws GeneralSecurityException If the provider cannot import the exact key.
     * @throws IllegalArgumentException If the encoding or key policy is invalid.
     */
    public static PublicKey validate(
            CredentialScheme scheme,
            byte[] subjectPublicKeyInfo) throws GeneralSecurityException {
        if (scheme == null) {
            throw new IllegalArgumentException("scheme is required");
        }
        if (subjectPublicKeyInfo == null ||
                subjectPublicKeyInfo.length != scheme.getSubjectPublicKeyInfoSize()) {
            throw new IllegalArgumentException("Unexpected Client Credential SPKI size");
        }

        if (scheme == CredentialScheme.ECDSA_P256_SHA256) {
            return validateP256(subjectPublicKeyInfo);
        }
        return validateRsa2048(subjectPublicKeyInfo);
    }

    private static PublicKey validateP256(byte[] encoded) throws GeneralSecurityException {
        requirePrefix(encoded, P256_SPKI_PREFIX);
        int pointOffset = P256_SPKI_PREFIX.length;
        BigInteger x = unsignedInteger(encoded, pointOffset, 32);
        BigInteger y = unsignedInteger(encoded, pointOffset + 32, 32);
        if (x.compareTo(P256_FIELD_PRIME) >= 0 || y.compareTo(P256_FIELD_PRIME) >= 0) {
            throw new IllegalArgumentException("P-256 point coordinate is outside the field");
        }

        BigInteger left = y.multiply(y).mod(P256_FIELD_PRIME);
        BigInteger right = x.multiply(x).mod(P256_FIELD_PRIME)
                .multiply(x).subtract(x.multiply(BigInteger.valueOf(3)))
                .add(P256_CURVE_B).mod(P256_FIELD_PRIME);
        if (!left.equals(right)) {
            throw new IllegalArgumentException("P-256 public point is not on the curve");
        }

        PublicKey imported = KeyFactory.getInstance("EC")
                .generatePublic(new X509EncodedKeySpec(encoded));
        if (!(imported instanceof ECPublicKey)) {
            throw new IllegalArgumentException("Provider did not import an EC public key");
        }
        ECPublicKey ecPublicKey = (ECPublicKey) imported;
        if (ecPublicKey.getParams().getCurve().getField().getFieldSize() != 256 ||
                !P256_ORDER.equals(ecPublicKey.getParams().getOrder()) ||
                !x.equals(ecPublicKey.getW().getAffineX()) ||
                !y.equals(ecPublicKey.getW().getAffineY()) ||
                !Arrays.equals(encoded, imported.getEncoded())) {
            throw new IllegalArgumentException("Provider changed P-256 key parameters or encoding");
        }
        return imported;
    }

    private static PublicKey validateRsa2048(byte[] encoded) throws GeneralSecurityException {
        requirePrefix(encoded, RSA2048_SPKI_PREFIX);
        int modulusOffset = RSA2048_SPKI_PREFIX.length;
        int modulusFinalOffset = modulusOffset + 255;
        if ((encoded[modulusOffset] & 0x80) == 0 || (encoded[modulusFinalOffset] & 1) == 0) {
            throw new IllegalArgumentException("RSA modulus is not an odd 2048-bit value");
        }
        requireSuffix(encoded, RSA2048_SPKI_SUFFIX);

        PublicKey imported = KeyFactory.getInstance("RSA")
                .generatePublic(new X509EncodedKeySpec(encoded));
        if (!(imported instanceof RSAPublicKey)) {
            throw new IllegalArgumentException("Provider did not import an RSA public key");
        }
        RSAPublicKey rsaPublicKey = (RSAPublicKey) imported;
        if (rsaPublicKey.getModulus().bitLength() != 2048 ||
                !rsaPublicKey.getModulus().testBit(0) ||
                !RSA_PUBLIC_EXPONENT.equals(rsaPublicKey.getPublicExponent()) ||
                !Arrays.equals(encoded, imported.getEncoded())) {
            throw new IllegalArgumentException("Provider changed RSA key parameters or encoding");
        }
        return imported;
    }

    private static void requirePrefix(byte[] value, byte[] prefix) {
        for (int index = 0; index < prefix.length; ++index) {
            if (value[index] != prefix[index]) {
                throw new IllegalArgumentException("Client Credential SPKI is not canonical");
            }
        }
    }

    private static void requireSuffix(byte[] value, byte[] suffix) {
        int offset = value.length - suffix.length;
        for (int index = 0; index < suffix.length; ++index) {
            if (value[offset + index] != suffix[index]) {
                throw new IllegalArgumentException("Client Credential SPKI is not canonical");
            }
        }
    }

    private static BigInteger unsignedInteger(byte[] value, int offset, int size) {
        return new BigInteger(1, Arrays.copyOfRange(value, offset, offset + size));
    }

    private static byte[] decodeHex(String text) {
        byte[] decoded = new byte[text.length() / 2];
        for (int index = 0; index < decoded.length; ++index) {
            decoded[index] = (byte) Integer.parseInt(
                    text.substring(index * 2, index * 2 + 2), 16);
        }
        return decoded;
    }
}
