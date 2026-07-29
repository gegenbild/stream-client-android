package com.limelight.nvstream.quic;

import java.math.BigInteger;
import java.util.Arrays;

/**
 * Strict canonical DER handling for protocol-v1 P-256 signatures.
 */
public final class EcdsaSignatureCodec {
    private static final int MIN_SIGNATURE_SIZE = 8;
    private static final int MAX_SIGNATURE_SIZE = 72;
    private static final BigInteger P256_ORDER =
            new BigInteger(
                    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
                    16);
    private static final BigInteger P256_HALF_ORDER = P256_ORDER.shiftRight(1);

    private EcdsaSignatureCodec() {
    }

    /**
     * Strictly decode a provider signature, normalize high-S, and emit shortest-form DER.
     *
     * @param providerSignature Complete provider-produced DER signature.
     * @return A new strict low-S DER signature.
     * @throws IllegalArgumentException If the input is malformed, non-minimal, or out of range.
     */
    public static byte[] normalizeP256(byte[] providerSignature) {
        SignatureScalars scalars = decodeStrict(providerSignature);
        BigInteger normalizedS = scalars.s.compareTo(P256_HALF_ORDER) > 0
                ? P256_ORDER.subtract(scalars.s)
                : scalars.s;
        return encodeStrict(scalars.r, normalizedS);
    }

    /**
     * Validate that a signature is strict canonical low-S P-256 DER.
     *
     * @param signature Complete DER signature.
     * @throws IllegalArgumentException If the signature is invalid or high-S.
     */
    public static void validateP256(byte[] signature) {
        SignatureScalars scalars = decodeStrict(signature);
        if (scalars.s.compareTo(P256_HALF_ORDER) > 0) {
            throw new IllegalArgumentException("ECDSA signature is not low-S");
        }
    }

    private static SignatureScalars decodeStrict(byte[] encoded) {
        if (encoded == null ||
                encoded.length < MIN_SIGNATURE_SIZE ||
                encoded.length > MAX_SIGNATURE_SIZE ||
                encoded[0] != 0x30) {
            throw new IllegalArgumentException("Invalid ECDSA DER sequence");
        }

        int sequenceLength = encoded[1] & 0xff;
        if ((sequenceLength & 0x80) != 0 || sequenceLength != encoded.length - 2) {
            throw new IllegalArgumentException("Non-canonical ECDSA DER sequence length");
        }

        ParsedInteger r = decodePositiveInteger(encoded, 2);
        ParsedInteger s = decodePositiveInteger(encoded, r.nextOffset);
        if (s.nextOffset != encoded.length) {
            throw new IllegalArgumentException("Trailing ECDSA DER bytes");
        }
        if (r.value.signum() <= 0 ||
                r.value.compareTo(P256_ORDER) >= 0 ||
                s.value.signum() <= 0 ||
                s.value.compareTo(P256_ORDER) >= 0) {
            throw new IllegalArgumentException("ECDSA scalar outside P-256 range");
        }

        return new SignatureScalars(r.value, s.value);
    }

    private static ParsedInteger decodePositiveInteger(byte[] encoded, int offset) {
        if (offset < 0 || offset + 3 > encoded.length || encoded[offset] != 0x02) {
            throw new IllegalArgumentException("Missing ECDSA DER INTEGER");
        }

        int length = encoded[offset + 1] & 0xff;
        int valueOffset = offset + 2;
        int nextOffset = valueOffset + length;
        if (length == 0 || length > 33 || nextOffset > encoded.length) {
            throw new IllegalArgumentException("Invalid ECDSA DER INTEGER length");
        }
        if ((encoded[valueOffset] & 0x80) != 0) {
            throw new IllegalArgumentException("Negative ECDSA DER INTEGER");
        }
        if (length > 1 &&
                encoded[valueOffset] == 0 &&
                (encoded[valueOffset + 1] & 0x80) == 0) {
            throw new IllegalArgumentException("Redundant ECDSA DER INTEGER zero");
        }

        byte[] magnitude = Arrays.copyOfRange(encoded, valueOffset, nextOffset);
        return new ParsedInteger(new BigInteger(1, magnitude), nextOffset);
    }

    private static byte[] encodeStrict(BigInteger r, BigInteger s) {
        byte[] encodedR = r.toByteArray();
        byte[] encodedS = s.toByteArray();
        int sequenceLength = 2 + encodedR.length + 2 + encodedS.length;
        byte[] encoded = new byte[2 + sequenceLength];
        int cursor = 0;
        encoded[cursor++] = 0x30;
        encoded[cursor++] = (byte) sequenceLength;
        encoded[cursor++] = 0x02;
        encoded[cursor++] = (byte) encodedR.length;
        System.arraycopy(encodedR, 0, encoded, cursor, encodedR.length);
        cursor += encodedR.length;
        encoded[cursor++] = 0x02;
        encoded[cursor++] = (byte) encodedS.length;
        System.arraycopy(encodedS, 0, encoded, cursor, encodedS.length);

        return encoded;
    }

    private static final class SignatureScalars {
        private final BigInteger r;
        private final BigInteger s;

        private SignatureScalars(BigInteger r, BigInteger s) {
            this.r = r;
            this.s = s;
        }
    }

    private static final class ParsedInteger {
        private final BigInteger value;
        private final int nextOffset;

        private ParsedInteger(BigInteger value, int nextOffset) {
            this.value = value;
            this.nextOffset = nextOffset;
        }
    }
}
