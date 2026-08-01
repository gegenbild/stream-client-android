package com.limelight.nvstream.quic;

import java.util.Base64;

/**
 * Deterministic protocol-v1 test-data helpers.
 */
final class QuicTestData {
    static final String PAIRING_GOLDEN_HEX =
            "53756e7368696e652d50616972696e672d50726f6f662d763101" +
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
            "0f73756e7368696e652d706169722f31010001" +
            "202122232425262728292a2b2c2d2e2f" +
            "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f" +
            "01" +
            "505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f" +
            "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f";

    static final String STREAMING_GOLDEN_HEX =
            "53756e7368696e652d53747265616d696e672d50726f6f662d763101" +
            "909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf" +
            "1173756e7368696e652d73747265616d2f31010001" +
            "b0b1b2b3b4b5b6b7b8b9babbbcbdbe" +
            "bfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcddde" +
            "dfe0e1e2e3e4e5e6e7e8e9eaebecedeeef" +
            "0102030405060708" +
            "1112131415161718" +
            "02" +
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";

    private QuicTestData() {
    }

    static byte[] pattern(int size, int first) {
        byte[] value = new byte[size];
        for (int index = 0; index < value.length; ++index) {
            value[index] = (byte) (first + index);
        }
        return value;
    }

    static byte[] fromHex(String text) {
        byte[] decoded = new byte[text.length() / 2];
        for (int index = 0; index < decoded.length; ++index) {
            decoded[index] = (byte) Integer.parseInt(
                    text.substring(index * 2, index * 2 + 2), 16);
        }
        return decoded;
    }

    static String toHex(byte[] value) {
        StringBuilder encoded = new StringBuilder(value.length * 2);
        for (byte element : value) {
            encoded.append(String.format("%02x", element & 0xff));
        }
        return encoded.toString();
    }

    static String base64Url(byte[] value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }

    static String invitation(
            byte[] hostId,
            int port,
            String encodedHostHint,
            byte[] tokenId,
            byte[] secret,
            byte[] hostIdentity) {
        byte[] payload = new byte[97];
        payload[0] = 1;
        System.arraycopy(hostId, 0, payload, 1, hostId.length);
        System.arraycopy(tokenId, 0, payload, 17, tokenId.length);
        System.arraycopy(secret, 0, payload, 33, secret.length);
        System.arraycopy(hostIdentity, 0, payload, 65, hostIdentity.length);
        StringBuilder uri = new StringBuilder("sunshine://pair/v1/")
                .append(uuidText(hostId))
                .append("?port=")
                .append(port);
        if (encodedHostHint != null) {
            uri.append("&host=").append(encodedHostHint);
        }
        return uri.append('#').append(base64Url(payload)).toString();
    }

    static String uuidText(byte[] value) {
        String hex = toHex(value);
        return hex.substring(0, 8) + "-" +
                hex.substring(8, 12) + "-" +
                hex.substring(12, 16) + "-" +
                hex.substring(16, 20) + "-" +
                hex.substring(20);
    }
}
