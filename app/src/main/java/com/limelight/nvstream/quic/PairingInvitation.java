package com.limelight.nvstream.quic;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Strict parser and secret-owning value for a canonical protocol-v1 pairing invitation.
 */
public final class PairingInvitation implements AutoCloseable {
    /**
     * Maximum accepted canonical invitation URI size.
     */
    public static final int MAX_URI_SIZE = 541;

    private static final String PREFIX = "sunshine://pair/v1/";
    private static final String PORT_PREFIX = "?port=";
    private static final String HOST_PREFIX = "&host=";
    private static final int UUID_TEXT_SIZE = 36;
    private static final int PAYLOAD_TEXT_SIZE = 130;
    private static final int PAYLOAD_SIZE = 97;

    private final byte[] hostId;
    private final int port;
    private final String hostHint;
    private final byte[] tokenId;
    private final byte[] invitationSecret;
    private final byte[] hostIdentity;
    private boolean closed;

    private PairingInvitation(
            byte[] hostId,
            int port,
            String hostHint,
            byte[] tokenId,
            byte[] invitationSecret,
            byte[] hostIdentity) {
        this.hostId = hostId;
        this.port = port;
        this.hostHint = hostHint;
        this.tokenId = tokenId;
        this.invitationSecret = invitationSecret;
        this.hostIdentity = hostIdentity;
    }

    /**
     * Parse and fully validate one canonical invitation before retaining any secret state.
     *
     * @param uri Complete invitation URI.
     * @return Parsed invitation.
     * @throws IllegalArgumentException If any spelling, size, UTF-8, or cross-field check fails.
     */
    public static PairingInvitation parse(String uri) {
        requireCanonicalAscii(uri);
        int hostUuidOffset = PREFIX.length();
        int queryOffset = hostUuidOffset + UUID_TEXT_SIZE;
        int minimumSize = queryOffset + PORT_PREFIX.length() + 1 + 1 + PAYLOAD_TEXT_SIZE;
        if (uri.length() < minimumSize ||
                !uri.startsWith(PREFIX) ||
                !uri.startsWith(PORT_PREFIX, queryOffset)) {
            throw new IllegalArgumentException("Invalid pairing invitation prefix");
        }

        String hostUuidText = uri.substring(hostUuidOffset, queryOffset);
        byte[] pathHostId = decodeLowercaseUuid(hostUuidText);
        int fragmentOffset = uri.indexOf('#', queryOffset + PORT_PREFIX.length());
        if (fragmentOffset < 0 || uri.indexOf('#', fragmentOffset + 1) >= 0) {
            throw new IllegalArgumentException("Pairing invitation must have one fragment");
        }

        String query = uri.substring(queryOffset, fragmentOffset);
        QueryFields queryFields = parseQuery(query);
        String encodedPayload = uri.substring(fragmentOffset + 1);
        if (encodedPayload.length() != PAYLOAD_TEXT_SIZE) {
            throw new IllegalArgumentException("Invalid pairing invitation payload size");
        }

        byte[] payload = decodeBase64Url(encodedPayload);
        if (payload.length != PAYLOAD_SIZE || payload[0] != 1) {
            Arrays.fill(payload, (byte) 0);
            throw new IllegalArgumentException("Invalid pairing invitation payload");
        }

        byte[] payloadHostId = Arrays.copyOfRange(payload, 1, 17);
        if (!java.security.MessageDigest.isEqual(pathHostId, payloadHostId)) {
            Arrays.fill(payload, (byte) 0);
            throw new IllegalArgumentException("Pairing invitation Host ID mismatch");
        }

        byte[] tokenId = Arrays.copyOfRange(payload, 17, 33);
        byte[] invitationSecret = Arrays.copyOfRange(payload, 33, 65);
        byte[] hostIdentity = Arrays.copyOfRange(payload, 65, 97);
        Arrays.fill(payload, (byte) 0);
        return new PairingInvitation(
                pathHostId,
                queryFields.port,
                queryFields.hostHint,
                tokenId,
                invitationSecret,
                hostIdentity);
    }

    /**
     * Get the 16-byte canonical Host ID.
     *
     * @return Defensive Host ID copy.
     */
    public byte[] getHostId() {
        return hostId.clone();
    }

    /**
     * Get the untrusted UDP routing port.
     *
     * @return Port from the invitation.
     */
    public int getPort() {
        return port;
    }

    /**
     * Get the optional untrusted UTF-8 routing hint.
     *
     * @return Host hint, or {@code null} when absent.
     */
    public String getHostHint() {
        return hostHint;
    }

    /**
     * Get the invitation token identifier.
     *
     * @return Defensive token ID copy.
     */
    public byte[] getTokenId() {
        return tokenId.clone();
    }

    /**
     * Copy the invitation secret while the invitation is open.
     *
     * @return Defensive secret copy.
     * @throws IllegalStateException If the invitation has already been closed.
     */
    public synchronized byte[] copyInvitationSecret() {
        if (closed) {
            throw new IllegalStateException("Pairing invitation secret has been destroyed");
        }
        return invitationSecret.clone();
    }

    /**
     * Get the expected 32-byte Host Identity SPKI digest.
     *
     * @return Defensive Host Identity copy.
     */
    public byte[] getHostIdentity() {
        return hostIdentity.clone();
    }

    /**
     * Destroy the retained invitation secret. This method is idempotent.
     */
    @Override
    public synchronized void close() {
        Arrays.fill(invitationSecret, (byte) 0);
        closed = true;
    }

    private static QueryFields parseQuery(String query) {
        if (!query.startsWith(PORT_PREFIX)) {
            throw new IllegalArgumentException("Pairing invitation is missing port");
        }

        String portAndHost = query.substring(PORT_PREFIX.length());
        int hostOffset = portAndHost.indexOf(HOST_PREFIX);
        String portText;
        String hostHint = null;
        if (hostOffset < 0) {
            portText = portAndHost;
            if (portAndHost.indexOf('&') >= 0) {
                throw new IllegalArgumentException("Unknown pairing invitation query field");
            }
        } else {
            portText = portAndHost.substring(0, hostOffset);
            String encodedHost = portAndHost.substring(hostOffset + HOST_PREFIX.length());
            if (encodedHost.isEmpty() || encodedHost.indexOf('&') >= 0) {
                throw new IllegalArgumentException("Invalid pairing invitation host hint");
            }
            byte[] hostBytes = decodeBase64Url(encodedHost);
            if (hostBytes.length == 0 || hostBytes.length > 253) {
                throw new IllegalArgumentException("Invalid pairing invitation host hint size");
            }
            hostHint = decodeHostHint(hostBytes);
        }

        int port = parseCanonicalPort(portText);
        return new QueryFields(port, hostHint);
    }

    private static int parseCanonicalPort(String text) {
        if (text.isEmpty() || text.length() > 5 || text.charAt(0) == '0') {
            throw new IllegalArgumentException("Invalid canonical pairing port");
        }
        int port = 0;
        for (int index = 0; index < text.length(); ++index) {
            char character = text.charAt(index);
            if (character < '0' || character > '9') {
                throw new IllegalArgumentException("Invalid canonical pairing port");
            }
            port = port * 10 + character - '0';
        }
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Pairing port is outside 1 through 65535");
        }
        return port;
    }

    private static String decodeHostHint(byte[] encoded) {
        try {
            String decoded = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(encoded))
                    .toString();
            for (int offset = 0; offset < decoded.length(); ) {
                int codePoint = decoded.codePointAt(offset);
                if ((codePoint >= 0 && codePoint <= 0x1f) ||
                        (codePoint >= 0x7f && codePoint <= 0x9f)) {
                    throw new IllegalArgumentException("Pairing host hint contains a control");
                }
                offset += Character.charCount(codePoint);
            }
            return decoded;
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("Pairing host hint is not valid UTF-8", e);
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
    }

    private static byte[] decodeLowercaseUuid(String text) {
        if (text.length() != UUID_TEXT_SIZE ||
                text.charAt(8) != '-' ||
                text.charAt(13) != '-' ||
                text.charAt(18) != '-' ||
                text.charAt(23) != '-') {
            throw new IllegalArgumentException("Invalid canonical Host UUID");
        }

        byte[] decoded = new byte[16];
        int nibble = 0;
        int accumulated = 0;
        for (int index = 0; index < text.length(); ++index) {
            char character = text.charAt(index);
            if (character == '-') {
                continue;
            }
            int value = decodeLowerHex(character);
            accumulated = (accumulated << 4) | value;
            if ((nibble & 1) != 0) {
                decoded[nibble / 2] = (byte) accumulated;
                accumulated = 0;
            }
            ++nibble;
        }
        if (nibble != 32) {
            throw new IllegalArgumentException("Invalid canonical Host UUID");
        }
        return decoded;
    }

    private static int decodeLowerHex(char character) {
        if (character >= '0' && character <= '9') {
            return character - '0';
        }
        if (character >= 'a' && character <= 'f') {
            return character - 'a' + 10;
        }
        throw new IllegalArgumentException("Host UUID must use lowercase hexadecimal");
    }

    private static byte[] decodeBase64Url(String encoded) {
        int remainder = encoded.length() & 3;
        if (remainder == 1) {
            throw new IllegalArgumentException("Invalid unpadded Base64url length");
        }

        int completeGroups = encoded.length() / 4;
        int outputSize = completeGroups * 3 + (remainder == 0 ? 0 : remainder - 1);
        byte[] output = new byte[outputSize];
        try {
            int inputOffset = 0;
            int outputOffset = 0;
            for (int group = 0; group < completeGroups; ++group) {
                int first = decodeBase64UrlCharacter(encoded.charAt(inputOffset++));
                int second = decodeBase64UrlCharacter(encoded.charAt(inputOffset++));
                int third = decodeBase64UrlCharacter(encoded.charAt(inputOffset++));
                int fourth = decodeBase64UrlCharacter(encoded.charAt(inputOffset++));
                output[outputOffset++] = (byte) ((first << 2) | (second >>> 4));
                output[outputOffset++] = (byte) ((second << 4) | (third >>> 2));
                output[outputOffset++] = (byte) ((third << 6) | fourth);
            }

            if (remainder == 2) {
                int first = decodeBase64UrlCharacter(encoded.charAt(inputOffset++));
                int second = decodeBase64UrlCharacter(encoded.charAt(inputOffset));
                if ((second & 0x0f) != 0) {
                    throw new IllegalArgumentException(
                            "Non-canonical Base64url trailing bits");
                }
                output[outputOffset] = (byte) ((first << 2) | (second >>> 4));
            } else if (remainder == 3) {
                int first = decodeBase64UrlCharacter(encoded.charAt(inputOffset++));
                int second = decodeBase64UrlCharacter(encoded.charAt(inputOffset++));
                int third = decodeBase64UrlCharacter(encoded.charAt(inputOffset));
                if ((third & 0x03) != 0) {
                    throw new IllegalArgumentException(
                            "Non-canonical Base64url trailing bits");
                }
                output[outputOffset++] = (byte) ((first << 2) | (second >>> 4));
                output[outputOffset] = (byte) ((second << 4) | (third >>> 2));
            }
            return output;
        } catch (RuntimeException e) {
            Arrays.fill(output, (byte) 0);
            throw e;
        }
    }

    private static int decodeBase64UrlCharacter(char character) {
        if (character >= 'A' && character <= 'Z') {
            return character - 'A';
        }
        if (character >= 'a' && character <= 'z') {
            return character - 'a' + 26;
        }
        if (character >= '0' && character <= '9') {
            return character - '0' + 52;
        }
        if (character == '-') {
            return 62;
        }
        if (character == '_') {
            return 63;
        }
        throw new IllegalArgumentException("Invalid Base64url character");
    }

    private static void requireCanonicalAscii(String uri) {
        if (uri == null || uri.isEmpty() || uri.length() > MAX_URI_SIZE) {
            throw new IllegalArgumentException("Invalid pairing invitation size");
        }
        for (int index = 0; index < uri.length(); ++index) {
            if (uri.charAt(index) > 0x7f) {
                throw new IllegalArgumentException("Pairing invitation must be ASCII");
            }
        }
    }

    private static final class QueryFields {
        private final int port;
        private final String hostHint;

        private QueryFields(int port, String hostHint) {
            this.port = port;
            this.hostHint = hostHint;
        }
    }
}
