package com.limelight.nvstream.quic;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;

import java.nio.charset.StandardCharsets;

import org.junit.Test;

/**
 * Tests strict canonical pairing-invitation parsing and secret destruction.
 */
public class PairingInvitationTest {
    private final byte[] hostId = QuicTestData.fromHex("00112233445566778899aabbccddeeff");
    private final byte[] tokenId = QuicTestData.pattern(16, 0x10);
    private final byte[] secret = QuicTestData.pattern(32, 0x30);
    private final byte[] hostIdentity = QuicTestData.pattern(32, 0x60);

    /**
     * Verifies invitations with and without a UTF-8 routing hint.
     */
    @Test
    public void parsesCanonicalInvitationAndOwnsSecret() {
        String encodedHint = QuicTestData.base64Url(
                "sunshine.local".getBytes(StandardCharsets.UTF_8));
        PairingInvitation invitation = PairingInvitation.parse(
                QuicTestData.invitation(
                        hostId,
                        47989,
                        encodedHint,
                        tokenId,
                        secret,
                        hostIdentity));
        assertArrayEquals(hostId, invitation.getHostId());
        assertEquals(47989, invitation.getPort());
        assertEquals("sunshine.local", invitation.getHostHint());
        assertArrayEquals(tokenId, invitation.getTokenId());
        assertArrayEquals(secret, invitation.copyInvitationSecret());
        assertArrayEquals(hostIdentity, invitation.getHostIdentity());

        byte[] mutableCopy = invitation.getHostId();
        mutableCopy[0] ^= 1;
        assertArrayEquals(hostId, invitation.getHostId());

        invitation.close();
        invitation.close();
        assertThrows(IllegalStateException.class, invitation::copyInvitationSecret);

        try (PairingInvitation noHint = PairingInvitation.parse(
                QuicTestData.invitation(
                        hostId,
                        1,
                        null,
                        tokenId,
                        secret,
                        hostIdentity))) {
            assertEquals(1, noHint.getPort());
            assertNull(noHint.getHostHint());
        }
    }

    /**
     * Verifies prefix, UUID, query order, port, and fragment spelling are exact.
     */
    @Test
    public void rejectsNonCanonicalUriStructure() {
        String valid = QuicTestData.invitation(
                hostId, 65535, null, tokenId, secret, hostIdentity);
        assertRejected(valid.replace("sunshine://", "Sunshine://"));
        assertRejected(valid.replace("00112233", "0011223A"));
        assertRejected(valid.replace("?port=65535", "?port=065535"));
        assertRejected(valid.replace("?port=65535", "?port=0"));
        assertRejected(valid.replace("?port=65535", "?port=65536"));
        assertRejected(valid.replace("?port=65535", "?port=+1"));
        assertRejected(valid.replace("?port=65535", "?foo=65535"));
        assertRejected(valid.replace("?port=65535", "?host=YQ&port=65535"));
        assertRejected(valid.replace("#", "&unknown=x#"));
        assertRejected(valid.replace("#", "&host=#"));
        assertRejected(valid.replace("#", "%23"));
        assertRejected(valid.substring(0, valid.indexOf('#')));
        assertRejected(valid + "#extra");
        assertRejected(valid + "A");
        assertRejected("\u00e9" + valid);
        assertRejected("a".repeat(PairingInvitation.MAX_URI_SIZE + 1));
    }

    /**
     * Verifies payload Host binding, alphabet, padding, and trailing bits are strict.
     */
    @Test
    public void rejectsMalformedOrMismatchedPayload() {
        String valid = QuicTestData.invitation(
                hostId, 47989, null, tokenId, secret, hostIdentity);
        int fragment = valid.indexOf('#') + 1;

        byte[] differentHost = hostId.clone();
        differentHost[15] ^= 1;
        String mismatch = QuicTestData.invitation(
                differentHost, 47989, null, tokenId, secret, hostIdentity);
        mismatch = mismatch.replace(
                QuicTestData.uuidText(differentHost),
                QuicTestData.uuidText(hostId));
        assertRejected(mismatch);

        assertRejected(valid.substring(0, fragment) + valid.substring(fragment) + "=");
        assertRejected(valid.substring(0, fragment) + "*" + valid.substring(fragment + 1));
        String nonCanonicalTrailingBits =
                valid.substring(0, valid.length() - 1) + "x";
        assertRejected(nonCanonicalTrailingBits);

        byte[] wrongFormatPayload = decodePayloadForTest(valid);
        wrongFormatPayload[0] = 2;
        assertRejected(valid.substring(0, fragment) + QuicTestData.base64Url(wrongFormatPayload));
    }

    /**
     * Verifies routing hints require canonical Base64url, strict UTF-8, and no controls.
     */
    @Test
    public void rejectsUnsafeHostHints() {
        assertRejected(QuicTestData.invitation(
                hostId,
                47989,
                QuicTestData.base64Url(new byte[]{(byte) 0xc3}),
                tokenId,
                secret,
                hostIdentity));
        assertRejected(QuicTestData.invitation(
                hostId,
                47989,
                QuicTestData.base64Url(new byte[]{'\n'}),
                tokenId,
                secret,
                hostIdentity));
        assertRejected(QuicTestData.invitation(
                hostId,
                47989,
                "YQ==",
                tokenId,
                secret,
                hostIdentity));
        assertRejected(QuicTestData.invitation(
                hostId,
                47989,
                "YR",
                tokenId,
                secret,
                hostIdentity));
        assertRejected(QuicTestData.invitation(
                hostId,
                47989,
                QuicTestData.base64Url(new byte[254]),
                tokenId,
                secret,
                hostIdentity));
    }

    private static void assertRejected(String uri) {
        assertThrows(IllegalArgumentException.class, () -> PairingInvitation.parse(uri));
    }

    private static byte[] decodePayloadForTest(String uri) {
        return java.util.Base64.getUrlDecoder().decode(
                uri.substring(uri.indexOf('#') + 1));
    }
}
