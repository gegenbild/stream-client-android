package com.limelight.nvstream.quic;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import org.junit.Test;

/**
 * Tests Java/native-independent Client Proof transcript parity with the common corpus.
 */
public class ClientProofTranscriptTest {
    /**
     * Verifies the exact common-c Pairing golden vector and its stable digest.
     */
    @Test
    public void buildsPairingGoldenVector() {
        byte[] actual = ClientProofTranscript.buildPairing(
                QuicTestData.pattern(32, 0x00),
                QuicTestData.pattern(16, 0x20),
                QuicTestData.pattern(32, 0x30),
                CredentialScheme.ECDSA_P256_SHA256,
                QuicTestData.pattern(32, 0x50),
                QuicTestData.pattern(32, 0x70));

        assertEquals(ClientProofTranscript.PAIRING_SIZE, actual.length);
        assertArrayEquals(QuicTestData.fromHex(QuicTestData.PAIRING_GOLDEN_HEX), actual);
        assertEquals(
                "9cbe9648e2b917ff5e4f3850f84ab4fa942d5bea663d1bdf1bc79e7afb38d9f0",
                QuicTestData.toHex(ClientProofTranscript.sha256(actual)));
    }

    /**
     * Verifies the exact common-c Streaming golden vector and unsigned u64 encoding.
     */
    @Test
    public void buildsStreamingGoldenVector() {
        byte[] actual = ClientProofTranscript.buildStreaming(
                QuicTestData.pattern(32, 0x90),
                QuicTestData.pattern(16, 0xb0),
                QuicTestData.pattern(32, 0xc0),
                QuicTestData.pattern(16, 0xe0),
                0x0102030405060708L,
                0x1112131415161718L,
                CredentialScheme.RSA2048_PKCS1_SHA256_COMPAT,
                QuicTestData.pattern(32, 0x00),
                QuicTestData.pattern(32, 0x20));

        assertEquals(ClientProofTranscript.STREAMING_SIZE, actual.length);
        assertArrayEquals(QuicTestData.fromHex(QuicTestData.STREAMING_GOLDEN_HEX), actual);
        assertEquals(
                "7edf83660b043b18256618af4b0805d5604e026c19aea21d47307cf2a87404e5",
                QuicTestData.toHex(ClientProofTranscript.sha256(actual)));
    }

    /**
     * Verifies length, null, and nonzero generation checks fail closed.
     */
    @Test
    public void rejectsMalformedTranscriptInputs() {
        byte[] bytes16 = new byte[16];
        byte[] bytes32 = new byte[32];
        assertThrows(IllegalArgumentException.class, () ->
                ClientProofTranscript.buildPairing(
                        new byte[31],
                        bytes16,
                        bytes32,
                        CredentialScheme.ECDSA_P256_SHA256,
                        bytes32,
                        bytes32));
        assertThrows(IllegalArgumentException.class, () ->
                ClientProofTranscript.buildPairing(
                        bytes32,
                        bytes16,
                        bytes32,
                        null,
                        bytes32,
                        bytes32));
        assertThrows(IllegalArgumentException.class, () ->
                ClientProofTranscript.buildStreaming(
                        bytes32,
                        bytes16,
                        bytes32,
                        bytes16,
                        0,
                        1,
                        CredentialScheme.ECDSA_P256_SHA256,
                        bytes32,
                        bytes32));
        assertThrows(IllegalArgumentException.class, () ->
                ClientProofTranscript.buildStreaming(
                        bytes32,
                        bytes16,
                        bytes32,
                        bytes16,
                        1,
                        0,
                        CredentialScheme.ECDSA_P256_SHA256,
                        bytes32,
                        bytes32));
        assertThrows(IllegalArgumentException.class, () ->
                ClientProofTranscript.hashAdmission(new byte[23], new byte[0]));
        assertThrows(IllegalArgumentException.class, () ->
                ClientProofTranscript.hashAdmission(new byte[24], null));
    }

    /**
     * Verifies admission hashing concatenates the exact envelope and payload without a preface.
     */
    @Test
    public void hashesExactAdmissionBytes() {
        byte[] envelope = QuicTestData.pattern(24, 1);
        byte[] payload = QuicTestData.pattern(37, 0x80);
        byte[] complete = new byte[envelope.length + payload.length];
        System.arraycopy(envelope, 0, complete, 0, envelope.length);
        System.arraycopy(payload, 0, complete, envelope.length, payload.length);
        assertArrayEquals(
                ClientProofTranscript.sha256(complete),
                ClientProofTranscript.hashAdmission(envelope, payload));
    }
}
