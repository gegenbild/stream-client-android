package com.limelight.nvstream.quic;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Exact protocol-v1 exporter-bound Client Proof transcript builder.
 */
public final class ClientProofTranscript {
    /**
     * Regular TLS exporter label copied synchronously after handshake completion.
     */
    public static final String TLS_EXPORTER_LABEL = "EXPORTER-Sunshine-Client-Auth-v1";

    /**
     * Exact Pairing Proof transcript size.
     */
    public static final int PAIRING_SIZE = 190;

    /**
     * Exact Streaming Proof transcript size.
     */
    public static final int STREAMING_SIZE = 226;

    private static final byte PROOF_FORMAT = 1;
    private static final byte PROTOCOL_MAJOR = 1;
    private static final short PROTOCOL_MINOR = 1;
    private static final byte[] PAIRING_CONTEXT =
            "Sunshine-Pairing-Proof-v1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] STREAMING_CONTEXT =
            "Sunshine-Streaming-Proof-v1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] PAIRING_ALPN =
            "sunshine-pair/1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] STREAMING_ALPN =
            "sunshine-stream/1".getBytes(StandardCharsets.US_ASCII);

    private ClientProofTranscript() {
    }

    /**
     * Build the exact 190-byte Pairing Proof signature input.
     *
     * @param exporter Regular 32-byte TLS exporter.
     * @param hostId Invitation Host ID.
     * @param hostIdentity Expected Host SPKI SHA-256 pin.
     * @param credentialScheme Candidate credential scheme.
     * @param credentialDigest SHA-256 of the exact canonical candidate SPKI.
     * @param admissionHash SHA-256 of the complete canonical PAIR_REQUEST envelope and payload.
     * @return Exact transcript bytes.
     */
    public static byte[] buildPairing(
            byte[] exporter,
            byte[] hostId,
            byte[] hostIdentity,
            CredentialScheme credentialScheme,
            byte[] credentialDigest,
            byte[] admissionHash) {
        requireLength(exporter, 32, "exporter");
        requireLength(hostId, 16, "hostId");
        requireLength(hostIdentity, 32, "hostIdentity");
        if (credentialScheme == null) {
            throw new IllegalArgumentException("credentialScheme is required");
        }
        requireLength(credentialDigest, 32, "credentialDigest");
        requireLength(admissionHash, 32, "admissionHash");

        ByteBuffer transcript = ByteBuffer.allocate(PAIRING_SIZE).order(ByteOrder.BIG_ENDIAN);
        transcript.put(PAIRING_CONTEXT);
        transcript.put(PROOF_FORMAT);
        transcript.put(exporter);
        transcript.put((byte) PAIRING_ALPN.length);
        transcript.put(PAIRING_ALPN);
        transcript.put(PROTOCOL_MAJOR);
        transcript.putShort(PROTOCOL_MINOR);
        transcript.put(hostId);
        transcript.put(hostIdentity);
        transcript.put((byte) credentialScheme.getWireValue());
        transcript.put(credentialDigest);
        transcript.put(admissionHash);
        requireComplete(transcript, PAIRING_SIZE);
        return transcript.array();
    }

    /**
     * Build the exact 226-byte Streaming Proof signature input.
     *
     * @param exporter Regular 32-byte TLS exporter.
     * @param hostId Durable Host ID.
     * @param hostIdentity Expected Host SPKI SHA-256 pin.
     * @param principalId Host-assigned Client Principal ID.
     * @param credentialEpoch Nonzero credential epoch.
     * @param observedAuthorizationGeneration Nonzero last observed authorization generation.
     * @param credentialScheme Stored credential scheme.
     * @param credentialDigest SHA-256 of the exact canonical stored credential SPKI.
     * @param admissionHash SHA-256 of the complete canonical CLIENT_HELLO envelope and payload.
     * @return Exact transcript bytes.
     */
    public static byte[] buildStreaming(
            byte[] exporter,
            byte[] hostId,
            byte[] hostIdentity,
            byte[] principalId,
            long credentialEpoch,
            long observedAuthorizationGeneration,
            CredentialScheme credentialScheme,
            byte[] credentialDigest,
            byte[] admissionHash) {
        return buildStreaming(PROTOCOL_MINOR, exporter, hostId, hostIdentity, principalId, credentialEpoch,
                observedAuthorizationGeneration, credentialScheme, credentialDigest, admissionHash);
    }

    public static byte[] buildStreaming(
            int minor,
            byte[] exporter,
            byte[] hostId,
            byte[] hostIdentity,
            byte[] principalId,
            long credentialEpoch,
            long observedAuthorizationGeneration,
            CredentialScheme credentialScheme,
            byte[] credentialDigest,
            byte[] admissionHash) {
        if (minor != 1 && minor != 2) {
            throw new IllegalArgumentException("Unsupported Streaming minor");
        }
        requireLength(exporter, 32, "exporter");
        requireLength(hostId, 16, "hostId");
        requireLength(hostIdentity, 32, "hostIdentity");
        requireLength(principalId, 16, "principalId");
        if (credentialEpoch == 0) {
            throw new IllegalArgumentException("credentialEpoch must be nonzero");
        }
        if (observedAuthorizationGeneration == 0) {
            throw new IllegalArgumentException("observedAuthorizationGeneration must be nonzero");
        }
        if (credentialScheme == null) {
            throw new IllegalArgumentException("credentialScheme is required");
        }
        requireLength(credentialDigest, 32, "credentialDigest");
        requireLength(admissionHash, 32, "admissionHash");

        ByteBuffer transcript = ByteBuffer.allocate(STREAMING_SIZE).order(ByteOrder.BIG_ENDIAN);
        transcript.put(STREAMING_CONTEXT);
        transcript.put(PROOF_FORMAT);
        transcript.put(exporter);
        transcript.put((byte) STREAMING_ALPN.length);
        transcript.put(STREAMING_ALPN);
        transcript.put(PROTOCOL_MAJOR);
        transcript.putShort((short) minor);
        transcript.put(hostId);
        transcript.put(hostIdentity);
        transcript.put(principalId);
        transcript.putLong(credentialEpoch);
        transcript.putLong(observedAuthorizationGeneration);
        transcript.put((byte) credentialScheme.getWireValue());
        transcript.put(credentialDigest);
        transcript.put(admissionHash);
        requireComplete(transcript, STREAMING_SIZE);
        return transcript.array();
    }

    /**
     * Hash the exact canonical request envelope followed by its complete payload.
     *
     * @param canonicalEnvelope Exact 24-byte request envelope.
     * @param canonicalPayload Complete canonical payload.
     * @return SHA-256 admission hash.
     */
    public static byte[] hashAdmission(byte[] canonicalEnvelope, byte[] canonicalPayload) {
        requireLength(canonicalEnvelope, 24, "canonicalEnvelope");
        if (canonicalPayload == null) {
            throw new IllegalArgumentException("canonicalPayload is required");
        }

        MessageDigest digest = sha256Digest();
        digest.update(canonicalEnvelope);
        digest.update(canonicalPayload);
        return digest.digest();
    }

    /**
     * Compute SHA-256 over one complete value.
     *
     * @param value Bytes to hash.
     * @return SHA-256 digest.
     */
    public static byte[] sha256(byte[] value) {
        if (value == null) {
            throw new IllegalArgumentException("value is required");
        }
        return sha256Digest().digest(value);
    }

    static void requireLength(byte[] value, int expectedLength, String name) {
        if (value == null || value.length != expectedLength) {
            throw new IllegalArgumentException(
                    name + " must contain exactly " + expectedLength + " bytes");
        }
    }

    private static MessageDigest sha256Digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError("Every Android runtime must provide SHA-256", e);
        }
    }

    private static void requireComplete(ByteBuffer transcript, int expectedSize) {
        if (transcript.position() != expectedSize) {
            throw new AssertionError("Client Proof transcript size invariant failed");
        }
    }
}
