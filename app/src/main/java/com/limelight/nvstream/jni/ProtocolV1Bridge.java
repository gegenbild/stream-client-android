package com.limelight.nvstream.jni;

import com.limelight.nvstream.quic.CredentialScheme;

/**
 * JNI bridge to the shared protocol-v1 canonical wire codec.
 *
 * <p>The native moonlight-common-c implementation is the production source of truth. Java
 * builders remain an independently tested oracle for parity checks.
 */
public final class ProtocolV1Bridge {
    static {
        System.loadLibrary("moonlight-core");
    }

    private ProtocolV1Bridge() {
    }

    /**
     * Build the exact Pairing Proof transcript in the shared native codec.
     *
     * @param exporter Regular TLS exporter.
     * @param hostId Host ID.
     * @param hostIdentity Expected Host Identity pin.
     * @param scheme Candidate credential scheme.
     * @param credentialDigest Exact credential SPKI digest.
     * @param admissionHash Canonical PAIR_REQUEST admission hash.
     * @return Exact 190-byte transcript.
     */
    public static byte[] buildPairingProofTranscript(
            byte[] exporter,
            byte[] hostId,
            byte[] hostIdentity,
            CredentialScheme scheme,
            byte[] credentialDigest,
            byte[] admissionHash) {
        requireScheme(scheme);
        return nativeBuildPairingProofTranscript(
                exporter,
                hostId,
                hostIdentity,
                scheme.getWireValue(),
                credentialDigest,
                admissionHash);
    }

    /**
     * Build the exact Streaming Proof transcript in the shared native codec.
     *
     * @param exporter Regular TLS exporter.
     * @param hostId Host ID.
     * @param hostIdentity Expected Host Identity pin.
     * @param principalId Host-local Client Principal ID.
     * @param credentialEpoch Nonzero unsigned credential epoch bits.
     * @param authorizationGeneration Nonzero unsigned observed authorization generation bits.
     * @param scheme Stored credential scheme.
     * @param credentialDigest Exact credential SPKI digest.
     * @param admissionHash Canonical CLIENT_HELLO admission hash.
     * @return Exact 226-byte transcript.
     */
    public static byte[] buildStreamingProofTranscript(
            byte[] exporter,
            byte[] hostId,
            byte[] hostIdentity,
            byte[] principalId,
            long credentialEpoch,
            long authorizationGeneration,
            CredentialScheme scheme,
            byte[] credentialDigest,
            byte[] admissionHash) {
        requireScheme(scheme);
        return nativeBuildStreamingProofTranscript(
                exporter,
                hostId,
                hostIdentity,
                principalId,
                credentialEpoch,
                authorizationGeneration,
                scheme.getWireValue(),
                credentialDigest,
                admissionHash);
    }

    /**
     * Encode a canonical Pairing CLIENT_PROOF request payload.
     *
     * @param scheme Candidate credential scheme.
     * @param credentialSpki Exact canonical candidate SPKI.
     * @param admissionHash Bound canonical PAIR_REQUEST hash.
     * @param signature Scheme-bound proof signature.
     * @return Canonical TLV payload.
     */
    public static byte[] encodePairingClientProof(
            CredentialScheme scheme,
            byte[] credentialSpki,
            byte[] admissionHash,
            byte[] signature) {
        requireScheme(scheme);
        return nativeEncodePairingClientProof(
                scheme.getWireValue(), credentialSpki, admissionHash, signature);
    }

    /**
     * Encode a canonical Streaming CLIENT_PROOF request payload.
     *
     * @param principalId Host-local Client Principal ID.
     * @param credentialEpoch Nonzero unsigned credential epoch bits.
     * @param authorizationGeneration Nonzero unsigned observed authorization generation bits.
     * @param admissionHash Bound canonical CLIENT_HELLO hash.
     * @param signature Scheme-bound proof signature.
     * @param scheme Stored credential scheme used only to validate signature representation.
     * @return Canonical TLV payload.
     */
    public static byte[] encodeStreamingClientProof(
            byte[] principalId,
            long credentialEpoch,
            long authorizationGeneration,
            byte[] admissionHash,
            byte[] signature,
            CredentialScheme scheme) {
        requireScheme(scheme);
        return nativeEncodeStreamingClientProof(
                principalId,
                credentialEpoch,
                authorizationGeneration,
                admissionHash,
                signature,
                scheme.getWireValue());
    }

    /**
     * Require native acceptance of one exact canonical credential SPKI.
     *
     * @param scheme Fixed credential scheme.
     * @param credentialSpki Complete DER SubjectPublicKeyInfo.
     */
    public static void validateCredentialSpki(
            CredentialScheme scheme,
            byte[] credentialSpki) {
        requireScheme(scheme);
        nativeValidateCredentialSpki(scheme.getWireValue(), credentialSpki);
    }

    /**
     * Require native acceptance of one scheme-bound proof signature representation.
     *
     * @param scheme Fixed credential scheme.
     * @param signature Complete proof signature.
     */
    public static void validateProofSignature(
            CredentialScheme scheme,
            byte[] signature) {
        requireScheme(scheme);
        nativeValidateProofSignature(scheme.getWireValue(), signature);
    }

    private static void requireScheme(CredentialScheme scheme) {
        if (scheme == null) {
            throw new IllegalArgumentException("scheme is required");
        }
    }

    private static native byte[] nativeBuildPairingProofTranscript(
            byte[] exporter,
            byte[] hostId,
            byte[] hostIdentity,
            int scheme,
            byte[] credentialDigest,
            byte[] admissionHash);

    private static native byte[] nativeBuildStreamingProofTranscript(
            byte[] exporter,
            byte[] hostId,
            byte[] hostIdentity,
            byte[] principalId,
            long credentialEpoch,
            long authorizationGeneration,
            int scheme,
            byte[] credentialDigest,
            byte[] admissionHash);

    private static native byte[] nativeEncodePairingClientProof(
            int scheme,
            byte[] credentialSpki,
            byte[] admissionHash,
            byte[] signature);

    private static native byte[] nativeEncodeStreamingClientProof(
            byte[] principalId,
            long credentialEpoch,
            long authorizationGeneration,
            byte[] admissionHash,
            byte[] signature,
            int scheme);

    private static native void nativeValidateCredentialSpki(
            int scheme,
            byte[] credentialSpki);

    private static native void nativeValidateProofSignature(
            int scheme,
            byte[] signature);
}
