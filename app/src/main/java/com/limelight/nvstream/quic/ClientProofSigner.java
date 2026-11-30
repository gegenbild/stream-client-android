package com.limelight.nvstream.quic;

import com.limelight.nvstream.jni.ProtocolV1Bridge;

/**
 * Constructs and signs protocol-v1 Pairing and Streaming Client Proofs.
 *
 * <p>This class is synchronous. A connection adapter must copy the regular TLS exporter in its
 * native connected callback, then call these methods on a bounded credential worker.
 */
public final class ClientProofSigner {
    private final ClientCredentialManager credentialManager;

    /**
     * Create a proof signer.
     *
     * @param credentialManager Android Keystore credential manager.
     */
    public ClientProofSigner(ClientCredentialManager credentialManager) {
        if (credentialManager == null) {
            throw new IllegalArgumentException("credentialManager is required");
        }
        this.credentialManager = credentialManager;
    }

    /**
     * Sign a Pairing Proof bound to one invitation and canonical PAIR_REQUEST.
     *
     * @param invitation Fully validated pairing invitation.
     * @param credential Per-Host candidate credential.
     * @param exporter Regular TLS exporter.
     * @param admissionHash Canonical PAIR_REQUEST admission hash.
     * @return Complete Pairing CLIENT_PROOF fields.
     * @throws java.security.GeneralSecurityException If signing or credential validation fails.
     */
    public PairingProof signPairing(
            PairingInvitation invitation,
            ClientCredential credential,
            byte[] exporter,
            byte[] admissionHash) throws java.security.GeneralSecurityException {
        if (invitation == null) {
            throw new IllegalArgumentException("invitation is required");
        }
        return signPairing(
                invitation.getHostId(),
                invitation.getHostIdentity(),
                credential,
                exporter,
                admissionHash);
    }

    /**
     * Sign a Pairing Proof from an immutable invitation identity snapshot.
     *
     * <p>This overload lets asynchronous callers avoid retaining the invitation object, which owns
     * the one-time pairing secret, while a Keystore operation is queued.
     *
     * @param hostId Exact invitation Host ID.
     * @param hostIdentity Exact invitation Host Identity pin.
     * @param credential Per-Host candidate credential.
     * @param exporter Regular TLS exporter.
     * @param admissionHash Canonical PAIR_REQUEST admission hash.
     * @return Complete Pairing CLIENT_PROOF fields.
     * @throws java.security.GeneralSecurityException If signing or credential validation fails.
     */
    public PairingProof signPairing(
            byte[] hostId,
            byte[] hostIdentity,
            ClientCredential credential,
            byte[] exporter,
            byte[] admissionHash) throws java.security.GeneralSecurityException {
        ClientProofTranscript.requireLength(hostId, 16, "hostId");
        ClientProofTranscript.requireLength(hostIdentity, 32, "hostIdentity");
        if (credential == null) {
            throw new IllegalArgumentException("credential is required");
        }
        String expectedAlias =
                ClientCredentialManager.aliasFor(
                        hostId, hostIdentity);
        if (!expectedAlias.equals(credential.getAlias())) {
            throw new java.security.GeneralSecurityException(
                    "Pairing credential belongs to a different Host");
        }

        byte[] transcript = ProtocolV1Bridge.buildPairingProofTranscript(
                exporter,
                hostId,
                hostIdentity,
                credential.getScheme(),
                credential.getDigest(),
                admissionHash);
        try {
            byte[] signature = credentialManager.sign(credential, transcript);
            return new PairingProof(
                    credential.getScheme(),
                    credential.getSubjectPublicKeyInfo(),
                    admissionHash,
                    signature);
        } finally {
            java.util.Arrays.fill(transcript, (byte) 0);
        }
    }

    /**
     * Sign a Streaming Proof bound to one durable Host binding and canonical CLIENT_HELLO.
     *
     * @param binding Durable Host binding.
     * @param exporter Regular TLS exporter.
     * @param admissionHash Canonical CLIENT_HELLO admission hash.
     * @return Complete Streaming CLIENT_PROOF fields.
     * @throws java.security.GeneralSecurityException If the durable credential is unavailable or
     *                                                signing fails.
     */
    public StreamingProof signStreaming(
            HostSecurityBinding binding,
            byte[] exporter,
            byte[] admissionHash) throws java.security.GeneralSecurityException {
        return signStreaming(binding, exporter, admissionHash, 1);
    }

    public StreamingProof signStreaming(
            HostSecurityBinding binding,
            byte[] exporter,
            byte[] admissionHash,
            int minor) throws java.security.GeneralSecurityException {
        if (binding == null) {
            throw new IllegalArgumentException("binding is required");
        }
        ClientCredential credential = credentialManager.load(binding);
        byte[] transcript = ProtocolV1Bridge.buildStreamingProofTranscript(
                minor, exporter,
                binding.getHostId(),
                binding.getHostIdentity(),
                binding.getPrincipalId(),
                binding.getCredentialEpoch(),
                binding.getObservedAuthorizationGeneration(),
                binding.getCredentialScheme(),
                binding.getCredentialDigest(),
                admissionHash);
        try {
            byte[] signature = credentialManager.sign(credential, transcript);
            return new StreamingProof(
                    binding.getCredentialScheme(),
                    binding.getPrincipalId(),
                    binding.getCredentialEpoch(),
                    binding.getObservedAuthorizationGeneration(),
                    admissionHash,
                    signature);
        } finally {
            java.util.Arrays.fill(transcript, (byte) 0);
        }
    }

    /**
     * Complete Pairing CLIENT_PROOF payload values.
     */
    public static final class PairingProof {
        private final CredentialScheme credentialScheme;
        private final byte[] credentialSpki;
        private final byte[] admissionHash;
        private final byte[] signature;

        private PairingProof(
                CredentialScheme credentialScheme,
                byte[] credentialSpki,
                byte[] admissionHash,
                byte[] signature) {
            ClientProofTranscript.requireLength(admissionHash, 32, "admissionHash");
            this.credentialScheme = credentialScheme;
            this.credentialSpki = credentialSpki.clone();
            this.admissionHash = admissionHash.clone();
            this.signature = signature.clone();
        }

        /**
         * Get the candidate credential scheme.
         *
         * @return Credential scheme.
         */
        public CredentialScheme getCredentialScheme() {
            return credentialScheme;
        }

        /**
         * Get the exact canonical candidate SPKI.
         *
         * @return Defensive SPKI copy.
         */
        public byte[] getCredentialSpki() {
            return credentialSpki.clone();
        }

        /**
         * Get the bound admission hash.
         *
         * @return Defensive hash copy.
         */
        public byte[] getAdmissionHash() {
            return admissionHash.clone();
        }

        /**
         * Get the scheme-bound proof signature.
         *
         * @return Defensive signature copy.
         */
        public byte[] getSignature() {
            return signature.clone();
        }

        /**
         * Encode the canonical shared-codec Pairing CLIENT_PROOF payload.
         *
         * @return Canonical TLV payload.
         */
        public byte[] encodePayload() {
            return ProtocolV1Bridge.encodePairingClientProof(
                    credentialScheme, credentialSpki, admissionHash, signature);
        }
    }

    /**
     * Complete Streaming CLIENT_PROOF payload values.
     */
    public static final class StreamingProof {
        private final CredentialScheme credentialScheme;
        private final byte[] principalId;
        private final long credentialEpoch;
        private final long observedAuthorizationGeneration;
        private final byte[] admissionHash;
        private final byte[] signature;

        private StreamingProof(
                CredentialScheme credentialScheme,
                byte[] principalId,
                long credentialEpoch,
                long observedAuthorizationGeneration,
                byte[] admissionHash,
                byte[] signature) {
            ClientProofTranscript.requireLength(principalId, 16, "principalId");
            ClientProofTranscript.requireLength(admissionHash, 32, "admissionHash");
            this.credentialScheme = credentialScheme;
            this.principalId = principalId.clone();
            this.credentialEpoch = credentialEpoch;
            this.observedAuthorizationGeneration = observedAuthorizationGeneration;
            this.admissionHash = admissionHash.clone();
            this.signature = signature.clone();
        }

        /**
         * Get the claimed Host-local Principal selector.
         *
         * @return Defensive Principal ID copy.
         */
        public byte[] getPrincipalId() {
            return principalId.clone();
        }

        /**
         * Get unsigned credential epoch bits.
         *
         * @return Credential epoch.
         */
        public long getCredentialEpoch() {
            return credentialEpoch;
        }

        /**
         * Get unsigned observed authorization generation bits.
         *
         * @return Authorization generation.
         */
        public long getObservedAuthorizationGeneration() {
            return observedAuthorizationGeneration;
        }

        /**
         * Get the bound admission hash.
         *
         * @return Defensive hash copy.
         */
        public byte[] getAdmissionHash() {
            return admissionHash.clone();
        }

        /**
         * Get the scheme-bound proof signature.
         *
         * @return Defensive signature copy.
         */
        public byte[] getSignature() {
            return signature.clone();
        }

        /**
         * Encode the canonical shared-codec Streaming CLIENT_PROOF payload.
         *
         * @return Canonical TLV payload.
         */
        public byte[] encodePayload() {
            return ProtocolV1Bridge.encodeStreamingClientProof(
                    principalId,
                    credentialEpoch,
                    observedAuthorizationGeneration,
                    admissionHash,
                    signature,
                    credentialScheme);
        }
    }
}
