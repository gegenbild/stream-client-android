package com.limelight.nvstream.quic;

import java.security.PublicKey;

/**
 * Public, non-secret view of one non-exportable per-host Client Credential.
 */
public final class ClientCredential {
    private final String alias;
    private final CredentialScheme scheme;
    private final byte[] subjectPublicKeyInfo;
    private final byte[] digest;
    private final PublicKey publicKey;

    ClientCredential(
            String alias,
            CredentialScheme scheme,
            byte[] subjectPublicKeyInfo,
            PublicKey publicKey) {
        this.alias = alias;
        this.scheme = scheme;
        this.subjectPublicKeyInfo = subjectPublicKeyInfo.clone();
        this.digest = ClientProofTranscript.sha256(subjectPublicKeyInfo);
        this.publicKey = publicKey;
    }

    /**
     * Get the opaque Android Keystore alias.
     *
     * @return Alias.
     */
    public String getAlias() {
        return alias;
    }

    /**
     * Get the fixed protocol-v1 credential scheme.
     *
     * @return Credential scheme.
     */
    public CredentialScheme getScheme() {
        return scheme;
    }

    /**
     * Get the exact canonical DER SubjectPublicKeyInfo.
     *
     * @return Defensive SPKI copy.
     */
    public byte[] getSubjectPublicKeyInfo() {
        return subjectPublicKeyInfo.clone();
    }

    /**
     * Get SHA-256 over the exact canonical SPKI.
     *
     * @return Defensive digest copy.
     */
    public byte[] getDigest() {
        return digest.clone();
    }

    PublicKey getPublicKey() {
        return publicKey;
    }
}
