package com.limelight.nvstream.quic;

/**
 * Signature scheme fixed to a per-host protocol-v1 client credential.
 */
public enum CredentialScheme {
    /**
     * P-256 ECDSA with SHA-256 and strict low-S DER signatures.
     */
    ECDSA_P256_SHA256(1, 91, "SHA256withECDSA"),

    /**
     * Android 5.x compatibility scheme using RSA-2048 PKCS #1 v1.5 with SHA-256.
     */
    RSA2048_PKCS1_SHA256_COMPAT(2, 294, "SHA256withRSA");

    private final int wireValue;
    private final int subjectPublicKeyInfoSize;
    private final String signatureAlgorithm;

    CredentialScheme(int wireValue, int subjectPublicKeyInfoSize, String signatureAlgorithm) {
        this.wireValue = wireValue;
        this.subjectPublicKeyInfoSize = subjectPublicKeyInfoSize;
        this.signatureAlgorithm = signatureAlgorithm;
    }

    /**
     * Get the exact protocol-v1 integer value.
     *
     * @return Wire value.
     */
    public int getWireValue() {
        return wireValue;
    }

    /**
     * Get the exact canonical SubjectPublicKeyInfo size for this scheme.
     *
     * @return DER SubjectPublicKeyInfo size in bytes.
     */
    public int getSubjectPublicKeyInfoSize() {
        return subjectPublicKeyInfoSize;
    }

    /**
     * Get the JCA signing algorithm.
     *
     * @return JCA signature algorithm name.
     */
    public String getSignatureAlgorithm() {
        return signatureAlgorithm;
    }

    /**
     * Parse an exact protocol-v1 credential scheme.
     *
     * @param wireValue Wire integer.
     * @return Matching credential scheme.
     * @throws IllegalArgumentException If the value is not defined by protocol v1.
     */
    public static CredentialScheme fromWireValue(int wireValue) {
        for (CredentialScheme scheme : values()) {
            if (scheme.wireValue == wireValue) {
                return scheme;
            }
        }

        throw new IllegalArgumentException("Unknown client credential scheme: " + wireValue);
    }

    /**
     * Select the mandatory protocol-v1 scheme for an Android API level.
     *
     * @param sdkInt Android API level.
     * @return P-256 on API 23 and later, otherwise the API 21/22 RSA compatibility scheme.
     * @throws IllegalArgumentException If the API level is below Artemis's minimum.
     */
    public static CredentialScheme forAndroidApi(int sdkInt) {
        if (sdkInt < 21) {
            throw new IllegalArgumentException("Protocol v1 requires Android API 21 or newer");
        }

        return sdkInt >= 23 ? ECDSA_P256_SHA256 : RSA2048_PKCS1_SHA256_COMPAT;
    }
}
