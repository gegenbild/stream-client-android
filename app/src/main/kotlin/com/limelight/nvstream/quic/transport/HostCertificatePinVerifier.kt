package com.limelight.nvstream.quic.transport

import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Arrays

/**
 * Verifies one exact DER Host certificate against its paired SPKI SHA-256 pin.
 *
 * <p>The platform X.509 provider is used only as a bounded DER/SPKI decoder. Platform trust,
 * names, validity dates, and certificate-chain state are deliberately not authorization inputs:
 * protocol v1 authenticates the exact Host key recorded by the invitation or pairing store.
 */
internal object HostCertificatePinVerifier {
    /**
     * Parse and verify one portable Host certificate.
     *
     * @param certificateDer Complete canonical DER encoding supplied by MsQuic.
     * @param expectedSpkiSha256 Exact 32-byte paired Host SPKI digest.
     * @return A stable [QuicNativeStatus] result.
     */
    fun verify(
        certificateDer: ByteArray,
        expectedSpkiSha256: ByteArray,
    ): Int {
        if (
            certificateDer.isEmpty() ||
            certificateDer.size > MAX_CERTIFICATE_BYTES ||
            expectedSpkiSha256.size != SHA256_BYTES
        ) {
            return QuicNativeStatus.TLS_FAILURE
        }

        var canonicalCertificate: ByteArray? = null
        var subjectPublicKeyInfo: ByteArray? = null
        var observedDigest: ByteArray? = null
        return try {
            val input = ByteArrayInputStream(certificateDer)
            val certificate =
                CertificateFactory
                    .getInstance("X.509")
                    .generateCertificate(input) as? X509Certificate
                    ?: return QuicNativeStatus.TLS_FAILURE
            if (input.available() != 0) {
                return QuicNativeStatus.TLS_FAILURE
            }

            val canonical = certificate.encoded
            canonicalCertificate = canonical
            if (!MessageDigest.isEqual(canonical, certificateDer)) {
                return QuicNativeStatus.TLS_FAILURE
            }

            val encodedSpki = certificate.publicKey.encoded
            subjectPublicKeyInfo = encodedSpki
            if (
                encodedSpki.isEmpty() ||
                encodedSpki.size > MAX_SPKI_BYTES
            ) {
                return QuicNativeStatus.TLS_FAILURE
            }
            val digest =
                MessageDigest
                    .getInstance(SHA256_ALGORITHM)
                    .digest(encodedSpki)
            observedDigest = digest
            if (MessageDigest.isEqual(digest, expectedSpkiSha256)) {
                QuicNativeStatus.SUCCESS
            } else {
                QuicNativeStatus.HOST_IDENTITY_MISMATCH
            }
        } catch (_: Exception) {
            QuicNativeStatus.TLS_FAILURE
        } finally {
            canonicalCertificate?.let { Arrays.fill(it, 0.toByte()) }
            subjectPublicKeyInfo?.let { Arrays.fill(it, 0.toByte()) }
            observedDigest?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    private const val SHA256_ALGORITHM = "SHA-256"
    private const val SHA256_BYTES = 32
    private const val MAX_CERTIFICATE_BYTES = 64 * 1024
    private const val MAX_SPKI_BYTES = 8 * 1024
}
