package com.limelight.nvstream.quic.transport

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import java.util.Base64

/**
 * Exercises exact Host certificate pinning without loading JNI.
 */
class HostCertificatePinVerifierTest {
    /**
     * Accepts one complete canonical DER certificate only under its exact SPKI digest.
     */
    @Test
    fun acceptsOnlyExactPinnedHostIdentity() {
        val certificate = certificateDer()
        val expectedCertificate = certificate.clone()
        val pin = HOST_SPKI_SHA256.clone()
        val expectedPin = pin.clone()

        assertEquals(
            QuicNativeStatus.SUCCESS,
            HostCertificatePinVerifier.verify(certificate, pin),
        )
        assertArrayEquals(expectedCertificate, certificate)
        assertArrayEquals(expectedPin, pin)

        val wrongPin = pin.clone()
        wrongPin[wrongPin.lastIndex] = (wrongPin.last() + 1).toByte()
        assertEquals(
            QuicNativeStatus.HOST_IDENTITY_MISMATCH,
            HostCertificatePinVerifier.verify(certificate, wrongPin),
        )
    }

    /**
     * Rejects malformed, non-exact, trailing, and over-budget certificate inputs uniformly.
     */
    @Test
    fun rejectsEveryNonCanonicalCertificateShape() {
        val certificate = certificateDer()
        val trailing = certificate + byteArrayOf(0)
        val truncated = certificate.copyOf(certificate.size - 1)

        assertEquals(
            QuicNativeStatus.TLS_FAILURE,
            HostCertificatePinVerifier.verify(ByteArray(0), HOST_SPKI_SHA256),
        )
        assertEquals(
            QuicNativeStatus.TLS_FAILURE,
            HostCertificatePinVerifier.verify(trailing, HOST_SPKI_SHA256),
        )
        assertEquals(
            QuicNativeStatus.TLS_FAILURE,
            HostCertificatePinVerifier.verify(truncated, HOST_SPKI_SHA256),
        )
        assertEquals(
            QuicNativeStatus.TLS_FAILURE,
            HostCertificatePinVerifier.verify(certificate, ByteArray(31)),
        )
        assertEquals(
            QuicNativeStatus.TLS_FAILURE,
            HostCertificatePinVerifier.verify(ByteArray(64 * 1024 + 1), HOST_SPKI_SHA256),
        )
    }

    private companion object {
        const val HOST_CERTIFICATE_BASE64 =
            "MIIBizCCATGgAwIBAgIUcENhaKMS2puWOdgml8Lu7+4L8TswCgYIKoZIzj0EAwIw" +
                "GzEZMBcGA1UEAwwQc3Vuc2hpbmUtbTAtaG9zdDAeFw0yNjA3MjkwMzA2NDRaFw0z" +
                "NjA3MjYwMzA2NDRaMBsxGTAXBgNVBAMMEHN1bnNoaW5lLW0wLWhvc3QwWTATBgcq" +
                "hkjOPQIBBggqhkjOPQMBBwNCAASpY6SdyrXQkBhmeebXwZONmGS2HUm81rRr1qZ6" +
                "YcQBf34HAyjV6uW9hf/fBlNHjR/mr3lV9bFgIytw+2GuElKso1MwUTAdBgNVHQ4E" +
                "FgQUVhLBH8xyfdfyY+jjFPzQw2+rbLUwHwYDVR0jBBgwFoAUVhLBH8xyfdfyY+jj" +
                "FPzQw2+rbLUwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiEA0vVq" +
                "63K3mAHaaZevmYZAgf96uyDM5SbfgdvEUQhWL3cCIGIBfavGEfwxUc+4WBN7rK+F" +
                "Av3oU09zg2WQXjN2VWhk"

        val HOST_SPKI_SHA256 =
            byteArrayOf(
                0xa8.toByte(),
                0x4f,
                0xb0.toByte(),
                0xbd.toByte(),
                0x80.toByte(),
                0x3c,
                0xb6.toByte(),
                0x70,
                0x1f,
                0xf8.toByte(),
                0xfa.toByte(),
                0xb5.toByte(),
                0xfc.toByte(),
                0x63,
                0x2b,
                0xa9.toByte(),
                0xff.toByte(),
                0x1b,
                0x57,
                0xb8.toByte(),
                0x12,
                0xa5.toByte(),
                0xf1.toByte(),
                0x15,
                0x63,
                0x79,
                0x4a,
                0x30,
                0x49,
                0x17,
                0x83.toByte(),
                0x77,
            )

        fun certificateDer(): ByteArray = Base64.getDecoder().decode(HOST_CERTIFICATE_BASE64)
    }
}
