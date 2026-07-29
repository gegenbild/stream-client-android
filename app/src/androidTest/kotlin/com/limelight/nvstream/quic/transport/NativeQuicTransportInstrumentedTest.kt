package com.limelight.nvstream.quic.transport

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Physical-device JNI loading and lifetime gate for the instance-owned QUIC transport.
 */
@RunWith(AndroidJUnit4::class)
class NativeQuicTransportInstrumentedTest {
    /**
     * Loads both native libraries, resolves the exact CallbackProxy ABI, and releases an unstarted
     * native context twice without a callback or use-after-free.
     */
    @Test
    fun nativeHandleCanBeCreatedAndReleased() {
        val transport =
            NativeQuicTransport(
                QuicTransportListener {
                    throw AssertionError("an unstarted native context must not emit events")
                },
            )

        assertTrue(transport.generation > 0)
        transport.close()
        transport.close()
    }

    /**
     * Opens and immediately releases several real MsQuic connection attempts to exercise the
     * callback-cookie and cleanup-worker overlap on a physical device.
     */
    @Test
    fun startAndImmediateReleaseDoesNotRaceNativeLifetime() {
        repeat(8) {
            val transport = NativeQuicTransport(QuicTransportListener { })
            assertTrue(
                transport.start(
                    QuicTransportConfig(
                        "127.0.0.1",
                        9,
                        QuicTransportProfile.PAIRING,
                        ByteArray(32),
                    ),
                ),
            )
            transport.close()
        }

        Thread.sleep(100)
    }

    /**
     * Forces more synchronous terminal starts than the native registry capacity. Every failed
     * start must retire its own lease, so a callback-less failure cannot exhaust future handles.
     */
    @Test
    fun synchronousStartFailureRetiresNativeRegistryLease() {
        val transports = ArrayList<NativeQuicTransport>()
        repeat(80) {
            val transport = NativeQuicTransport(QuicTransportListener { })
            transports += transport
            assertFalse(
                transport.start(
                    QuicTransportConfig(
                        "invalid\thost",
                        47989,
                        QuicTransportProfile.PAIRING,
                        ByteArray(32),
                    ),
                ),
            )
        }

        transports.forEach(NativeQuicTransport::close)
    }
}
