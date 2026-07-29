package com.limelight.nvstream.jni;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.fail;

import androidx.test.ext.junit.runners.AndroidJUnit4;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/**
 * Physical-device coverage for canonical post-READY protocol-v1 Control frame encoding.
 */
@RunWith(AndroidJUnit4.class)
public final class ProtocolV1BridgeInstrumentedTest {
    private static final int[] ALLOWED_REQUEST_TYPES = {
            ProtocolV1Bridge.MESSAGE_PING,
            ProtocolV1Bridge.MESSAGE_GET_HOST_INFO,
            ProtocolV1Bridge.MESSAGE_GET_APP_LIST,
            ProtocolV1Bridge.MESSAGE_LIST_APPLICATION_INSTANCES,
            ProtocolV1Bridge.MESSAGE_START_APPLICATION,
            ProtocolV1Bridge.MESSAGE_STOP_APPLICATION,
            ProtocolV1Bridge.MESSAGE_ATTACH_APPLICATION,
            ProtocolV1Bridge.MESSAGE_DETACH_APPLICATION,
            ProtocolV1Bridge.MESSAGE_START_SESSION,
            ProtocolV1Bridge.MESSAGE_SESSION_READY,
            ProtocolV1Bridge.MESSAGE_STOP_SESSION,
            ProtocolV1Bridge.MESSAGE_MEDIA_EPOCH_READY,
            ProtocolV1Bridge.MESSAGE_REQUEST_IDR,
    };

    private static final int[] REJECTED_REQUEST_TYPES = {
            0x0000,
            0x0001,
            0x0003,
            0x0004,
            0x0100,
            0x0302,
            0x0323,
            0x0330,
            0x0333,
            0x0400,
            0x0500,
            0xffff,
            0x10000,
            -1,
    };

    /**
     * Verifies the exact post-READY Client request allowlist and excluded lane/direction types.
     */
    @Test
    public void requestTypeAllowlistIsExact() {
        for (int messageType : ALLOWED_REQUEST_TYPES) {
            byte[] encoded = ProtocolV1Bridge.encodePostReadyControlRequest(
                    messageType,
                    3,
                    new byte[0]);
            assertEquals(24, encoded.length);
            assertEquals(messageType, unsignedShort(encoded, 4));
            assertEquals(0, unsignedShort(encoded, 6));
        }

        for (int messageType : REJECTED_REQUEST_TYPES) {
            expectIllegalArgument(
                    () -> ProtocolV1Bridge.encodePostReadyControlRequest(
                            messageType,
                            3,
                            new byte[0]));
        }
    }

    /**
     * Verifies Client and Host requests use independent correlation identifier namespaces.
     */
    @Test
    public void correlationNamespacesAreDirectionLocal() {
        long[] rejected = {Long.MIN_VALUE, -1, 0, 1, 2};
        for (long correlationId : rejected) {
            expectIllegalArgument(
                    () -> ProtocolV1Bridge.encodePostReadyControlRequest(
                            ProtocolV1Bridge.MESSAGE_GET_HOST_INFO,
                            correlationId,
                            new byte[0]));
        }
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyPingResponse(0, new byte[0]));

        assertEquals(
                3,
                longAt(
                        ProtocolV1Bridge.encodePostReadyControlRequest(
                                ProtocolV1Bridge.MESSAGE_GET_HOST_INFO,
                                3,
                                new byte[0]),
                        16));
        assertEquals(
                1,
                longAt(
                        ProtocolV1Bridge.encodePostReadyPingResponse(
                                1,
                                new byte[0]),
                        16));
        assertEquals(
                2,
                longAt(
                        ProtocolV1Bridge.encodePostReadyPingResponse(
                                2,
                                new byte[0]),
                        16));
        assertEquals(
                Long.MIN_VALUE,
                longAt(
                        ProtocolV1Bridge.encodePostReadyPingResponse(
                                Long.MIN_VALUE,
                                new byte[0]),
                        16));
    }

    /**
     * Verifies canonical envelope bytes, payload ownership, and absence of a lane preface.
     */
    @Test
    public void requestEncodingIsCanonicalAndOwnsPayload() {
        byte[] payload = tlv(1, new byte[]{0x10, 0x20, 0x30, 0x40});
        byte[] expected = {
                0x53, 0x51, 0x4d, 0x31,
                0x02, 0x01,
                0x00, 0x00,
                0x00, 0x00, 0x00, 0x0c,
                0x00, 0x00, 0x00, 0x00,
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                0x00, 0x01, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x04,
                0x10, 0x20, 0x30, 0x40,
        };
        byte[] encoded = ProtocolV1Bridge.encodePostReadyControlRequest(
                ProtocolV1Bridge.MESSAGE_GET_APP_LIST,
                0x0102030405060708L,
                payload);

        assertArrayEquals(expected, encoded);
        Arrays.fill(payload, (byte) 0x7f);
        assertArrayEquals(expected, encoded);
    }

    /**
     * Verifies zero, exact 64-KiB, oversized, null, and malformed TLV payload boundaries.
     */
    @Test
    public void requestPayloadBoundaryAndCanonicalTlvAreEnforced() {
        byte[] empty = ProtocolV1Bridge.encodePostReadyControlRequest(
                ProtocolV1Bridge.MESSAGE_GET_HOST_INFO,
                3,
                new byte[0]);
        assertEquals(24, empty.length);

        byte[] maximum = maximumCanonicalPayload(65536);
        byte[] maximumFrame = ProtocolV1Bridge.encodePostReadyControlRequest(
                ProtocolV1Bridge.MESSAGE_START_APPLICATION,
                4,
                maximum);
        assertEquals(65560, maximumFrame.length);
        assertEquals(65536, intAt(maximumFrame, 8));
        assertArrayEquals(
                maximum,
                Arrays.copyOfRange(maximumFrame, 24, maximumFrame.length));

        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyControlRequest(
                        ProtocolV1Bridge.MESSAGE_START_APPLICATION,
                        4,
                        maximumCanonicalPayload(65537)));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyControlRequest(
                        ProtocolV1Bridge.MESSAGE_GET_HOST_INFO,
                        4,
                        null));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyControlRequest(
                        ProtocolV1Bridge.MESSAGE_GET_APP_LIST,
                        4,
                        new byte[]{0x00}));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyControlRequest(
                        ProtocolV1Bridge.MESSAGE_GET_APP_LIST,
                        4,
                        malformedLengthTlv()));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyControlRequest(
                        ProtocolV1Bridge.MESSAGE_GET_APP_LIST,
                        4,
                        descendingTlv()));
    }

    /**
     * Verifies PING request token schema and canonical PING response generation.
     */
    @Test
    public void pingTokenSchemaAndResponseAreCanonical() {
        byte[] token = {0x10, 0x20, 0x30, 0x40};
        byte[] requestPayload = tlv(1, token);
        byte[] request = ProtocolV1Bridge.encodePostReadyControlRequest(
                ProtocolV1Bridge.MESSAGE_PING,
                7,
                requestPayload);
        assertEquals(0, unsignedShort(request, 6));
        assertArrayEquals(
                requestPayload,
                Arrays.copyOfRange(request, 24, request.length));

        byte[] expectedResponse = {
                0x53, 0x51, 0x4d, 0x31,
                0x00, 0x02,
                0x00, 0x01,
                0x00, 0x00, 0x00, 0x0c,
                0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07,
                0x00, 0x01, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x04,
                0x10, 0x20, 0x30, 0x40,
        };
        assertArrayEquals(
                expectedResponse,
                ProtocolV1Bridge.encodePostReadyPingResponse(7, token));
        assertEquals(
                24,
                ProtocolV1Bridge.encodePostReadyPingResponse(8, new byte[0]).length);
        assertEquals(
                24 + 8 + 32,
                ProtocolV1Bridge.encodePostReadyPingResponse(9, new byte[32]).length);

        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyPingResponse(9, new byte[33]));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyPingResponse(9, null));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyControlRequest(
                        ProtocolV1Bridge.MESSAGE_PING,
                        9,
                        tlv(2, token)));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyControlRequest(
                        ProtocolV1Bridge.MESSAGE_PING,
                        9,
                        tlv(1, new byte[0])));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyControlRequest(
                        ProtocolV1Bridge.MESSAGE_PING,
                        9,
                        tlv(1, new byte[33])));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyControlRequest(
                        ProtocolV1Bridge.MESSAGE_PING,
                        9,
                        concatenate(tlv(1, token), tlv(2, token))));
    }

    private static byte[] maximumCanonicalPayload(int payloadSize) {
        ByteBuffer payload = ByteBuffer.allocate(payloadSize).order(ByteOrder.BIG_ENDIAN);
        payload.putShort((short) 1);
        payload.putShort((short) 0);
        payload.putInt(payloadSize - 8);
        return payload.array();
    }

    private static byte[] malformedLengthTlv() {
        return ByteBuffer.allocate(9)
                .order(ByteOrder.BIG_ENDIAN)
                .putShort((short) 1)
                .putShort((short) 0)
                .putInt(2)
                .put((byte) 1)
                .array();
    }

    private static byte[] descendingTlv() {
        return concatenate(tlv(2, new byte[]{1}), tlv(1, new byte[]{2}));
    }

    private static byte[] tlv(int fieldId, byte[] value) {
        return ByteBuffer.allocate(8 + value.length)
                .order(ByteOrder.BIG_ENDIAN)
                .putShort((short) fieldId)
                .putShort((short) 0)
                .putInt(value.length)
                .put(value)
                .array();
    }

    private static byte[] concatenate(byte[] first, byte[] second) {
        byte[] combined = Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, combined, first.length, second.length);
        return combined;
    }

    private static int unsignedShort(byte[] value, int offset) {
        return ByteBuffer.wrap(value, offset, 2)
                .order(ByteOrder.BIG_ENDIAN)
                .getShort() & 0xffff;
    }

    private static int intAt(byte[] value, int offset) {
        return ByteBuffer.wrap(value, offset, 4)
                .order(ByteOrder.BIG_ENDIAN)
                .getInt();
    }

    private static long longAt(byte[] value, int offset) {
        return ByteBuffer.wrap(value, offset, 8)
                .order(ByteOrder.BIG_ENDIAN)
                .getLong();
    }

    private static void expectIllegalArgument(ThrowingRunnable runnable) {
        try {
            runnable.run();
            fail("Expected IllegalArgumentException");
        } catch (IllegalArgumentException expected) {
            assertNotNull(expected.getMessage());
        }
    }

    /**
     * Operation expected to reject an invalid encoder input.
     */
    @FunctionalInterface
    private interface ThrowingRunnable {
        /**
         * Invoke the operation.
         */
        void run();
    }
}
