package com.limelight.nvstream.jni;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import androidx.test.ext.junit.runners.AndroidJUnit4;

import com.limelight.nvstream.quic.AcceptedVideoConfiguration;
import com.limelight.nvstream.quic.AppListPage;
import com.limelight.nvstream.quic.HostInfoResponse;
import com.limelight.nvstream.quic.HostSecurityBinding;
import com.limelight.nvstream.quic.QuicApplication;
import com.limelight.nvstream.quic.QuicVideoChroma;
import com.limelight.nvstream.quic.QuicVideoCodec;
import com.limelight.nvstream.quic.QuicVideoDynamicRange;
import com.limelight.nvstream.quic.QuicVideoRepair;
import com.limelight.nvstream.quic.RequestIdrRequest;
import com.limelight.nvstream.quic.RequestIdrResponse;
import com.limelight.nvstream.quic.SessionReadyRequest;
import com.limelight.nvstream.quic.StartSessionRequest;
import com.limelight.nvstream.quic.StartSessionResponse;
import com.limelight.nvstream.quic.StreamingAdmissionResponse;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Physical-device coverage for canonical post-READY protocol-v1 Control frame encoding.
 */
@RunWith(AndroidJUnit4.class)
public final class ProtocolV1BridgeInstrumentedTest {
    private static final int[] ALLOWED_REQUEST_TYPES = {
            ProtocolV1Bridge.MESSAGE_PING,
            ProtocolV1Bridge.MESSAGE_GET_HOST_INFO,
            ProtocolV1Bridge.MESSAGE_LIST_APPLICATION_INSTANCES,
            ProtocolV1Bridge.MESSAGE_START_APPLICATION,
            ProtocolV1Bridge.MESSAGE_STOP_APPLICATION,
            ProtocolV1Bridge.MESSAGE_ATTACH_APPLICATION,
            ProtocolV1Bridge.MESSAGE_DETACH_APPLICATION,
            ProtocolV1Bridge.MESSAGE_MEDIA_EPOCH_READY,
            ProtocolV1Bridge.MESSAGE_REQUEST_IDR,
    };

    private static final int[] REJECTED_REQUEST_TYPES = {
            0x0000,
            0x0001,
            0x0003,
            0x0004,
            0x0100,
            ProtocolV1Bridge.MESSAGE_GET_APP_LIST,
            ProtocolV1Bridge.MESSAGE_START_SESSION,
            ProtocolV1Bridge.MESSAGE_SESSION_READY,
            ProtocolV1Bridge.MESSAGE_STOP_SESSION,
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
    public void getAppListRequestEncodingIsCanonicalAndOwnsCursor() {
        byte[] cursor = {
                0x01, 0x02, 0x03, 0x04,
                0x05, 0x06, 0x07, 0x08,
                0x09, 0x0a, 0x0b, 0x0c,
                0x0d, 0x0e, 0x0f, 0x10,
        };
        byte[] expected = {
                0x53, 0x51, 0x4d, 0x31,
                0x02, 0x01,
                0x00, 0x00,
                0x00, 0x00, 0x00, 0x22,
                0x00, 0x00, 0x00, 0x00,
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                0x00, 0x01, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x10,
                0x01, 0x02, 0x03, 0x04,
                0x05, 0x06, 0x07, 0x08,
                0x09, 0x0a, 0x0b, 0x0c,
                0x0d, 0x0e, 0x0f, 0x10,
                0x00, 0x02, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x02,
                0x00, 0x40,
        };
        byte[] encoded = ProtocolV1Bridge.encodePostReadyGetAppListRequest(
                0x0102030405060708L,
                cursor,
                64);

        assertArrayEquals(expected, encoded);
        Arrays.fill(cursor, (byte) 0x7f);
        assertArrayEquals(expected, encoded);
        assertEquals(
                24,
                ProtocolV1Bridge.encodePostReadyGetAppListRequest(
                        3,
                        null,
                        0).length);
        assertEquals(
                34,
                ProtocolV1Bridge.encodePostReadyGetAppListRequest(
                        3,
                        null,
                        1).length);
        assertEquals(
                34,
                ProtocolV1Bridge.encodePostReadyGetAppListRequest(
                        3,
                        null,
                        128).length);

        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyGetAppListRequest(2, null, 0));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyGetAppListRequest(3, new byte[15], 0));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyGetAppListRequest(3, new byte[17], 0));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyGetAppListRequest(3, null, -1));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyGetAppListRequest(3, null, 129));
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
                        ProtocolV1Bridge.MESSAGE_LIST_APPLICATION_INSTANCES,
                        4,
                        new byte[]{0x00}));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyControlRequest(
                        ProtocolV1Bridge.MESSAGE_LIST_APPLICATION_INSTANCES,
                        4,
                        malformedLengthTlv()));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyControlRequest(
                        ProtocolV1Bridge.MESSAGE_LIST_APPLICATION_INSTANCES,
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

    /**
     * Verifies strict shared-codec bytes and Java-to-wire range checks for direct touch input.
     */
    @Test
    public void directTouchInputEncodingIsCanonical() {
        byte[] edgeBody = ByteBuffer.allocate(18)
                .order(ByteOrder.BIG_ENDIAN)
                .putInt(0xa1b2c3d4)
                .put((byte) 1)
                .put((byte) 0)
                .putShort((short) 0x1122)
                .putShort((short) 0x3344)
                .putShort((short) 0x5566)
                .putShort((short) 0x7788)
                .putShort((short) 0x99aa)
                .putShort((short) -1234)
                .array();
        byte[] edgePayload = concatenate(
                concatenate(
                        tlv(1, scalarInt(0x01020304)),
                        tlv(2, scalarShort(0x0104))),
                tlv(3, edgeBody));
        byte[] expectedEdge = controlFrame(0x0400, 0x0004, 0, 0, edgePayload);
        assertArrayEquals(
                expectedEdge,
                ProtocolV1Bridge.encodeDirectInputTouchEdge(
                        0x01020304L,
                        0xa1b2c3d4L,
                        1,
                        0x1122,
                        0x3344,
                        0x5566,
                        0x7788,
                        0x99aa,
                        -1234));

        byte[] expectedMove = ByteBuffer.allocate(40)
                .order(ByteOrder.BIG_ENDIAN)
                .put((byte) 0x05)
                .put((byte) 0)
                .putShort((short) 0)
                .putInt(0x11223344)
                .putInt(0)
                .putInt(0x01020304)
                .putInt(0x01020304)
                .putShort((short) 0x0003)
                .putShort((short) 16)
                .putInt(0xa1b2c3d4)
                .putShort((short) 0x1122)
                .putShort((short) 0x3344)
                .putShort((short) 0x5566)
                .putShort((short) 0x7788)
                .putShort((short) 0x99aa)
                .putShort((short) -1234)
                .array();
        assertArrayEquals(
                expectedMove,
                ProtocolV1Bridge.encodeDirectInputTouchMove(
                        0x11223344L,
                        0x01020304L,
                        0xa1b2c3d4L,
                        0x1122,
                        0x3344,
                        0x5566,
                        0x7788,
                        0x99aa,
                        -1234));

        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodeDirectInputTouchEdge(
                        0, 1, 1, 0, 0, 0, 0, 0, 0));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodeDirectInputTouchEdge(
                        1, 1, 4, 0, 0, 0, 0, 0, 0));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodeDirectInputTouchEdge(
                        1, 1, 3, 1, 0, 0, 0, 0, 0));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodeDirectInputTouchMove(
                        0, 1, 1, 0, 0, 0, 0, 0, 0));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodeDirectInputTouchMove(
                        1, 1, 1, 0x10000, 0, 0, 0, 0, 0));
    }

    /**
     * Verifies complete GET_HOST_INFO response decoding and strict envelope ownership.
     */
    @Test
    public void hostInfoResponseDecoderValidatesCompleteFrame() {
        byte[] frame = hostInfoFrame(0x0102030405060708L);
        HostInfoResponse response =
                ProtocolV1Bridge.decodePostReadyHostInfoResponse(frame);

        assertEquals(0x0102030405060708L, response.getCorrelationId());
        assertArrayEquals(hostId(), response.getHostId());
        assertEquals("Sunshine 🌞", response.getDisplayName());
        assertEquals("2026.7.30", response.getSoftwareVersion());
        assertEquals(47989, response.getConfiguredQuicPort());
        assertEquals(StreamingAdmissionResponse.CAPABILITY_MASK, response.getCapabilityBits());
        assertEquals(8, response.getMaximumActiveStreamSessions());
        assertEquals(3, response.getAvailableStreamSessionSlots());
        assertEquals(HostSecurityBinding.ACL_PERMISSION_MASK, response.getAclPermissionBits());
        assertEquals(0x1112131415161718L, response.getAuthorizationGeneration());
        assertEquals(HostSecurityBinding.VISIBILITY_SHARED, response.getInstanceVisibility());

        Arrays.fill(frame, (byte) 0);
        assertArrayEquals(hostId(), response.getHostId());

        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyHostInfoResponse(null));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyHostInfoResponse(new byte[156]));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyHostInfoResponse(new byte[348]));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyHostInfoResponse(
                        mutatedHostInfoFrame(4, new byte[]{0x00, 0x02})));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyHostInfoResponse(
                        mutatedHostInfoFrame(6, new byte[]{0x00, 0x00})));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyHostInfoResponse(
                        mutatedHostInfoFrame(12, new byte[]{0x00, 0x00, 0x00, 0x01})));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyHostInfoResponse(hostInfoFrame(2)));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyHostInfoResponse(
                        hostInfoFrame(Long.MIN_VALUE)));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyHostInfoResponse(
                        mutatedHostInfoFrame(8, new byte[]{0x00, 0x00, 0x00, (byte) 0x98})));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyHostInfoResponse(
                        Arrays.copyOf(hostInfoFrame(3), 178)));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyHostInfoResponse(
                        mutatedHostInfoFrame(32, new byte[16])));
    }

    /**
     * Verifies strict nested GET_APP_LIST response decoding, immutable ownership, ordering, and
     * envelope rejection.
     */
    @Test
    public void appListResponseDecoderValidatesCompleteFrame() {
        byte[] iconDigest = new byte[32];
        byte[] cursor = new byte[16];
        for (int index = 0; index < iconDigest.length; ++index) {
            iconDigest[index] = (byte) (0x80 + index);
        }
        for (int index = 0; index < cursor.length; ++index) {
            cursor[index] = (byte) (index + 1);
        }
        byte[] frame = appListFrame(
                0x0102030405060708L,
                cursor,
                applicationRecord("desktop", "Desktop", null),
                applicationRecord("steam", "Steam 🌞", iconDigest));

        AppListPage page = ProtocolV1Bridge.decodePostReadyGetAppListResponse(frame);

        assertEquals(0x0102030405060708L, page.getCorrelationId());
        assertEquals(2, page.getApplications().size());
        QuicApplication desktop = page.getApplications().get(0);
        QuicApplication steam = page.getApplications().get(1);
        assertEquals("desktop", desktop.getApplicationId());
        assertEquals("Desktop", desktop.getDisplayName());
        assertNull(desktop.copyIconAssetSha256());
        assertEquals("steam", steam.getApplicationId());
        assertEquals("Steam 🌞", steam.getDisplayName());
        assertArrayEquals(iconDigest, steam.copyIconAssetSha256());
        assertTrue(page.getHasNextPage());
        assertArrayEquals(cursor, page.copyNextCursor());

        Arrays.fill(frame, (byte) 0);
        Arrays.fill(cursor, (byte) 0);
        Arrays.fill(iconDigest, (byte) 0);
        assertEquals("desktop", page.getApplications().get(0).getApplicationId());
        assertArrayEquals(
                new byte[]{
                        1, 2, 3, 4, 5, 6, 7, 8,
                        9, 10, 11, 12, 13, 14, 15, 16,
                },
                page.copyNextCursor());

        AppListPage empty = ProtocolV1Bridge.decodePostReadyGetAppListResponse(
                appListFrame(3, null));
        assertTrue(empty.getApplications().isEmpty());
        assertNull(empty.copyNextCursor());

        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyGetAppListResponse(null));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyGetAppListResponse(new byte[23]));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyGetAppListResponse(
                        controlFrame(
                                ProtocolV1Bridge.MESSAGE_GET_HOST_INFO,
                                1,
                                0,
                                3,
                                new byte[0])));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyGetAppListResponse(
                        controlFrame(
                                ProtocolV1Bridge.MESSAGE_GET_APP_LIST,
                                0,
                                0,
                                3,
                                new byte[0])));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyGetAppListResponse(
                        controlFrame(
                                ProtocolV1Bridge.MESSAGE_GET_APP_LIST,
                                3,
                                7,
                                3,
                                new byte[0])));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyGetAppListResponse(
                        appListFrame(2, null)));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyGetAppListResponse(
                        Arrays.copyOf(
                                appListFrame(3, null),
                                appListFrame(3, null).length + 1)));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyGetAppListResponse(
                        appListFrame(
                                3,
                                null,
                                applicationRecord("steam", "Steam", null),
                                applicationRecord("desktop", "Desktop", null))));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyGetAppListResponse(
                        appListFrame(
                                3,
                                null,
                                applicationRecord("desktop", "Desktop", null),
                                applicationRecord("desktop", "Duplicate", null))));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyGetAppListResponse(
                        controlFrame(
                                ProtocolV1Bridge.MESSAGE_GET_APP_LIST,
                                1,
                                0,
                                3,
                                tlvWithFlags(
                                        1,
                                        0,
                                        applicationRecord("desktop", "Desktop", null)))));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyGetAppListResponse(
                        controlFrame(
                                ProtocolV1Bridge.MESSAGE_GET_APP_LIST,
                                1,
                                0,
                                3,
                                tlvWithFlags(
                                        1,
                                        1,
                                        tlv(1, "desktop".getBytes(StandardCharsets.UTF_8))))));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyGetAppListResponse(
                        controlFrame(
                                ProtocolV1Bridge.MESSAGE_GET_APP_LIST,
                                1,
                                0,
                                3,
                                tlv(2, new byte[15]))));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyGetAppListResponse(
                        controlFrame(
                                ProtocolV1Bridge.MESSAGE_GET_APP_LIST,
                                1,
                                0,
                                3,
                                tlv(2, new byte[16]))));
    }

    /**
     * Verifies strict START_SESSION and SESSION_READY requests are encoded entirely by the shared
     * native session codec and cannot be supplied as generic caller-authored TLV payloads.
     */
    @Test
    public void directSessionRequestEncodingIsCanonical() {
        byte[] displayId = {
                0x01, 0x02, 0x03, 0x04,
                0x05, 0x06, 0x07, 0x08,
                0x09, 0x0a, 0x0b, 0x0c,
                0x0d, 0x0e, 0x0f, 0x10,
        };
        StartSessionRequest startRequest = new StartSessionRequest(
                displayId,
                0x0102030405060708L,
                1920,
                1080,
                60000,
                1001,
                20000,
                Arrays.asList(QuicVideoCodec.H264),
                QuicVideoDynamicRange.SDR,
                QuicVideoChroma.YUV420);
        Arrays.fill(displayId, (byte) 0);
        byte[] startPayload = ByteBuffer.allocate(124)
                .put(tlv(1, new byte[]{
                        0x01, 0x02, 0x03, 0x04,
                        0x05, 0x06, 0x07, 0x08,
                        0x09, 0x0a, 0x0b, 0x0c,
                        0x0d, 0x0e, 0x0f, 0x10,
                }))
                .put(tlv(2, scalarLong(0x0102030405060708L)))
                .put(tlv(3, scalarShort(1920)))
                .put(tlv(4, scalarShort(1080)))
                .put(tlv(5, scalarInt(60000)))
                .put(tlv(6, scalarInt(1001)))
                .put(tlv(7, scalarInt(20000)))
                .put(tlvWithFlags(8, 1, scalarShort(QuicVideoCodec.H264.getWireValue())))
                .put(tlv(9, new byte[]{(byte) QuicVideoDynamicRange.SDR.getWireValue()}))
                .put(tlv(10, new byte[]{(byte) QuicVideoChroma.YUV420.getWireValue()}))
                .array();
        assertArrayEquals(
                controlFrame(
                        ProtocolV1Bridge.MESSAGE_START_SESSION,
                        0,
                        0,
                        3,
                        startPayload),
                ProtocolV1Bridge.encodePostReadyStartSessionRequest(3, startRequest));

        byte[] sessionId = {
                0x10, 0x0f, 0x0e, 0x0d,
                0x0c, 0x0b, 0x0a, 0x09,
                0x08, 0x07, 0x06, 0x05,
                0x04, 0x03, 0x02, 0x01,
        };
        SessionReadyRequest readyRequest =
                new SessionReadyRequest(
                        sessionId,
                        0x11223344L,
                        1,
                        1200,
                        1152,
                        8 * 1024 * 1024);
        Arrays.fill(sessionId, (byte) 0);
        byte[] readyPayload = ByteBuffer.allocate(80)
                .put(tlv(1, new byte[]{
                        0x10, 0x0f, 0x0e, 0x0d,
                        0x0c, 0x0b, 0x0a, 0x09,
                        0x08, 0x07, 0x06, 0x05,
                        0x04, 0x03, 0x02, 0x01,
                }))
                .put(tlv(2, scalarInt(0x11223344)))
                .put(tlv(3, scalarInt(1)))
                .put(tlv(4, scalarShort(1200)))
                .put(tlv(5, scalarShort(1152)))
                .put(tlv(6, scalarInt(8 * 1024 * 1024)))
                .array();
        assertArrayEquals(
                controlFrame(
                        ProtocolV1Bridge.MESSAGE_SESSION_READY,
                        0,
                        0,
                        4,
                        readyPayload),
                ProtocolV1Bridge.encodePostReadySessionReadyRequest(4, readyRequest));

        byte[] idrSessionId = readyRequest.copySessionId();
        RequestIdrRequest idrRequest =
                new RequestIdrRequest(
                        idrSessionId,
                        0,
                        QuicVideoRepair.IDR);
        Arrays.fill(idrSessionId, (byte) 0);
        byte[] idrPayload = ByteBuffer.allocate(45)
                .put(tlv(1, readyRequest.copySessionId()))
                .put(tlv(2, scalarInt(0)))
                .put(tlv(3, new byte[]{(byte) QuicVideoRepair.IDR.getWireValue()}))
                .array();
        assertArrayEquals(
                controlFrame(
                        ProtocolV1Bridge.MESSAGE_REQUEST_IDR,
                        0,
                        0,
                        5,
                        idrPayload),
                ProtocolV1Bridge.encodePostReadyRequestIdrRequest(5, idrRequest));

        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyStartSessionRequest(2, startRequest));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadySessionReadyRequest(2, readyRequest));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyStartSessionRequest(3, null));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadySessionReadyRequest(3, null));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyRequestIdrRequest(2, idrRequest));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyRequestIdrRequest(5, null));
    }

    /**
     * Verifies a complete successful START_SESSION response is decoded through the shared native
     * session codec into immutable typed values and malformed envelopes fail closed.
     */
    @Test
    public void startSessionResponseDecodeIsStrict() {
        byte[] sessionId = {
                0x10, 0x0f, 0x0e, 0x0d,
                0x0c, 0x0b, 0x0a, 0x09,
                0x08, 0x07, 0x06, 0x05,
                0x04, 0x03, 0x02, 0x01,
        };
        byte[] acceptedVideo = ByteBuffer.allocate(142)
                .put(tlv(1, scalarShort(QuicVideoCodec.H264.getWireValue())))
                .put(tlv(2, scalarShort(100)))
                .put(tlv(3, new byte[]{8}))
                .put(tlv(4, new byte[]{(byte) QuicVideoChroma.YUV420.getWireValue()}))
                .put(tlv(5, new byte[]{(byte) QuicVideoDynamicRange.SDR.getWireValue()}))
                .put(tlv(6, scalarShort(1920)))
                .put(tlv(7, scalarShort(1080)))
                .put(tlv(8, scalarInt(60000)))
                .put(tlv(9, scalarInt(1001)))
                .put(tlv(10, scalarInt(15000)))
                .put(tlv(11, new byte[]{5}))
                .put(tlv(12, scalarInt(1)))
                .put(tlv(13, new byte[]{0}))
                .put(tlv(14, new byte[]{40}))
                .array();
        byte[] payload = ByteBuffer.allocate(218)
                .put(tlv(1, sessionId))
                .put(tlv(2, scalarInt(0x11223344)))
                .put(tlv(3, scalarInt(1)))
                .put(tlv(4, scalarShort(1200)))
                .put(tlv(5, scalarShort(1152)))
                .put(tlv(6, acceptedVideo))
                .array();
        byte[] frame = controlFrame(
                ProtocolV1Bridge.MESSAGE_START_SESSION,
                1,
                0,
                9,
                payload);

        StartSessionResponse response =
                ProtocolV1Bridge.decodePostReadyStartSessionResponse(frame);
        assertEquals(9, response.getCorrelationId());
        assertArrayEquals(sessionId, response.copySessionId());
        assertEquals(0x11223344L, response.getSessionWireId());
        assertEquals(1, response.getMediaEpoch());
        assertEquals(1200, response.getMaximumCompleteDatagram());
        assertEquals(1152, response.getMaximumVideoShard());
        AcceptedVideoConfiguration video = response.getVideo();
        assertEquals(QuicVideoCodec.H264, video.getCodec());
        assertEquals(100, video.getProfile());
        assertEquals(8, video.getBitDepth());
        assertEquals(60000, video.getFrameRateNumerator());
        assertEquals(1001, video.getFrameRateDenominator());
        assertEquals(15000, video.getBitrateKbps());
        assertEquals(5, video.getInitialFecPercentage());
        assertEquals(40, video.getMaximumFecPercentage());

        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyStartSessionResponse(null));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyStartSessionResponse(
                        Arrays.copyOf(frame, frame.length - 1)));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyStartSessionResponse(
                        controlFrame(
                                ProtocolV1Bridge.MESSAGE_SESSION_READY,
                                1,
                                0,
                                9,
                                payload)));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyStartSessionResponse(
                        controlFrame(
                                ProtocolV1Bridge.MESSAGE_START_SESSION,
                                1,
                                0,
                                2,
                                payload)));
    }

    /**
     * Verifies successful REQUEST_IDR responses require the exact envelope and repair registry.
     */
    @Test
    public void requestIdrResponseDecodeIsStrict() {
        byte[] payload =
                tlv(1, new byte[]{(byte) QuicVideoRepair.IDR.getWireValue()});
        byte[] frame =
                controlFrame(
                        ProtocolV1Bridge.MESSAGE_REQUEST_IDR,
                        1,
                        0,
                        5,
                        payload);

        RequestIdrResponse response =
                ProtocolV1Bridge.decodePostReadyRequestIdrResponse(frame);
        assertEquals(5, response.getCorrelationId());
        assertEquals(QuicVideoRepair.IDR, response.getSelectedRepair());

        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyRequestIdrResponse(null));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyRequestIdrResponse(
                        Arrays.copyOf(frame, frame.length - 1)));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyRequestIdrResponse(
                        controlFrame(
                                ProtocolV1Bridge.MESSAGE_REQUEST_IDR,
                                1,
                                0,
                                2,
                                payload)));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyRequestIdrResponse(
                        controlFrame(
                                ProtocolV1Bridge.MESSAGE_REQUEST_IDR,
                                1,
                                0,
                                5,
                                tlv(1, new byte[]{3}))));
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
        return tlvWithFlags(fieldId, 0, value);
    }

    private static byte[] tlvWithFlags(int fieldId, int flags, byte[] value) {
        return ByteBuffer.allocate(8 + value.length)
                .order(ByteOrder.BIG_ENDIAN)
                .putShort((short) fieldId)
                .putShort((short) flags)
                .putInt(value.length)
                .put(value)
                .array();
    }

    private static byte[] concatenate(byte[] first, byte[] second) {
        byte[] combined = Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, combined, first.length, second.length);
        return combined;
    }

    private static byte[] hostInfoFrame(long correlationId) {
        byte[] payload = ByteBuffer.allocate(153)
                .order(ByteOrder.BIG_ENDIAN)
                .put(tlv(1, hostId()))
                .put(tlv(2, "Sunshine 🌞".getBytes(StandardCharsets.UTF_8)))
                .put(tlv(3, "2026.7.30".getBytes(StandardCharsets.UTF_8)))
                .put(tlv(4, scalarShort(47989)))
                .put(tlv(5, scalarLong(0x3f)))
                .put(tlv(6, scalarInt(8)))
                .put(tlv(7, scalarInt(3)))
                .put(tlv(8, scalarLong(0x7f)))
                .put(tlv(9, scalarLong(0x1112131415161718L)))
                .put(tlv(10, new byte[]{HostSecurityBinding.VISIBILITY_SHARED}))
                .array();
        return ByteBuffer.allocate(24 + payload.length)
                .order(ByteOrder.BIG_ENDIAN)
                .putInt(0x53514d31)
                .putShort((short) ProtocolV1Bridge.MESSAGE_GET_HOST_INFO)
                .putShort((short) 1)
                .putInt(payload.length)
                .putInt(0)
                .putLong(correlationId)
                .put(payload)
                .array();
    }

    private static byte[] applicationRecord(
            String applicationId,
            String displayName,
            byte[] iconDigest) {
        byte[] record = concatenate(
                tlv(1, applicationId.getBytes(StandardCharsets.UTF_8)),
                tlv(2, displayName.getBytes(StandardCharsets.UTF_8)));
        return iconDigest == null
                ? record
                : concatenate(record, tlv(3, iconDigest));
    }

    private static byte[] appListFrame(
            long correlationId,
            byte[] nextCursor,
            byte[]... records) {
        byte[] payload = new byte[0];
        for (byte[] record : records) {
            payload = concatenate(payload, tlvWithFlags(1, 1, record));
        }
        if (nextCursor != null) {
            payload = concatenate(payload, tlv(2, nextCursor));
        }
        return controlFrame(
                ProtocolV1Bridge.MESSAGE_GET_APP_LIST,
                1,
                0,
                correlationId,
                payload);
    }

    private static byte[] controlFrame(
            int messageType,
            int flags,
            int status,
            long correlationId,
            byte[] payload) {
        return ByteBuffer.allocate(24 + payload.length)
                .order(ByteOrder.BIG_ENDIAN)
                .putInt(0x53514d31)
                .putShort((short) messageType)
                .putShort((short) flags)
                .putInt(payload.length)
                .putInt(status)
                .putLong(correlationId)
                .put(payload)
                .array();
    }

    private static byte[] mutatedHostInfoFrame(int offset, byte[] replacement) {
        byte[] frame = hostInfoFrame(3);
        System.arraycopy(replacement, 0, frame, offset, replacement.length);
        return frame;
    }

    private static byte[] hostId() {
        byte[] hostId = new byte[16];
        for (int index = 0; index < hostId.length; ++index) {
            hostId[index] = (byte) index;
        }
        return hostId;
    }

    private static byte[] scalarShort(int value) {
        return ByteBuffer.allocate(2)
                .order(ByteOrder.BIG_ENDIAN)
                .putShort((short) value)
                .array();
    }

    private static byte[] scalarInt(int value) {
        return ByteBuffer.allocate(4)
                .order(ByteOrder.BIG_ENDIAN)
                .putInt(value)
                .array();
    }

    private static byte[] scalarLong(long value) {
        return ByteBuffer.allocate(8)
                .order(ByteOrder.BIG_ENDIAN)
                .putLong(value)
                .array();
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
