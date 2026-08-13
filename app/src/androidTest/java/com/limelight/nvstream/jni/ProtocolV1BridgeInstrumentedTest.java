package com.limelight.nvstream.jni;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.fail;

import androidx.test.ext.junit.runners.AndroidJUnit4;

import com.limelight.nvstream.quic.AcceptedVideoConfiguration;
import com.limelight.nvstream.quic.CancelSessionReplacementRequest;
import com.limelight.nvstream.quic.CommitSessionReplacementRequest;
import com.limelight.nvstream.quic.DisplayCatalogSnapshot;
import com.limelight.nvstream.quic.HostInfoResponse;
import com.limelight.nvstream.quic.HostSecurityBinding;
import com.limelight.nvstream.quic.PrepareSessionReplacementRequest;
import com.limelight.nvstream.quic.PrepareSessionReplacementResponse;
import com.limelight.nvstream.quic.QuicDisplayTarget;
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
    /**
     * Verifies the typed GET_HOST_INFO boundary fixes the message type and empty payload.
     */
    @Test
    public void getHostInfoRequestEncodingIsCanonicalAndStrict() {
        byte[] expected = {
                0x53, 0x51, 0x4d, 0x31,
                0x02, 0x00,
                0x00, 0x00,
                0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00,
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        };

        assertArrayEquals(
                expected,
                ProtocolV1Bridge.encodePostReadyGetHostInfoRequest(
                        0x0102030405060708L));
        assertTypedDiscoveryCorrelationBoundary(
                ProtocolV1Bridge::encodePostReadyGetHostInfoRequest);
    }

    /**
     * Verifies the typed GET_DISPLAY_LIST boundary fixes the message type and empty payload.
     */
    @Test
    public void getDisplayListRequestEncodingIsCanonicalAndStrict() {
        byte[] expected = {
                0x53, 0x51, 0x4d, 0x31,
                0x02, 0x03,
                0x00, 0x00,
                0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00,
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        };

        assertArrayEquals(
                expected,
                ProtocolV1Bridge.encodePostReadyGetDisplayListRequest(
                        0x0102030405060708L));
        assertTypedDiscoveryCorrelationBoundary(
                ProtocolV1Bridge::encodePostReadyGetDisplayListRequest);
    }

    /**
     * Verifies the typed GET_DISPLAY_LIST response decoder owns the complete canonical frame.
     */
    @Test
    public void getDisplayListResponseDecoderIsCanonicalAndStrict() {
        byte[] displayId = new byte[QuicDisplayTarget.DISPLAY_ID_BYTES];
        displayId[displayId.length - 1] = 1;
        byte[] label = "Display 1".getBytes(StandardCharsets.UTF_8);
        byte[] nested = ByteBuffer.allocate(24 + 8 + label.length + 7 * 12)
                .put(tlv(1, displayId))
                .put(tlv(2, label))
                .put(tlv(3, scalarInt(3840)))
                .put(tlv(4, scalarInt(2160)))
                .put(tlv(5, scalarInt(60000)))
                .put(tlv(6, scalarInt(1001)))
                .put(tlv(7, scalarInt(-1920)))
                .put(tlv(8, scalarInt(-1080)))
                .put(tlv(9, scalarInt(QuicDisplayTarget.FLAG_MASK)))
                .array();
        byte[] payload = concatenate(
                tlv(1, scalarLong(0x0102030405060708L)),
                tlvWithFlags(2, 1, nested));
        byte[] frame = controlFrame(
                ProtocolV1Bridge.MESSAGE_GET_DISPLAY_LIST,
                1,
                0,
                3,
                payload);

        DisplayCatalogSnapshot snapshot =
                ProtocolV1Bridge.decodePostReadyGetDisplayListResponse(frame);
        assertEquals(3, snapshot.getCorrelationId());
        assertEquals(0x0102030405060708L, snapshot.getCatalogRevision());
        assertEquals(1, snapshot.getDisplays().size());
        QuicDisplayTarget display = snapshot.getDisplays().get(0);
        assertArrayEquals(displayId, display.copyDisplayId());
        assertEquals("Display 1", display.getLabel());
        assertEquals(3840, display.getWidth());
        assertEquals(2160, display.getHeight());
        assertEquals(60000, display.getRefreshRateNumerator());
        assertEquals(1001, display.getRefreshRateDenominator());
        assertEquals(-1920, display.getOriginX());
        assertEquals(-1080, display.getOriginY());
        assertEquals(QuicDisplayTarget.FLAG_MASK, display.getFlags());

        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyGetDisplayListResponse(null));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyGetDisplayListResponse(
                        Arrays.copyOf(frame, frame.length + 1)));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyGetDisplayListResponse(
                        controlFrame(
                                ProtocolV1Bridge.MESSAGE_GET_DISPLAY_LIST,
                                1,
                                0,
                                2,
                                payload)));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyGetDisplayListResponse(
                        controlFrame(
                                ProtocolV1Bridge.MESSAGE_GET_DISPLAY_LIST,
                                1,
                                0,
                                3,
                                concatenate(
                                        tlv(1, scalarLong(0x0102030405060708L)),
                                        tlv(2, nested)))));
    }

    /**
     * Verifies strict canonical PING response generation for Host-owned correlations.
     */
    @Test
    public void pingResponseTokenSchemaIsCanonical() {
        byte[] token = {0x10, 0x20, 0x30, 0x40};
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
                () -> ProtocolV1Bridge.encodePostReadyPingResponse(0, new byte[0]));
        assertEquals(
                Long.MIN_VALUE,
                longAt(
                        ProtocolV1Bridge.encodePostReadyPingResponse(
                                Long.MIN_VALUE,
                                new byte[0]),
                        16));
    }

    /**
     * Verifies strict shared-codec bytes and Java-to-wire range checks for pointer scroll.
     */
    @Test
    public void directPointerScrollEncodingIsCanonical() {
        byte[] body = ByteBuffer.allocate(4)
                .order(ByteOrder.BIG_ENDIAN)
                .putShort((short) -120)
                .putShort((short) 240)
                .array();
        byte[] payload = concatenate(
                concatenate(
                        tlv(1, scalarInt(0x01020304)),
                        tlv(2, scalarShort(0x0105))),
                tlv(3, body));
        assertArrayEquals(
                controlFrame(0x0400, 0x0004, 0, 0, payload),
                ProtocolV1Bridge.encodeDirectInputPointerScroll(
                        0x01020304L,
                        -120,
                        240));

        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodeDirectInputPointerScroll(0, 1, 0));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodeDirectInputPointerScroll(1, 0x8000, 0));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodeDirectInputPointerScroll(1, 0, 0));
    }

    /**
     * Verifies absolute cursor motion and positioned reliable pointer records.
     */
    @Test
    public void positionedPointerInputEncodingIsCanonical() {
        byte[] expectedPosition = ByteBuffer.allocate(28)
                .order(ByteOrder.BIG_ENDIAN)
                .put((byte) 0x05)
                .put((byte) 0)
                .putShort((short) 0)
                .putInt(0x11223344)
                .putInt(0)
                .putInt(0x01020304)
                .putInt(0x01020304)
                .putShort((short) 0x0002)
                .putShort((short) 4)
                .putShort((short) 0x1122)
                .putShort((short) 0x3344)
                .array();
        assertArrayEquals(
                expectedPosition,
                ProtocolV1Bridge.encodeDirectInputPointerAbsolute(
                        0x11223344L,
                        0x01020304L,
                        0x1122,
                        0x3344));

        byte[] buttonBody = ByteBuffer.allocate(6)
                .order(ByteOrder.BIG_ENDIAN)
                .putShort((short) 0x1122)
                .putShort((short) 0x3344)
                .put((byte) 3)
                .put((byte) 1)
                .array();
        byte[] buttonPayload = concatenate(
                concatenate(
                        tlv(1, scalarInt(0x01020304)),
                        tlv(2, scalarShort(0x0106))),
                tlv(3, buttonBody));
        assertArrayEquals(
                controlFrame(0x0400, 0x0004, 0, 0, buttonPayload),
                ProtocolV1Bridge.encodeDirectInputPointerButton(
                        0x01020304L,
                        0x1122,
                        0x3344,
                        3,
                        true));

        byte[] scrollBody = ByteBuffer.allocate(8)
                .order(ByteOrder.BIG_ENDIAN)
                .putShort((short) 0x1122)
                .putShort((short) 0x3344)
                .putShort((short) 120)
                .putShort((short) -240)
                .array();
        byte[] scrollPayload = concatenate(
                concatenate(
                        tlv(1, scalarInt(0x01020304)),
                        tlv(2, scalarShort(0x0107))),
                tlv(3, scrollBody));
        assertArrayEquals(
                controlFrame(0x0400, 0x0004, 0, 0, scrollPayload),
                ProtocolV1Bridge.encodeDirectInputPointerScrollAt(
                        0x01020304L,
                        0x1122,
                        0x3344,
                        120,
                        -240));

        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodeDirectInputPointerAbsolute(
                        0, 1, 0, 0));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodeDirectInputPointerAbsolute(
                        1, 1, 0x10000, 0));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodeDirectInputPointerButton(
                        1, 0, 0, 0, true));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodeDirectInputPointerScrollAt(
                        1, 0, 0, 0, 0));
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
     * Verifies replacement requests reuse the exact standalone START_SESSION and SESSION_READY
     * payload schemas while binding every transaction identity.
     */
    @Test
    public void replacementRequestEncodingIsCanonical() {
        byte[] predecessorId = sequence(1);
        StartSessionRequest successor = new StartSessionRequest(
                sequence(33),
                7,
                1920,
                1080,
                60,
                1,
                20000,
                Arrays.asList(QuicVideoCodec.H264),
                QuicVideoDynamicRange.SDR,
                QuicVideoChroma.YUV420);
        PrepareSessionReplacementRequest prepare =
                new PrepareSessionReplacementRequest(predecessorId, 0x11223344L, successor);
        byte[] standaloneStart =
                ProtocolV1Bridge.encodePostReadyStartSessionRequest(7, successor);
        byte[] preparePayload = ByteBuffer.allocate(168)
                .put(tlv(1, predecessorId))
                .put(tlv(2, scalarInt(0x11223344)))
                .put(tlv(3, Arrays.copyOfRange(standaloneStart, 24, standaloneStart.length)))
                .array();
        assertArrayEquals(
                controlFrame(
                        ProtocolV1Bridge.MESSAGE_PREPARE_SESSION_REPLACEMENT,
                        0,
                        0,
                        7,
                        preparePayload),
                ProtocolV1Bridge.encodePostReadyPrepareSessionReplacementRequest(7, prepare));

        byte[] replacementId = sequence(65);
        byte[] successorId = sequence(97);
        SessionReadyRequest ready = new SessionReadyRequest(
                successorId,
                0x55667788L,
                1,
                1200,
                1152,
                8 * 1024 * 1024);
        CommitSessionReplacementRequest commit =
                new CommitSessionReplacementRequest(replacementId, predecessorId, ready);
        byte[] standaloneReady =
                ProtocolV1Bridge.encodePostReadySessionReadyRequest(8, ready);
        byte[] commitPayload = ByteBuffer.allocate(136)
                .put(tlv(1, replacementId))
                .put(tlv(2, predecessorId))
                .put(tlv(3, Arrays.copyOfRange(standaloneReady, 24, standaloneReady.length)))
                .array();
        assertArrayEquals(
                controlFrame(
                        ProtocolV1Bridge.MESSAGE_COMMIT_SESSION_REPLACEMENT,
                        0,
                        0,
                        8,
                        commitPayload),
                ProtocolV1Bridge.encodePostReadyCommitSessionReplacementRequest(8, commit));

        CancelSessionReplacementRequest cancel = new CancelSessionReplacementRequest(
                replacementId,
                predecessorId,
                successorId);
        byte[] cancelPayload = ByteBuffer.allocate(72)
                .put(tlv(1, replacementId))
                .put(tlv(2, predecessorId))
                .put(tlv(3, successorId))
                .array();
        assertArrayEquals(
                controlFrame(
                        ProtocolV1Bridge.MESSAGE_CANCEL_SESSION_REPLACEMENT,
                        0,
                        0,
                        9,
                        cancelPayload),
                ProtocolV1Bridge.encodePostReadyCancelSessionReplacementRequest(9, cancel));

        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyPrepareSessionReplacementRequest(2, prepare));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyCommitSessionReplacementRequest(8, null));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.encodePostReadyCancelSessionReplacementRequest(9, null));
    }

    /**
     * Verifies replacement preparation decodes one strict nested successor and bounded lifetime.
     */
    @Test
    public void replacementPreparationResponseDecodeIsStrict() {
        byte[] replacementId = sequence(1);
        byte[] sessionId = sequence(33);
        byte[] successorPayload = ByteBuffer.allocate(218)
                .put(tlv(1, sessionId))
                .put(tlv(2, scalarInt(0x11223344)))
                .put(tlv(3, scalarInt(1)))
                .put(tlv(4, scalarShort(1200)))
                .put(tlv(5, scalarShort(1152)))
                .put(tlv(6, acceptedH264VideoPayload()))
                .array();
        byte[] payload = ByteBuffer.allocate(262)
                .put(tlv(1, replacementId))
                .put(tlv(2, successorPayload))
                .put(tlv(3, scalarInt(15000)))
                .array();
        byte[] frame = controlFrame(
                ProtocolV1Bridge.MESSAGE_PREPARE_SESSION_REPLACEMENT,
                1,
                0,
                11,
                payload);

        PrepareSessionReplacementResponse response =
                ProtocolV1Bridge.decodePostReadyPrepareSessionReplacementResponse(frame);
        assertEquals(11, response.getCorrelationId());
        assertArrayEquals(replacementId, response.copyReplacementId());
        assertEquals(15000, response.getCommitLifetimeMillis());
        assertArrayEquals(sessionId, response.getSuccessor().copySessionId());
        assertEquals(0x11223344L, response.getSuccessor().getSessionWireId());

        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyPrepareSessionReplacementResponse(null));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyPrepareSessionReplacementResponse(
                        Arrays.copyOf(frame, frame.length - 1)));
        expectIllegalArgument(
                () -> ProtocolV1Bridge.decodePostReadyPrepareSessionReplacementResponse(
                        controlFrame(
                                ProtocolV1Bridge.MESSAGE_PREPARE_SESSION_REPLACEMENT,
                                1,
                                0,
                                2,
                                payload)));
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

    /** Returns one deterministic nonzero 16-byte opaque identifier. */
    private static byte[] sequence(int firstValue) {
        byte[] value = new byte[16];
        for (int index = 0; index < value.length; ++index) {
            value[index] = (byte) (firstValue + index);
        }
        return value;
    }

    /** Returns one canonical accepted initial-profile H.264 record. */
    private static byte[] acceptedH264VideoPayload() {
        return ByteBuffer.allocate(142)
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
                .put(tlv(5, scalarLong(StreamingAdmissionResponse.CAPABILITY_MASK)))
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

    private static long longAt(byte[] value, int offset) {
        return ByteBuffer.wrap(value, offset, 8)
                .order(ByteOrder.BIG_ENDIAN)
                .getLong();
    }

    /**
     * Verifies the shared post-admission Client correlation lower bound for a typed request.
     *
     * @param encoder Fixed-message typed encoder under test.
     */
    private static void assertTypedDiscoveryCorrelationBoundary(TypedRequestEncoder encoder) {
        long[] rejected = {Long.MIN_VALUE, -1, 0, 1, 2};
        for (long correlationId : rejected) {
            expectIllegalArgument(() -> encoder.encode(correlationId));
        }
        assertEquals(3L, longAt(encoder.encode(3), 16));
        assertEquals(Long.MAX_VALUE, longAt(encoder.encode(Long.MAX_VALUE), 16));
    }

    /**
     * Assert that one invalid bridge call throws a documented argument failure.
     *
     * @param runnable Operation expected to reject its arguments.
     */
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

    /**
     * Typed empty post-admission Control request encoder.
     */
    @FunctionalInterface
    private interface TypedRequestEncoder {
        /**
         * Encode one request for the supplied Client correlation.
         *
         * @param correlationId Positive non-reserved Client correlation.
         * @return Complete owned preface-free Control frame.
         */
        byte[] encode(long correlationId);
    }
}
