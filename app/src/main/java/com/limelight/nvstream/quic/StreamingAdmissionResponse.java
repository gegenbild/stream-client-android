package com.limelight.nvstream.quic;

/**
 * Immutable successful protocol-v1 Streaming admission result.
 */
public final class StreamingAdmissionResponse {
    /**
     * Capability for bounded real-time input DATAGRAM delivery.
     */
    public static final long CAPABILITY_REALTIME_INPUT_DATAGRAM = 1L << 1;

    /**
     * Capability for the fixed low-latency Opus Audio DATAGRAM profile.
     */
    public static final long CAPABILITY_AUDIO_DATAGRAM = 1L << 6;

    /**
     * Capability for the client-to-host microphone DATAGRAM.
     */
    public static final long CAPABILITY_MIC_DATAGRAM = 1L << 7;
    /**
     * Capability for reliable physical-keyboard HID edges.
     */
    public static final long CAPABILITY_PHYSICAL_KEYBOARD = 1L << 8;

    /**
     * Capability for reliable high-resolution pointer-scroll updates.
     */
    public static final long CAPABILITY_POINTER_SCROLL = 1L << 9;

    /**
     * Capability for absolute cursor motion and positioned pointer buttons and scroll.
     */
    public static final long CAPABILITY_POINTER_INPUT = 1L << 10;

    /**
     * Mask of every defined protocol-v1 capability bit.
     */
    public static final long CAPABILITY_MASK_V1 = 0x7ffL;
    public static final long CAPABILITY_VIDEO_RS_FEC = 1L << 11;
    public static final long CAPABILITY_FRAME_SCOPED_VIDEO_SHARDS = 1L << 12;
    public static final long CAPABILITY_MASK = CAPABILITY_MASK_V1
            | CAPABILITY_VIDEO_RS_FEC | CAPABILITY_FRAME_SCOPED_VIDEO_SHARDS;

    private final long capabilityBits;
    private final byte[] hostId;
    private final int maximumControlPayload;
    private final int maximumBulkPayload;

    /**
     * Construct a result already validated by the shared native codec.
     *
     * @param capabilityBits Listener-frozen Host capabilities.
     * @param hostId Exact authenticated Host ID.
     * @param maximumControlPayload Host Control payload limit.
     * @param maximumBulkPayload Host Bulk payload limit.
     */
    public StreamingAdmissionResponse(
            long capabilityBits,
            byte[] hostId,
            int maximumControlPayload,
            int maximumBulkPayload) {
        if ((capabilityBits & ~CAPABILITY_MASK) != 0) {
            throw new IllegalArgumentException("capabilityBits contains undefined bits");
        }
        ClientProofTranscript.requireLength(hostId, 16, "hostId");
        if (maximumControlPayload < 1 || maximumControlPayload > 65536) {
            throw new IllegalArgumentException("maximumControlPayload is outside protocol limits");
        }
        if (maximumBulkPayload < 1 || maximumBulkPayload > 16777216) {
            throw new IllegalArgumentException("maximumBulkPayload is outside protocol limits");
        }
        this.capabilityBits = capabilityBits;
        this.hostId = hostId.clone();
        this.maximumControlPayload = maximumControlPayload;
        this.maximumBulkPayload = maximumBulkPayload;
    }

    /**
     * Get listener-frozen Host capabilities.
     *
     * @return Defined capability bits.
     */
    public long getCapabilityBits() {
        return capabilityBits;
    }

    /**
     * Get the authenticated Host ID.
     *
     * @return Defensive 16-byte copy.
     */
    public byte[] getHostId() {
        return hostId.clone();
    }

    /**
     * Get the negotiated Control payload maximum.
     *
     * @return Bytes from one through 65536.
     */
    public int getMaximumControlPayload() {
        return maximumControlPayload;
    }

    /**
     * Get the negotiated Bulk payload maximum.
     *
     * @return Bytes from one through 16777216.
     */
    public int getMaximumBulkPayload() {
        return maximumBulkPayload;
    }
}
