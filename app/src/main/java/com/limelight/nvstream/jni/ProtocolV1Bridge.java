package com.limelight.nvstream.jni;

import com.limelight.nvstream.quic.CredentialScheme;
import com.limelight.nvstream.quic.CancelSessionReplacementRequest;
import com.limelight.nvstream.quic.CommitSessionReplacementRequest;
import com.limelight.nvstream.quic.DisplayCatalogSnapshot;
import com.limelight.nvstream.quic.HostInfoResponse;
import com.limelight.nvstream.quic.PairingAdmissionResponse;
import com.limelight.nvstream.quic.PrepareSessionReplacementRequest;
import com.limelight.nvstream.quic.PrepareSessionReplacementResponse;
import com.limelight.nvstream.quic.QuicVideoCodec;
import com.limelight.nvstream.quic.RequestIdrRequest;
import com.limelight.nvstream.quic.RequestIdrResponse;
import com.limelight.nvstream.quic.SessionReadyRequest;
import com.limelight.nvstream.quic.StartSessionRequest;
import com.limelight.nvstream.quic.StartSessionResponse;
import com.limelight.nvstream.quic.StreamingAdmissionResponse;

import java.util.Arrays;
import java.util.List;

/**
 * JNI bridge to the shared protocol-v1 canonical wire codec.
 *
 * <p>The native moonlight-common-c implementation is the production source of truth. Java
 * builders remain an independently tested oracle for parity checks.
 */
public final class ProtocolV1Bridge {
    /**
     * Native profile selector for the short-lived Pairing transport.
     */
    public static final int PROFILE_PAIRING = 1;

    /**
     * Native profile selector for an authenticated Streaming transport.
     */
    public static final int PROFILE_STREAMING = 2;

    /** First response envelope is the canonical empty CLIENT_PROOF success. */
    public static final int STREAMING_ADMISSION_FIRST_PROOF = 1;

    /** First response envelope is the canonical CLIENT_HELLO success. */
    public static final int STREAMING_ADMISSION_FIRST_HELLO = 2;

    /**
     * Protocol-v1 PING request/response message type.
     */
    public static final int MESSAGE_PING = 0x0002;

    /**
     * Protocol-v1 GET_HOST_INFO request/response message type.
     */
    public static final int MESSAGE_GET_HOST_INFO = 0x0200;

    /**
     * Protocol-v1 GET_DISPLAY_LIST request/response message type.
     */
    public static final int MESSAGE_GET_DISPLAY_LIST = 0x0203;

    /**
     * Protocol-v1 START_SESSION request/response message type.
     */
    public static final int MESSAGE_START_SESSION = 0x0320;

    /**
     * Protocol-v1 SESSION_READY request/response message type.
     */
    public static final int MESSAGE_SESSION_READY = 0x0321;

    /**
     * Protocol-v1 PREPARE_SESSION_REPLACEMENT request/response message type.
     */
    public static final int MESSAGE_PREPARE_SESSION_REPLACEMENT = 0x0324;

    /**
     * Protocol-v1 COMMIT_SESSION_REPLACEMENT request/response message type.
     */
    public static final int MESSAGE_COMMIT_SESSION_REPLACEMENT = 0x0325;

    /**
     * Protocol-v1 CANCEL_SESSION_REPLACEMENT request/response message type.
     */
    public static final int MESSAGE_CANCEL_SESSION_REPLACEMENT = 0x0326;

    /**
     * Protocol-v1 REQUEST_IDR request/response message type.
     */
    public static final int MESSAGE_REQUEST_IDR = 0x0332;

    static {
        System.loadLibrary("moonlight-core");
    }

    private ProtocolV1Bridge() {
    }

    /**
     * Build the exact Pairing Proof transcript in the shared native codec.
     *
     * @param exporter Regular TLS exporter.
     * @param hostId Host ID.
     * @param hostIdentity Expected Host Identity pin.
     * @param scheme Candidate credential scheme.
     * @param credentialDigest Exact credential SPKI digest.
     * @param admissionHash Canonical PAIR_REQUEST admission hash.
     * @return Exact 190-byte transcript.
     */
    public static byte[] buildPairingProofTranscript(
            byte[] exporter,
            byte[] hostId,
            byte[] hostIdentity,
            CredentialScheme scheme,
            byte[] credentialDigest,
            byte[] admissionHash) {
        requireScheme(scheme);
        return nativeBuildPairingProofTranscript(
                exporter,
                hostId,
                hostIdentity,
                scheme.getWireValue(),
                credentialDigest,
                admissionHash);
    }

    /**
     * Build the exact Streaming Proof transcript in the shared native codec.
     *
     * @param exporter Regular TLS exporter.
     * @param hostId Host ID.
     * @param hostIdentity Expected Host Identity pin.
     * @param principalId Host-local Client Principal ID.
     * @param credentialEpoch Nonzero unsigned credential epoch bits.
     * @param authorizationGeneration Nonzero unsigned observed authorization generation bits.
     * @param scheme Stored credential scheme.
     * @param credentialDigest Exact credential SPKI digest.
     * @param admissionHash Canonical CLIENT_HELLO admission hash.
     * @return Exact 226-byte transcript.
     */
    public static byte[] buildStreamingProofTranscript(
            byte[] exporter,
            byte[] hostId,
            byte[] hostIdentity,
            byte[] principalId,
            long credentialEpoch,
            long authorizationGeneration,
            CredentialScheme scheme,
            byte[] credentialDigest,
            byte[] admissionHash) {
        return buildStreamingProofTranscript(1, exporter, hostId, hostIdentity, principalId,
                credentialEpoch, authorizationGeneration, scheme, credentialDigest, admissionHash);
    }

    public static byte[] buildStreamingProofTranscript(
            int minor,
            byte[] exporter,
            byte[] hostId,
            byte[] hostIdentity,
            byte[] principalId,
            long credentialEpoch,
            long authorizationGeneration,
            CredentialScheme scheme,
            byte[] credentialDigest,
            byte[] admissionHash) {
        requireStreamingMinor(minor);
        requireScheme(scheme);
        return nativeBuildStreamingProofTranscript(
                minor, exporter,
                hostId,
                hostIdentity,
                principalId,
                credentialEpoch,
                authorizationGeneration,
                scheme.getWireValue(),
                credentialDigest,
                admissionHash);
    }

    /**
     * Encode a canonical Pairing CLIENT_PROOF request payload.
     *
     * @param scheme Candidate credential scheme.
     * @param credentialSpki Exact canonical candidate SPKI.
     * @param admissionHash Bound canonical PAIR_REQUEST hash.
     * @param signature Scheme-bound proof signature.
     * @return Canonical TLV payload.
     */
    public static byte[] encodePairingClientProof(
            CredentialScheme scheme,
            byte[] credentialSpki,
            byte[] admissionHash,
            byte[] signature) {
        requireScheme(scheme);
        return nativeEncodePairingClientProof(
                scheme.getWireValue(), credentialSpki, admissionHash, signature);
    }

    /**
     * Encode a canonical Streaming CLIENT_PROOF request payload.
     *
     * @param principalId Host-local Client Principal ID.
     * @param credentialEpoch Nonzero unsigned credential epoch bits.
     * @param authorizationGeneration Nonzero unsigned observed authorization generation bits.
     * @param admissionHash Bound canonical CLIENT_HELLO hash.
     * @param signature Scheme-bound proof signature.
     * @param scheme Stored credential scheme used only to validate signature representation.
     * @return Canonical TLV payload.
     */
    public static byte[] encodeStreamingClientProof(
            byte[] principalId,
            long credentialEpoch,
            long authorizationGeneration,
            byte[] admissionHash,
            byte[] signature,
            CredentialScheme scheme) {
        requireScheme(scheme);
        return nativeEncodeStreamingClientProof(
                principalId,
                credentialEpoch,
                authorizationGeneration,
                admissionHash,
                signature,
                scheme.getWireValue());
    }

    /**
     * Encode the canonical PAIR_REQUEST envelope and payload bound by a Pairing
     * Proof.
     *
     * <p>The request uses correlation ID 2. Correlation ID 1 is reserved for the
     * preceding CLIENT_PROOF on the same Pair Control Lane. The lane preface is
     * deliberately excluded so the returned bytes are also the exact input to the
     * protocol {@code admission_hash}.
     *
     * @param hostId Exact invitation Host ID.
     * @param tokenId Exact invitation token identifier.
     * @param invitationSecret Exact invitation secret.
     * @param clientNameUtf8 Canonical UTF-8 Client display name.
     * @return Canonical 24-byte request envelope followed by its payload.
     */
    public static byte[] encodePairingAdmission(
            byte[] hostId,
            byte[] tokenId,
            byte[] invitationSecret,
            byte[] clientNameUtf8) {
        return nativeEncodePairingAdmission(hostId, tokenId, invitationSecret, clientNameUtf8);
    }

    /**
     * Encode the canonical CLIENT_HELLO envelope and payload bound by a Streaming
     * Proof.
     *
     * <p>The request uses correlation ID 2. Correlation ID 1 is reserved for the
     * preceding CLIENT_PROOF on the same Control Lane. The lane preface is
     * deliberately excluded so the returned bytes are also the exact input to the
     * protocol {@code admission_hash}.
     *
     * @param capabilityBits Defined protocol-v1 Client capability bits.
     * @param softwareVersionUtf8 Canonical UTF-8 Client software version.
     * @return Canonical 24-byte request envelope followed by its payload.
     */
    public static byte[] encodeStreamingAdmission(long capabilityBits, byte[] softwareVersionUtf8) {
        return encodeStreamingAdmission(1, capabilityBits, softwareVersionUtf8);
    }

    public static byte[] encodeStreamingAdmission(int minor, long capabilityBits, byte[] softwareVersionUtf8) {
        requireStreamingMinor(minor);
        return nativeEncodeStreamingAdmission(minor, capabilityBits, softwareVersionUtf8);
    }

    /**
     * Assemble the exact pre-start Streaming Early Hello.
     *
     * <p>The shared codec revalidates the canonical correlation-2 CLIENT_HELLO and prepends only
     * the connection Control Lane preface. No proof, padding, or later Control message is added.
     *
     * @param admissionRequest Canonical CLIENT_HELLO returned by
     *     {@link #encodeStreamingAdmission(long, byte[])}.
     * @return Exact 16-byte preface followed by the unchanged complete CLIENT_HELLO.
     */
    public static byte[] assembleEarlyStreamingHello(byte[] admissionRequest) {
        return nativeAssembleEarlyStreamingHello(admissionRequest);
    }

    /**
     * Assemble the exact proof-first stream-zero admission batch for a full
     * handshake.
     *
     * <p>The native shared codec validates both payloads, verifies that the
     * proof's admission digest matches the exact admission envelope and payload,
     * and emits the ALPN-specific lane preface followed by CLIENT_PROOF
     * correlation ID 1 and admission correlation ID 2.
     *
     * @param profile {@link #PROFILE_PAIRING} or {@link #PROFILE_STREAMING}.
     * @param scheme Fixed candidate or paired Client Credential scheme.
     * @param proofPayload Canonical CLIENT_PROOF payload.
     * @param admissionRequest Canonical admission envelope and payload returned
     *     by this class.
     * @return Complete bytes to send as the first stream-zero write.
     */
    public static byte[] assembleProofFirstAdmission(
            int profile,
            CredentialScheme scheme,
            byte[] proofPayload,
            byte[] admissionRequest) {
        requireScheme(scheme);
        if (profile != PROFILE_PAIRING && profile != PROFILE_STREAMING) {
            throw new IllegalArgumentException("Unknown protocol-v1 profile");
        }
        return nativeAssembleProofFirstAdmission(
                profile, scheme.getWireValue(), proofPayload, admissionRequest);
    }

    /**
     * Decode the exact successful proof and Pairing response sequence from stream zero.
     *
     * @param responseBytes Complete preface-free reverse stream bytes.
     * @return Validated durable Pairing result.
     */
    public static PairingAdmissionResponse decodePairingAdmissionResponse(
            byte[] responseBytes) {
        return nativeDecodePairingAdmissionResponse(responseBytes);
    }

    /**
     * Classify one complete first Streaming admission response envelope.
     *
     * <p>The shared decoder accepts only either an empty successful CLIENT_PROOF response bound
     * to correlation 1 or a fixed-length successful CLIENT_HELLO response bound to correlation 2.
     * This narrow prefix classifier lets the client distinguish accepted Early Data from a
     * resumed TLS connection whose Early Data was rejected, without trusting TLS resumption alone.
     *
     * @param envelopeBytes Exact 24-byte first response envelope.
     * @return {@link #STREAMING_ADMISSION_FIRST_PROOF} or
     *     {@link #STREAMING_ADMISSION_FIRST_HELLO}.
     * @throws IllegalArgumentException If the envelope is malformed or has any other shape.
     */
    public static int classifyStreamingAdmissionFirstEnvelope(byte[] envelopeBytes) {
        return nativeClassifyStreamingAdmissionFirstEnvelope(envelopeBytes);
    }

    /**
     * Decode the exact successful proof and Streaming response sequence from stream zero.
     *
     * @param responseBytes Complete preface-free reverse stream bytes.
     * @return Validated Streaming admission result.
     */
    public static StreamingAdmissionResponse decodeStreamingAdmissionResponse(
            byte[] responseBytes) {
        return decodeStreamingAdmissionResponse(1, responseBytes);
    }

    public static StreamingAdmissionResponse decodeStreamingAdmissionResponse(int minor, byte[] responseBytes) {
        requireStreamingMinor(minor);
        return nativeDecodeStreamingAdmissionResponse(minor, responseBytes);
    }

    private static void requireStreamingMinor(int minor) {
        if (minor != 1 && minor != 2) {
            throw new IllegalArgumentException("Unsupported Streaming protocol minor");
        }
    }

    /**
     * Encode one strict empty post-READY GET_HOST_INFO request.
     *
     * <p>The message type and empty payload are fixed by this method so callers cannot use Host
     * metadata discovery as a generic Control-message escape hatch.
     *
     * @param correlationId Positive Client request correlation greater than reserved IDs 1 and 2.
     * @return One complete preface-free canonical GET_HOST_INFO request frame.
     * @throws IllegalArgumentException If the correlation is invalid.
     * @throws OutOfMemoryError If native storage for the owned frame cannot be allocated.
     */
    public static byte[] encodePostReadyGetHostInfoRequest(long correlationId) {
        byte[] encoded = nativeEncodePostReadyGetHostInfoRequest(correlationId);
        if (encoded == null) {
            throw new IllegalStateException(
                    "Native protocol-v1 GET_HOST_INFO encoder returned no result");
        }
        return encoded;
    }

    /**
     * Decode one complete successful post-READY GET_HOST_INFO response.
     *
     * <p>The shared native codec requires one preface-free frame with the exact GET_HOST_INFO
     * message type, successful {@code RESPONSE} flags and status, a positive correlation greater
     * than reserved admission IDs 1 and 2, all ten canonical response fields, and no trailing
     * bytes.
     *
     * @param responseBytes Complete message envelope and payload without a Control Lane preface.
     * @return Immutable validated Host information including the echoed request correlation.
     * @throws IllegalArgumentException If the frame, envelope, payload, or any field is invalid.
     */
    public static HostInfoResponse decodePostReadyHostInfoResponse(
            byte[] responseBytes) {
        HostInfoResponse decoded = nativeDecodePostReadyHostInfoResponse(responseBytes);
        if (decoded == null) {
            throw new IllegalStateException(
                    "Native protocol-v1 GET_HOST_INFO decoder returned no result");
        }
        return decoded;
    }

    /**
     * Encode one strict empty post-READY GET_DISPLAY_LIST request.
     *
     * @param correlationId Positive Client request correlation greater than reserved IDs 1 and 2.
     * @return One complete preface-free canonical GET_DISPLAY_LIST request frame.
     * @throws IllegalArgumentException If the correlation is invalid.
     */
    public static byte[] encodePostReadyGetDisplayListRequest(long correlationId) {
        byte[] encoded = nativeEncodePostReadyGetDisplayListRequest(correlationId);
        if (encoded == null) {
            throw new IllegalStateException(
                    "Native protocol-v1 GET_DISPLAY_LIST encoder returned no result");
        }
        return encoded;
    }

    /**
     * Decode one complete successful post-READY GET_DISPLAY_LIST response.
     *
     * <p>The shared native codec requires the exact message type, successful response flags and
     * status, a positive post-admission correlation, a nonzero revision, strict nested Display
     * records in raw opaque-ID order, and no trailing bytes.
     *
     * @param responseBytes Complete message envelope and payload without a Control Lane preface.
     * @return Immutable validated Display Catalog snapshot.
     * @throws IllegalArgumentException If the frame, envelope, payload, or any record is invalid.
     * @throws OutOfMemoryError If native decode storage cannot be allocated.
     */
    public static DisplayCatalogSnapshot decodePostReadyGetDisplayListResponse(
            byte[] responseBytes) {
        DisplayCatalogSnapshot decoded =
                nativeDecodePostReadyGetDisplayListResponse(responseBytes);
        if (decoded == null) {
            throw new IllegalStateException(
                    "Native protocol-v1 GET_DISPLAY_LIST decoder returned no result");
        }
        return decoded;
    }

    /**
     * Encode one strict post-READY direct-display START_SESSION request.
     *
     * <p>The shared native session codec owns every TLV field and the complete preface-free
     * Control envelope. No Java or Kotlin caller can supply a partially encoded session payload.
     *
     * @param correlationId Positive Client request correlation greater than reserved IDs 1 and 2.
     * @param request Immutable validated direct-display request.
     * @return One complete canonical START_SESSION request frame.
     * @throws IllegalArgumentException If either input or the shared session schema is invalid.
     */
    public static byte[] encodePostReadyStartSessionRequest(
            long correlationId,
            StartSessionRequest request) {
        if (request == null) {
            throw new IllegalArgumentException("request is required");
        }
        byte[] displayId = request.copyDisplayId();
        List<QuicVideoCodec> preferences = request.getCodecPreferences();
        int[] codecPreferences = new int[preferences.size()];
        for (int index = 0; index < preferences.size(); ++index) {
            codecPreferences[index] = preferences.get(index).getWireValue();
        }
        try {
            byte[] encoded = nativeEncodePostReadyStartSessionRequest(
                    correlationId,
                    displayId,
                    request.getCatalogRevision(),
                    request.getWidth(),
                    request.getHeight(),
                    request.getFrameRateNumerator(),
                    request.getFrameRateDenominator(),
                    request.getBitrateKbps(),
                    codecPreferences,
                    request.getDynamicRange().getWireValue(),
                    request.getChroma().getWireValue());
            if (encoded == null) {
                throw new IllegalStateException(
                        "Native protocol-v1 START_SESSION encoder returned no result");
            }
            return encoded;
        } finally {
            Arrays.fill(displayId, (byte) 0);
            Arrays.fill(codecPreferences, 0);
        }
    }

    /**
     * Decode one complete successful post-READY START_SESSION response.
     *
     * <p>The native shared codec requires the exact successful envelope, exact 218-byte payload,
     * positive post-admission correlation, strict accepted-Video record, and no trailing bytes.
     * Compatibility with the originating request is enforced by the connection actor.
     *
     * @param responseBytes Complete preface-free response frame.
     * @return Immutable validated Host proposal including the echoed correlation.
     * @throws IllegalArgumentException If the frame, envelope, payload, or any field is invalid.
     */
    public static StartSessionResponse decodePostReadyStartSessionResponse(
            byte[] responseBytes) {
        StartSessionResponse decoded =
                nativeDecodePostReadyStartSessionResponse(responseBytes);
        if (decoded == null) {
            throw new IllegalStateException(
                    "Native protocol-v1 START_SESSION decoder returned no result");
        }
        return decoded;
    }

    /**
     * Encode one strict post-READY SESSION_READY request.
     *
     * <p>The shared native session codec owns every TLV field and the complete preface-free
     * Control envelope. Matching against the preceding START_SESSION proposal is enforced by the
     * connection actor before this method is called.
     *
     * @param correlationId Positive Client request correlation greater than reserved IDs 1 and 2.
     * @param request Immutable validated readiness request.
     * @return One complete canonical SESSION_READY request frame.
     * @throws IllegalArgumentException If either input or the shared session schema is invalid.
     */
    public static byte[] encodePostReadySessionReadyRequest(
            long correlationId,
            SessionReadyRequest request) {
        if (request == null) {
            throw new IllegalArgumentException("request is required");
        }
        byte[] sessionId = request.copySessionId();
        try {
            byte[] encoded = nativeEncodePostReadySessionReadyRequest(
                    correlationId,
                    sessionId,
                    request.getSessionWireId(),
                    request.getMediaEpoch(),
                    request.getCompleteDatagram(),
                    request.getVideoShard(),
                    request.getMaximumVideoAccessUnitBytes());
            if (encoded == null) {
                throw new IllegalStateException(
                        "Native protocol-v1 SESSION_READY encoder returned no result");
            }
            return encoded;
        } finally {
            Arrays.fill(sessionId, (byte) 0);
        }
    }

    /**
     * Encode one strict post-READY replacement preparation request.
     *
     * <p>The successor is first canonicalized through the standalone START_SESSION encoder. The
     * native replacement codec validates that complete frame again and embeds only its exact
     * decoded request record, preventing the two schemas from drifting.
     *
     * @param correlationId Positive Client request correlation greater than reserved IDs 1 and 2.
     * @param request Immutable active-predecessor and successor request.
     * @return One complete canonical PREPARE_SESSION_REPLACEMENT request frame.
     * @throws IllegalArgumentException If either input or the shared replacement schema is invalid.
     */
    public static byte[] encodePostReadyPrepareSessionReplacementRequest(
            long correlationId,
            PrepareSessionReplacementRequest request) {
        if (request == null) {
            throw new IllegalArgumentException("request is required");
        }
        byte[] predecessorSessionId = request.copyPredecessorSessionId();
        byte[] successorFrame =
                encodePostReadyStartSessionRequest(correlationId, request.getSuccessor());
        try {
            byte[] encoded = nativeEncodePostReadyPrepareSessionReplacementRequest(
                    correlationId,
                    predecessorSessionId,
                    request.getPredecessorSessionWireId(),
                    successorFrame);
            if (encoded == null) {
                throw new IllegalStateException(
                        "Native protocol-v1 PREPARE_SESSION_REPLACEMENT encoder returned no result");
            }
            return encoded;
        } finally {
            Arrays.fill(predecessorSessionId, (byte) 0);
            Arrays.fill(successorFrame, (byte) 0);
        }
    }

    /**
     * Decode one complete successful replacement preparation response.
     *
     * @param responseBytes Complete preface-free response frame.
     * @return Immutable replacement identity, dormant successor proposal, and commit lifetime.
     * @throws IllegalArgumentException If the frame, envelope, payload, or nested proposal is invalid.
     */
    public static PrepareSessionReplacementResponse
            decodePostReadyPrepareSessionReplacementResponse(byte[] responseBytes) {
        PrepareSessionReplacementResponse decoded =
                nativeDecodePostReadyPrepareSessionReplacementResponse(responseBytes);
        if (decoded == null) {
            throw new IllegalStateException(
                    "Native protocol-v1 PREPARE_SESSION_REPLACEMENT decoder returned no result");
        }
        return decoded;
    }

    /**
     * Encode one strict post-READY replacement commit request.
     *
     * <p>The successor readiness record is canonicalized and revalidated through the standalone
     * SESSION_READY schema before native embeds it in the commit payload.
     *
     * @param correlationId Positive Client request correlation greater than reserved IDs 1 and 2.
     * @param request Immutable exact prepared transaction and successor readiness selection.
     * @return One complete canonical COMMIT_SESSION_REPLACEMENT request frame.
     * @throws IllegalArgumentException If either input or the shared replacement schema is invalid.
     */
    public static byte[] encodePostReadyCommitSessionReplacementRequest(
            long correlationId,
            CommitSessionReplacementRequest request) {
        if (request == null) {
            throw new IllegalArgumentException("request is required");
        }
        byte[] replacementId = request.copyReplacementId();
        byte[] predecessorSessionId = request.copyPredecessorSessionId();
        byte[] successorFrame =
                encodePostReadySessionReadyRequest(correlationId, request.getSuccessor());
        try {
            byte[] encoded = nativeEncodePostReadyCommitSessionReplacementRequest(
                    correlationId,
                    replacementId,
                    predecessorSessionId,
                    successorFrame);
            if (encoded == null) {
                throw new IllegalStateException(
                        "Native protocol-v1 COMMIT_SESSION_REPLACEMENT encoder returned no result");
            }
            return encoded;
        } finally {
            Arrays.fill(replacementId, (byte) 0);
            Arrays.fill(predecessorSessionId, (byte) 0);
            Arrays.fill(successorFrame, (byte) 0);
        }
    }

    /**
     * Encode one strict post-READY replacement cancellation request.
     *
     * @param correlationId Positive Client request correlation greater than reserved IDs 1 and 2.
     * @param request Immutable exact prepared transaction identities.
     * @return One complete canonical CANCEL_SESSION_REPLACEMENT request frame.
     * @throws IllegalArgumentException If either input or the shared replacement schema is invalid.
     */
    public static byte[] encodePostReadyCancelSessionReplacementRequest(
            long correlationId,
            CancelSessionReplacementRequest request) {
        if (request == null) {
            throw new IllegalArgumentException("request is required");
        }
        byte[] replacementId = request.copyReplacementId();
        byte[] predecessorSessionId = request.copyPredecessorSessionId();
        byte[] successorSessionId = request.copySuccessorSessionId();
        try {
            byte[] encoded = nativeEncodePostReadyCancelSessionReplacementRequest(
                    correlationId,
                    replacementId,
                    predecessorSessionId,
                    successorSessionId);
            if (encoded == null) {
                throw new IllegalStateException(
                        "Native protocol-v1 CANCEL_SESSION_REPLACEMENT encoder returned no result");
            }
            return encoded;
        } finally {
            Arrays.fill(replacementId, (byte) 0);
            Arrays.fill(predecessorSessionId, (byte) 0);
            Arrays.fill(successorSessionId, (byte) 0);
        }
    }

    /**
     * Encode one strict post-READY REQUEST_IDR request.
     *
     * <p>The shared native session codec owns every TLV field and the complete preface-free
     * Control envelope. Active-session ownership and request coalescing are enforced by the
     * connection actor before this method is called.
     *
     * @param correlationId Positive Client request correlation greater than reserved IDs 1 and 2.
     * @param request Immutable validated Video-repair request.
     * @return One complete canonical REQUEST_IDR request frame.
     * @throws IllegalArgumentException If either input or the shared session schema is invalid.
     */
    public static byte[] encodePostReadyRequestIdrRequest(
            long correlationId,
            RequestIdrRequest request) {
        if (request == null) {
            throw new IllegalArgumentException("request is required");
        }
        byte[] sessionId = request.copySessionId();
        try {
            byte[] encoded = nativeEncodePostReadyRequestIdrRequest(
                    correlationId,
                    sessionId,
                    request.getHighestCompleteVideoFrame(),
                    request.getPreferredRepair().getWireValue());
            if (encoded == null) {
                throw new IllegalStateException(
                        "Native protocol-v1 REQUEST_IDR encoder returned no result");
            }
            return encoded;
        } finally {
            Arrays.fill(sessionId, (byte) 0);
        }
    }

    /**
     * Decode one strict successful post-READY REQUEST_IDR response.
     *
     * @param responseBytes Complete preface-free response frame.
     * @return Immutable validated Host repair selection including the echoed correlation.
     * @throws IllegalArgumentException If the frame, envelope, payload, or repair value is invalid.
     */
    public static RequestIdrResponse decodePostReadyRequestIdrResponse(
            byte[] responseBytes) {
        RequestIdrResponse decoded =
                nativeDecodePostReadyRequestIdrResponse(responseBytes);
        if (decoded == null) {
            throw new IllegalStateException(
                    "Native protocol-v1 REQUEST_IDR decoder returned no result");
        }
        return decoded;
    }

    /**
     * Encode one successful PING response on the post-admission Streaming Control Lane.
     *
     * <p>{@code token} is the raw token from the peer's PING request, not a pre-encoded TLV
     * payload. An empty array represents an absent token. The native shared codec constructs
     * the canonical field and envelope so callers cannot select another response type or status.
     *
     * @param correlationId Exact nonzero unsigned correlation ID bit pattern copied from the
     *     peer PING request. Host requests use an independent correlation namespace, so values
     *     1 and 2 are valid here.
     * @param token Exact 1-32 byte request token to echo, or an empty array when absent.
     * @return One complete preface-free canonical PING success response frame.
     * @throws IllegalArgumentException If the correlation ID is zero, the token is null, or the
     *     token exceeds 32 bytes.
     * @throws OutOfMemoryError If native storage for the owned frame cannot be allocated.
     */
    public static byte[] encodePostReadyPingResponse(
            long correlationId,
            byte[] token) {
        byte[] encoded = nativeEncodePostReadyPingResponse(correlationId, token);
        if (encoded == null) {
            throw new IllegalStateException(
                    "Native protocol-v1 PING response encoder returned no result");
        }
        return encoded;
    }

    /**
     * Encode one canonical reliable direct-display physical-keyboard edge.
     *
     * <p>The returned frame contains the INPUT_RELIABLE notification envelope and its strict
     * KEY_EDGE payload. It deliberately excludes the Reliable Input Lane preface, which the
     * transport prepends exactly once.
     *
     * @param inputSequence Nonzero unsigned 32-bit shared input sequence.
     * @param usagePage Nonzero unsigned 16-bit USB HID usage page.
     * @param usage Nonzero unsigned 16-bit usage within {@code usagePage}.
     * @param pressed Whether this is a press rather than a release.
     * @param modifiers Unsigned 8-bit boot-keyboard modifier state after this edge.
     * @return Complete preface-free INPUT_RELIABLE notification.
     */
    public static byte[] encodeDirectInputKeyEdge(
            long inputSequence,
            int usagePage,
            int usage,
            boolean pressed,
            int modifiers) {
        byte[] encoded =
                nativeEncodeDirectInputKeyEdge(
                        inputSequence,
                        usagePage,
                        usage,
                        pressed,
                        modifiers);
        if (encoded == null) {
            throw new IllegalStateException(
                    "Native protocol-v1 KEY_EDGE encoder returned no result");
        }
        return encoded;
    }

    /**
     * Encode one canonical reliable direct-display high-resolution pointer scroll.
     *
     * <p>The returned frame contains the INPUT_RELIABLE notification envelope and strict
     * POINTER_SCROLL payload. One wheel detent is 120 units.
     *
     * @param inputSequence Nonzero unsigned 32-bit shared input sequence.
     * @param vertical Signed 16-bit vertical wheel delta.
     * @param horizontal Signed 16-bit horizontal wheel delta.
     * @return Complete preface-free INPUT_RELIABLE notification.
     */
    public static byte[] encodeDirectInputPointerScroll(
            long inputSequence,
            int vertical,
            int horizontal) {
        byte[] encoded =
                nativeEncodeDirectInputPointerScroll(
                        inputSequence,
                        vertical,
                        horizontal);
        if (encoded == null) {
            throw new IllegalStateException(
                    "Native protocol-v1 POINTER_SCROLL encoder returned no result");
        }
        return encoded;
    }

    /**
     * Encode one canonical real-time absolute pointer position.
     *
     * @param sessionWireId Exact nonzero active Stream Session wire identifier.
     * @param inputSequence Nonzero unsigned 32-bit shared input sequence.
     * @param x Normalized unsigned 16-bit horizontal coordinate.
     * @param y Normalized unsigned 16-bit vertical coordinate.
     * @return Complete real-time input DATAGRAM.
     */
    public static byte[] encodeDirectInputPointerAbsolute(
            long sessionWireId,
            long inputSequence,
            int x,
            int y) {
        byte[] encoded =
                nativeEncodeDirectInputPointerAbsolute(
                        sessionWireId,
                        inputSequence,
                        x,
                        y);
        if (encoded == null) {
            throw new IllegalStateException(
                    "Native protocol-v1 POINTER_ABSOLUTE encoder returned no result");
        }
        return encoded;
    }

    /**
     * Encode one canonical reliable positioned pointer-button edge.
     *
     * @param inputSequence Nonzero unsigned 32-bit shared input sequence.
     * @param x Normalized unsigned 16-bit horizontal coordinate.
     * @param y Normalized unsigned 16-bit vertical coordinate.
     * @param button Canonical pointer button from 1 through 5.
     * @param pressed Whether this is a press rather than a release.
     * @return Complete preface-free INPUT_RELIABLE notification.
     */
    public static byte[] encodeDirectInputPointerButton(
            long inputSequence,
            int x,
            int y,
            int button,
            boolean pressed) {
        byte[] encoded =
                nativeEncodeDirectInputPointerButton(
                        inputSequence,
                        x,
                        y,
                        button,
                        pressed);
        if (encoded == null) {
            throw new IllegalStateException(
                    "Native protocol-v1 POINTER_BUTTON encoder returned no result");
        }
        return encoded;
    }

    /**
     * Encode one canonical reliable positioned pointer-scroll update.
     *
     * @param inputSequence Nonzero unsigned 32-bit shared input sequence.
     * @param x Normalized unsigned 16-bit horizontal coordinate.
     * @param y Normalized unsigned 16-bit vertical coordinate.
     * @param vertical Signed 16-bit vertical wheel delta.
     * @param horizontal Signed 16-bit horizontal wheel delta.
     * @return Complete preface-free INPUT_RELIABLE notification.
     */
    public static byte[] encodeDirectInputPointerScrollAt(
            long inputSequence,
            int x,
            int y,
            int vertical,
            int horizontal) {
        byte[] encoded =
                nativeEncodeDirectInputPointerScrollAt(
                        inputSequence,
                        x,
                        y,
                        vertical,
                        horizontal);
        if (encoded == null) {
            throw new IllegalStateException(
                    "Native protocol-v1 POINTER_SCROLL_AT encoder returned no result");
        }
        return encoded;
    }


    /**
     * Encode one canonical reliable direct-display touch lifecycle edge.
     *
     * <p>The returned frame contains the INPUT_RELIABLE notification envelope and its strict
     * TOUCH_EDGE payload. It deliberately excludes the Reliable Input Lane preface, which the
     * transport prepends exactly once.
     *
     * @param inputSequence Nonzero unsigned 32-bit shared input sequence.
     * @param contactId Unsigned 32-bit contact identifier.
     * @param event Touch event: 1 down, 2 up, or 3 cancel.
     * @param x Normalized unsigned 16-bit horizontal coordinate.
     * @param y Normalized unsigned 16-bit vertical coordinate.
     * @param pressure Normalized unsigned 16-bit pressure.
     * @param major Normalized unsigned 16-bit major contact axis.
     * @param minor Normalized unsigned 16-bit minor contact axis.
     * @param rotationCentidegrees Signed 16-bit clockwise rotation from screen vertical.
     * @return Complete preface-free INPUT_RELIABLE notification.
     */
    public static byte[] encodeDirectInputTouchEdge(
            long inputSequence,
            long contactId,
            int event,
            int x,
            int y,
            int pressure,
            int major,
            int minor,
            int rotationCentidegrees) {
        byte[] encoded =
                nativeEncodeDirectInputTouchEdge(
                        inputSequence,
                        contactId,
                        event,
                        x,
                        y,
                        pressure,
                        major,
                        minor,
                        rotationCentidegrees);
        if (encoded == null) {
            throw new IllegalStateException(
                    "Native protocol-v1 TOUCH_EDGE encoder returned no result");
        }
        return encoded;
    }

    /**
     * Encode one canonical real-time direct-display touch move.
     *
     * @param sessionWireId Exact nonzero active Stream Session wire identifier.
     * @param inputSequence Nonzero unsigned 32-bit shared input sequence.
     * @param contactId Unsigned 32-bit contact identifier.
     * @param x Normalized unsigned 16-bit horizontal coordinate.
     * @param y Normalized unsigned 16-bit vertical coordinate.
     * @param pressure Normalized unsigned 16-bit pressure.
     * @param major Normalized unsigned 16-bit major contact axis.
     * @param minor Normalized unsigned 16-bit minor contact axis.
     * @param rotationCentidegrees Signed 16-bit clockwise rotation from screen vertical.
     * @return Complete 40-byte real-time input DATAGRAM.
     */
    public static byte[] encodeDirectInputTouchMove(
            long sessionWireId,
            long inputSequence,
            long contactId,
            int x,
            int y,
            int pressure,
            int major,
            int minor,
            int rotationCentidegrees) {
        byte[] encoded =
                nativeEncodeDirectInputTouchMove(
                        sessionWireId,
                        inputSequence,
                        contactId,
                        x,
                        y,
                        pressure,
                        major,
                        minor,
                        rotationCentidegrees);
        if (encoded == null) {
            throw new IllegalStateException(
                    "Native protocol-v1 TOUCH_MOVE encoder returned no result");
        }
        return encoded;
    }

    /**
     * Require native acceptance of one exact canonical credential SPKI.
     *
     * @param scheme Fixed credential scheme.
     * @param credentialSpki Complete DER SubjectPublicKeyInfo.
     */
    public static void validateCredentialSpki(
            CredentialScheme scheme,
            byte[] credentialSpki) {
        requireScheme(scheme);
        nativeValidateCredentialSpki(scheme.getWireValue(), credentialSpki);
    }

    /**
     * Require native acceptance of one scheme-bound proof signature representation.
     *
     * @param scheme Fixed credential scheme.
     * @param signature Complete proof signature.
     */
    public static void validateProofSignature(
            CredentialScheme scheme,
            byte[] signature) {
        requireScheme(scheme);
        nativeValidateProofSignature(scheme.getWireValue(), signature);
    }

    private static void requireScheme(CredentialScheme scheme) {
        if (scheme == null) {
            throw new IllegalArgumentException("scheme is required");
        }
    }

    private static native byte[] nativeBuildPairingProofTranscript(
            byte[] exporter,
            byte[] hostId,
            byte[] hostIdentity,
            int scheme,
            byte[] credentialDigest,
            byte[] admissionHash);

    private static native byte[] nativeBuildStreamingProofTranscript(
            int minor,
            byte[] exporter,
            byte[] hostId,
            byte[] hostIdentity,
            byte[] principalId,
            long credentialEpoch,
            long authorizationGeneration,
            int scheme,
            byte[] credentialDigest,
            byte[] admissionHash);

    private static native byte[] nativeEncodePairingClientProof(
            int scheme,
            byte[] credentialSpki,
            byte[] admissionHash,
            byte[] signature);

    private static native byte[] nativeEncodeStreamingClientProof(
            byte[] principalId,
            long credentialEpoch,
            long authorizationGeneration,
            byte[] admissionHash,
            byte[] signature,
            int scheme);

    private static native byte[] nativeEncodePairingAdmission(
            byte[] hostId,
            byte[] tokenId,
            byte[] invitationSecret,
            byte[] clientNameUtf8);

    private static native byte[] nativeEncodeStreamingAdmission(
            int minor,
            long capabilityBits,
            byte[] softwareVersionUtf8);

    private static native byte[] nativeAssembleEarlyStreamingHello(byte[] admissionRequest);

    private static native byte[] nativeAssembleProofFirstAdmission(
            int profile,
            int scheme,
            byte[] proofPayload,
            byte[] admissionRequest);

    private static native PairingAdmissionResponse nativeDecodePairingAdmissionResponse(
            byte[] responseBytes);

    private static native int nativeClassifyStreamingAdmissionFirstEnvelope(
            byte[] envelopeBytes);

    private static native StreamingAdmissionResponse nativeDecodeStreamingAdmissionResponse(
            int minor,
            byte[] responseBytes);

    private static native HostInfoResponse nativeDecodePostReadyHostInfoResponse(
            byte[] responseBytes);

    private static native byte[] nativeEncodePostReadyGetHostInfoRequest(
            long correlationId);

    private static native byte[] nativeEncodePostReadyGetDisplayListRequest(
            long correlationId);

    private static native DisplayCatalogSnapshot nativeDecodePostReadyGetDisplayListResponse(
            byte[] responseBytes);

    private static native byte[] nativeEncodePostReadyStartSessionRequest(
            long correlationId,
            byte[] displayId,
            long catalogRevision,
            int width,
            int height,
            long frameRateNumerator,
            long frameRateDenominator,
            long bitrateKbps,
            int[] codecPreferences,
            int dynamicRange,
            int chroma);

    private static native StartSessionResponse nativeDecodePostReadyStartSessionResponse(
            byte[] responseBytes);

    private static native byte[] nativeEncodePostReadySessionReadyRequest(
            long correlationId,
            byte[] sessionId,
            long sessionWireId,
            long mediaEpoch,
            int completeDatagram,
            int videoShard,
            int maximumVideoAccessUnitBytes);

    private static native byte[] nativeEncodePostReadyPrepareSessionReplacementRequest(
            long correlationId,
            byte[] predecessorSessionId,
            long predecessorSessionWireId,
            byte[] successorStartSessionFrame);

    private static native PrepareSessionReplacementResponse
            nativeDecodePostReadyPrepareSessionReplacementResponse(byte[] responseBytes);

    private static native byte[] nativeEncodePostReadyCommitSessionReplacementRequest(
            long correlationId,
            byte[] replacementId,
            byte[] predecessorSessionId,
            byte[] successorSessionReadyFrame);

    private static native byte[] nativeEncodePostReadyCancelSessionReplacementRequest(
            long correlationId,
            byte[] replacementId,
            byte[] predecessorSessionId,
            byte[] successorSessionId);

    private static native byte[] nativeEncodePostReadyRequestIdrRequest(
            long correlationId,
            byte[] sessionId,
            long highestCompleteVideoFrame,
            int preferredRepair);

    private static native RequestIdrResponse nativeDecodePostReadyRequestIdrResponse(
            byte[] responseBytes);

    private static native byte[] nativeEncodePostReadyPingResponse(
            long correlationId,
            byte[] token);

    private static native byte[] nativeEncodeDirectInputKeyEdge(
            long inputSequence,
            int usagePage,
            int usage,
            boolean pressed,
            int modifiers);

    private static native byte[] nativeEncodeDirectInputPointerScroll(
            long inputSequence,
            int vertical,
            int horizontal);

    private static native byte[] nativeEncodeDirectInputPointerAbsolute(
            long sessionWireId,
            long inputSequence,
            int x,
            int y);

    private static native byte[] nativeEncodeDirectInputPointerButton(
            long inputSequence,
            int x,
            int y,
            int button,
            boolean pressed);

    private static native byte[] nativeEncodeDirectInputPointerScrollAt(
            long inputSequence,
            int x,
            int y,
            int vertical,
            int horizontal);

    private static native byte[] nativeEncodeDirectInputTouchEdge(
            long inputSequence,
            long contactId,
            int event,
            int x,
            int y,
            int pressure,
            int major,
            int minor,
            int rotationCentidegrees);

    private static native byte[] nativeEncodeDirectInputTouchMove(
            long sessionWireId,
            long inputSequence,
            long contactId,
            int x,
            int y,
            int pressure,
            int major,
            int minor,
            int rotationCentidegrees);

    /**
     * Encodes one canonical real-time MIC DATAGRAM carrying a single opus frame.
     *
     * @param sessionWireId Exact nonzero active Stream Session identifier.
     * @param micSequence Nonzero unsigned 32-bit per-channel microphone sequence.
     * @param opus Complete opus packet bytes (48 kHz, mono, 20 ms).
     * @return Complete MIC DATAGRAM, or null with an exception pending.
     */
    public static byte[] encodeDirectMicDatagram(
            long sessionWireId,
            long micSequence,
            byte[] opus) {
        if (sessionWireId <= 0 || micSequence <= 0 || opus == null || opus.length == 0) {
            throw new IllegalArgumentException(
                    "MIC DATAGRAM requires a session id, a nonzero sequence, and opus bytes");
        }
        if (opus.length > 1500) {
            throw new IllegalArgumentException("MIC DATAGRAM opus payload exceeds 1500 bytes");
        }
        byte[] encoded =
                nativeEncodeDirectMicDatagram(
                        sessionWireId,
                        micSequence,
                        opus);
        if (encoded == null) {
            throw new IllegalStateException(
                    "Native protocol-v1 MIC encoder returned no result");
        }
        return encoded;
    }

    private static native byte[] nativeEncodeDirectMicDatagram(
            long sessionWireId,
            long micSequence,
            byte[] opus);

    private static native void nativeValidateCredentialSpki(
            int scheme,
            byte[] credentialSpki);

    private static native void nativeValidateProofSignature(
            int scheme,
            byte[] signature);
}
