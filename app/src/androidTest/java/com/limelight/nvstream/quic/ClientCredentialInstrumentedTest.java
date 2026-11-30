package com.limelight.nvstream.quic;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.os.Build;
import android.util.Base64;
import android.util.Log;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.limelight.nvstream.jni.ProtocolV1Bridge;

import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Physical-device gate for per-Host Android Keystore credentials and native codec parity.
 */
@RunWith(AndroidJUnit4.class)
public class ClientCredentialInstrumentedTest {
    private static final String LOG_TAG = "ClientCredentialGate";

    /**
     * Generates, reloads, signs, persists, native-encodes, and deletes one physical-device key.
     *
     * @throws Exception If any Android Keystore, SQLite, JNI, or signature invariant fails.
     */
    @Test
    public void p256CredentialProofAndPersistenceGate() throws Exception {
        Assume.assumeTrue(Build.VERSION.SDK_INT >= Build.VERSION_CODES.M);
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        ClientCredentialManager manager = new ClientCredentialManager(context);
        HostSecurityStore store = new HostSecurityStore(context);
        SecureRandom random = new SecureRandom();
        byte[] hostId = new byte[16];
        byte[] hostIdentity = new byte[32];
        byte[] principalId = new byte[16];
        byte[] tokenId = new byte[16];
        byte[] invitationSecret = new byte[32];
        byte[] exporter = new byte[32];
        byte[] admissionHash = new byte[32];
        random.nextBytes(hostId);
        random.nextBytes(hostIdentity);
        random.nextBytes(principalId);
        random.nextBytes(tokenId);
        random.nextBytes(invitationSecret);
        random.nextBytes(exporter);
        random.nextBytes(admissionHash);

        ClientCredential credential = null;
        HostSecurityBinding binding = null;
        long started = System.nanoTime();
        try {
            credential = manager.getOrCreate(hostId, hostIdentity);
            assertEquals(CredentialScheme.ECDSA_P256_SHA256, credential.getScheme());
            assertEquals(91, credential.getSubjectPublicKeyInfo().length);
            assertEquals(
                    ClientCredentialManager.aliasFor(hostId, hostIdentity),
                    credential.getAlias());
            ClientCredentialValidator.validate(
                    credential.getScheme(), credential.getSubjectPublicKeyInfo());
            ProtocolV1Bridge.validateCredentialSpki(
                    credential.getScheme(), credential.getSubjectPublicKeyInfo());

            KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
            keyStore.load(null);
            Key privateKey = keyStore.getKey(credential.getAlias(), null);
            assertNotNull(privateKey);
            assertNull(privateKey.getFormat());
            assertNull(privateKey.getEncoded());

            byte[] javaPairingTranscript = ClientProofTranscript.buildPairing(
                    exporter,
                    hostId,
                    hostIdentity,
                    credential.getScheme(),
                    credential.getDigest(),
                    admissionHash);
            byte[] nativePairingTranscript = ProtocolV1Bridge.buildPairingProofTranscript(
                    exporter,
                    hostId,
                    hostIdentity,
                    credential.getScheme(),
                    credential.getDigest(),
                    admissionHash);
            assertArrayEquals(javaPairingTranscript, nativePairingTranscript);

            byte[] pairingSignature = manager.sign(credential, nativePairingTranscript);
            EcdsaSignatureCodec.validateP256(pairingSignature);
            ProtocolV1Bridge.validateProofSignature(
                    credential.getScheme(), pairingSignature);
            verify(
                    credential,
                    nativePairingTranscript,
                    pairingSignature);

            try (PairingInvitation invitation = PairingInvitation.parse(
                    invitationUri(
                            hostId,
                            tokenId,
                            invitationSecret,
                            hostIdentity))) {
                byte[] secretCopy = invitation.copyInvitationSecret();
                byte[] pairingAdmission;
                try {
                    pairingAdmission = ProtocolV1Bridge.encodePairingAdmission(
                            invitation.getHostId(),
                            invitation.getTokenId(),
                            secretCopy,
                            "Artemis".getBytes(StandardCharsets.UTF_8));
                } finally {
                    Arrays.fill(secretCopy, (byte) 0);
                }
                byte[] pairingAdmissionHash =
                        MessageDigest.getInstance("SHA-256").digest(pairingAdmission);
                byte[] pairingPayload = new ClientProofSigner(manager)
                        .signPairing(
                                invitation,
                                credential,
                                exporter,
                                pairingAdmissionHash)
                        .encodePayload();
                byte[] pairingBatch = ProtocolV1Bridge.assembleProofFirstAdmission(
                        ProtocolV1Bridge.PROFILE_PAIRING,
                        credential.getScheme(),
                        pairingPayload,
                        pairingAdmission);
                assertEquals(
                        16 + 24 + pairingPayload.length + pairingAdmission.length,
                        pairingBatch.length);
                assertArrayEquals(
                        pairingAdmission,
                        Arrays.copyOfRange(
                                pairingBatch,
                                pairingBatch.length - pairingAdmission.length,
                                pairingBatch.length));
                PairingAdmissionResponse pairingResponse =
                        ProtocolV1Bridge.decodePairingAdmissionResponse(
                                successfulPairingResponse(principalId, hostId));
                assertArrayEquals(principalId, pairingResponse.getPrincipalId());
                assertArrayEquals(hostId, pairingResponse.getHostId());
                assertEquals(0x7b, pairingResponse.getGrantedAcl());
                assertEquals(1, pairingResponse.getAuthorizationGeneration());
                assertEquals(1, pairingResponse.getCredentialEpoch());
                assertEquals(
                        HostSecurityBinding.VISIBILITY_OWNER_ONLY,
                        pairingResponse.getInstanceVisibility());

                byte[] mismatchedAdmission = pairingAdmission.clone();
                mismatchedAdmission[mismatchedAdmission.length - 1] ^= 1;
                try {
                    ProtocolV1Bridge.assembleProofFirstAdmission(
                            ProtocolV1Bridge.PROFILE_PAIRING,
                            credential.getScheme(),
                            pairingPayload,
                            mismatchedAdmission);
                    throw new AssertionError("Mismatched Pairing admission hash was accepted");
                } catch (IllegalArgumentException expected) {
                    assertNotNull(expected.getMessage());
                } finally {
                    Arrays.fill(mismatchedAdmission, (byte) 0);
                }
                Arrays.fill(pairingBatch, (byte) 0);
                Arrays.fill(pairingPayload, (byte) 0);
                Arrays.fill(pairingAdmissionHash, (byte) 0);
                Arrays.fill(pairingAdmission, (byte) 0);
            }

            binding = new HostSecurityBinding(
                    hostId,
                    hostIdentity,
                    principalId,
                    credential.getAlias(),
                    credential.getScheme(),
                    credential.getDigest(),
                    1,
                    1,
                    0x7b,
                    HostSecurityBinding.VISIBILITY_OWNER_ONLY,
                    null);
            store.activatePairing(
                    binding,
                    new PairedHostEndpoint(hostId, "instrumented-host.local", 47989));
            assertTrue(binding.contentEquals(store.loadByHostId(hostId)));
            ClientCredential reloaded = manager.load(binding);
            assertArrayEquals(credential.getDigest(), reloaded.getDigest());

            byte[] javaStreamingTranscript = ClientProofTranscript.buildStreaming(
                    exporter,
                    hostId,
                    hostIdentity,
                    principalId,
                    1,
                    1,
                    credential.getScheme(),
                    credential.getDigest(),
                    admissionHash);
            byte[] nativeStreamingTranscript =
                    ProtocolV1Bridge.buildStreamingProofTranscript(
                            exporter,
                            hostId,
                            hostIdentity,
                            principalId,
                            1,
                            1,
                            credential.getScheme(),
                            credential.getDigest(),
                            admissionHash);
            assertArrayEquals(javaStreamingTranscript, nativeStreamingTranscript);
            ClientProofSigner.StreamingProof streamingProof =
                    new ClientProofSigner(manager).signStreaming(
                            binding, exporter, admissionHash);
            assertTrue(streamingProof.encodePayload().length > 0);
            ProtocolV1Bridge.validateProofSignature(
                    credential.getScheme(), streamingProof.getSignature());

            byte[] streamingAdmission = ProtocolV1Bridge.encodeStreamingAdmission(
                    0,
                    "Artemis/20.2.6".getBytes(StandardCharsets.UTF_8));
            byte[] earlyStreamingHello =
                    ProtocolV1Bridge.assembleEarlyStreamingHello(streamingAdmission);
            assertEquals(16 + streamingAdmission.length, earlyStreamingHello.length);
            assertEquals(0x53535131, ByteBuffer.wrap(earlyStreamingHello).getInt());
            assertEquals(0x10, earlyStreamingHello[4] & 0xff);
            assertArrayEquals(
                    streamingAdmission,
                    Arrays.copyOfRange(earlyStreamingHello, 16, earlyStreamingHello.length));
            byte[] streamingAdmissionHash =
                    MessageDigest.getInstance("SHA-256").digest(streamingAdmission);
            byte[] streamingPayload = new ClientProofSigner(manager)
                    .signStreaming(binding, exporter, streamingAdmissionHash)
                    .encodePayload();
            byte[] streamingBatch = ProtocolV1Bridge.assembleProofFirstAdmission(
                    ProtocolV1Bridge.PROFILE_STREAMING,
                    credential.getScheme(),
                    streamingPayload,
                    streamingAdmission);
            assertEquals(
                    16 + 24 + streamingPayload.length + streamingAdmission.length,
                    streamingBatch.length);
            assertArrayEquals(
                    streamingAdmission,
                    Arrays.copyOfRange(
                            streamingBatch,
                            streamingBatch.length - streamingAdmission.length,
                            streamingBatch.length));
            byte[] encodedStreamingResponse = successfulStreamingResponse(hostId);
            assertEquals(
                    ProtocolV1Bridge.STREAMING_ADMISSION_FIRST_PROOF,
                    ProtocolV1Bridge.classifyStreamingAdmissionFirstEnvelope(
                            Arrays.copyOfRange(encodedStreamingResponse, 0, 24)));
            assertEquals(
                    ProtocolV1Bridge.STREAMING_ADMISSION_FIRST_HELLO,
                    ProtocolV1Bridge.classifyStreamingAdmissionFirstEnvelope(
                            Arrays.copyOfRange(encodedStreamingResponse, 24, 48)));
            StreamingAdmissionResponse streamingResponse =
                    ProtocolV1Bridge.decodeStreamingAdmissionResponse(
                            encodedStreamingResponse);
            assertArrayEquals(hostId, streamingResponse.getHostId());
            assertEquals(
                    StreamingAdmissionResponse.CAPABILITY_MASK,
                    streamingResponse.getCapabilityBits());
            assertEquals(65536, streamingResponse.getMaximumControlPayload());
            assertEquals(16777216, streamingResponse.getMaximumBulkPayload());
            byte[] obsolete = encodedStreamingResponse.clone();
            obsolete[57] = 1;
            try {
                ProtocolV1Bridge.decodeStreamingAdmissionResponse(obsolete);
                throw new AssertionError("Obsolete Streaming minor was accepted");
            } catch (IllegalArgumentException expected) {
                assertNotNull(expected.getMessage());
            }
            encodedStreamingResponse[23] ^= 1;
            try {
                ProtocolV1Bridge.decodeStreamingAdmissionResponse(encodedStreamingResponse);
                throw new AssertionError("Wrong proof correlation ID was accepted");
            } catch (IllegalArgumentException expected) {
                assertNotNull(expected.getMessage());
            }
            Arrays.fill(encodedStreamingResponse, (byte) 0);
            Arrays.fill(streamingBatch, (byte) 0);
            Arrays.fill(earlyStreamingHello, (byte) 0);
            Arrays.fill(streamingPayload, (byte) 0);
            Arrays.fill(streamingAdmissionHash, (byte) 0);
            Arrays.fill(streamingAdmission, (byte) 0);

            ExecutorService callbackExecutor =
                    Executors.newSingleThreadExecutor(
                            runnable -> new Thread(runnable, "credential-gate-callback"));
            try (ClientProofWorkQueue proofQueue =
                         new ClientProofWorkQueue(new ClientProofSigner(manager))) {
                AtomicReference<ClientProofCompletion> completion = new AtomicReference<>();
                CountDownLatch delivered = new CountDownLatch(1);
                proofQueue.submitStreaming(
                        7,
                        binding,
                        exporter,
                        admissionHash,
                        callbackExecutor,
                        result -> {
                            completion.set(result);
                            delivered.countDown();
                        });
                assertTrue(delivered.await(5, TimeUnit.SECONDS));
                assertTrue(completion.get() instanceof ClientProofCompletion.Success);
                ClientProofCompletion.Success success =
                        (ClientProofCompletion.Success) completion.get();
                try {
                    assertTrue(success.getPayload().length > 0);
                } finally {
                    success.close();
                }
            } finally {
                callbackExecutor.shutdownNow();
            }

            ClientCredential sameCredential = manager.getOrCreate(hostId, hostIdentity);
            assertArrayEquals(credential.getDigest(), sameCredential.getDigest());
        } finally {
            Arrays.fill(invitationSecret, (byte) 0);
            if (binding != null) {
                store.deleteBinding(binding.getHostId());
            }
            store.close();
            if (credential != null) {
                manager.delete(credential);
                KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
                keyStore.load(null);
                assertFalse(keyStore.containsAlias(credential.getAlias()));
            }
            Log.i(
                    LOG_TAG,
                    "sdk=" + Build.VERSION.SDK_INT +
                            " model=" + Build.MODEL +
                            " gate_ms=" + ((System.nanoTime() - started) / 1_000_000.0));
        }
    }

    private static void verify(
            ClientCredential credential,
            byte[] transcript,
            byte[] signature) throws Exception {
        Signature verifier = Signature.getInstance(
                credential.getScheme().getSignatureAlgorithm());
        verifier.initVerify(credential.getPublicKey());
        verifier.update(transcript);
        assertTrue(verifier.verify(signature));
    }

    private static byte[] successfulPairingResponse(
            byte[] principalId,
            byte[] hostId) {
        ByteBuffer payload = ByteBuffer.allocate(105).order(ByteOrder.BIG_ENDIAN);
        putTlv(payload, 1, principalId);
        putTlv(payload, 2, hostId);
        putTlv(payload, 3, ByteBuffer.allocate(8).putLong(0x7b).array());
        putTlv(payload, 4, ByteBuffer.allocate(8).putLong(1).array());
        putTlv(payload, 5, ByteBuffer.allocate(8).putLong(1).array());
        putTlv(
                payload,
                6,
                new byte[]{(byte) HostSecurityBinding.VISIBILITY_OWNER_ONLY});
        return successfulResponse(0x0100, payload.array());
    }

    private static byte[] successfulStreamingResponse(byte[] hostId) {
        ByteBuffer payload = ByteBuffer.allocate(74).order(ByteOrder.BIG_ENDIAN);
        putTlv(payload, 1, ByteBuffer.allocate(2).putShort((short) 2).array());
        putTlv(
                payload,
                2,
                ByteBuffer.allocate(8)
                        .putLong(StreamingAdmissionResponse.CAPABILITY_MASK)
                        .array());
        putTlv(payload, 3, hostId);
        putTlv(payload, 4, ByteBuffer.allocate(4).putInt(65536).array());
        putTlv(payload, 5, ByteBuffer.allocate(4).putInt(16777216).array());
        return successfulResponse(0x0001, payload.array());
    }

    private static byte[] successfulResponse(int admissionType, byte[] payload) {
        ByteBuffer encoded = ByteBuffer.allocate(48 + payload.length).order(ByteOrder.BIG_ENDIAN);
        putResponseEnvelope(encoded, 0x0004, 0, 1);
        putResponseEnvelope(encoded, admissionType, payload.length, 2);
        encoded.put(payload);
        return encoded.array();
    }

    private static void putResponseEnvelope(
            ByteBuffer output,
            int messageType,
            int payloadLength,
            long correlationId) {
        output.putInt(0x53514d31);
        output.putShort((short) messageType);
        output.putShort((short) 1);
        output.putInt(payloadLength);
        output.putInt(0);
        output.putLong(correlationId);
    }

    private static void putTlv(ByteBuffer output, int fieldId, byte[] value) {
        output.putShort((short) fieldId);
        output.putShort((short) 0);
        output.putInt(value.length);
        output.put(value);
    }

    private static String invitationUri(
            byte[] hostId,
            byte[] tokenId,
            byte[] secret,
            byte[] hostIdentity) {
        byte[] payload = new byte[97];
        payload[0] = 1;
        System.arraycopy(hostId, 0, payload, 1, 16);
        System.arraycopy(tokenId, 0, payload, 17, 16);
        System.arraycopy(secret, 0, payload, 33, 32);
        System.arraycopy(hostIdentity, 0, payload, 65, 32);
        return "sunshine://pair/v1/" + uuidText(hostId) +
                "?port=47989#" +
                Base64.encodeToString(
                        payload,
                        Base64.URL_SAFE | Base64.NO_PADDING | Base64.NO_WRAP);
    }

    private static String uuidText(byte[] value) {
        StringBuilder hex = new StringBuilder(32);
        for (byte element : value) {
            hex.append(String.format(java.util.Locale.ROOT, "%02x", element & 0xff));
        }
        return hex.substring(0, 8) + "-" +
                hex.substring(8, 12) + "-" +
                hex.substring(12, 16) + "-" +
                hex.substring(16, 20) + "-" +
                hex.substring(20);
    }
}
