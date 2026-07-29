package com.limelight.nvstream.quic;

import android.annotation.SuppressLint;
import android.content.Context;
import android.os.Build;
import android.security.KeyPairGeneratorSpec;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import androidx.annotation.RequiresApi;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.UnrecoverableKeyException;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.Arrays;
import java.util.Calendar;

import javax.security.auth.x500.X500Principal;

/**
 * Creates and uses one non-exportable Android Keystore Client Credential per Host.
 *
 * <p>All methods are synchronous. Callers must run generation and signing on a bounded worker,
 * never on the UI thread or inside a native QUIC callback.
 */
public final class ClientCredentialManager {
    private static final Object KEYSTORE_LOCK = new Object();
    private static final String KEYSTORE_PROVIDER = "AndroidKeyStore";
    private static final String ALIAS_PREFIX = "artemis-sunshine-v1-";
    private static final byte[] ALIAS_CONTEXT =
            new byte[]{
                    'A', 'r', 't', 'e', 'm', 'i', 's', '-',
                    'C', 'l', 'i', 'e', 'n', 't', '-',
                    'C', 'r', 'e', 'd', 'e', 'n', 't', 'i', 'a', 'l', '-',
                    'v', '1'
            };

    private final Context context;

    /**
     * Create a manager using the application Context for the API 21/22 Keystore path.
     *
     * @param context Android context.
     */
    public ClientCredentialManager(Context context) {
        if (context == null) {
            throw new IllegalArgumentException("context is required");
        }
        this.context = context.getApplicationContext();
    }

    /**
     * Generate or reload the mandatory per-Host credential for this Android API level.
     *
     * <p>An existing alias is validated exactly and is never silently replaced. API 23 and later
     * fail closed if P-256 generation is unavailable rather than downgrading to RSA.
     *
     * @param hostId Exact 16-byte Host ID.
     * @param hostIdentity Exact 32-byte expected Host Identity pin.
     * @return Public view of the non-exportable credential.
     * @throws GeneralSecurityException If Android Keystore cannot create or validate the key.
     */
    public ClientCredential getOrCreate(byte[] hostId, byte[] hostIdentity)
            throws GeneralSecurityException {
        ClientProofTranscript.requireLength(hostId, 16, "hostId");
        ClientProofTranscript.requireLength(hostIdentity, 32, "hostIdentity");
        CredentialScheme scheme = CredentialScheme.forAndroidApi(Build.VERSION.SDK_INT);
        String alias = aliasFor(hostId, hostIdentity);

        synchronized (KEYSTORE_LOCK) {
            KeyStore keyStore = openKeyStore();
            if (keyStore.containsAlias(alias)) {
                return load(keyStore, alias, scheme);
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                generateP256(alias);
            } else {
                generateRsa2048(alias);
            }

            try {
                return load(openKeyStore(), alias, scheme);
            } catch (GeneralSecurityException | RuntimeException failure) {
                KeyStore cleanupStore = openKeyStore();
                if (cleanupStore.containsAlias(alias)) {
                    cleanupStore.deleteEntry(alias);
                }
                throw failure;
            }
        }
    }

    /**
     * Reload and validate the exact credential named by a durable Host binding.
     *
     * @param binding Durable Host binding.
     * @return Validated public credential.
     * @throws GeneralSecurityException If the alias is missing or no longer matches the binding.
     */
    public ClientCredential load(HostSecurityBinding binding) throws GeneralSecurityException {
        if (binding == null) {
            throw new IllegalArgumentException("binding is required");
        }
        String expectedAlias = aliasFor(binding.getHostId(), binding.getHostIdentity());
        if (!expectedAlias.equals(binding.getKeyAlias())) {
            throw new GeneralSecurityException("Host binding contains a non-canonical key alias");
        }

        synchronized (KEYSTORE_LOCK) {
            KeyStore keyStore = openKeyStore();
            ClientCredential credential =
                    load(keyStore, binding.getKeyAlias(), binding.getCredentialScheme());
            if (!java.security.MessageDigest.isEqual(
                    credential.getDigest(), binding.getCredentialDigest())) {
                throw new GeneralSecurityException(
                        "Android Keystore credential does not match the durable Host binding");
            }
            return credential;
        }
    }

    /**
     * Sign an exact proof transcript and self-verify the result.
     *
     * <p>P-256 provider output is strictly decoded and normalized to low-S before verification.
     * RSA output must be exactly 256 bytes. The private key never leaves Android Keystore.
     *
     * @param credential Validated credential view.
     * @param transcript Exact complete Client Proof transcript.
     * @return Scheme-bound canonical signature.
     * @throws GeneralSecurityException If the key changed, signing failed, or self-verification
     *                                  failed.
     */
    public byte[] sign(ClientCredential credential, byte[] transcript)
            throws GeneralSecurityException {
        if (credential == null) {
            throw new IllegalArgumentException("credential is required");
        }
        if (transcript == null) {
            throw new IllegalArgumentException("transcript is required");
        }

        synchronized (KEYSTORE_LOCK) {
            KeyStore keyStore = openKeyStore();
            ClientCredential reloaded =
                    load(keyStore, credential.getAlias(), credential.getScheme());
            if (!java.security.MessageDigest.isEqual(
                    credential.getDigest(), reloaded.getDigest())) {
                throw new GeneralSecurityException("Client Credential changed before signing");
            }

            Key key = keyStore.getKey(credential.getAlias(), null);
            if (!(key instanceof PrivateKey)) {
                throw new UnrecoverableKeyException("Android Keystore private key is unavailable");
            }
            PrivateKey privateKey = (PrivateKey) key;
            requireOpaque(privateKey);

            Signature signer = Signature.getInstance(
                    credential.getScheme().getSignatureAlgorithm());
            signer.initSign(privateKey);
            signer.update(transcript);
            byte[] providerSignature = signer.sign();
            byte[] canonicalSignature = null;
            boolean returningSignature = false;
            try {
                if (credential.getScheme() == CredentialScheme.ECDSA_P256_SHA256) {
                    try {
                        canonicalSignature =
                                EcdsaSignatureCodec.normalizeP256(providerSignature);
                        EcdsaSignatureCodec.validateP256(canonicalSignature);
                    } catch (IllegalArgumentException e) {
                        throw new GeneralSecurityException(
                                "Android Keystore returned a non-canonical P-256 signature",
                                e);
                    }
                } else {
                    if (providerSignature.length != 256) {
                        throw new GeneralSecurityException(
                                "Android Keystore returned a non-RSA-2048 signature");
                    }
                    canonicalSignature = providerSignature;
                }

                Signature verifier = Signature.getInstance(
                        credential.getScheme().getSignatureAlgorithm());
                verifier.initVerify(reloaded.getPublicKey());
                verifier.update(transcript);
                if (!verifier.verify(canonicalSignature)) {
                    throw new GeneralSecurityException(
                            "Client Proof signature self-verification failed");
                }
                returningSignature = true;
                return canonicalSignature;
            } finally {
                if (providerSignature != canonicalSignature || !returningSignature) {
                    Arrays.fill(providerSignature, (byte) 0);
                }
                if (!returningSignature &&
                        canonicalSignature != null &&
                        canonicalSignature != providerSignature) {
                    Arrays.fill(canonicalSignature, (byte) 0);
                }
            }
        }
    }

    /**
     * Delete an unreferenced credential after its durable Host binding has been removed.
     *
     * @param credential Exact credential to delete.
     * @throws GeneralSecurityException If the alias changed or deletion failed.
     */
    public void delete(ClientCredential credential) throws GeneralSecurityException {
        if (credential == null) {
            throw new IllegalArgumentException("credential is required");
        }

        synchronized (KEYSTORE_LOCK) {
            KeyStore keyStore = openKeyStore();
            if (!keyStore.containsAlias(credential.getAlias())) {
                return;
            }
            ClientCredential existing =
                    load(keyStore, credential.getAlias(), credential.getScheme());
            if (!java.security.MessageDigest.isEqual(
                    credential.getDigest(), existing.getDigest())) {
                throw new GeneralSecurityException(
                        "Refusing to delete a different Android Keystore credential");
            }
            keyStore.deleteEntry(credential.getAlias());
            if (keyStore.containsAlias(credential.getAlias())) {
                throw new GeneralSecurityException("Android Keystore alias survived deletion");
            }
        }
    }

    /**
     * Derive the stable app-private alias for one exact Host ID and Host Identity tuple.
     *
     * <p>The alias is not an authentication value. Including both fields prevents a changed Host
     * pin from silently reusing an old credential and lets a retried invitation recover the same
     * candidate key after process death.
     *
     * @param hostId Exact 16-byte Host ID.
     * @param hostIdentity Exact 32-byte Host Identity pin.
     * @return Canonical Android Keystore alias.
     */
    public static String aliasFor(byte[] hostId, byte[] hostIdentity) {
        ClientProofTranscript.requireLength(hostId, 16, "hostId");
        ClientProofTranscript.requireLength(hostIdentity, 32, "hostIdentity");
        java.security.MessageDigest digest;
        try {
            digest = java.security.MessageDigest.getInstance("SHA-256");
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new AssertionError("Every Android runtime must provide SHA-256", e);
        }
        digest.update(ALIAS_CONTEXT);
        digest.update(hostId);
        byte[] aliasDigest = digest.digest(hostIdentity);
        return ALIAS_PREFIX + toLowerHex(aliasDigest);
    }

    private static KeyStore openKeyStore() throws GeneralSecurityException {
        try {
            KeyStore keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER);
            keyStore.load(null);
            return keyStore;
        } catch (java.io.IOException e) {
            throw new GeneralSecurityException("Unable to load Android Keystore", e);
        }
    }

    private static ClientCredential load(
            KeyStore keyStore,
            String alias,
            CredentialScheme scheme) throws GeneralSecurityException {
        if (!keyStore.containsAlias(alias) || keyStore.getCertificate(alias) == null) {
            throw new UnrecoverableKeyException(
                    "Android Keystore alias is missing; pairing must be repeated");
        }
        Key key = keyStore.getKey(alias, null);
        if (!(key instanceof PrivateKey)) {
            throw new UnrecoverableKeyException(
                    "Android Keystore alias has no private-key handle");
        }
        requireOpaque((PrivateKey) key);
        byte[] encoded = keyStore.getCertificate(alias).getPublicKey().getEncoded();
        PublicKey publicKey;
        try {
            publicKey = ClientCredentialValidator.validate(scheme, encoded);
        } catch (IllegalArgumentException e) {
            throw new GeneralSecurityException(
                    "Android Keystore contains an invalid Client Credential",
                    e);
        }
        return new ClientCredential(alias, scheme, encoded, publicKey);
    }

    @RequiresApi(Build.VERSION_CODES.M)
    private static void generateP256(String alias) throws GeneralSecurityException {
        KeyPairGenerator generator =
                KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE_PROVIDER);
        generator.initialize(
                new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                        .setDigests(KeyProperties.DIGEST_SHA256)
                        .setUserAuthenticationRequired(false)
                        .build());
        generator.generateKeyPair();
    }

    @SuppressWarnings("deprecation")
    @SuppressLint("InlinedApi")
    private void generateRsa2048(String alias) throws GeneralSecurityException {
        Calendar start = Calendar.getInstance();
        start.add(Calendar.DAY_OF_YEAR, -1);
        Calendar end = Calendar.getInstance();
        end.add(Calendar.YEAR, 25);

        KeyPairGenerator generator =
                KeyPairGenerator.getInstance(
                        KeyProperties.KEY_ALGORITHM_RSA,
                        KEYSTORE_PROVIDER);
        generator.initialize(
                new KeyPairGeneratorSpec.Builder(context)
                        .setAlias(alias)
                        .setSubject(new X500Principal("CN=Artemis Sunshine Client Credential"))
                        .setSerialNumber(BigInteger.ONE)
                        .setStartDate(start.getTime())
                        .setEndDate(end.getTime())
                        .setKeyType(KeyProperties.KEY_ALGORITHM_RSA)
                        .setKeySize(2048)
                        .setAlgorithmParameterSpec(
                                new RSAKeyGenParameterSpec(
                                        2048, RSAKeyGenParameterSpec.F4))
                        .build());
        generator.generateKeyPair();
    }

    private static void requireOpaque(PrivateKey privateKey) throws GeneralSecurityException {
        if (privateKey.getFormat() != null || privateKey.getEncoded() != null) {
            throw new GeneralSecurityException("Android Keystore private key is exportable");
        }
    }

    private static String toLowerHex(byte[] value) {
        char[] alphabet = "0123456789abcdef".toCharArray();
        char[] encoded = new char[value.length * 2];
        for (int index = 0; index < value.length; ++index) {
            int unsigned = value[index] & 0xff;
            encoded[index * 2] = alphabet[unsigned >>> 4];
            encoded[index * 2 + 1] = alphabet[unsigned & 0x0f];
        }
        Arrays.fill(value, (byte) 0);
        return new String(encoded);
    }
}
