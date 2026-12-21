package dev.eaceto.libs.pqseal

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import java.security.Key
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters

/**
 * Private keys in the Android Keystore.
 *
 * The secure hardware has the private keys for ML-DSA-87, ECDSA P-256 and
 * ECDH P-256. These keys cannot go out of the hardware.
 *
 * The Android Keystore has no ML-KEM. Thus the library does ML-KEM-1024 in
 * software. The ML-KEM private key is a seed of 64 bytes. The record of the
 * identity contains the seed in encrypted form, and the AES-256 key that
 * decrypts it is in the secure hardware. For each decryption, the library
 * decrypts the seed, uses it and erases its copy. During this time, the seed
 * is in the memory of the app, without the protection of the secure
 * hardware. The library cannot erase the copies that the runtime or the
 * ML-KEM implementation can make.
 *
 * The library makes the AES-256 key and the seed in software when it makes
 * an identity. It encrypts the seed, then puts the AES-256 key in the Android
 * Keystore with the permission to decrypt only. The seed is in the memory of
 * the app at that time, thus the AES-256 key in the memory does not decrease
 * the security. A key that the Android Keystore makes cannot do this work
 * without a prompt: for an identity with user presence, each operation with a
 * secret key needs the approval of the user, also the first encryption.
 *
 * The constructor makes sure that the record agrees with the keys in the
 * Android Keystore. It throws `IDENTITY_INVALID` if not.
 */
internal class KeystoreKeys(
    private val id: String,
    private val record: IdentityRecord,
    private val hardware: Hardware = Hardware.standard,
) : PrivateKeys {
    override val publicKeys: PublicKeys = examine(id, record, hardware)

    override fun mldsaSignature(message: ByteArray): ByteArray = hardware.mldsa.sign(alias(id, MLDSA), message)

    override fun ecdsaSignature(message: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").run {
            initSign(key(ECDSA) as PrivateKey)
            update(message)
            P256.rawSignature(sign())
        }

    override fun ecdhSecret(publicKey: PublicKey): ByteArray =
        KeyAgreement.getInstance("ECDH", KEYSTORE).run {
            init(key(ECDH))
            doPhase(publicKey, true)
            Operations.sharedSecret(generateSecret())
        }

    override fun mlkemSecret(ciphertext: ByteArray): ByteArray {
        val seed = try {
            Cipher.getInstance(AES_GCM).run {
                init(Cipher.DECRYPT_MODE, key(WRAP), GCMParameterSpec(Format.AEAD_TAG_SIZE * 8, record.wrapNonce))
                updateAAD(publicKeys.hash)
                doFinal(record.wrappedMlkemSeed)
            }
        } catch (e: AEADBadTagException) {
            // The encrypted seed, its nonce or its key is not the one that the
            // library made for this public key. The seed cannot be read again.
            throw PQSealException(PQSealError.IDENTITY_INVALID, e)
        }
        try {
            // The seed must give the ML-KEM public key of the identity. The
            // additional data of the encryption does not show this: it shows
            // only for which public key the seed was encrypted.
            val key = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, seed)
            if (!key.publicKeyParameters.encoded.contentEquals(publicKeys.mlkem.encoded)) {
                throw PQSealException(PQSealError.IDENTITY_INVALID)
            }
            return MLKEMExtractor(key).extractSecret(ciphertext)
        } finally {
            seed.fill(0)
        }
    }

    private fun key(part: String): Key = key(id, part)

    companion object {
        private const val KEYSTORE = KeystoreSupport.KEYSTORE
        private const val AES_GCM = "AES/GCM/NoPadding"
        private const val P256_CURVE = "secp256r1"

        // The four keys of one identity in the Android Keystore.
        private const val MLDSA = "mldsa"
        private const val ECDSA = "ecdsa"
        private const val ECDH = "ecdh"
        private const val WRAP = "wrap"

        private fun alias(id: String, part: String): String = "pqseal.identity.$id.$part"

        private fun keyStore(): KeyStore = KeystoreSupport.keyStore()

        /** Gets a key of an identity. Throws `IDENTITY_INVALID` if the key is absent. */
        private fun key(id: String, part: String): Key =
            keyStore().getKey(alias(id, part), null) ?: throw PQSealException(PQSealError.IDENTITY_INVALID)

        /**
         * Makes sure that the public key in the record is the public key of
         * the keys in the Android Keystore, and returns it. If the keys are
         * different, the record or the keys are damaged, and the signatures of
         * this identity would not be valid for the public key that the other
         * persons have.
         *
         * The function throws `IDENTITY_INVALID` if the record is not correct,
         * if a key is absent or if the keys are different. These causes are
         * permanent. For an error of the Android Keystore with an unknown
         * cause, it throws `HARDWARE_FAILURE`.
         *
         * The function does not use the private keys. Thus it needs no
         * approval of the user. It cannot examine the ML-KEM key, because the
         * ML-KEM seed is encrypted. The function [mlkemSecret] examines it
         * after it decrypts the seed.
         */
        private fun examine(id: String, record: IdentityRecord, hardware: Hardware): PublicKeys {
            val publicKeys = try {
                PublicKeys.parse(record.publicKey)
            } catch (e: PQSealException) {
                throw PQSealException(PQSealError.IDENTITY_INVALID, e)
            }
            val fromKeystore = try {
                val keyStore = keyStore()
                fun certificateKey(part: String): PublicKey =
                    keyStore.getCertificate(alias(id, part))?.publicKey
                        ?: throw PQSealException(PQSealError.IDENTITY_INVALID)
                // The key that decrypts the ML-KEM seed has no public key. It
                // must be there.
                if (!keyStore.containsAlias(alias(id, WRAP))) {
                    throw PQSealException(PQSealError.IDENTITY_INVALID)
                }
                PublicKeys.encode(
                    hardware.mldsa.publicKey(alias(id, MLDSA)),
                    certificateKey(ECDSA),
                    publicKeys.mlkem.encoded,
                    certificateKey(ECDH),
                )
            } catch (e: Exception) {
                throw Platform.pqsealException(e)
            }
            if (!fromKeystore.contentEquals(record.publicKey)) {
                throw PQSealException(PQSealError.IDENTITY_INVALID)
            }
            return publicKeys
        }

        /**
         * Makes the keys of a new identity and returns the record to keep.
         *
         * Without user presence, the keys work after the first unlock of the
         * device, also while the device is locked. With user presence, the
         * keys work only for a short time after the user gives biometrics or
         * the screen lock credential.
         *
         * Each key in the Android Keystore must be in the secure hardware. If
         * the system keeps a key in software, the function deletes the keys
         * and throws `HARDWARE_NOT_AVAILABLE`.
         */
        fun create(id: String, userPresence: Boolean, hardware: Hardware = Hardware.standard): IdentityRecord {
            try {
                val mldsaPublic = hardware.mldsa.create(alias(id, MLDSA), userPresence)
                if (mldsaPublic.size != Format.MLDSA_PUBLIC_KEY_SIZE) {
                    throw PQSealException(PQSealError.HARDWARE_FAILURE)
                }
                hardware.require(hardware.mldsa.isInSecureHardware(alias(id, MLDSA)))
                val strongBox = Platform.hasStrongBox()
                val ecdsa = KeystoreSupport.strongBoxFirst(strongBox) { inStrongBox ->
                    keyPair(
                        KeyProperties.KEY_ALGORITHM_EC,
                        generation(id, ECDSA, KeyProperties.PURPOSE_SIGN, userPresence, inStrongBox)
                            .setAlgorithmParameterSpec(ECGenParameterSpec(P256_CURVE))
                            .setDigests(KeyProperties.DIGEST_SHA256),
                    )
                }
                hardware.require(KeystoreSupport.isInSecureHardware(ecdsa.private))
                val ecdh = KeystoreSupport.strongBoxFirst(strongBox) { inStrongBox ->
                    keyPair(
                        KeyProperties.KEY_ALGORITHM_EC,
                        generation(id, ECDH, KeyProperties.PURPOSE_AGREE_KEY, userPresence, inStrongBox)
                            .setAlgorithmParameterSpec(ECGenParameterSpec(P256_CURVE)),
                    )
                }
                hardware.require(KeystoreSupport.isInSecureHardware(ecdh.private))

                // ML-KEM-1024 in software.
                val random = SecureRandom()
                val seed = ByteArray(Format.MLKEM_SEED_SIZE).also(random::nextBytes)
                val wrapKey = ByteArray(Format.AEAD_KEY_SIZE).also(random::nextBytes)
                try {
                    val mlkemPublic =
                        MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, seed).publicKeyParameters.encoded
                    val publicKey = PublicKeys.encode(
                        mldsaPublic,
                        ecdsa.public,
                        mlkemPublic,
                        ecdh.public,
                    )
                    // Encrypt the seed with a new AES-256 key. The public key
                    // of the identity is the additional data, thus the seed
                    // works only with this identity.
                    val nonce = ByteArray(IdentityRecord.NONCE_SIZE).also(random::nextBytes)
                    val wrapped = Cipher.getInstance(AES_GCM).run {
                        init(
                            Cipher.ENCRYPT_MODE,
                            SecretKeySpec(wrapKey, "AES"),
                            GCMParameterSpec(Format.AEAD_TAG_SIZE * 8, nonce),
                        )
                        updateAAD(Format.sha512(publicKey))
                        doFinal(seed)
                    }
                    // Put the AES-256 key in the secure hardware. There, it can
                    // only decrypt. The library makes the key in software
                    // because the creation of an identity must not need the
                    // approval of the user. The seed is in the memory at the
                    // same time, thus this does not decrease the security.
                    KeystoreSupport.strongBoxFirst(strongBox) { inStrongBox ->
                        val protection = KeyProtection.Builder(KeyProperties.PURPOSE_DECRYPT)
                            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                            .setIsStrongBoxBacked(inStrongBox)
                        if (userPresence) {
                            protection.setUserAuthenticationRequired(true).setUserAuthenticationParameters(
                                UserPresence.seconds(Platform.context()), KEY_AUTHENTICATORS,
                            )
                        }
                        keyStore().setEntry(
                            alias(id, WRAP),
                            KeyStore.SecretKeyEntry(SecretKeySpec(wrapKey, "AES") as SecretKey),
                            protection.build(),
                        )
                        // The library must be able to read the properties of
                        // the key. Some systems cannot give them for a key
                        // that the library put in a StrongBox. Then the key
                        // goes in the trusted execution environment.
                        KeystoreSupport.securityLevel(key(id, WRAP))
                    }
                    hardware.require(KeystoreSupport.isInSecureHardware(key(id, WRAP)))
                    return IdentityRecord(userPresence, publicKey, nonce, wrapped)
                } finally {
                    seed.fill(0)
                    wrapKey.fill(0)
                }
            } catch (e: Exception) {
                // Delete only the keys that this function made. The caller
                // made sure that no identity uses this identifier.
                delete(id, hardware)
                val error = Platform.pqsealException(e)
                // There is no identity at this time. Thus it cannot be an
                // identity that is not valid.
                throw if (error.error == PQSealError.IDENTITY_INVALID) {
                    PQSealException(PQSealError.HARDWARE_FAILURE, e)
                } else {
                    error
                }
            }
        }

        /** Deletes the keys of an identity. Does nothing for keys that do not exist. */
        fun delete(id: String, hardware: Hardware = Hardware.standard) {
            try {
                hardware.mldsa.delete(alias(id, MLDSA))
            } catch (e: Exception) {
                // The key does not exist.
            }
            val keyStore = keyStore()
            for (part in listOf(ECDSA, ECDH, WRAP)) {
                try {
                    keyStore.deleteEntry(alias(id, part))
                } catch (e: Exception) {
                    // The key does not exist.
                }
            }
        }

        private fun generation(id: String, part: String, purposes: Int, userPresence: Boolean, strongBox: Boolean) =
            KeystoreSupport.generation(alias(id, part), purposes, userPresence, strongBox)

        /**
         * Returns the security level of each key of an identity in the
         * Android Keystore: ML-DSA, ECDSA, the key that decrypts the ML-KEM
         * seed, and ECDH. The values are constants of `KeyProperties`.
         * Throws `IDENTITY_INVALID` if a key is absent.
         */
        fun securityLevels(id: String, hardware: Hardware = Hardware.standard): List<Int> = try {
            listOf(
                hardware.mldsa.securityLevel(alias(id, MLDSA)),
                KeystoreSupport.securityLevel(key(id, ECDSA)),
                KeystoreSupport.securityLevel(key(id, WRAP)),
                KeystoreSupport.securityLevel(key(id, ECDH)),
            )
        } catch (e: Exception) {
            throw Platform.pqsealException(e)
        }

        private fun keyPair(algorithm: String, spec: KeyGenParameterSpec.Builder): KeyPair =
            KeystoreSupport.keyPair(algorithm, spec)

        private const val KEY_AUTHENTICATORS = KeystoreSupport.KEY_AUTHENTICATORS
    }
}

/**
 * The ML-DSA-87 private key of an identity.
 *
 * The library always uses [KeystoreMldsa]. The tests on a device without
 * ML-DSA in the secure hardware use a key in software. Only a debug build of
 * the library can use a different key: see the class `Hardware`, which has
 * one file for the debug build and one file for the release build.
 */
internal interface MldsaKey {
    /** Makes a new key with the alias and returns the public key of 2592 bytes. */
    fun create(alias: String, userPresence: Boolean): ByteArray

    /**
     * Returns the public key of 2592 bytes. This needs no approval of the
     * user. Throws `IDENTITY_INVALID` if the key is absent.
     */
    fun publicKey(alias: String): ByteArray

    /** Tells if the system keeps the private key in the secure hardware. */
    fun isInSecureHardware(alias: String): Boolean

    /**
     * Returns the security level of the private key, as a constant of
     * `KeyProperties`. Throws `IDENTITY_INVALID` if the key is absent.
     */
    fun securityLevel(alias: String): Int

    /** Returns an ML-DSA-87 signature of the message. The context is empty. */
    fun sign(alias: String, message: ByteArray): ByteArray

    /** Deletes the key. Does nothing if the key does not exist. */
    fun delete(alias: String)
}

/** ML-DSA-87 in the Android Keystore. This needs KeyMint version 5 or later. */
internal object KeystoreMldsa : MldsaKey {
    /** The size of the header of an ML-DSA-87 public key in the X.509 format. */
    private const val X509_HEADER_SIZE = 22

    override fun create(alias: String, userPresence: Boolean): ByteArray {
        if (!Platform.isAvailable) throw PQSealException(PQSealError.HARDWARE_NOT_AVAILABLE)
        // A StrongBox can make this key only if it has the same version as
        // the keystore that can make ML-DSA signatures.
        return raw(
            KeystoreSupport.strongBoxFirst(Platform.hasStrongBox(Platform.KEYSTORE_WITH_MLDSA)) { inStrongBox ->
                KeystoreSupport.keyPair(
                    KeyProperties.KEY_ALGORITHM_ML_DSA_87,
                    KeystoreSupport.generation(alias, KeyProperties.PURPOSE_SIGN, userPresence, inStrongBox),
                )
            }.public,
        )
    }

    override fun securityLevel(alias: String): Int {
        val key = KeystoreSupport.keyStore().getKey(alias, null) ?: throw PQSealException(PQSealError.IDENTITY_INVALID)
        return KeystoreSupport.securityLevel(key, KeyProperties.KEY_ALGORITHM_ML_DSA_87)
    }

    override fun publicKey(alias: String): ByteArray =
        raw(
            KeystoreSupport.keyStore().getCertificate(alias)?.publicKey
                ?: throw PQSealException(PQSealError.IDENTITY_INVALID),
        )

    override fun isInSecureHardware(alias: String): Boolean {
        val key = KeystoreSupport.keyStore().getKey(alias, null) ?: throw PQSealException(PQSealError.HARDWARE_FAILURE)
        return KeystoreSupport.isInSecureHardware(key, KeyProperties.KEY_ALGORITHM_ML_DSA_87)
    }

    /** Returns the 2592 bytes of the key. The X.509 format has a header before these bytes. */
    private fun raw(publicKey: PublicKey): ByteArray {
        val encoded = publicKey.encoded
        if (encoded == null || encoded.size != X509_HEADER_SIZE + Format.MLDSA_PUBLIC_KEY_SIZE) {
            throw PQSealException(PQSealError.HARDWARE_FAILURE)
        }
        return encoded.copyOfRange(X509_HEADER_SIZE, encoded.size)
    }

    override fun sign(alias: String, message: ByteArray): ByteArray {
        val key = KeystoreSupport.keyStore().getKey(alias, null) as? PrivateKey
            ?: throw PQSealException(PQSealError.IDENTITY_INVALID)
        return Signature.getInstance(KeyProperties.KEY_ALGORITHM_ML_DSA_87).run {
            initSign(key)
            update(message)
            sign()
        }
    }

    override fun delete(alias: String) {
        KeystoreSupport.keyStore().deleteEntry(alias)
    }
}

/** Functions for the keys in the Android Keystore. */
internal object KeystoreSupport {
    const val KEYSTORE = "AndroidKeyStore"

    /** Biometrics of class 3, or the PIN, the pattern or the password. */
    const val KEY_AUTHENTICATORS = KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL

    fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    /**
     * Returns the properties of a new key. With user presence, the key works
     * only for a short time after the user gives biometrics or the screen
     * lock credential.
     */
    fun generation(
        alias: String, purposes: Int, userPresence: Boolean, strongBox: Boolean = false,
    ): KeyGenParameterSpec.Builder =
        KeyGenParameterSpec.Builder(alias, purposes).apply {
            setIsStrongBoxBacked(strongBox)
            if (userPresence) {
                setUserAuthenticationRequired(true)
                setUserAuthenticationParameters(UserPresence.seconds(Platform.context()), KEY_AUTHENTICATORS)
            }
        }

    fun keyPair(algorithm: String, spec: KeyGenParameterSpec.Builder): KeyPair =
        KeyPairGenerator.getInstance(algorithm, KEYSTORE).run {
            initialize(spec.build())
            generateKeyPair()
        }

    /**
     * Makes a key in the StrongBox if the device has one. If the StrongBox
     * cannot make this type of key, makes the key in the trusted execution
     * environment. A StrongBox is a separate secure chip.
     *
     * @param available Tells if the device has a StrongBox for this key.
     * @param make Makes the key. Its parameter tells if the key must be in
     *   the StrongBox.
     */
    fun <T> strongBoxFirst(available: Boolean, make: (inStrongBox: Boolean) -> T): T {
        if (available) {
            try {
                return make(true)
            } catch (e: Exception) {
                // The StrongBox cannot make this key. Use the trusted
                // execution environment.
            }
        }
        return make(false)
    }

    /** Returns the security level of the key, as a constant of `KeyProperties`. */
    fun securityLevel(key: Key, algorithm: String = key.algorithm): Int {
        val info = if (key is SecretKey) {
            SecretKeyFactory.getInstance(algorithm, KEYSTORE).getKeySpec(key, KeyInfo::class.java) as KeyInfo
        } else {
            KeyFactory.getInstance(algorithm, KEYSTORE).getKeySpec(key, KeyInfo::class.java)
        }
        return info.securityLevel
    }

    /**
     * Tells if the system keeps the key in the secure hardware: a trusted
     * execution environment or a StrongBox.
     */
    fun isInSecureHardware(key: Key, algorithm: String = key.algorithm): Boolean =
        isSecure(securityLevel(key, algorithm))

    /**
     * Tells if the security level is a level of the secure hardware. The
     * levels "software" and "unknown" are not.
     */
    fun isSecure(securityLevel: Int): Boolean = when (securityLevel) {
        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
        KeyProperties.SECURITY_LEVEL_STRONGBOX,
        KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE,
        -> true
        else -> false
    }
}
