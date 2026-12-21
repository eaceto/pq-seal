package dev.eaceto.libs.pqseal

import android.app.Activity
import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.util.UUID
import kotlinx.coroutines.runBlocking
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.signers.MLDSASigner

/** An empty screen. The system prompt for user presence needs an app in the foreground. */
class TestActivity : Activity()

/**
 * An ML-DSA-87 key in software, for a device or an emulator without ML-DSA in
 * the secure hardware. The other keys of the identity stay in the Android
 * Keystore.
 *
 * The seed of the key is in a file of the test app. Thus the key is also
 * available in a later run of the tests, as a key in the Android Keystore is.
 * This is not safe, and it is only for the tests.
 */
internal object SoftwareMldsa : MldsaKey {
    private val directory: File
        get() = File(InstrumentationRegistry.getInstrumentation().targetContext.noBackupFilesDir, "pqseal-test/mldsa")

    private fun file(alias: String) = File(directory, "$alias.seed")

    private fun key(alias: String): MLDSAPrivateKeyParameters {
        val file = file(alias)
        if (!file.exists()) throw PQSealException(PQSealError.IDENTITY_INVALID)
        return MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, file.readBytes())
    }

    override fun create(alias: String, userPresence: Boolean): ByteArray {
        val seed = ByteArray(Format.MLDSA_SEED_SIZE).also(SecureRandom()::nextBytes)
        directory.mkdirs()
        file(alias).writeBytes(seed)
        return key(alias).publicKeyParameters.encoded
    }

    override fun publicKey(alias: String): ByteArray = key(alias).publicKeyParameters.encoded

    override fun isInSecureHardware(alias: String): Boolean = false

    override fun securityLevel(alias: String): Int {
        key(alias)
        return KeyProperties.SECURITY_LEVEL_SOFTWARE
    }

    override fun sign(alias: String, message: ByteArray): ByteArray {
        val key = key(alias)
        return MLDSASigner().run {
            init(true, ParametersWithRandom(key, SecureRandom()))
            update(message, 0, message.size)
            generateSignature()
        }
    }

    override fun delete(alias: String) {
        file(alias).delete()
    }
}

/**
 * The functions of [PQSeal] for the tests.
 *
 * On a device with ML-DSA in the secure hardware, each function calls the
 * public function of [PQSeal]. On a different device, each function calls the
 * internal function that the public function calls, with [SoftwareMldsa] and
 * with keys in software permitted. Thus the tests examine all the other parts
 * of the library on an emulator.
 */
internal object Device {
    val hasHardwareMldsa: Boolean = PQSeal.isAvailable
    val hardware: Hardware =
        if (hasHardwareMldsa) Hardware.standard else Hardware(SoftwareMldsa, softwareKeysPermitted = true)

    val context: Context get() = InstrumentationRegistry.getInstrumentation().targetContext

    /** Tells if the Android Keystore of this device keeps a new key in the secure hardware. */
    val keystoreIsSecure: Boolean by lazy {
        val alias = "pqseal.test.probe"
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        try {
            val pair = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").run {
                initialize(
                    KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                        .setDigests(KeyProperties.DIGEST_SHA256)
                        .build(),
                )
                generateKeyPair()
            }
            KeystoreSupport.isInSecureHardware(pair.private)
        } finally {
            keyStore.deleteEntry(alias)
        }
    }

    val isSecure: Boolean get() = Platform.isDeviceSecure(context)

    /** Makes an identifier that no other test uses. */
    fun newId(name: String = "test"): String = "pqseal-$name-${UUID.randomUUID().toString().take(8)}"

    fun createIdentity(id: String, userPresence: Boolean = false): ByteArray = runBlocking {
        if (hasHardwareMldsa) PQSeal.createIdentity(id, userPresence) else PQSeal.createIdentity(id, userPresence, hardware)
    }

    fun deleteIdentity(id: String) {
        if (hasHardwareMldsa) PQSeal.deleteIdentity(id) else PQSeal.deleteIdentity(id, hardware)
    }

    /** Does an operation with the private keys of the identity. */
    fun <T> withPrivateKeys(id: String, interactionAllowed: Boolean = true, operation: (PrivateKeys) -> T): T =
        runBlocking { PQSeal.withPrivateKeys(id, interactionAllowed, hardware, operation) }

    fun sign(data: ByteArray, id: String): ByteArray = runBlocking {
        if (hasHardwareMldsa) PQSeal.sign(data, id) else PQSeal.sign(data, id, hardware)
    }

    fun decrypt(ciphertext: ByteArray, id: String): ByteArray = runBlocking {
        if (hasHardwareMldsa) PQSeal.decrypt(ciphertext, id) else PQSeal.decrypt(ciphertext, id, hardware)
    }

    fun seal(data: ByteArray, id: String, recipientPublicKey: ByteArray): ByteArray = runBlocking {
        if (hasHardwareMldsa) {
            PQSeal.seal(data, id, recipientPublicKey)
        } else {
            PQSeal.seal(data, id, recipientPublicKey, hardware)
        }
    }

    fun open(sealed: ByteArray, id: String, senderPublicKey: ByteArray): ByteArray = runBlocking {
        if (hasHardwareMldsa) PQSeal.open(sealed, id, senderPublicKey) else PQSeal.open(sealed, id, senderPublicKey, hardware)
    }

    /**
     * Makes identities, does the test, then deletes the identities.
     *
     * @param test Gets the identifiers and the public keys.
     */
    fun withIdentities(count: Int, userPresence: Boolean = false, test: (List<String>, List<ByteArray>) -> Unit) {
        val ids = mutableListOf<String>()
        val publicKeys = mutableListOf<ByteArray>()
        try {
            repeat(count) {
                val id = newId()
                ids += id
                publicKeys += createIdentity(id, userPresence)
            }
            test(ids, publicKeys)
        } finally {
            for (id in ids) runCatching { deleteIdentity(id) }
        }
    }
}

/** Does the block and returns the error of the library that it throws. */
internal fun deviceErrorOf(block: suspend () -> Unit): PQSealError? = try {
    runBlocking { block() }
    null
} catch (e: PQSealException) {
    e.error
}
