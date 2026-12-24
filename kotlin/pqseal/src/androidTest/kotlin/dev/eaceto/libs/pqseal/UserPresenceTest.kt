package dev.eaceto.libs.pqseal

import android.app.Activity
import android.content.Intent
import android.os.ParcelFileDescriptor
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.security.KeyFactory
import java.security.KeyStore
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Assume.assumeNotNull
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Tests of the identities with user presence.
 *
 * Most tests need a device with a screen lock. The test with the system
 * prompt needs the PIN or the password of the device. Give it with the
 * argument `pqsealCredential`:
 *
 *     ./gradlew :pqseal:connectedDebugAndroidTest \
 *         -Pandroid.testInstrumentationRunnerArguments.pqsealCredential=1234
 *
 * Use this argument only on an emulator or on a test device. The test types
 * the credential into the system prompt.
 */
@RunWith(AndroidJUnit4::class)
class UserPresenceTest {
    private val data = "location 52.37, 4.89".toByteArray()
    private val instrumentation = InstrumentationRegistry.getInstrumentation()

    private companion object {
        /**
         * The value of the resource `pqseal_user_presence_seconds` in the test
         * app. It replaces the default value of the library, which is 10.
         */
        const val EXPECTED_SECONDS = 7
    }

    /** Waits until an approval of the user from an earlier time is not valid. */
    private fun waitForTheEndOfTheApproval() = Thread.sleep((UserPresence.seconds(Device.context) + 2) * 1000L)

    private fun shell(command: String) {
        ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command))
            .use { it.readBytes() }
    }

    private fun signWithoutPrompt(id: String) = errorOf {
        Device.withPrivateKeys(id, interactionAllowed = false) { it.sign(data) }
    }

    /**
     * Does an operation that can show the system prompt, while no app is in
     * the foreground. Returns the error of the operation. If the system shows
     * the prompt, the function closes it and the test fails.
     */
    private fun errorWithoutAForegroundApp(name: String, operation: () -> Unit): PQSealError? {
        val executor = Executors.newSingleThreadExecutor()
        val result = executor.submit<PQSealError?> { errorOf(operation) }
        try {
            return result.get(20, TimeUnit.SECONDS).also { Log.i("PQSEALTEST", "$name without a foreground app: $it") }
        } catch (e: TimeoutException) {
            Log.i("PQSEALTEST", "$name without a foreground app: no result in 20 seconds")
            shell("input keyevent 4") // Back: close the prompt.
            throw AssertionError("$name: the system showed the prompt without an app in the foreground.")
        } finally {
            executor.shutdownNow()
        }
    }

    /** The time for the approval comes from a resource. The library does not accept less than 5 seconds. */
    @Test
    fun timeOfTheApproval() {
        assertEquals(EXPECTED_SECONDS, UserPresence.seconds(Device.context))
        assertEquals(5, UserPresence.seconds(4))
        assertEquals(5, UserPresence.seconds(0))
        assertEquals(5, UserPresence.seconds(-1))
        assertEquals(5, UserPresence.seconds(5))
        assertEquals(60, UserPresence.seconds(60))
    }

    @Test
    fun deviceWithoutScreenLock() {
        assumeFalse(Device.isSecure)
        val id = Device.newId()
        assertEquals(PQSealError.DEVICE_LOCK_NOT_SET, errorOf { Device.createIdentity(id, userPresence = true) })
        assertEquals(PQSealError.IDENTITY_NOT_FOUND, errorOf { PQSeal.publicKey(id) })
        val aliases = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.aliases().toList()
        assertTrue(aliases.none { it.startsWith("pqseal.identity.$id.") })
    }

    /**
     * An identity with user presence needs the approval of the user for each
     * use of the private keys. This test permits no prompt. Thus the
     * operations that use the private keys must fail.
     */
    @Test
    fun privateKeysNeedApproval() {
        assumeTrue(Device.isSecure)
        waitForTheEndOfTheApproval()
        Device.withIdentities(1, userPresence = true) { ids, publicKeys ->
            assertTrue(IdentityStore(Device.context).read(ids[0]).userPresence)

            // These functions do not use the private keys.
            assertArrayEquals(publicKeys[0], PQSeal.publicKey(ids[0]))
            val ciphertext = PQSeal.encrypt(data, publicKeys[0])

            assertEquals(PQSealError.USER_AUTHENTICATION_FAILED, signWithoutPrompt(ids[0]))
            assertEquals(
                PQSealError.USER_AUTHENTICATION_FAILED,
                errorOf {
                    Device.withPrivateKeys(ids[0], interactionAllowed = false) {
                        it.decrypt(Format.Kind.CIPHERTEXT, Format.Purpose.ENCRYPT, ciphertext)
                    }
                },
            )
            // Each private key in the Android Keystore must need the approval.
            val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val parts = listOf("ecdsa", "ecdh", "wrap") + if (Device.hasHardwareMldsa) listOf("mldsa") else emptyList()
            for (part in parts) {
                val key = keyStore.getKey("pqseal.identity.${ids[0]}.$part", null)
                val info = if (key is SecretKey) {
                    SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java)
                        as KeyInfo
                } else {
                    KeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java)
                }
                assertTrue(part, info.isUserAuthenticationRequired)
                assertEquals(part, EXPECTED_SECONDS, info.userAuthenticationValidityDurationSeconds)
                assertEquals(
                    part,
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
                    info.userAuthenticationType,
                )
            }
        }
    }

    /**
     * The reason why the library makes the key for the ML-KEM seed in
     * software and then puts it in the Android Keystore.
     *
     * A key that the Android Keystore makes needs the permission to encrypt,
     * because it must encrypt the seed one time. For an identity with user
     * presence, the system then needs the approval of the user for that
     * encryption. Thus the creation of an identity would show a prompt. This
     * test makes sure that the system has this behavior.
     */
    @Test
    fun keystoreKeyWithUserPresenceCannotEncryptWithoutApproval() {
        assumeTrue(Device.isSecure)
        waitForTheEndOfTheApproval()
        val alias = "pqseal.test.generated-wrap"
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        try {
            val key = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
                init(
                    KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                        .setKeySize(256)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setUserAuthenticationRequired(true)
                        .setUserAuthenticationParameters(
                            EXPECTED_SECONDS,
                            KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
                        )
                        .build(),
                )
                generateKey()
            }
            val failure = runCatching {
                Cipher.getInstance("AES/GCM/NoPadding").run {
                    init(Cipher.ENCRYPT_MODE, key)
                    doFinal(ByteArray(Format.MLKEM_SEED_SIZE))
                }
            }.exceptionOrNull()
            Log.i("PQSEALTEST", "encryption with a generated key, no approval: $failure")
            assertTrue("$failure", failure is UserNotAuthenticatedException)
        } finally {
            keyStore.deleteEntry(alias)
        }
    }

    /** The system cannot show the prompt if the app is not in the foreground. Then the operation must fail. */
    @Test
    fun promptNeedsAnAppInTheForeground() {
        assumeTrue(Device.isSecure)
        waitForTheEndOfTheApproval()
        Device.withIdentities(1, userPresence = true) { ids, publicKeys ->
            fun aliases() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.aliases().toList()
                .filter { it.startsWith("pqseal.identity.${ids[0]}.") }.sorted()
            val before = aliases()
            assertEquals(
                PQSealError.USER_AUTHENTICATION_FAILED,
                errorWithoutAForegroundApp("sign") { Device.sign(data, ids[0]) },
            )
            // An approval that fails does not delete the identity.
            assertEquals(before, aliases())
            assertArrayEquals(publicKeys[0], PQSeal.publicKey(ids[0]))
            assertEquals(PQSealError.IDENTITY_EXISTS, errorOf { Device.createIdentity(ids[0], userPresence = true) })
        }
    }

    /**
     * The library examines the inputs before it shows the system prompt. This
     * test has no app in the foreground, thus the prompt fails. An incorrect
     * input must give its own error, not the error of the prompt.
     */
    @Test
    fun inputsAreExaminedBeforeThePrompt() {
        assumeTrue(Device.isSecure)
        waitForTheEndOfTheApproval()
        Device.withIdentities(1, userPresence = true) { ids, publicKeys ->
            val id = ids[0]
            val ciphertext = PQSeal.encrypt(data, publicKeys[0])
            val tooLarge = ByteArray(Format.MAXIMUM_DATA_SIZE + 1)
            // Sealed data for this identity with correct tags and a body
            // that has no space for a signature and one recipient. A person
            // who has the public key can make it.
            val short = SealedParts.withShortBody(PublicKeys.parse(publicKeys[0]))
            val longContext = ByteArray(Format.MAXIMUM_CONTEXT_SIZE + 1)
            val hardware = Device.hardware
            val incorrect = mapOf<String, Pair<PQSealError, () -> Unit>>(
                "decrypt, incorrect header" to (PQSealError.INVALID_CIPHERTEXT to { Device.decrypt(ByteArray(2000), id) }),
                "decrypt, incorrect ephemeral key" to
                    (PQSealError.INVALID_CIPHERTEXT to { Device.decrypt(flip(ciphertext, 2), id) }),
                "open, incorrect kind" to
                    (PQSealError.INVALID_CIPHERTEXT to { Device.open(ciphertext, id, publicKeys[0]) }),
                "open, no space for a signature" to
                    (PQSealError.INVALID_CIPHERTEXT to { Device.open(short, id, publicKeys[0]) }),
                "open, incorrect public key" to
                    (PQSealError.INVALID_PUBLIC_KEY to { Device.open(ciphertext, id, ByteArray(0)) }),
                "seal, incorrect public key" to (PQSealError.INVALID_PUBLIC_KEY to { Device.seal(data, id, ByteArray(0)) }),
                "seal, data too large" to (PQSealError.DATA_TOO_LARGE to { Device.seal(tooLarge, id, publicKeys[0]) }),
                "open, no body" to
                    (PQSealError.INVALID_CIPHERTEXT to { Device.open(short.copyOf(Format.SLOT_SIZE), id, publicKeys[0]) }),
                "sign, long context" to
                    (PQSealError.DATA_TOO_LARGE to { runBlocking { PQSeal.sign(data, id, hardware, longContext) } }),
                "seal, long context" to
                    (PQSealError.DATA_TOO_LARGE to {
                        runBlocking { PQSeal.seal(data, id, publicKeys[0], hardware, longContext) }
                    }),
                "seal, incorrect block" to
                    (PQSealError.DATA_TOO_LARGE to {
                        runBlocking { PQSeal.seal(data, id, publicKeys[0], hardware, padding = -1) }
                    }),
                "seal, no recipients" to
                    (PQSealError.INVALID_PUBLIC_KEY to {
                        runBlocking { PQSeal.seal(data, id, emptyList<ByteArray>(), hardware) }
                    }),
            )
            for ((name, case) in incorrect) {
                assertEquals(name, case.first, errorWithoutAForegroundApp(name, case.second))
            }
            // A correct ciphertext goes to the prompt.
            assertEquals(
                PQSealError.USER_AUTHENTICATION_FAILED,
                errorWithoutAForegroundApp("decrypt") { Device.decrypt(ciphertext, id) },
            )
        }
    }

    /**
     * The identities after the user removes the screen lock. The system
     * deletes the keys of an identity with user presence. Then the identity
     * cannot work again, also with a new screen lock. An identity without
     * user presence stays correct.
     *
     * This test needs a change of the screen lock between its steps. Do it
     * only on an emulator or on a test device: the system deletes the keys of
     * all the apps that need the approval of the user. The sequence, for a
     * device with the PIN 1234:
     *
     * 1. Do this test with the argument `pqsealLockPhase` = `create`.
     * 2. `adb shell locksettings clear --old 1234`
     * 3. Do this test with the argument `pqsealLockPhase` = `removed`.
     * 4. `adb shell locksettings set-pin 1234`
     * 5. Do this test with the argument `pqsealLockPhase` = `restored`.
     *
     * To do one step:
     *
     *     adb shell am instrument -w -e pqsealLockPhase create \
     *         -e class dev.eaceto.libs.pqseal.UserPresenceTest#screenLockRemoval \
     *         dev.eaceto.libs.pqseal.test/androidx.test.runner.AndroidJUnitRunner
     */
    @Test
    fun screenLockRemoval() {
        val phase = InstrumentationRegistry.getArguments().getString("pqsealLockPhase")
        assumeNotNull(phase)
        val presence = "pqseal-lock-presence"
        val plain = "pqseal-lock-plain"
        fun aliases(id: String) = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.aliases().toList()
            .filter { it.startsWith("pqseal.identity.$id.") }.map { it.substringAfterLast('.') }.sorted()
        Log.i("PQSEALTEST", "lock $phase: secure=${Device.isSecure} presence=${aliases(presence)} plain=${aliases(plain)}")

        if (phase == "create") {
            assertTrue(Device.isSecure)
            Device.deleteIdentity(presence)
            Device.deleteIdentity(plain)
            Device.createIdentity(presence, userPresence = true)
            Device.createIdentity(plain)
            return
        }
        assertTrue(phase == "removed" || phase == "restored")
        assertEquals(phase == "restored", Device.isSecure)
        try {
            val presenceKey = PQSeal.publicKey(presence)
            val plainKey = PQSeal.publicKey(plain)
            // The identity with user presence cannot work, with a prompt and
            // without a prompt. The system shows no prompt.
            val operations = mapOf<String, () -> Unit>(
                "sign, no prompt" to { Device.withPrivateKeys(presence, interactionAllowed = false) { it.sign(data) } },
                "sign" to { Device.sign(data, presence) },
                "decrypt" to { Device.decrypt(PQSeal.encrypt(data, presenceKey), presence) },
                "seal" to { Device.seal(data, presence, plainKey) },
            )
            for ((name, operation) in operations) {
                assertEquals(name, PQSealError.IDENTITY_INVALID, errorWithoutAForegroundApp(name, operation))
            }
            // The library does not delete the identity and does not replace it.
            assertArrayEquals(presenceKey, PQSeal.publicKey(presence))
            assertEquals(PQSealError.IDENTITY_EXISTS, errorOf { Device.createIdentity(presence) })

            // The identity without user presence is correct.
            assertTrue(PQSeal.verify(Device.sign(data, plain), data, plainKey))
            assertArrayEquals(data, Device.decrypt(PQSeal.encrypt(data, plainKey), plain))

            if (phase == "restored") {
                // The app deletes the identity and makes a new one.
                Device.deleteIdentity(presence)
                val publicKey = Device.createIdentity(presence, userPresence = true)
                assertFalse(publicKey.contentEquals(presenceKey))
                // The system used the new screen lock credential a short
                // time before. That approval must not be valid.
                waitForTheEndOfTheApproval()
                assertEquals(PQSealError.USER_AUTHENTICATION_FAILED, signWithoutPrompt(presence))
            }
        } finally {
            if (phase == "restored") {
                Device.deleteIdentity(presence)
                Device.deleteIdentity(plain)
            }
        }
    }

    /**
     * The complete sequence with the system prompt: the user gives the screen
     * lock credential, then the operation gives a correct result.
     */
    @Test
    fun approvalWithTheScreenLockCredential() {
        assumeTrue(Device.isSecure)
        val credential = InstrumentationRegistry.getArguments().getString("pqsealCredential")
        assumeNotNull(credential)
        waitForTheEndOfTheApproval()

        val activity: Activity = instrumentation.startActivitySync(
            Intent(Device.context, TestActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
        try {
            Device.withIdentities(2, userPresence = true) { ids, publicKeys ->
                /** Types the credential into the system prompt after the prompt is on the screen. */
                fun <T> withApproval(operation: () -> T): T {
                    val typist = Thread {
                        Thread.sleep(2500)
                        shell("input text $credential")
                        shell("input keyevent 66") // Enter
                    }.apply { start() }
                    return try {
                        operation()
                    } finally {
                        typist.join()
                    }
                }

                assertEquals(PQSealError.USER_AUTHENTICATION_FAILED, signWithoutPrompt(ids[0]))

                val signature = withApproval { Device.sign(data, ids[0]) }
                assertTrue(PQSeal.verify(signature, data, publicKeys[0]))

                waitForTheEndOfTheApproval()
                val ciphertext = PQSeal.encrypt(data, publicKeys[0])
                assertArrayEquals(data, withApproval { Device.decrypt(ciphertext, ids[0]) })

                // One approval is sufficient for the two private keys of a
                // signature and the two private keys of a decryption.
                waitForTheEndOfTheApproval()
                val sealed = withApproval { Device.seal(data, ids[0], publicKeys[1]) }
                waitForTheEndOfTheApproval()
                assertArrayEquals(data, withApproval { Device.open(sealed, ids[1], publicKeys[0]) })

                // The approval is valid only for a short time.
                waitForTheEndOfTheApproval()
                assertEquals(PQSealError.USER_AUTHENTICATION_FAILED, signWithoutPrompt(ids[0]))
            }
        } finally {
            activity.finish()
        }
    }
}
