package dev.eaceto.libs.pqseal

import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Tests of the identities with private keys in the Android Keystore of this
 * device. The tests delete the identities at the end.
 *
 * On a device with ML-DSA in the secure hardware, the tests call the public
 * functions of [PQSeal]. See [Device] for a device without it.
 */
@RunWith(AndroidJUnit4::class)
class IdentityTest {
    private val data = "location 52.37, 4.89".toByteArray()

    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun aliases(id: String) = keyStore().aliases().toList().filter { it.startsWith("pqseal.identity.$id.") }

    @Test
    fun libraryHasTheApplicationContext() {
        assertEquals(Device.context.applicationContext, Platform.applicationContext)
    }

    @Test
    fun createReadAndDeleteAnIdentity() {
        val id = Device.newId()
        try {
            assertEquals(PQSealError.IDENTITY_NOT_FOUND, errorOf { PQSeal.publicKey(id) })

            val publicKey = Device.createIdentity(id)
            assertEquals(Format.PUBLIC_KEY_SIZE, publicKey.size)
            assertArrayEquals(publicKey, PQSeal.publicKey(id))
            // The public key has the format that the other libraries read.
            PublicKeys.parse(publicKey)

            assertEquals(PQSealError.IDENTITY_EXISTS, errorOf { Device.createIdentity(id) })
            // The failed call did not change the identity.
            assertArrayEquals(publicKey, PQSeal.publicKey(id))
            assertTrue(PQSeal.verify(Device.sign(data, id), data, publicKey))

            val ciphertext = PQSeal.encrypt(data, publicKey)
            Device.deleteIdentity(id)
            assertEquals(PQSealError.IDENTITY_NOT_FOUND, errorOf { PQSeal.publicKey(id) })
            assertEquals(PQSealError.IDENTITY_NOT_FOUND, errorOf { Device.sign(data, id) })
            assertEquals(PQSealError.IDENTITY_NOT_FOUND, errorOf { Device.decrypt(ciphertext, id) })
            assertEquals(emptyList<String>(), aliases(id))
            // A second deletion does nothing.
            Device.deleteIdentity(id)
        } finally {
            runCatching { Device.deleteIdentity(id) }
        }
    }

    @Test
    fun listOfIdentitiesAndOpenWithAListOfSenders() {
        Device.withIdentities(3) { ids, publicKeys ->
            val list = PQSeal.identities()
            assertTrue(list.containsAll(ids))
            assertEquals(list.sorted(), list)

            val data = "location 52.37, 4.89".toByteArray()
            val sealed = Device.seal(data, ids[2], publicKeys[0])
            val senders = listOf(publicKeys[1], publicKeys[2])
            val opened = kotlinx.coroutines.runBlocking { PQSeal.open(sealed, ids[0], senders, Device.hardware) }
            assertArrayEquals(data, opened.data)
            assertArrayEquals(publicKeys[2], opened.senderPublicKey)
            assertEquals(
                PQSealError.INVALID_SIGNATURE,
                errorOf { kotlinx.coroutines.runBlocking { PQSeal.open(sealed, ids[0], listOf(publicKeys[1]), Device.hardware) } },
            )
            assertEquals(
                PQSealError.INVALID_PUBLIC_KEY,
                errorOf {
                    kotlinx.coroutines.runBlocking {
                        PQSeal.open(sealed, ids[0], listOf(publicKeys[2], ByteArray(1)), Device.hardware)
                    }
                },
            )
            assertEquals(64, PQSeal.fingerprint(publicKeys[0]).size)

            Device.deleteIdentity(ids[1])
            assertFalse(PQSeal.identities().contains(ids[1]))
        }
    }

    @Test
    fun identitiesAreDifferent() {
        Device.withIdentities(2) { ids, publicKeys ->
            assertFalse(publicKeys[0].contentEquals(publicKeys[1]))
            // The same identifier after a deletion gives new keys.
            Device.deleteIdentity(ids[0])
            assertFalse(publicKeys[0].contentEquals(Device.createIdentity(ids[0])))
        }
    }

    @Test
    fun specialIdentifiers() {
        // These identifiers must not be a problem for the names of the files.
        val ids = listOf(".", "..", "pqseal-CASE", "pqseal-case", "x".repeat(64))
        try {
            val publicKeys = ids.map { Device.createIdentity(it) }
            assertEquals(ids.size, publicKeys.map { hex(it) }.toSet().size)
            for ((index, id) in ids.withIndex()) {
                assertArrayEquals(id, publicKeys[index], PQSeal.publicKey(id))
                assertTrue(id, PQSeal.verify(Device.sign(data, id), data, publicKeys[index]))
            }
        } finally {
            for (id in ids) runCatching { Device.deleteIdentity(id) }
        }
    }

    @Test
    fun invalidIdentifiers() {
        for (id in listOf("", "with space", "x".repeat(65), "a/b", "../a")) {
            assertEquals(PQSealError.INVALID_ID, deviceErrorOf { PQSeal.createIdentity(id) })
            assertEquals(PQSealError.INVALID_ID, errorOf { PQSeal.publicKey(id) })
            assertEquals(PQSealError.INVALID_ID, errorOf { PQSeal.deleteIdentity(id) })
            assertEquals(PQSealError.INVALID_ID, deviceErrorOf { PQSeal.sign(data, id) })
            assertEquals(PQSealError.INVALID_ID, deviceErrorOf { PQSeal.decrypt(data, id) })
            // The identifier is examined first.
            assertEquals(PQSealError.INVALID_ID, deviceErrorOf { PQSeal.seal(data, id, ByteArray(0)) })
            assertEquals(PQSealError.INVALID_ID, deviceErrorOf { PQSeal.open(data, id, ByteArray(0)) })
        }
    }

    /**
     * The library examines the inputs that are not secret before it gets the
     * private keys. Thus an incorrect input is the first error, also if the
     * identity does not exist.
     */
    @Test
    fun inputsAreExaminedBeforeThePrivateKeys() {
        val absent = Device.newId("absent")
        val software = SoftwareKeys.create()
        val publicKey = software.publicKeys.raw
        val ciphertext = PQSeal.encrypt(data, publicKey)
        val sealed = software.seal(data, software.publicKeys)
        val tooLarge = ByteArray(Format.MAXIMUM_DATA_SIZE + 1)

        assertEquals(PQSealError.INVALID_ID, errorOf { Device.decrypt(ByteArray(0), "not valid") })
        assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { Device.decrypt(ByteArray(2000), absent) })
        assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { Device.decrypt(flip(ciphertext, 2), absent) })
        assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { Device.decrypt(sealed, absent) })
        assertEquals(PQSealError.IDENTITY_NOT_FOUND, errorOf { Device.decrypt(ciphertext, absent) })

        assertEquals(PQSealError.INVALID_ID, errorOf { Device.seal(tooLarge, "not valid", ByteArray(0)) })
        assertEquals(PQSealError.INVALID_PUBLIC_KEY, errorOf { Device.seal(tooLarge, absent, ByteArray(0)) })
        assertEquals(PQSealError.DATA_TOO_LARGE, errorOf { Device.seal(tooLarge, absent, publicKey) })
        assertEquals(PQSealError.IDENTITY_NOT_FOUND, errorOf { Device.seal(data, absent, publicKey) })

        assertEquals(PQSealError.INVALID_ID, errorOf { Device.open(ByteArray(0), "not valid", ByteArray(0)) })
        assertEquals(PQSealError.INVALID_PUBLIC_KEY, errorOf { Device.open(ByteArray(0), absent, ByteArray(0)) })
        assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { Device.open(ciphertext, absent, publicKey) })
        assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { Device.open(flip(sealed, 66), absent, publicKey) })
        // Sealed data with correct tags and a body that has no space for a
        // signature and one recipient.
        val short = SealedParts.withShortBody(software.publicKeys)
        assertEquals(6526, short.size)
        assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { Device.open(short, absent, publicKey) })
        // Sealed data with no body, and a body with no slot.
        val slot = sealed.copyOf(Format.SLOT_SIZE)
        val body = sealed.copyOfRange(Format.SLOT_SIZE, sealed.size)
        assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { Device.open(slot, absent, publicKey) })
        assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { Device.open(body, absent, publicKey) })
        assertEquals(PQSealError.IDENTITY_NOT_FOUND, errorOf { Device.open(sealed, absent, publicKey) })

        // The inputs of the functions with a context, with padding and with
        // a list of recipients.
        val longContext = ByteArray(Format.MAXIMUM_CONTEXT_SIZE + 1)
        val hardware = Device.hardware
        val keys = listOf(publicKey)
        val senders = listOf(publicKey)
        val incorrect = mapOf<String, Pair<PQSealError, suspend () -> Unit>>(
            "sign, long context" to (PQSealError.DATA_TOO_LARGE to { PQSeal.sign(data, absent, hardware, longContext) }),
            "seal, long context" to
                (PQSealError.DATA_TOO_LARGE to { PQSeal.seal(data, absent, publicKey, hardware, longContext) }),
            "seal, incorrect block" to
                (PQSealError.DATA_TOO_LARGE to { PQSeal.seal(data, absent, publicKey, hardware, padding = -1) }),
            "seal, data too large with the padding" to
                (PQSealError.DATA_TOO_LARGE to { PQSeal.seal(data, absent, keys, hardware, padding = Format.MAXIMUM_DATA_SIZE + 1) }),
            "seal, no recipients" to
                (PQSealError.INVALID_PUBLIC_KEY to { PQSeal.seal(tooLarge, absent, emptyList<ByteArray>(), hardware) }),
            "seal, incorrect public key in the list" to
                (PQSealError.INVALID_PUBLIC_KEY to { PQSeal.seal(tooLarge, absent, keys + ByteArray(1), hardware) }),
            "seal, too many recipients" to
                (PQSealError.DATA_TOO_LARGE to { PQSeal.seal(data, absent, List(256) { publicKey }, hardware) }),
            "open, incorrect public key in the list" to
                (PQSealError.INVALID_PUBLIC_KEY to { PQSeal.open(body, slot, absent, senders + ByteArray(1), hardware) }),
            "open, body and slot in the incorrect sequence" to
                (PQSealError.INVALID_CIPHERTEXT to { PQSeal.open(slot, body, absent, senders, hardware) }),
            "open, short body" to
                (PQSealError.INVALID_CIPHERTEXT to {
                    PQSeal.open(short.copyOfRange(Format.SLOT_SIZE, short.size), slot, absent, senders, hardware)
                }),
            "open, body and slot" to
                (PQSealError.IDENTITY_NOT_FOUND to { PQSeal.open(body, slot, absent, senders, hardware) }),
            // The context is examined after the decryption, as the
            // specification tells.
            "open, long context" to
                (PQSealError.IDENTITY_NOT_FOUND to { PQSeal.open(sealed, absent, publicKey, hardware, longContext) }),
        )
        for ((name, case) in incorrect) {
            assertEquals(name, case.first, deviceErrorOf(case.second))
        }
    }

    /**
     * An identity of this device seals for a list of recipients, with a
     * context and with padding. Each recipient opens the body with its slot.
     */
    @Test
    fun sealForManyRecipientsWithAContextAndPadding() {
        val software = SoftwareKeys.create()
        val context = "example.org/devices/1".toByteArray()
        val hardware = Device.hardware
        Device.withIdentities(3) { ids, publicKeys ->
            kotlinx.coroutines.runBlocking {
                val recipients = listOf(publicKeys[1], publicKeys[2], software.publicKeys.raw)
                val senders = listOf(publicKeys[0])
                val sealed = PQSeal.seal(data, ids[0], recipients, hardware, context, 64)
                assertEquals(3, sealed.slots.size)
                assertEquals(Format.BODY_OVERHEAD + 2 * Format.COMMITMENT_SIZE + 64, sealed.body.size)
                for (index in 1..2) {
                    val slot = sealed.slots[index - 1]
                    assertEquals(Format.SLOT_SIZE, slot.size)
                    val opened = PQSeal.open(sealed.body, slot, ids[index], senders, hardware, context)
                    assertArrayEquals(data, opened.data)
                    assertArrayEquals(publicKeys[0], opened.senderPublicKey)
                    // The slot, then the body, is sealed data.
                    assertArrayEquals(data, PQSeal.open(slot + sealed.body, ids[index], publicKeys[0], hardware, context))
                    // A different context, no context and the slot of a
                    // different recipient.
                    assertEquals(
                        PQSealError.INVALID_SIGNATURE,
                        deviceErrorOf { PQSeal.open(sealed.body, slot, ids[index], senders, hardware) },
                    )
                    assertEquals(
                        PQSealError.INVALID_SIGNATURE,
                        deviceErrorOf { PQSeal.open(sealed.body, slot, ids[index], senders, hardware, "c".toByteArray()) },
                    )
                    assertEquals(
                        PQSealError.INVALID_CIPHERTEXT,
                        deviceErrorOf { PQSeal.open(sealed.body, sealed.slots[2 - index], ids[index], senders, hardware, context) },
                    )
                }
                // Keys in memory open the third slot.
                val message = SealedMessage.parse(sealed.body, sealed.slots[2])
                assertArrayEquals(data, software.open(message, listOf(PublicKeys.parse(publicKeys[0])), context).first)

                // A signature with a context.
                val signature = PQSeal.sign(data, ids[0], hardware, context)
                assertTrue(PQSeal.verify(signature, data, publicKeys[0], context))
                assertFalse(PQSeal.verify(signature, data, publicKeys[0]))
                assertFalse(PQSeal.verify(PQSeal.sign(data, ids[0], hardware), data, publicKeys[0], context))

                // Keys in memory seal for an identity of this device.
                val toDevice = software.seal(data, PublicKeys.parse(publicKeys[1]), context, 256)
                assertEquals(Format.SEAL_OVERHEAD + 256, toDevice.size)
                assertArrayEquals(
                    data, PQSeal.open(toDevice, ids[1], software.publicKeys.raw, hardware, context),
                )
            }
        }
    }

    /** A signature of an identity of this device is valid only for its full public key. */
    @Test
    fun signatureIsBoundToThePublicKey() {
        Device.withIdentities(2) { ids, publicKeys ->
            val signature = Device.sign(data, ids[0])
            assertTrue(PQSeal.verify(signature, data, publicKeys[0]))
            // The signing keys of the first identity with the encryption keys
            // of the second identity.
            val mixed = publicKeys[0].copyOfRange(0, 2659) + publicKeys[1].copyOfRange(2659, 4292)
            assertNull(errorOf { PublicKeys.parse(mixed) })
            assertFalse(PQSeal.verify(signature, data, mixed))
        }
    }

    @Test
    fun maximumDataSize() {
        Device.withIdentities(2) { ids, publicKeys ->
            val tooLarge = ByteArray(Format.MAXIMUM_DATA_SIZE + 1)
            assertEquals(PQSealError.DATA_TOO_LARGE, errorOf { PQSeal.encrypt(tooLarge, publicKeys[1]) })
            assertEquals(PQSealError.DATA_TOO_LARGE, errorOf { Device.seal(tooLarge, ids[0], publicKeys[1]) })
            // A signature has no maximum, because it does not contain the data.
            assertTrue(PQSeal.verify(Device.sign(tooLarge, ids[0]), tooLarge, publicKeys[0]))
            sealAndOpenTheMaximumSize(ids, publicKeys)
        }
    }

    private fun sealAndOpenTheMaximumSize(ids: List<String>, publicKeys: List<ByteArray>) {
        val maximum = ByteArray(Format.MAXIMUM_DATA_SIZE) { 0xA5.toByte() }
        val sealed = Device.seal(maximum, ids[0], publicKeys[1])
        assertEquals(Format.MAXIMUM_DATA_SIZE + Format.SEAL_OVERHEAD, sealed.size)
        assertTrue(maximum.contentEquals(Device.open(sealed, ids[1], publicKeys[0])))
    }

    @Test
    fun signAndVerify() {
        Device.withIdentities(2) { ids, publicKeys ->
            val signature = Device.sign(data, ids[0])
            assertEquals(Format.SIGNATURE_SIZE, signature.size)
            assertTrue(PQSeal.verify(signature, data, publicKeys[0]))
            assertFalse(PQSeal.verify(signature, "location 0, 0".toByteArray(), publicKeys[0]))
            assertFalse(PQSeal.verify(signature, data, publicKeys[1]))
            assertFalse(PQSeal.verify(flip(signature, 100), data, publicKeys[0]))
            assertFalse(PQSeal.verify(flip(signature, 4640), data, publicKeys[0]))

            // The keys make a different signature each time.
            val second = Device.sign(data, ids[0])
            assertFalse(signature.contentEquals(second))
            assertTrue(PQSeal.verify(second, data, publicKeys[0]))

            assertTrue(PQSeal.verify(Device.sign(ByteArray(0), ids[0]), ByteArray(0), publicKeys[0]))
            val large = ByteArray(1_000_000) { 0x7E }
            assertTrue(PQSeal.verify(Device.sign(large, ids[0]), large, publicKeys[0]))
        }
    }

    @Test
    fun keystoreSignaturesHaveLowS() {
        Device.withIdentities(1) { ids, publicKeys ->
            repeat(24) {
                val signature = Device.sign(data, ids[0])
                assertTrue(BigInteger(1, signature.copyOfRange(4661, 4693)) <= P256.halfOrder)
                assertTrue(PQSeal.verify(signature, data, publicKeys[0]))
            }
        }
    }

    @Test
    fun encryptAndDecrypt() {
        Device.withIdentities(2) { ids, publicKeys ->
            for (size in listOf(0, 1, 100, 70000)) {
                val plain = ByteArray(size) { 0xA5.toByte() }
                val ciphertext = PQSeal.encrypt(plain, publicKeys[0])
                assertEquals(size + Format.ENCRYPT_OVERHEAD, ciphertext.size)
                assertArrayEquals(plain, Device.decrypt(ciphertext, ids[0]))
            }
            val ciphertext = PQSeal.encrypt(data, publicKeys[0])
            assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { Device.decrypt(ciphertext, ids[1]) })
            for (index in listOf(0, 1, 2, 12, 567, 1635, ciphertext.size - 1)) {
                assertEquals(
                    "bit changed at $index",
                    PQSealError.INVALID_CIPHERTEXT, errorOf { Device.decrypt(flip(ciphertext, index), ids[0]) },
                )
            }
            assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { Device.decrypt(ByteArray(0), ids[0]) })
            assertEquals(
                PQSealError.INVALID_CIPHERTEXT,
                errorOf { Device.decrypt(ciphertext.copyOf(ciphertext.size - 1), ids[0]) },
            )
        }
    }

    @Test
    fun sealAndOpen() {
        Device.withIdentities(3) { ids, publicKeys ->
            val sealed = Device.seal(data, ids[0], publicKeys[1])
            assertEquals(data.size + Format.SEAL_OVERHEAD, sealed.size)
            assertArrayEquals(data, Device.open(sealed, ids[1], publicKeys[0]))

            assertEquals(PQSealError.INVALID_SIGNATURE, errorOf { Device.open(sealed, ids[1], publicKeys[2]) })
            assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { Device.open(sealed, ids[2], publicKeys[0]) })
            assertEquals(
                PQSealError.INVALID_CIPHERTEXT,
                errorOf { Device.open(flip(sealed, sealed.size - 1), ids[1], publicKeys[0]) },
            )
            assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { Device.decrypt(sealed, ids[1]) })
            val shortKey = publicKeys[1].copyOf(Format.PUBLIC_KEY_SIZE - 1)
            assertEquals(PQSealError.INVALID_PUBLIC_KEY, errorOf { Device.seal(data, ids[0], shortKey) })
            assertEquals(PQSealError.INVALID_PUBLIC_KEY, errorOf { Device.open(sealed, ids[1], ByteArray(0)) })

            val empty = Device.seal(ByteArray(0), ids[1], publicKeys[0])
            assertArrayEquals(ByteArray(0), Device.open(empty, ids[0], publicKeys[1]))
        }
    }

    /**
     * The forwarding test with keys in the Android Keystore: the recipient
     * cannot send the signed data to a different identity as if it came from
     * the sender. The recipient makes a slot for that identity with the salt
     * and the secret of its own slot.
     */
    @Test
    fun sealPreventsForwarding() {
        Device.withIdentities(3) { ids, publicKeys ->
            val sealed = Device.seal(data, ids[0], publicKeys[1])
            val (salt, secret) = Device.withPrivateKeys(ids[1]) { it.openSlot(sealed.copyOf(Format.SLOT_SIZE)) }
            val forwarded = PublicKeys.parse(publicKeys[2]).encrypt(Format.Kind.SLOT, Format.Purpose.SLOT, salt, secret) +
                sealed.copyOfRange(Format.SLOT_SIZE, sealed.size)
            assertEquals(PQSealError.INVALID_SIGNATURE, errorOf { Device.open(forwarded, ids[2], publicKeys[0]) })
        }
    }

    /** Keys in the Android Keystore and keys in memory must use the same formats. */
    @Test
    fun keystoreAndSoftwareKeysWorkTogether() {
        val software = SoftwareKeys.create()
        Device.withIdentities(1) { ids, publicKeys ->
            val device = PublicKeys.parse(publicKeys[0])

            val toDevice = software.seal(data, device)
            assertArrayEquals(data, Device.open(toDevice, ids[0], software.publicKeys.raw))

            val toSoftware = Device.seal(data, ids[0], software.publicKeys.raw)
            assertArrayEquals(data, software.open(toSoftware, device))
        }
    }

    /** The identity of the test vectors seals for an identity of this device. */
    @Test
    fun deviceOpensDataFromTheVectorIdentity() {
        val vectors = Vectors.load()
        val alice = vectors.keys("alice")
        Device.withIdentities(1) { ids, publicKeys ->
            val sealed = alice.seal(data, PublicKeys.parse(publicKeys[0]))
            assertArrayEquals(data, Device.open(sealed, ids[0], vectors.publicKey("alice")))
        }
    }

    @Test
    fun concurrentOperations() {
        Device.withIdentities(2) { ids, publicKeys ->
            val failures = AtomicInteger()
            val threads = (0 until 8).map { index ->
                Thread {
                    try {
                        val message = data + index.toByte()
                        val sealed = Device.seal(message, ids[0], publicKeys[1])
                        if (!Device.open(sealed, ids[1], publicKeys[0]).contentEquals(message)) failures.incrementAndGet()
                        if (!PQSeal.verify(Device.sign(message, ids[1]), message, publicKeys[1])) failures.incrementAndGet()
                    } catch (e: Throwable) {
                        failures.incrementAndGet()
                    }
                }.apply { start() }
            }
            threads.forEach { it.join() }
            assertEquals(0, failures.get())
        }
    }

    @Test
    fun concurrentCreationGivesOneIdentity() {
        val id = Device.newId()
        try {
            val results = java.util.Collections.synchronizedList(mutableListOf<PQSealError?>())
            val threads = (0 until 4).map {
                Thread { results += errorOf { Device.createIdentity(id) } }.apply { start() }
            }
            threads.forEach { it.join() }
            assertEquals(1, results.count { it == null })
            assertEquals(3, results.count { it == PQSealError.IDENTITY_EXISTS })
            assertTrue(PQSeal.verify(Device.sign(data, id), data, PQSeal.publicKey(id)))
        } finally {
            runCatching { Device.deleteIdentity(id) }
        }
    }

    /**
     * An identity without user presence must work if no prompt is permitted.
     * This is the condition of a background service.
     */
    @Test
    fun noUserPresenceWorksWithoutInteraction() {
        Device.withIdentities(1) { ids, publicKeys ->
            assertFalse(IdentityStore(Device.context).read(ids[0]).userPresence)
            val signature = Device.withPrivateKeys(ids[0], interactionAllowed = false) { it.sign(data) }
            assertTrue(PQSeal.verify(signature, data, publicKeys[0]))
        }
    }

    /** The keys in the Android Keystore must have the correct properties. */
    @Test
    fun keysHaveTheCorrectProperties() {
        Device.withIdentities(1) { ids, _ ->
            val expected = if (Device.hasHardwareMldsa) 4 else 3
            assertEquals(expected, aliases(ids[0]).size)

            fun info(part: String): KeyInfo {
                val key = keyStore().getKey("pqseal.identity.${ids[0]}.$part", null)
                return if (key is SecretKey) {
                    SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java)
                        as KeyInfo
                } else {
                    KeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java)
                }
            }

            val ecdsa = info("ecdsa")
            assertEquals(KeyProperties.PURPOSE_SIGN, ecdsa.purposes)
            assertEquals(256, ecdsa.keySize)
            assertEquals(KeyProperties.ORIGIN_GENERATED, ecdsa.origin)
            assertFalse(ecdsa.isUserAuthenticationRequired)

            val ecdh = info("ecdh")
            assertEquals(KeyProperties.PURPOSE_AGREE_KEY, ecdh.purposes)
            assertEquals(256, ecdh.keySize)
            assertEquals(KeyProperties.ORIGIN_GENERATED, ecdh.origin)

            // The key for the ML-KEM seed can only decrypt.
            val wrap = info("wrap")
            assertEquals(KeyProperties.PURPOSE_DECRYPT, wrap.purposes)
            assertEquals(256, wrap.keySize)
            assertEquals(KeyProperties.ORIGIN_IMPORTED, wrap.origin)
            assertArrayEquals(arrayOf(KeyProperties.BLOCK_MODE_GCM), wrap.blockModes)

            if (Device.hasHardwareMldsa) {
                val mldsa = info("mldsa")
                assertEquals(KeyProperties.PURPOSE_SIGN, mldsa.purposes)
                assertEquals(KeyProperties.ORIGIN_GENERATED, mldsa.origin)
                // The private keys must be in the secure hardware.
                for (key in listOf(mldsa, ecdsa, ecdh, wrap)) {
                    assertTrue(
                        key.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
                            key.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX,
                    )
                }
            }
        }
    }

    /** The private keys cannot go out of the Android Keystore. */
    @Test
    fun privateKeysHaveNoEncoding() {
        Device.withIdentities(1) { ids, _ ->
            for (part in listOf("ecdsa", "ecdh", "wrap")) {
                assertNull(part, keyStore().getKey("pqseal.identity.${ids[0]}.$part", null).encoded)
            }
            if (Device.hasHardwareMldsa) {
                assertNull((keyStore().getKey("pqseal.identity.${ids[0]}.mldsa", null) as PrivateKey).encoded)
            }
        }
    }

    /** A failure during the creation must not leave keys or a record. */
    @Test
    fun failedCreationLeavesNothing() {
        class FailingMldsa(private val publicKeySize: Int?) : MldsaKey {
            override fun create(alias: String, userPresence: Boolean): ByteArray =
                if (publicKeySize == null) throw IllegalStateException("no key") else ByteArray(publicKeySize)

            override fun publicKey(alias: String): ByteArray = ByteArray(0)

            override fun isInSecureHardware(alias: String): Boolean = true

            override fun securityLevel(alias: String): Int = KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT

            override fun sign(alias: String, message: ByteArray): ByteArray = ByteArray(0)

            override fun delete(alias: String) = Unit
        }
        for (size in listOf(null, 0, Format.MLDSA_PUBLIC_KEY_SIZE - 1)) {
            val id = Device.newId()
            val hardware = Hardware(FailingMldsa(size), softwareKeysPermitted = true)
            assertEquals(PQSealError.HARDWARE_FAILURE, deviceErrorOf { PQSeal.createIdentity(id, false, hardware) })
            assertEquals(emptyList<String>(), aliases(id))
            assertEquals(PQSealError.IDENTITY_NOT_FOUND, errorOf { PQSeal.publicKey(id) })
        }
    }

    @Test
    fun securityLevels() {
        assertTrue(KeystoreSupport.isSecure(KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT))
        assertTrue(KeystoreSupport.isSecure(KeyProperties.SECURITY_LEVEL_STRONGBOX))
        assertTrue(KeystoreSupport.isSecure(KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE))
        assertFalse(KeystoreSupport.isSecure(KeyProperties.SECURITY_LEVEL_SOFTWARE))
        assertFalse(KeystoreSupport.isSecure(KeyProperties.SECURITY_LEVEL_UNKNOWN))
        assertFalse(KeystoreSupport.isSecure(99))
        // The standard hardware does not permit keys in software.
        assertFalse(Hardware.standard.softwareKeysPermitted)
        assertEquals(PQSealError.HARDWARE_NOT_AVAILABLE, errorOf { Hardware.standard.require(false) })
        assertNull(errorOf { Hardware.standard.require(true) })
    }

    /** The library makes no identity with an ML-DSA key in software. */
    @Test
    fun mldsaKeyInSoftwareIsNotAccepted() {
        val id = Device.newId()
        assertEquals(
            PQSealError.HARDWARE_NOT_AVAILABLE, deviceErrorOf { PQSeal.createIdentity(id, false, Hardware(SoftwareMldsa)) },
        )
        assertEquals(emptyList<String>(), aliases(id))
        assertEquals(PQSealError.IDENTITY_NOT_FOUND, errorOf { PQSeal.publicKey(id) })
        assertEquals(PQSealError.IDENTITY_INVALID, errorOf { SoftwareMldsa.publicKey("pqseal.identity.$id.mldsa") })
    }

    /**
     * The library makes no identity if the Android Keystore keeps a key in
     * software. This test is for a device or an emulator with such a
     * keystore.
     */
    @Test
    fun keystoreKeysInSoftwareAreNotAccepted() {
        assumeFalse(Device.keystoreIsSecure)
        // This ML-DSA key says that it is in the secure hardware. Thus the
        // first key that the library examines in the Android Keystore is the
        // cause of the error.
        val mldsa = object : MldsaKey by SoftwareMldsa {
            override fun isInSecureHardware(alias: String): Boolean = true
        }
        val id = Device.newId()
        assertEquals(PQSealError.HARDWARE_NOT_AVAILABLE, deviceErrorOf { PQSeal.createIdentity(id, false, Hardware(mldsa)) })
        assertEquals(emptyList<String>(), aliases(id))
        assertEquals(PQSealError.IDENTITY_NOT_FOUND, errorOf { PQSeal.publicKey(id) })
        assertEquals(PQSealError.IDENTITY_INVALID, errorOf { SoftwareMldsa.publicKey("pqseal.identity.$id.mldsa") })
    }

    /**
     * The public key in the record of an identity must be the public key of
     * the keys in the Android Keystore.
     */
    @Test
    fun recordMustAgreeWithTheKeystoreKeys() {
        Device.withIdentities(2) { ids, _ ->
            val store = IdentityStore(Device.context)
            val first = store.read(ids[0])
            val a = first.publicKey
            val b = store.read(ids[1]).publicKey
            fun replace(publicKey: ByteArray) {
                store.delete(ids[0])
                store.add(IdentityRecord(false, publicKey, first.wrapNonce, first.wrappedMlkemSeed), ids[0])
            }
            val ecdsaKey = 2594
            val mlkemKey = 2659
            val ecdhKey = 4227
            val changed = mapOf(
                "all the keys" to b,
                "ML-DSA key" to b.copyOfRange(0, ecdsaKey) + a.copyOfRange(ecdsaKey, a.size),
                "ECDSA key" to
                    a.copyOfRange(0, ecdsaKey) + b.copyOfRange(ecdsaKey, mlkemKey) + a.copyOfRange(mlkemKey, a.size),
                "ECDH key" to a.copyOfRange(0, ecdhKey) + b.copyOfRange(ecdhKey, b.size),
                "a public key that is not correct" to flip(a, 0),
            )
            val ciphertext = PQSeal.encrypt(data, a)
            for ((name, publicKey) in changed) {
                replace(publicKey)
                assertEquals(name, PQSealError.IDENTITY_INVALID, errorOf { Device.sign(data, ids[0]) })
                assertEquals(name, PQSealError.IDENTITY_INVALID, errorOf { Device.decrypt(ciphertext, ids[0]) })
            }

            // The library cannot compare the ML-KEM key before the
            // decryption, because the ML-KEM seed is encrypted. The decryption
            // of the seed fails, because the public key is the additional
            // data.
            val mlkemChanged =
                a.copyOfRange(0, mlkemKey) + b.copyOfRange(mlkemKey, ecdhKey) + a.copyOfRange(ecdhKey, a.size)
            replace(mlkemChanged)
            assertEquals(
                PQSealError.IDENTITY_INVALID, errorOf { Device.decrypt(PQSeal.encrypt(data, mlkemChanged), ids[0]) },
            )

            // The correct record works again. Then a key is absent.
            replace(a)
            assertArrayEquals(data, Device.decrypt(ciphertext, ids[0]))
            keyStore().deleteEntry("pqseal.identity.${ids[0]}.ecdh")
            assertEquals(PQSealError.IDENTITY_INVALID, errorOf { Device.sign(data, ids[0]) })

            // The key that decrypts the ML-KEM seed is absent. A signature
            // does not use this key, but the identity is not complete.
            keyStore().deleteEntry("pqseal.identity.${ids[1]}.wrap")
            assertEquals(PQSealError.IDENTITY_INVALID, errorOf { Device.sign(data, ids[1]) })
            assertEquals(PQSealError.IDENTITY_INVALID, errorOf { Device.decrypt(PQSeal.encrypt(data, b), ids[1]) })
        }
    }

    /**
     * The seed in the record must give the ML-KEM public key of the identity.
     * This record has a different seed. The encryption of that seed is
     * correct for the public key of the identity. Thus only the comparison of
     * the public keys can find the error.
     */
    @Test
    fun seedMustAgreeWithThePublicKey() {
        Device.withIdentities(1) { ids, publicKeys ->
            val store = IdentityStore(Device.context)
            val record = store.read(ids[0])
            val keys = aliases(ids[0]).sorted()

            val random = SecureRandom()
            val seed = ByteArray(Format.MLKEM_SEED_SIZE).also(random::nextBytes)
            val wrapKey = ByteArray(Format.AEAD_KEY_SIZE).also(random::nextBytes)
            val nonce = ByteArray(IdentityRecord.NONCE_SIZE).also(random::nextBytes)
            val wrapped = Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(wrapKey, "AES"), GCMParameterSpec(128, nonce))
                updateAAD(Format.sha512(record.publicKey))
                doFinal(seed)
            }
            keyStore().setEntry(
                "pqseal.identity.${ids[0]}.wrap",
                KeyStore.SecretKeyEntry(SecretKeySpec(wrapKey, "AES")),
                KeyProtection.Builder(KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build(),
            )
            store.delete(ids[0])
            store.add(IdentityRecord(false, record.publicKey, nonce, wrapped), ids[0])

            val ciphertext = PQSeal.encrypt(data, publicKeys[0])
            val failure = exceptionOf { Device.decrypt(ciphertext, ids[0]) }
            assertEquals(PQSealError.IDENTITY_INVALID, failure?.error)
            // The Android Keystore decrypted the seed without an error. Thus
            // the error comes from the comparison of the public keys, and it
            // has no cause.
            assertNull(failure?.cause)
            val sealed = SoftwareKeys.create().let { it.seal(data, PublicKeys.parse(publicKeys[0])) to it.publicKeys.raw }
            assertEquals(PQSealError.IDENTITY_INVALID, errorOf { Device.open(sealed.first, ids[0], sealed.second) })
            // The library does not delete the identity.
            assertArrayEquals(publicKeys[0], PQSeal.publicKey(ids[0]))
            assertEquals(keys, aliases(ids[0]).sorted())
        }
    }

    /**
     * An identity that cannot work stays on the device until the app deletes
     * it. The library does not delete its keys and does not make new keys.
     */
    @Test
    fun invalidIdentityStaysUntilTheAppDeletesIt() {
        Device.withIdentities(2) { ids, publicKeys ->
            keyStore().deleteEntry("pqseal.identity.${ids[0]}.ecdsa")
            val remaining = aliases(ids[0]).sorted()
            val ciphertext = PQSeal.encrypt(data, publicKeys[0])
            repeat(2) {
                assertEquals(PQSealError.IDENTITY_INVALID, errorOf { Device.sign(data, ids[0]) })
                assertEquals(PQSealError.IDENTITY_INVALID, errorOf { Device.decrypt(ciphertext, ids[0]) })
                assertEquals(PQSealError.IDENTITY_INVALID, errorOf { Device.seal(data, ids[0], publicKeys[1]) })
            }
            assertEquals(remaining, aliases(ids[0]).sorted())
            assertArrayEquals(publicKeys[0], PQSeal.publicKey(ids[0]))
            // A new identity cannot take the identifier.
            assertEquals(PQSealError.IDENTITY_EXISTS, errorOf { Device.createIdentity(ids[0]) })
            assertEquals(remaining, aliases(ids[0]).sorted())
            // The other identity works.
            assertTrue(PQSeal.verify(Device.sign(data, ids[1]), data, publicKeys[1]))

            // The app deletes the identity and makes a new one.
            Device.deleteIdentity(ids[0])
            assertEquals(emptyList<String>(), aliases(ids[0]))
            val publicKey = Device.createIdentity(ids[0])
            assertFalse(publicKey.contentEquals(publicKeys[0]))
            assertTrue(PQSeal.verify(Device.sign(data, ids[0]), data, publicKey))
            assertArrayEquals(data, Device.decrypt(PQSeal.encrypt(data, publicKey), ids[0]))
        }
    }

    /** The library tells where the device keeps each private key of an identity. */
    @Test
    fun protectionOfTheKeys() {
        assertEquals(PQSealError.IDENTITY_NOT_FOUND, errorOf { PQSeal.protection(Device.newId("absent")) })
        assertEquals(PQSealError.INVALID_ID, errorOf { PQSeal.protection("not valid") })
        Device.withIdentities(1) { ids, _ ->
            val levels = KeystoreKeys.securityLevels(ids[0], Device.hardware)
            android.util.Log.i("PQSEALTEST", "security levels (mldsa, ecdsa, wrap, ecdh): $levels")
            assertEquals(4, levels.size)
            if (Device.hasHardwareMldsa) {
                val hardware = setOf(PQSealProtection.STRONGBOX, PQSealProtection.TRUSTED_ENVIRONMENT)
                val protection = PQSeal.protection(ids[0])
                android.util.Log.i("PQSEALTEST", "protection: $protection strongbox=${Platform.hasStrongBox()}")
                assertTrue(protection.mldsa in hardware && protection.ecdsa in hardware && protection.ecdh in hardware)
                assertTrue(
                    protection.mlkem == PQSealProtection.SOFTWARE_WRAPPED_BY_STRONGBOX ||
                        protection.mlkem == PQSealProtection.SOFTWARE_WRAPPED_BY_TRUSTED_ENVIRONMENT,
                )
                assertEquals(protection, PQSeal.protection(ids[0]))
                // A device with a StrongBox keeps the P-256 keys in it.
                if (Platform.hasStrongBox()) {
                    assertEquals(PQSealProtection.STRONGBOX, protection.ecdsa)
                }
            } else if (!Device.keystoreIsSecure) {
                // Keys in software are not an answer of the public function.
                assertEquals(PQSealError.HARDWARE_NOT_AVAILABLE, errorOf { PQSeal.protection(ids[0], Device.hardware) })
            }
            // A key is absent.
            keyStore().deleteEntry("pqseal.identity.${ids[0]}.ecdh")
            assertEquals(PQSealError.IDENTITY_INVALID, errorOf { PQSeal.protection(ids[0], Device.hardware) })
        }
    }

    /**
     * The secure hardware fails for a short time. The operation gives
     * `HARDWARE_FAILURE`. The identity does not change, and it works again
     * when the hardware works again.
     */
    @Test
    fun temporaryHardwareFailureDoesNotChangeTheIdentity() {
        Device.withIdentities(2) { ids, publicKeys ->
            val before = aliases(ids[0]).sorted()
            var failures = 2
            val failing = object : MldsaKey by Device.hardware.mldsa {
                override fun sign(alias: String, message: ByteArray): ByteArray {
                    if (failures > 0) {
                        failures--
                        throw java.security.ProviderException("The secure hardware is busy.")
                    }
                    return Device.hardware.mldsa.sign(alias, message)
                }
            }
            val hardware = Hardware(failing, Device.hardware.softwareKeysPermitted)

            assertEquals(PQSealError.HARDWARE_FAILURE, deviceErrorOf { PQSeal.sign(data, ids[0], hardware) })
            assertEquals(PQSealError.HARDWARE_FAILURE, deviceErrorOf { PQSeal.seal(data, ids[0], publicKeys[1], hardware) })
            assertEquals(before, aliases(ids[0]).sorted())
            assertArrayEquals(publicKeys[0], PQSeal.publicKey(ids[0]))

            // The hardware works again.
            val signature = kotlinx.coroutines.runBlocking { PQSeal.sign(data, ids[0], hardware) }
            assertTrue(PQSeal.verify(signature, data, publicKeys[0]))
            assertArrayEquals(data, Device.open(Device.seal(data, ids[0], publicKeys[1]), ids[1], publicKeys[0]))
        }
    }

    /** A creation that fails deletes only the keys that it made. */
    @Test
    fun failedCreationDoesNotChangeOtherIdentities() {
        Device.withIdentities(1) { ids, publicKeys ->
            val before = aliases(ids[0]).sorted()
            val failing = object : MldsaKey by SoftwareMldsa {
                override fun create(alias: String, userPresence: Boolean): ByteArray = throw IllegalStateException("no key")
            }
            val hardware = Hardware(failing, softwareKeysPermitted = true)

            val other = Device.newId()
            assertEquals(PQSealError.HARDWARE_FAILURE, deviceErrorOf { PQSeal.createIdentity(other, false, hardware) })
            assertEquals(emptyList<String>(), aliases(other))
            assertEquals(PQSealError.IDENTITY_NOT_FOUND, errorOf { PQSeal.publicKey(other) })
            // A creation with the identifier of the identity that exists
            // makes no keys and deletes no keys.
            assertEquals(PQSealError.IDENTITY_EXISTS, deviceErrorOf { PQSeal.createIdentity(ids[0], false, hardware) })

            assertEquals(before, aliases(ids[0]).sorted())
            assertArrayEquals(publicKeys[0], PQSeal.publicKey(ids[0]))
            assertTrue(PQSeal.verify(Device.sign(data, ids[0]), data, publicKeys[0]))
            assertArrayEquals(data, Device.decrypt(PQSeal.encrypt(data, publicKeys[0]), ids[0]))
        }
    }

    /**
     * The app can stop after the library made the keys and before it wrote
     * the record. Such keys are not an identity. The next creation with the
     * same identifier replaces them, and `deleteIdentity` deletes them.
     */
    @Test
    fun keysWithoutARecordAreNotAnIdentity() {
        val id = Device.newId()
        try {
            val keysOnly = KeystoreKeys.create(id, false, Device.hardware)
            assertTrue(aliases(id).isNotEmpty())
            assertEquals(PQSealError.IDENTITY_NOT_FOUND, errorOf { PQSeal.publicKey(id) })
            assertEquals(PQSealError.IDENTITY_NOT_FOUND, errorOf { Device.sign(data, id) })

            val publicKey = Device.createIdentity(id)
            assertFalse(publicKey.contentEquals(keysOnly.publicKey))
            assertTrue(PQSeal.verify(Device.sign(data, id), data, publicKey))
            assertArrayEquals(data, Device.decrypt(PQSeal.encrypt(data, publicKey), id))
            Device.deleteIdentity(id)
            assertEquals(emptyList<String>(), aliases(id))

            KeystoreKeys.create(id, false, Device.hardware)
            assertTrue(aliases(id).isNotEmpty())
            Device.deleteIdentity(id)
            assertEquals(emptyList<String>(), aliases(id))
        } finally {
            Device.deleteIdentity(id)
        }
    }

    /** A record that is not correct gives an error and no data. */
    @Test
    fun damagedRecordIsRejected() {
        Device.withIdentities(1) { ids, publicKeys ->
            val directory = java.io.File(Device.context.noBackupFilesDir, "pqseal/identities")
            val file = directory.listFiles()!!.single { it.name == ids[0].toByteArray().joinToString("") { b -> "%02x".format(b) } + ".identity" }
            val original = file.readBytes()

            // A change in the nonce, in the encrypted ML-KEM seed or in its
            // tag. The record ends with the nonce (12 bytes), the encrypted
            // seed (64 bytes) and the tag (16 bytes).
            val ciphertext = PQSeal.encrypt(data, publicKeys[0])
            val parts = mapOf("nonce" to original.size - 85, "seed" to original.size - 20, "tag" to original.size - 1)
            for ((name, index) in parts) {
                file.writeBytes(flip(original, index))
                val failure = exceptionOf { Device.decrypt(ciphertext, ids[0]) }
                assertEquals(name, PQSealError.IDENTITY_INVALID, failure?.error)
                // The Android Keystore tells that the tag is not correct.
                assertTrue(name, failure?.cause is AEADBadTagException)
                // A signature does not use the seed.
                assertTrue(name, PQSeal.verify(Device.sign(data, ids[0]), data, publicKeys[0]))
            }

            // A record with an incorrect size or an incorrect header.
            for (damaged in listOf(original.copyOf(original.size - 1), flip(original, 0), flip(original, 4), ByteArray(0))) {
                file.writeBytes(damaged)
                assertEquals(PQSealError.IDENTITY_INVALID, errorOf { PQSeal.publicKey(ids[0]) })
                assertEquals(PQSealError.IDENTITY_INVALID, errorOf { Device.sign(data, ids[0]) })
            }

            file.writeBytes(original)
            assertArrayEquals(data, Device.decrypt(ciphertext, ids[0]))
        }
    }

    /** The encrypted ML-KEM seed of one identity must not work for a different identity. */
    @Test
    fun recordsCannotBeExchanged() {
        Device.withIdentities(2) { ids, publicKeys ->
            val store = IdentityStore(Device.context)
            val first = store.read(ids[0])
            val second = store.read(ids[1])
            // The record of the first identity with the encrypted seed of the second identity.
            val mixed = IdentityRecord(false, first.publicKey, second.wrapNonce, second.wrappedMlkemSeed)
            store.delete(ids[0])
            store.add(mixed, ids[0])
            val ciphertext = PQSeal.encrypt(data, publicKeys[0])
            assertEquals(PQSealError.IDENTITY_INVALID, errorOf { Device.decrypt(ciphertext, ids[0]) })
        }
    }

    @Test
    fun publicFunctionsOnADeviceWithoutMldsaHardware() {
        assumeFalse(Device.hasHardwareMldsa)
        assertFalse(PQSeal.isAvailable)
        val id = Device.newId()
        assertEquals(PQSealError.HARDWARE_NOT_AVAILABLE, deviceErrorOf { PQSeal.createIdentity(id) })
        assertEquals(emptyList<String>(), aliases(id))
        assertEquals(PQSealError.IDENTITY_NOT_FOUND, errorOf { PQSeal.publicKey(id) })
        assertEquals(PQSealError.IDENTITY_NOT_FOUND, deviceErrorOf { PQSeal.sign(data, id) })
        PQSeal.deleteIdentity(id)
    }

    @Test
    fun publicTextFunctions() {
        assumeTrue(Device.hasHardwareMldsa)
        Device.withIdentities(2) { ids, publicKeys ->
            kotlinx.coroutines.runBlocking {
                val text = "Ubicación: 52.37, 4.89 📍"
                val signature = PQSeal.signText(text, ids[0])
                assertTrue(PQSeal.verifyText(signature, text, publicKeys[0]))
                assertFalse(PQSeal.verifyText(signature, "$text!", publicKeys[0]))

                val ciphertext = PQSeal.encryptText(text, publicKeys[1])
                assertEquals(text, PQSeal.decryptText(ciphertext, ids[1]))

                val sealed = PQSeal.sealText(text, ids[0], publicKeys[1])
                assertEquals(text, PQSeal.openText(sealed, ids[1], publicKeys[0]))

                // The text functions with a context and with padding.
                val context = "example.org/devices/1".toByteArray()
                val withContext = PQSeal.signText(text, ids[0], context)
                assertTrue(PQSeal.verifyText(withContext, text, publicKeys[0], context))
                assertFalse(PQSeal.verifyText(withContext, text, publicKeys[0]))
                val padded = PQSeal.sealText(text, ids[0], publicKeys[1], context, 256)
                assertEquals(Format.SEAL_OVERHEAD + 256, padded.size)
                assertEquals(text, PQSeal.openText(padded, ids[1], publicKeys[0], context))
                assertEquals(
                    PQSealError.INVALID_SIGNATURE, deviceErrorOf { PQSeal.openText(padded, ids[1], publicKeys[0]) },
                )

                // Data that is not UTF-8 text.
                val binary = PQSeal.encrypt(byteArrayOf(-1, -2, -3), publicKeys[1])
                assertEquals(PQSealError.INVALID_TEXT, deviceErrorOf { PQSeal.decryptText(binary, ids[1]) })
            }
        }
    }
}
