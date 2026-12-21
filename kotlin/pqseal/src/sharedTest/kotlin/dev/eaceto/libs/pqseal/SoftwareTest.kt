package dev.eaceto.libs.pqseal

import java.math.BigInteger
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests of the operations with keys in memory. These tests do not use the
 * secure hardware. Thus they also run on a computer.
 */
class SoftwareTest {
    private val alice = SoftwareKeys.create()
    private val bob = SoftwareKeys.create()
    private val carol = SoftwareKeys.create()
    private val data = "location 52.37, 4.89".toByteArray()

    private fun SoftwareKeys.signature(data: ByteArray) = sign(data)

    private fun SoftwareKeys.decrypt(ciphertext: ByteArray) =
        decrypt(Format.Kind.CIPHERTEXT, Format.Purpose.ENCRYPT, ciphertext)

    @Test
    fun keysHaveTheCorrectSizes() {
        assertEquals(Format.PUBLIC_KEY_SIZE, alice.publicKeys.raw.size)
        assertEquals(Format.PRIVATE_KEY_SIZE, alice.privateKey.size)
        assertFalse(alice.publicKeys.raw.contentEquals(bob.publicKeys.raw))
        assertArrayEquals(alice.publicKeys.raw, SoftwareKeys.parse(alice.privateKey).publicKeys.raw)
    }

    @Test
    fun privateKeyFormatIsExamined() {
        val key = alice.privateKey
        val incorrect = mapOf(
            "too short" to key.copyOf(key.size - 1),
            "too long" to key + 0,
            "version" to flip(key, 0),
            "kind" to flip(key, 1),
            "ECDSA scalar of zero" to key.copyOf().also { it.fill(0, 34, 66) },
            "ECDSA scalar that is the order" to key.copyOf().also { P256.fixed(P256.order).copyInto(it, 34) },
            "ECDH scalar of zero" to key.copyOf().also { it.fill(0, 130, 162) },
            "the same scalar for ECDSA and for ECDH" to key.copyOf().also { it.copyInto(it, 130, 34, 66) },
        )
        for ((name, bytes) in incorrect) {
            assertEquals(name, PQSealError.HARDWARE_FAILURE, errorOf { SoftwareKeys.parse(bytes) })
        }
    }

    /** The ECDSA key and the ECDH key of a public key must be different. */
    @Test
    fun publicKeyNeedsTwoDifferentP256Keys() {
        val alicePublic = alice.publicKeys.raw
        // The ECDH point becomes the ECDSA point.
        val same = alicePublic.copyOf().also { it.copyInto(it, 4227, 2594, 2659) }
        assertEquals(PQSealError.INVALID_PUBLIC_KEY, errorOf { PublicKeys.parse(same) })
        assertEquals(PQSealError.INVALID_PUBLIC_KEY, errorOf { PQSeal.encrypt(data, same) })
        assertFalse(PQSeal.verify(alice.signature(data), data, same))
        // The same change in the other direction.
        val other = alicePublic.copyOf().also { it.copyInto(it, 2594, 4227, 4292) }
        assertEquals(PQSealError.INVALID_PUBLIC_KEY, errorOf { PublicKeys.parse(other) })
    }

    /**
     * The two algorithms sign the same bytes. The bytes contain the public
     * key of the signer. The test calculates the expected bytes without the
     * functions of the library.
     */
    @Test
    fun signedMessages() {
        fun hash(bytes: ByteArray) = java.security.MessageDigest.getInstance("SHA-512").digest(bytes)
        val recorder = RecordingKeys(alice)

        recorder.sign(data)
        val forSign = "PQSL".toByteArray() + byteArrayOf(0x01, 0x01) + hash(alice.publicKeys.raw) + hash(data)
        assertEquals(134, forSign.size)
        assertEquals(listOf(hex(forSign), hex(forSign)), recorder.messages.map { hex(it) })

        recorder.messages.clear()
        recorder.seal(data, bob.publicKeys)
        val forSeal = "PQSL".toByteArray() + byteArrayOf(0x01, 0x02) + hash(alice.publicKeys.raw) +
            hash(bob.publicKeys.raw) + hash(data)
        assertEquals(198, forSeal.size)
        assertEquals(listOf(hex(forSeal), hex(forSeal)), recorder.messages.map { hex(it) })
    }

    /**
     * A signature from `sign` is valid only for the full public key of the
     * signer. A different public key that contains some of the same keys must
     * not accept it.
     */
    @Test
    fun signatureIsBoundToThePublicKey() {
        val eve = carol
        val a = alice.publicKeys.raw
        val e = eve.publicKeys.raw
        val fromAlice = alice.signature(data)
        val fromEve = eve.signature(data)
        assertTrue(PQSeal.verify(fromAlice, data, a))

        val ecdsaKey = 2594
        val mlkemKey = 2659
        val ecdsaPart = 4629
        val changed = mapOf(
            // The signing keys of alice with the encryption keys of eve.
            "encryption keys changed" to a.copyOfRange(0, mlkemKey) + e.copyOfRange(mlkemKey, e.size),
            // The ML-DSA key of alice with the other keys of eve.
            "ECDSA key changed" to a.copyOfRange(0, ecdsaKey) + e.copyOfRange(ecdsaKey, e.size),
            // The ML-DSA key of eve with the ECDSA key of alice.
            "ML-DSA key changed" to
                e.copyOfRange(0, ecdsaKey) + a.copyOfRange(ecdsaKey, mlkemKey) + e.copyOfRange(mlkemKey, e.size),
        )
        for ((name, key) in changed) {
            assertNull("$name: the public key is not correct", errorOf { PublicKeys.parse(key) })
            assertFalse(name, PQSeal.verify(fromAlice, data, key))
        }
        val ecdsaChanged = changed.getValue("ECDSA key changed")
        val mldsaChanged = changed.getValue("ML-DSA key changed")

        // Parts of two signatures.
        val aliceThenEve = fromAlice.copyOfRange(0, ecdsaPart) + fromEve.copyOfRange(ecdsaPart, fromEve.size)
        assertFalse(PQSeal.verify(aliceThenEve, data, ecdsaChanged))
        val eveThenAlice = fromEve.copyOfRange(0, ecdsaPart) + fromAlice.copyOfRange(ecdsaPart, fromAlice.size)
        assertFalse(PQSeal.verify(eveThenAlice, data, mldsaChanged))

        // Eve makes her ECDSA part for the changed public key. This part is
        // valid. The ML-DSA part of alice is for the public key of alice,
        // thus the signature is not valid.
        val message = Operations.signedMessage(Format.Purpose.SIGN, Format.sha512(ecdsaChanged), Format.sha512(data))
        val fromEveForChanged = eve.ecdsaSignature(message)
        val ecdsaValid = java.security.Signature.getInstance("SHA256withECDSA").run {
            initVerify(PublicKeys.parse(ecdsaChanged).ecdsa)
            update(message)
            verify(P256.derSignature(fromEveForChanged))
        }
        assertTrue(ecdsaValid)
        assertFalse(PQSeal.verify(fromAlice.copyOfRange(0, ecdsaPart) + fromEveForChanged, data, ecdsaChanged))

        // A signed message without the public key is not valid.
        val withoutKey = alice.sign(Format.Purpose.SIGN, Format.sha512(data))
        assertFalse(PQSeal.verify(withoutKey, data, a))
    }

    // The tests of the maximum size are in different functions. Thus the
    // memory of one test is free before the next test starts.

    @Test
    fun maximumSizeForEncrypt() {
        val maximum = ByteArray(Format.MAXIMUM_DATA_SIZE) { 0xA5.toByte() }
        val ciphertext = PQSeal.encrypt(maximum, bob.publicKeys.raw)
        assertEquals(Format.MAXIMUM_DATA_SIZE + Format.ENCRYPT_OVERHEAD, ciphertext.size)
        assertTrue(maximum.contentEquals(bob.decrypt(ciphertext)))
    }

    @Test
    fun maximumSizeForSeal() {
        val maximum = ByteArray(Format.MAXIMUM_DATA_SIZE) { 0xA5.toByte() }
        val sealed = alice.seal(maximum, bob.publicKeys)
        assertEquals(Format.MAXIMUM_DATA_SIZE + Format.SEAL_OVERHEAD, sealed.size)
        assertTrue(maximum.contentEquals(bob.open(sealed, alice.publicKeys)))
    }

    @Test
    fun dataThatIsTooLarge() {
        val tooLarge = ByteArray(Format.MAXIMUM_DATA_SIZE + 1)
        assertEquals(PQSealError.DATA_TOO_LARGE, errorOf { PQSeal.encrypt(tooLarge, bob.publicKeys.raw) })
        assertEquals(PQSealError.DATA_TOO_LARGE, errorOf { alice.seal(tooLarge, bob.publicKeys) })
        // An incorrect public key is the first error.
        assertEquals(PQSealError.INVALID_PUBLIC_KEY, errorOf { PQSeal.encrypt(tooLarge, ByteArray(0)) })
        // A signature has no maximum, because it does not contain the data.
        assertTrue(PQSeal.verify(alice.signature(tooLarge), tooLarge, alice.publicKeys.raw))
    }

    /**
     * A message that is too long is not correct. Its other bytes are correct,
     * thus only the size is the cause of the error.
     */
    @Test
    fun ciphertextThatIsTooLong() {
        val long = bob.publicKeys.encrypt(
            Format.Kind.CIPHERTEXT, Format.Purpose.ENCRYPT, ByteArray(Format.MAXIMUM_DATA_SIZE + 1),
        )
        assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { bob.decrypt(long) })
    }

    @Test
    fun sealedDataThatIsTooLong() {
        val long = bob.publicKeys.encrypt(
            Format.Kind.SEALED, Format.Purpose.SEAL_ENCRYPT,
            ByteArray(Format.FINGERPRINT_SIZE + Format.SIGNATURE_SIZE + Format.MAXIMUM_DATA_SIZE + 1),
        )
        assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { bob.open(long, alice.publicKeys) })
    }

    @Test
    fun signAndVerify() {
        val signature = alice.signature(data)
        val alicePublic = alice.publicKeys.raw
        assertEquals(Format.SIGNATURE_SIZE, signature.size)
        assertTrue(PQSeal.verify(signature, data, alicePublic))
        assertFalse(PQSeal.verify(signature, "location 0, 0".toByteArray(), alicePublic))
        assertFalse(PQSeal.verify(signature, data, bob.publicKeys.raw))
        for (index in listOf(0, 1, 100, 4640, 4680)) {
            assertFalse("bit changed at $index", PQSeal.verify(flip(signature, index), data, alicePublic))
        }
        assertFalse(PQSeal.verify(signature.copyOf(signature.size - 1), data, alicePublic))
        assertFalse(PQSeal.verify(signature + 0, data, alicePublic))
        assertFalse(PQSeal.verify(ByteArray(0), data, alicePublic))
        assertFalse(PQSeal.verify(signature, data, alicePublic.copyOf(alicePublic.size - 1)))
        assertFalse(PQSeal.verify(signature, data, signature))
        assertFalse(PQSeal.verify(signature, data, ByteArray(0)))

        assertTrue(PQSeal.verify(alice.signature(ByteArray(0)), ByteArray(0), alicePublic))
        val large = ByteArray(1_000_000) { 0x7E }
        assertTrue(PQSeal.verify(alice.signature(large), large, alicePublic))
    }

    @Test
    fun signaturesAreRandomizedAndHaveLowS() {
        repeat(16) {
            val first = alice.signature(data)
            val second = alice.signature(data)
            assertFalse(first.contentEquals(second))
            val s = BigInteger(1, first.copyOfRange(4661, 4693))
            assertTrue(s <= P256.halfOrder)

            // The same signature with the high value of s is not valid.
            val high = first.copyOf()
            P256.fixed(P256.order.subtract(s)).copyInto(high, 4661)
            assertFalse(PQSeal.verify(high, data, alice.publicKeys.raw))
        }
    }

    @Test
    fun signatureNeedsTwoParts() {
        val fromAlice = alice.signature(data)
        val fromBob = bob.signature(data)
        val mixed = fromAlice.copyOfRange(0, 4629) + fromBob.copyOfRange(4629, 4693)
        assertFalse(PQSeal.verify(mixed, data, alice.publicKeys.raw))
        assertFalse(PQSeal.verify(mixed, data, bob.publicKeys.raw))

        // Values of r and s that are out of range.
        for (offset in listOf(4629, 4661)) {
            for (value in listOf(ByteArray(32), P256.fixed(P256.order))) {
                val changed = fromAlice.copyOf().also { value.copyInto(it, offset) }
                assertFalse(PQSeal.verify(changed, data, alice.publicKeys.raw))
            }
        }
    }

    @Test
    fun purposesAreSeparate() {
        val digest = ByteArray(64)
        val signature = alice.sign(Format.Purpose.SEAL_SIGN, digest)
        assertTrue(alice.publicKeys.verify(signature, Format.Purpose.SEAL_SIGN, digest))
        assertFalse(alice.publicKeys.verify(signature, Format.Purpose.SIGN, digest))
    }

    @Test
    fun encryptAndDecrypt() {
        for (size in listOf(0, 1, 100, 70000)) {
            val plain = ByteArray(size) { 0xA5.toByte() }
            val ciphertext = PQSeal.encrypt(plain, bob.publicKeys.raw)
            assertEquals(size + Format.ENCRYPT_OVERHEAD, ciphertext.size)
            assertArrayEquals(plain, bob.decrypt(ciphertext))
        }
    }

    @Test
    fun decryptRejectsChangedCiphertexts() {
        val ciphertext = PQSeal.encrypt(data, bob.publicKeys.raw)
        assertFalse(ciphertext.contentEquals(PQSeal.encrypt(data, bob.publicKeys.raw)))

        val changed = mapOf(
            "ephemeral key changed" to flip(ciphertext, 12),
            "ephemeral key format" to flip(ciphertext, 2),
            "ML-KEM changed" to flip(ciphertext, 567),
            "data changed" to flip(ciphertext, 1635),
            "tag changed" to flip(ciphertext, ciphertext.size - 1),
            "version" to flip(ciphertext, 0),
            "kind" to flip(ciphertext, 1),
            "short" to ciphertext.copyOf(Format.ENCRYPT_OVERHEAD - 1),
            "one byte removed" to ciphertext.copyOf(ciphertext.size - 1),
            "one byte added" to ciphertext + 0,
            "empty" to ByteArray(0),
        )
        for ((name, input) in changed) {
            assertEquals(name, PQSealError.INVALID_CIPHERTEXT, errorOf { bob.decrypt(input) })
        }
        assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { alice.decrypt(ciphertext) })
        val shortKey = bob.publicKeys.raw.copyOf(Format.PUBLIC_KEY_SIZE - 1)
        assertEquals(PQSealError.INVALID_PUBLIC_KEY, errorOf { PQSeal.encrypt(data, shortKey) })
    }

    @Test
    fun sealAndOpen() {
        for (size in listOf(0, 1, 100, 70000)) {
            val plain = ByteArray(size) { 0x5A }
            val sealed = alice.seal(plain, bob.publicKeys)
            assertEquals(size + Format.SEAL_OVERHEAD, sealed.size)
            assertArrayEquals(plain, bob.open(sealed, alice.publicKeys))
        }
    }

    /**
     * Sealed data that has no space for a signature is not correct, also with
     * a correct tag. A person who has the public key of the recipient can
     * make such sealed data.
     */
    @Test
    fun sealedDataNeedsSpaceForASignature() {
        val smallest = alice.seal(ByteArray(0), bob.publicKeys)
        assertEquals(6408, smallest.size)
        assertArrayEquals(ByteArray(0), bob.open(smallest, alice.publicKeys))

        for (size in listOf(Format.FINGERPRINT_SIZE + Format.SIGNATURE_SIZE - 1, 1, 0)) {
            val short = bob.publicKeys.encrypt(Format.Kind.SEALED, Format.Purpose.SEAL_ENCRYPT, ByteArray(size))
            assertEquals(Format.ENCRYPT_OVERHEAD + size, short.size)
            assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { bob.open(short, alice.publicKeys) })
            // The tag is correct. Thus the examination of the size rejects
            // the message, before the private keys.
            assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { EncryptedMessage.parse(short, Format.Kind.SEALED) })
        }
    }

    /**
     * Sealed data contains the fingerprint of its sender. With it, the
     * recipient finds the sender in a list and decrypts only one time.
     */
    @Test
    fun openFindsTheSenderInAList() {
        val sealed = carol.seal(data, bob.publicKeys)
        val message = EncryptedMessage.parse(sealed, Format.Kind.SEALED)
        val (opened, sender) = bob.open(message, listOf(alice.publicKeys, carol.publicKeys))
        assertArrayEquals(data, opened)
        assertArrayEquals(carol.publicKeys.raw, sender.raw)
        // The sender is not in the list.
        assertEquals(PQSealError.INVALID_SIGNATURE, errorOf { bob.open(message, listOf(alice.publicKeys)) })
        assertEquals(PQSealError.INVALID_SIGNATURE, errorOf { bob.open(message, emptyList()) })

        // The first bytes are the fingerprint of the sender.
        val inner = bob.decrypt(message, Format.Purpose.SEAL_ENCRYPT)
        assertArrayEquals(carol.publicKeys.hash, inner.copyOf(Format.FINGERPRINT_SIZE))
        // The fingerprint of a different sender in the list, before the
        // signature of carol: an attacker cannot select the sender.
        val forged = bob.publicKeys.encrypt(
            Format.Kind.SEALED, Format.Purpose.SEAL_ENCRYPT,
            alice.publicKeys.hash, inner.copyOfRange(Format.FINGERPRINT_SIZE, inner.size),
        )
        assertEquals(
            PQSealError.INVALID_SIGNATURE,
            errorOf {
                bob.open(EncryptedMessage.parse(forged, Format.Kind.SEALED), listOf(alice.publicKeys, carol.publicKeys))
            },
        )
    }

    @Test
    fun fingerprintAndValidPublicKey() {
        val publicKey = alice.publicKeys.raw
        val expected = java.security.MessageDigest.getInstance("SHA-512").digest(publicKey)
        assertArrayEquals(expected, PQSeal.fingerprint(publicKey))
        assertEquals(64, PQSeal.fingerprint(publicKey).size)
        assertFalse(PQSeal.fingerprint(publicKey).contentEquals(PQSeal.fingerprint(bob.publicKeys.raw)))
        assertEquals(
            PQSealError.INVALID_PUBLIC_KEY, errorOf { PQSeal.fingerprint(publicKey.copyOf(publicKey.size - 1)) },
        )
        assertTrue(PQSeal.isValidPublicKey(publicKey))
        assertFalse(PQSeal.isValidPublicKey(ByteArray(0)))
        assertFalse(PQSeal.isValidPublicKey(publicKey.copyOf(publicKey.size - 1)))
        assertFalse(PQSeal.isValidPublicKey(publicKey.copyOf(publicKey.size + 1)))
        assertFalse(PQSeal.isValidPublicKey(flip(publicKey, 1)))
    }

    @Test
    fun openExaminesSenderAndRecipient() {
        val sealed = alice.seal(data, bob.publicKeys)
        assertEquals(PQSealError.INVALID_SIGNATURE, errorOf { bob.open(sealed, carol.publicKeys) })
        assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { carol.open(sealed, alice.publicKeys) })
        assertEquals(
            PQSealError.INVALID_CIPHERTEXT, errorOf { bob.open(flip(sealed, sealed.size - 1), alice.publicKeys) },
        )
        // Sealed data and a ciphertext are different formats.
        assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { bob.decrypt(sealed) })
        val ciphertext = PQSeal.encrypt(data, bob.publicKeys.raw)
        assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { bob.open(ciphertext, alice.publicKeys) })
        val asCiphertext = sealed.copyOf().also { it[1] = Format.Kind.CIPHERTEXT.value }
        assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { bob.decrypt(asCiphertext) })
        // Sealed data that is too short to contain a signature.
        val short = bob.publicKeys.encrypt(Format.Kind.SEALED, Format.Purpose.SEAL_ENCRYPT, ByteArray(100))
        assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { bob.open(short, alice.publicKeys) })
    }

    /**
     * The recipient must not be able to send the signed data to a different
     * person as if it came from the sender.
     */
    @Test
    fun sealPreventsForwarding() {
        val sealed = alice.seal("meet me at 10".toByteArray(), bob.publicKeys)
        val inner = bob.decrypt(Format.Kind.SEALED, Format.Purpose.SEAL_ENCRYPT, sealed)
        val forwarded = carol.publicKeys.encrypt(Format.Kind.SEALED, Format.Purpose.SEAL_ENCRYPT, inner)
        assertEquals(PQSealError.INVALID_SIGNATURE, errorOf { carol.open(forwarded, alice.publicKeys) })
    }

    @Test
    fun inputsStayUnchanged() {
        val publicKey = bob.publicKeys.raw.copyOf()
        val plain = data.copyOf()
        val ciphertext = PQSeal.encrypt(plain, publicKey)
        val ciphertextCopy = ciphertext.copyOf()
        bob.decrypt(ciphertext)
        val signature = alice.signature(plain)
        val signatureCopy = signature.copyOf()
        PQSeal.verify(signature, plain, alice.publicKeys.raw)
        assertArrayEquals(data, plain)
        assertArrayEquals(bob.publicKeys.raw, publicKey)
        assertArrayEquals(ciphertextCopy, ciphertext)
        assertArrayEquals(signatureCopy, signature)
    }

    @Test
    fun textFunctions() {
        val text = "Ubicación: 52.37, 4.89 📍"
        val signature = alice.signature(text.toByteArray())
        assertTrue(PQSeal.verifyText(signature, text, alice.publicKeys.raw))
        assertFalse(PQSeal.verifyText(signature, "$text ", alice.publicKeys.raw))
        val ciphertext = PQSeal.encryptText(text, bob.publicKeys.raw)
        assertEquals(text, PQSeal.text(bob.decrypt(ciphertext)))
    }

    @Test
    fun concurrentOperations() {
        val failures = java.util.concurrent.atomic.AtomicInteger()
        val threads = (0 until 8).map { index ->
            Thread {
                try {
                    repeat(4) {
                        val message = data + index.toByte()
                        val sealed = alice.seal(message, bob.publicKeys)
                        if (!bob.open(sealed, alice.publicKeys).contentEquals(message)) failures.incrementAndGet()
                        if (!PQSeal.verify(bob.signature(message), message, bob.publicKeys.raw)) failures.incrementAndGet()
                    }
                } catch (e: Throwable) {
                    failures.incrementAndGet()
                }
            }.apply { start() }
        }
        threads.forEach { it.join() }
        assertEquals(0, failures.get())
    }
}
