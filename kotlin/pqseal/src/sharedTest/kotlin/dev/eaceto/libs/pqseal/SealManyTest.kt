package dev.eaceto.libs.pqseal

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests of sealed data for many recipients, of the context and of the
 * padding, with keys in memory. See spec/format.md, sections 7.4 and 9.
 */
class SealManyTest {
    private val alice = SoftwareKeys.create()
    private val bob = SoftwareKeys.create()
    private val carol = SoftwareKeys.create()
    private val senders = listOf(alice.publicKeys)

    private fun SoftwareKeys.open(body: ByteArray, slot: ByteArray, context: ByteArray = ByteArray(0)) =
        open(SealedMessage.parse(body, slot), senders, context)

    /**
     * The function makes one body and one slot for each recipient. Each
     * recipient opens the body with its own slot.
     */
    @Test
    fun sealForManyRecipients() {
        val data = "52.37, 4.89".toByteArray()
        for (count in listOf(1, 2, 16)) {
            val recipients = List(count) { SoftwareKeys.create() }
            val sealed = alice.seal(data, recipients.map { it.publicKeys })
            assertEquals(count, sealed.slots.size)
            assertEquals(Format.BODY_OVERHEAD + (count - 1) * Format.COMMITMENT_SIZE + data.size, sealed.body.size)
            recipients.forEachIndexed { index, recipient ->
                val name = "$count recipients, slot $index"
                val slot = sealed.slots[index]
                assertEquals(name, Format.SLOT_SIZE, slot.size)
                val (opened, sender) = recipient.open(sealed.body, slot)
                assertArrayEquals(name, data, opened)
                assertArrayEquals(name, alice.publicKeys.raw, sender.raw)
                // The slot, then the body, is sealed data.
                assertArrayEquals(name, data, recipient.open(slot + sealed.body, alice.publicKeys))
                // The slot of a different recipient does not open.
                if (count > 1) {
                    val other = sealed.slots[(index + 1) % count]
                    assertEquals(name, PQSealError.INVALID_CIPHERTEXT, errorOf { recipient.open(sealed.body, other) })
                }
            }
        }
    }

    /** The size of one message for 4 recipients, with 500 bytes of data. */
    @Test
    fun sizeForFourRecipients() {
        val sealed = alice.seal(ByteArray(500), List(4) { SoftwareKeys.create().publicKeys })
        assertEquals(5408, sealed.body.size)
        assertEquals(12268, sealed.body.size + sealed.slots.sumOf { it.size })
        val (body, slots) = sealed
        assertTrue(body === sealed.body && slots === sealed.slots)
    }

    @Test
    fun sealRejectsIncorrectLists() {
        val data = "data".toByteArray()
        assertEquals(PQSealError.INVALID_PUBLIC_KEY, errorOf { alice.seal(data, emptyList<PublicKeys>()) })
        // An empty list is the first error.
        assertEquals(
            PQSealError.INVALID_PUBLIC_KEY,
            errorOf { alice.seal(ByteArray(Format.MAXIMUM_DATA_SIZE + 1), emptyList<PublicKeys>(), ByteArray(256), -1) },
        )
        val many = List(Format.MAXIMUM_RECIPIENTS + 1) { bob.publicKeys }
        assertEquals(256, many.size)
        assertEquals(PQSealError.DATA_TOO_LARGE, errorOf { alice.seal(data, many) })
        // The maximum number, and the same recipient more than one time.
        val sealed = alice.seal(data, many.take(Format.MAXIMUM_RECIPIENTS))
        assertEquals(Format.BODY_FIXED_SIZE + 255 * 32 + data.size, sealed.body.size)
        for (index in listOf(0, Format.MAXIMUM_RECIPIENTS - 1)) {
            assertArrayEquals("slot $index", data, bob.open(sealed.body, sealed.slots[index]).first)
        }
    }

    /**
     * A recipient has the secret of the body. It must not be able to make a
     * second item, with different data, that a different recipient accepts
     * as data from the sender.
     */
    @Test
    fun recipientCannotChangeTheData() {
        val sealed = alice.seal("pay 10".toByteArray(), listOf(bob.publicKeys, carol.publicKeys))
        // Bob opens his slot, decrypts the body and encrypts a changed body
        // with the same secret. Carol has a slot for this secret.
        val (_, secret) = bob.openSlot(sealed.slots[0])
        val changed = Operations.decryptBody(secret, sealed.body)
        "99".toByteArray().copyInto(changed, changed.size - 2)
        val forged = Operations.encryptBody(secret, changed)
        assertEquals(PQSealError.INVALID_SIGNATURE, errorOf { carol.open(forged, sealed.slots[1]) })
        assertArrayEquals("pay 10".toByteArray(), carol.open(sealed.body, sealed.slots[1]).first)
        // Bob as the sender: Carol accepts it only as data from Bob.
        val fromBob = bob.seal("pay 99".toByteArray(), carol.publicKeys)
        assertEquals(PQSealError.INVALID_SIGNATURE, errorOf { carol.open(fromBob, alice.publicKeys) })
        assertArrayEquals("pay 99".toByteArray(), carol.open(fromBob, bob.publicKeys))
    }

    /**
     * A signature and sealed data for one context are not valid for a
     * different context or for no context.
     */
    @Test
    fun signaturesAndSealedDataWithAContext() {
        val data = "data".toByteArray()
        val alicePublic = alice.publicKeys.raw
        val contexts = mapOf(
            "none" to null,
            "empty" to ByteArray(0),
            "a" to "example.org/devices/1".toByteArray(),
            "b" to "example.org/zones/1".toByteArray(),
        )
        fun same(x: String, y: String) = x == y || setOf(x, y) == setOf("none", "empty")
        for ((made, context) in contexts) {
            val signature = if (context == null) alice.sign(data) else alice.sign(data, context)
            val sealed =
                if (context == null) alice.seal(data, bob.publicKeys) else alice.seal(data, bob.publicKeys, context)
            // The context does not change a size.
            assertEquals(made, Format.SIGNATURE_SIZE, signature.size)
            assertEquals(made, Format.SEAL_OVERHEAD + data.size, sealed.size)
            for ((used, other) in contexts) {
                val name = "made with the context $made, used with the context $used"
                val valid = if (other == null) {
                    PQSeal.verify(signature, data, alicePublic)
                } else {
                    PQSeal.verify(signature, data, alicePublic, other)
                }
                assertEquals(name, same(made, used), valid)
                val error = errorOf {
                    if (other == null) bob.open(sealed, alice.publicKeys) else bob.open(sealed, alice.publicKeys, other)
                }
                assertEquals(name, if (same(made, used)) null else PQSealError.INVALID_SIGNATURE, error)
            }
        }

        val maximum = ByteArray(Format.MAXIMUM_CONTEXT_SIZE)
        val tooLong = ByteArray(Format.MAXIMUM_CONTEXT_SIZE + 1)
        assertEquals(255, maximum.size)
        val signature = alice.sign(data, maximum)
        assertTrue(PQSeal.verify(signature, data, alicePublic, maximum))
        assertEquals(PQSealError.DATA_TOO_LARGE, errorOf { alice.sign(data, tooLong) })
        assertFalse(PQSeal.verify(signature, data, alicePublic, tooLong))
        assertEquals(PQSealError.DATA_TOO_LARGE, errorOf { alice.seal(data, bob.publicKeys, tooLong) })
        val sealed = alice.seal(data, bob.publicKeys, maximum)
        assertArrayEquals(data, bob.open(sealed, alice.publicKeys, maximum))
        assertEquals(PQSealError.INVALID_SIGNATURE, errorOf { bob.open(sealed, alice.publicKeys, tooLong) })
        // A ciphertext that is not correct is the first error.
        assertEquals(
            PQSealError.INVALID_CIPHERTEXT,
            errorOf { bob.open(flip(sealed, sealed.size - 1), alice.publicKeys, tooLong) },
        )

        // The text functions use the same context.
        val text = "Ubicación 📍"
        val textSignature = alice.sign(text.toByteArray(), maximum)
        assertTrue(PQSeal.verifyText(textSignature, text, alicePublic, maximum))
        assertFalse(PQSeal.verifyText(textSignature, text, alicePublic))
    }

    /** A signature with a context uses its own purpose and includes the hash of the context. */
    @Test
    fun signedMessageWithAContext() {
        fun hash(bytes: ByteArray) = java.security.MessageDigest.getInstance("SHA-512").digest(bytes)
        val data = "data".toByteArray()
        val context = "example.org/devices/1".toByteArray()
        val recorder = RecordingKeys(alice)
        recorder.sign(data, context)
        val expected =
            "PQSL".toByteArray() + byteArrayOf(0x01, 0x08) + hash(alice.publicKeys.raw) + hash(context) + hash(data)
        assertEquals(198, expected.size)
        assertEquals(listOf(hex(expected), hex(expected)), recorder.messages.map { hex(it) })
    }

    /**
     * Data of different sizes in the same block gives sealed data of the
     * same size. The function that opens removes the padding.
     */
    @Test
    fun padding() {
        val sizes = mapOf(0 to 256, 1 to 256, 255 to 256, 256 to 256, 257 to 512, 1000 to 1024)
        for ((size, padded) in sizes) {
            val data = ByteArray(size) { 0xA5.toByte() }
            val sealed = alice.seal(data, bob.publicKeys, padding = 256)
            assertEquals("$size bytes of data", Format.SEAL_OVERHEAD + padded, sealed.size)
            assertArrayEquals("$size bytes of data", data, bob.open(sealed, alice.publicKeys))
        }
        // No padding.
        for (block in listOf(0, 1)) {
            val sealed = alice.seal("data".toByteArray(), bob.publicKeys, padding = block)
            assertEquals("block of $block", Format.SEAL_OVERHEAD + 4, sealed.size)
        }
        // Data that ends with zero bytes keeps them.
        val data = byteArrayOf(1, 0, 0, 0)
        val sealed = alice.seal(data, bob.publicKeys, padding = 64)
        assertArrayEquals(data, bob.open(sealed, alice.publicKeys))
        // With many recipients.
        val context = "c".toByteArray()
        val many = alice.seal(data, listOf(bob.publicKeys, alice.publicKeys), context, 64)
        assertEquals(Format.BODY_OVERHEAD + Format.COMMITMENT_SIZE + 64, many.body.size)
        assertArrayEquals(data, alice.open(many.body, many.slots[1], context).first)
        // The sizes of the example of the Go package.
        val example = alice.seal("52.37, 4.89".toByteArray(), listOf(bob.publicKeys, carol.publicKeys), context, 64)
        assertEquals(4908, example.body.size)
        assertEquals(1715, example.slots[1].size)
    }

    /** The sizes after the padding, and the limits of the size of a block. */
    @Test
    fun paddedSizes() {
        val maximum = Format.MAXIMUM_DATA_SIZE
        assertEquals(0, Format.paddedSize(0, 0))
        assertEquals(5, Format.paddedSize(5, 0))
        assertEquals(5, Format.paddedSize(5, 1))
        assertEquals(2, Format.paddedSize(0, 2))
        assertEquals(6, Format.paddedSize(5, 2))
        assertEquals(256, Format.paddedSize(256, 256))
        assertEquals(512, Format.paddedSize(257, 256))
        assertEquals(maximum, Format.paddedSize(maximum, 0))
        assertEquals(maximum, Format.paddedSize(0, maximum))
        assertEquals(maximum, Format.paddedSize(maximum, maximum))
        assertEquals(maximum, Format.paddedSize(maximum - 1, 2))
        assertNull(Format.paddedSize(maximum + 1, 0))
        assertNull(Format.paddedSize(0, maximum + 1))
        assertNull(Format.paddedSize(0, -1))
        assertNull(Format.paddedSize(0, Int.MIN_VALUE))
        assertNull(Format.paddedSize(0, Int.MAX_VALUE))
        // The data is not too large, but the data with the padding is.
        assertNull(Format.paddedSize(maximum, 3))
        assertNull(Format.paddedSize(maximum / 2 + 3, maximum / 2 + 2))

        val data = "data".toByteArray()
        for (block in listOf(-1, maximum + 1)) {
            assertEquals(
                "block of $block", PQSealError.DATA_TOO_LARGE, errorOf { alice.seal(data, bob.publicKeys, padding = block) },
            )
        }
    }

    /**
     * The body must have a correct structure. The sender signs each of these
     * bodies, thus only the structure is the cause of the error.
     */
    @Test
    fun openRejectsIncorrectBodies() {
        val data = "data".toByteArray()
        fun make(change: (SealedParts) -> Unit): ByteArray =
            SealedParts(alice, data, listOf(bob.publicKeys), padding = 16).also(change).sign().sealed()
        assertArrayEquals(data, bob.open(make {}, alice.publicKeys))

        val invalid = mapOf<String, (SealedParts) -> Unit>(
            "no recipients" to { it.list = byteArrayOf(0) },
            "more recipients than commitments" to { it.list[0] = 2 },
            "fewer recipients than commitments" to { it.list = it.list + it.list.copyOfRange(1, it.list.size) },
            "size of the data larger than the block" to { it.block[3] = 17 },
            "size of the data is very large" to { it.block[0] = 0xFF.toByte() },
            "padding is not zero" to { it.block[it.block.size - 1] = 1 },
            "block without the size of the data" to { it.block = it.block.copyOf(3) },
            "no block" to { it.block = ByteArray(0) },
        )
        for ((name, change) in invalid) {
            assertEquals(name, PQSealError.INVALID_CIPHERTEXT, errorOf { bob.open(make(change), alice.publicKeys) })
        }
    }

    /**
     * The function that opens must reject sealed data if the sender signed
     * for a different recipient, with a different sender key or for a
     * different context.
     */
    @Test
    fun openExaminesTheSignedParts() {
        val data = "data".toByteArray()
        val forBob = listOf(bob.publicKeys)
        val correct = SealedParts(alice, data, forBob)
        assertArrayEquals(data, bob.open(correct.sealed(), alice.publicKeys))

        // The sender made the commitment for Carol, and the slot for Bob.
        val forCarol = SealedParts(alice, data, listOf(carol.publicKeys))
        val otherRecipient = forCarol.slot(0, bob.publicKeys) + forCarol.body()
        // The signed message has the fingerprint of Carol as the sender.
        val otherSender = SealedParts(alice, data, forBob)
        otherSender.signature = alice.sign(
            Format.Purpose.SEAL_SIGN,
            *Operations.sealParts(carol.publicKeys.hash, ByteArray(0), otherSender.list, otherSender.block),
        )
        // A recipient has the secret of the body. It changes the data and
        // keeps the signature.
        val changed = SealedParts(alice, data, listOf(bob.publicKeys, carol.publicKeys))
        changed.block = SealedParts.testBlock("DATA".toByteArray(), 4)
        // A recipient changes the padding and keeps the signature.
        val padded = SealedParts(alice, data, forBob)
        padded.block = SealedParts.testBlock(data, 16)
        // A recipient adds a commitment for a different person.
        val added = SealedParts(alice, data, forBob)
        added.list[0] = 2
        added.list = added.list + Operations.commitment(added.salts[0], carol.publicKeys.hash)

        val invalid = mapOf(
            "signed for a different recipient" to otherRecipient,
            "signed with a different sender" to otherSender.sealed(),
            "data changed by a recipient" to changed.slot(1, carol.publicKeys) + changed.body(),
            "padding changed by a recipient" to padded.sealed(),
            "commitment added by a recipient" to added.slot(0, carol.publicKeys) + added.body(),
            "signed for a context" to SealedParts(alice, data, forBob, context = "context".toByteArray()).sealed(),
        )
        for ((name, sealed) in invalid) {
            val errors = listOf(bob, carol).map { recipient -> errorOf { recipient.open(sealed, alice.publicKeys) } }
            // The slot is for one of the two recipients. The error of the
            // other recipient is the error of the decryption.
            assertEquals(name, 1, errors.count { it == PQSealError.INVALID_SIGNATURE })
            assertEquals(name, 1, errors.count { it == PQSealError.INVALID_CIPHERTEXT })
        }
        // A slot that a recipient makes for a different person, with its own
        // salt and the correct body.
        val forwarded = correct.slot(0, carol.publicKeys) + correct.body()
        assertEquals(PQSealError.INVALID_SIGNATURE, errorOf { carol.open(forwarded, alice.publicKeys) })
    }

    /**
     * Sealed data contains a signature. Thus a body that has no space for a
     * fingerprint, a signature and one recipient is not correct. The library
     * must reject it before it uses the private keys.
     */
    @Test
    fun minimumSizeOfSealedData() {
        // The minimum is sealed data for empty data.
        val sealed = alice.seal(ByteArray(0), bob.publicKeys)
        assertEquals(6527, sealed.size)
        assertArrayEquals(ByteArray(0), bob.open(sealed, alice.publicKeys))

        // A body with one byte less and a correct tag. Each person who has
        // the public key of the recipient can make it, with a new slot.
        val parts = SealedParts(alice, ByteArray(0), listOf(bob.publicKeys))
        val inner = parts.inner()
        for (size in listOf(inner.size - 1, 1, 0)) {
            val name = "a body that encrypts $size bytes"
            val body = Operations.encryptBody(parts.secret, inner.copyOf(size))
            assertFalse(name, Format.isBody(body))
            val short = parts.slot(0, bob.publicKeys) + body
            assertEquals(name, PQSealError.INVALID_CIPHERTEXT, errorOf { bob.open(short, alice.publicKeys) })
            // The tag is correct. Thus the examination of the size rejects
            // the body, before the private keys.
            assertEquals(name, PQSealError.INVALID_CIPHERTEXT, errorOf { SealedMessage.parse(short) })
            assertEquals(name, PQSealError.INVALID_CIPHERTEXT, errorOf { Operations.decryptBody(parts.secret, body) })
        }
        val shortest = SealedParts.withShortBody(bob.publicKeys)
        assertEquals(6526, shortest.size)
        assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { SealedMessage.parse(shortest) })

        // A slot with a correct tag and an incorrect size.
        for (size in listOf(Format.SLOT_INNER_SIZE - 1, Format.SLOT_INNER_SIZE + 1, 0)) {
            val slot = bob.publicKeys.encrypt(Format.Kind.SLOT, Format.Purpose.SLOT, ByteArray(size))
            assertEquals(Format.ENCRYPT_OVERHEAD + size, slot.size)
            assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { bob.open(parts.body(), slot) })
            assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { SealedMessage.parse(parts.body(), slot) })
        }
        // Sealed data with no body, and with no bytes.
        for (short in listOf(sealed.copyOf(Format.SLOT_SIZE), sealed.copyOf(Format.SLOT_SIZE - 1), ByteArray(0))) {
            assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { bob.open(short, alice.publicKeys) })
        }

        // A ciphertext has no signature. Its minimum does not change.
        val ciphertext = PQSeal.encrypt(ByteArray(0), bob.publicKeys.raw)
        assertEquals(Format.ENCRYPT_OVERHEAD, ciphertext.size)
        assertArrayEquals(ByteArray(0), bob.decrypt(Format.Kind.CIPHERTEXT, Format.Purpose.ENCRYPT, ciphertext))
    }
}
