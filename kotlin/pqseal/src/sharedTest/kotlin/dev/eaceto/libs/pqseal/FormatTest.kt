package dev.eaceto.libs.pqseal

import java.math.BigInteger
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Formats and key derivation. */
class FormatTest {
    @Test
    fun sizes() {
        assertEquals(4292, Format.PUBLIC_KEY_SIZE)
        assertEquals(162, Format.PRIVATE_KEY_SIZE)
        assertEquals(4693, Format.SIGNATURE_SIZE)
        assertEquals(1651, Format.ENCRYPT_OVERHEAD)
        assertEquals(64, Format.FINGERPRINT_SIZE)
        assertEquals(1715, Format.SLOT_SIZE)
        assertEquals(4780, Format.BODY_FIXED_SIZE)
        assertEquals(4812, Format.BODY_OVERHEAD)
        assertEquals(6527, Format.SEAL_OVERHEAD)
        assertEquals(16_790_156, Format.MAXIMUM_BODY_SIZE)
        assertEquals(255, Format.MAXIMUM_RECIPIENTS)
        assertEquals(255, Format.MAXIMUM_CONTEXT_SIZE)
        assertEquals(1633, Format.RESPONSE_SIZE)
        assertEquals(16_777_216, Format.MAXIMUM_DATA_SIZE)
    }

    @Test
    fun labels() {
        assertEquals("5051534c0101", hex(Format.label(Format.Purpose.SIGN)))
        assertEquals("5051534c0103", hex(Format.label(Format.Purpose.ENCRYPT)))
        assertEquals("5051534c0108", hex(Format.label(Format.Purpose.SIGN_CONTEXT)))
        assertEquals("5051534c0109", hex(Format.label(Format.Purpose.SEAL_SIGN)))
        assertEquals("5051534c010a", hex(Format.label(Format.Purpose.SLOT)))
        assertEquals("5051534c010b", hex(Format.label(Format.Purpose.BODY)))
        assertEquals("5051534c010c", hex(Format.label(Format.Purpose.COMMITMENT)))
        // The kinds and the purposes of the releases before 0.0.3, and the
        // reserved values, are not in the library.
        assertEquals(listOf(0x01, 0x02, 0x03, 0x04, 0x0A, 0x0B), Format.Kind.entries.map { it.value.toInt() })
        assertEquals(listOf(0x01, 0x03, 0x08, 0x09, 0x0A, 0x0B, 0x0C), Format.Purpose.entries.map { it.value.toInt() })
        assertEquals("00000000", hex(Format.u32(0)))
        assertEquals("000010c4", hex(Format.u32(4292)))
        assertEquals("01020304", hex(Format.u32(0x01020304)))
        assertEquals("", hex(Format.concat()))
        assertEquals("010203", hex(Format.concat(byteArrayOf(1), byteArrayOf(), byteArrayOf(2, 3))))
    }

    /**
     * The expected values come from an independent calculation in Python with
     * hashlib and hmac: the script spec/tools/known_answers.py. The Go
     * package and the Swift package have the same test.
     */
    @Test
    fun keyDerivationKnownAnswer() {
        val ecdhSecret = ByteArray(32) { it.toByte() }
        val mlkemSecret = ByteArray(32) { (32 + it).toByte() }
        val recipient = ByteArray(4292) { (it % 251).toByte() }
        val response = ByteArray(1633) { ((it * 7) % 256).toByte() }

        fun derive(
            purpose: Format.Purpose, ecdh: ByteArray = ecdhSecret, mlkem: ByteArray = mlkemSecret,
            recipientKey: ByteArray = recipient, responseBytes: ByteArray = response,
        ) = hex(Operations.deriveMaterial(purpose, ecdh.copyOf(), mlkem.copyOf(), recipientKey, responseBytes))

        val base = derive(Format.Purpose.ENCRYPT)
        assertEquals("70d69b507706e25b0944d64d3103b817a90d8492e13055aef135bea63d5b56463a026096da6b85ad856b3c60", base)
        assertEquals(
            "bb23ad2f21e0c394050a465d0294bd49ae4e733eff45f78cb5fce51316b3369858e5191d27afd7ee0ef7876d",
            derive(Format.Purpose.SLOT),
        )

        // Each input must change the result.
        assertFalse(base == derive(Format.Purpose.ENCRYPT, ecdh = flip(ecdhSecret, 0)))
        assertFalse(base == derive(Format.Purpose.ENCRYPT, mlkem = flip(mlkemSecret, 0)))
        assertFalse(base == derive(Format.Purpose.ENCRYPT, recipientKey = flip(recipient, 4000)))
        assertFalse(base == derive(Format.Purpose.ENCRYPT, responseBytes = flip(response, 1600)))
        assertFalse(base == derive(Format.Purpose.ENCRYPT, ecdh = mlkemSecret, mlkem = ecdhSecret))
    }

    /** Test case 1 of RFC 5869 does not use SHA-384. This value comes from Python with hmac. */
    @Test
    fun hkdfKnownAnswer() {
        val key = ByteArray(22) { 0x0b }
        val salt = ByteArray(13) { it.toByte() }
        val info = ByteArray(10) { (0xf0 + it).toByte() }
        assertEquals(
            "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f748b6457763e4f0204fc5",
            hex(Operations.hkdfSha384(key, salt, info, 42)),
        )
    }

    /**
     * The expected values come from an independent calculation in Python with
     * hashlib: the script spec/tools/known_answers.py. The Go package and the
     * Swift package have the same test. See spec/format.md, section 7.1.
     */
    @Test
    fun signedMessageKnownAnswer() {
        val publicHash = Format.sha512(ByteArray(4292) { (it % 251).toByte() })
        val data = "abc".toByteArray()
        val context = "context".toByteArray()
        // SHA-512 of the public key.
        val keyHash = "bd8720ee97188329ac3d70fb7ca51f0cebf417c52f226abe3521b26f82d18a8b" +
            "516d64b4b21ff9a15d9c2bb7b1ae757552a956966bc1cbebdfd9cb00de55c676"
        // SHA-512 of the data.
        val dataHash = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" +
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        // SHA-512 of the context.
        val contextHash = "a62cd8d9a24217446c03c403a3d18c270210c75a95fb4e8e9ab93f81deb1d7cb" +
            "293a479222ae40625fd512bcfb611c46f404f233a931c21037fbbf907a4a4481"
        // SHA-512 of zero bytes.
        val emptyHash = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce" +
            "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"

        fun signed(context: ByteArray): String {
            val (purpose, parts) = Operations.signParts(publicHash, context, data)
            return hex(Operations.signedMessage(purpose, *parts))
        }
        assertEquals("5051534c0101$keyHash$dataHash", signed(ByteArray(0)))
        assertEquals("5051534c0108$keyHash$contextHash$dataHash", signed(context))

        // Sealed data: the fingerprint of the sender, then the hashes of the
        // context, of the list of commitments and of the block.
        val list = byteArrayOf(2) + ByteArray(64) { it.toByte() }
        val block = byteArrayOf(0, 0, 0, 3) + data + ByteArray(5)
        val listAndBlock = "8cda6e33c0ff95081df7f6325a294a0fb0d0a2dddcd236eef945c3a251150138" +
            "ebde7b36f2bd818a50d88ce869b8f793b16af032a205e5f72a6407c52da5ccb0" +
            "fca458cdef41eb2a5d53a1a2bf6892a30ff4a0a64eee3ec48e1ab467f4ad0447" +
            "f527a5c1f2fd91b77bf60b0c8e82d282b0eb4f6cb8765a0e046d410dd4d088e0"
        fun sealed(context: ByteArray, vararg block: ByteArray): String = hex(
            Operations.signedMessage(Format.Purpose.SEAL_SIGN, *Operations.sealParts(publicHash, context, list, *block)),
        )
        assertEquals("5051534c0109$keyHash$contextHash$listAndBlock", sealed(context, block))
        assertEquals("5051534c0109$keyHash$emptyHash$listAndBlock", sealed(ByteArray(0), block))
        // The block in three parts gives the same signed message.
        assertEquals(
            "5051534c0109$keyHash$emptyHash$listAndBlock",
            sealed(ByteArray(0), byteArrayOf(0, 0, 0, 3), data, ByteArray(5)),
        )
    }

    /**
     * The key of a body and a commitment. The expected values come from the
     * script spec/tools/known_answers.py. See spec/format.md, section 9.
     */
    @Test
    fun bodyKnownAnswers() {
        val secret = ByteArray(32) { it.toByte() }
        val salt = ByteArray(32) { (32 + it).toByte() }
        assertEquals(
            "c35dfd893b1a80a3ca604bdc4cc293493b2ebdf0f95676f1c429ea72ed42095def7c1d5a41dc556644292c5d",
            hex(Operations.bodyMaterial(secret)),
        )
        val publicHash = Format.sha512(ByteArray(4292) { (it % 251).toByte() })
        assertEquals(
            "017d790871a63f4669c4bbcd45acdcc2c9c89db4db0e195f481e5d15bbcc01a6",
            hex(Operations.commitment(salt, publicHash)),
        )
    }

    /**
     * The library examines the parts of a ciphertext that are not secret
     * before it uses a private key.
     */
    @Test
    fun encryptedMessageFormat() {
        val keys = SoftwareKeys.create()
        val ciphertext = PQSeal.encrypt("data".toByteArray(), keys.publicKeys.raw)
        val message = EncryptedMessage.parse(ciphertext, Format.Kind.CIPHERTEXT)
        assertArrayEquals(ciphertext.copyOfRange(2, 67), P256.encode(message.ephemeral))
        assertArrayEquals(ciphertext.copyOfRange(2, 1635), message.response)
        assertArrayEquals(ciphertext.copyOfRange(67, 1635), message.mlkemCiphertext())
        assertEquals(1635, EncryptedMessage.DATA_OFFSET)

        fun rejected(data: ByteArray, kind: Format.Kind = Format.Kind.CIPHERTEXT): Boolean =
            errorOf { EncryptedMessage.parse(data, kind) } == PQSealError.INVALID_CIPHERTEXT
        assertTrue(rejected(ciphertext, Format.Kind.SLOT))
        assertTrue(rejected(ciphertext, Format.Kind.BODY))
        assertTrue(rejected(flip(ciphertext, 0)))
        assertTrue(rejected(flip(ciphertext, 1)))
        assertTrue(rejected(ByteArray(0)))
        assertTrue(rejected(ciphertext.copyOf(1650)))
        // The smallest size has a correct format. Only the tag is incorrect.
        assertFalse(rejected(ciphertext.copyOf(1651)))

        // The ephemeral public key: a compressed point, a point that is not
        // on the curve, and a coordinate that is not smaller than the prime
        // of the field.
        assertTrue(rejected(flip(ciphertext, 2)))
        assertTrue(rejected(flip(ciphertext, 66)))
        assertTrue(rejected(ciphertext.copyOf().also { it.fill(-1, 3, 35) }))

        // The maximum size. The other bytes have a correct format.
        val long = ciphertext.copyOf(Format.ENCRYPT_OVERHEAD + Format.MAXIMUM_DATA_SIZE)
        assertEquals(16_778_867, long.size)
        assertFalse(rejected(long))
        assertTrue(rejected(long.copyOf(long.size + 1)))

        // A slot always encrypts 64 bytes. Thus it has only one correct
        // size, and the library rejects the other sizes before it uses the
        // private keys.
        val slot = ciphertext.copyOf(1715).also { it[1] = Format.Kind.SLOT.value }
        assertEquals(Format.SLOT_SIZE, slot.size)
        assertFalse(rejected(slot, Format.Kind.SLOT))
        assertTrue(rejected(slot))
        assertTrue(rejected(slot.copyOf(1714), Format.Kind.SLOT))
        assertTrue(rejected(slot.copyOf(1716), Format.Kind.SLOT))
        assertTrue(rejected(slot.copyOf(1651), Format.Kind.SLOT))
        assertTrue(rejected(flip(slot, 0), Format.Kind.SLOT))
        assertTrue(rejected(flip(slot, 66), Format.Kind.SLOT))
    }

    /**
     * The library examines the header and the size of a body before it uses
     * a private key. A body contains the fingerprint of the sender, a
     * signature and a minimum of one commitment. Thus its minimum size is
     * 4812 bytes.
     */
    @Test
    fun bodyFormat() {
        val smallest = ByteArray(4812).also { Format.header(Format.Kind.BODY).copyInto(it) }
        assertTrue(Format.isBody(smallest))
        assertFalse(Format.isBody(smallest.copyOf(4811)))
        assertFalse(Format.isBody(ByteArray(0)))
        assertFalse(Format.isBody(ByteArray(1)))
        assertFalse(Format.isBody(flip(smallest, 0)))
        assertFalse(Format.isBody(flip(smallest, 1)))
        for (kind in listOf(0x04, 0x05, 0x07, 0x08, 0x0A)) {
            assertFalse(Format.isBody(smallest.copyOf().also { it[1] = kind.toByte() }))
        }
        // A body that starts after a slot.
        val sealed = ByteArray(Format.SLOT_SIZE) + smallest
        assertTrue(Format.isBody(sealed, Format.SLOT_SIZE))
        assertFalse(Format.isBody(sealed))
        assertFalse(Format.isBody(sealed, Format.SLOT_SIZE + 1))
        assertFalse(Format.isBody(sealed, sealed.size))

        val largest = smallest.copyOf(4780 + 32 * 255 + 16_777_216)
        assertEquals(Format.MAXIMUM_BODY_SIZE, largest.size)
        assertTrue(Format.isBody(largest))
        assertFalse(Format.isBody(largest.copyOf(largest.size + 1)))

        // Sealed data is a slot of a fixed size, then a body.
        val keys = SoftwareKeys.create()
        val slot = PQSeal.encrypt(ByteArray(Format.SLOT_INNER_SIZE), keys.publicKeys.raw)
        slot[1] = Format.Kind.SLOT.value
        fun rejected(block: () -> Unit) = errorOf(block) == PQSealError.INVALID_CIPHERTEXT
        val message = SealedMessage.parse(slot + smallest)
        assertEquals(Format.SLOT_SIZE, message.bodyOffset)
        assertArrayEquals(slot.copyOfRange(2, 1635), message.slot.response)
        assertEquals(0, SealedMessage.parse(smallest, slot).bodyOffset)
        assertTrue(rejected { SealedMessage.parse(slot) })
        assertTrue(rejected { SealedMessage.parse(ByteArray(0)) })
        assertTrue(rejected { SealedMessage.parse(smallest + slot) })
        assertTrue(rejected { SealedMessage.parse(slot + smallest.copyOf(4811)) })
        assertTrue(rejected { SealedMessage.parse(smallest.copyOf(4811), slot) })
        assertTrue(rejected { SealedMessage.parse(smallest, slot.copyOf(1714)) })
        assertTrue(rejected { SealedMessage.parse(smallest, slot + 0) })
        assertTrue(rejected { SealedMessage.parse(smallest, flip(slot, 1)) })
        assertTrue(rejected { SealedMessage.parse(smallest, flip(slot, 2)) })
        assertTrue(rejected { SealedMessage.parse(slot, smallest) })
    }

    @Test
    fun headers() {
        assertTrue(Format.hasHeader(byteArrayOf(0x01, 0x03, 0x55), Format.Kind.SIGNATURE))
        assertFalse(Format.hasHeader(byteArrayOf(0x01, 0x03, 0x55), Format.Kind.CIPHERTEXT))
        assertFalse(Format.hasHeader(byteArrayOf(0x02, 0x03, 0x55), Format.Kind.SIGNATURE))
        assertFalse(Format.hasHeader(byteArrayOf(0x01), Format.Kind.SIGNATURE))
        assertFalse(Format.hasHeader(byteArrayOf(), Format.Kind.SIGNATURE))
    }

    @Test
    fun curveConstants() {
        assertEquals(
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", P256.order.toString(16),
        )
        // The value of spec/format.md, section 7.
        assertEquals(
            "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8", P256.halfOrder.toString(16),
        )
        assertEquals("00".repeat(31) + "01", hex(P256.fixed(BigInteger.ONE)))
        assertEquals("ff".repeat(32), hex(P256.fixed(BigInteger.ONE.shiftLeft(256).subtract(BigInteger.ONE))))
    }

    @Test
    fun pointsAreExamined() {
        val point = P256.encode(SoftwareKeys.create().publicKeys.ecdh)
        assertEquals(65, point.size)
        assertNotNull(P256.publicKey(point))
        assertArrayEquals(point, P256.encode(P256.publicKey(point)!!))

        assertNull("not on the curve", P256.publicKey(flip(point, 64)))
        assertNull("incorrect first byte", P256.publicKey(flip(point, 0)))
        assertNull("too short", P256.publicKey(point.copyOf(64)))
        assertNull("too long", P256.publicKey(point + 0))
        assertNull("compressed", P256.publicKey(byteArrayOf(0x02) + point.copyOfRange(1, 33)))
        assertNull("all zero", P256.publicKey(ByteArray(65)))
        assertNull("zero coordinates", P256.publicKey(byteArrayOf(0x04) + ByteArray(64)))
        // A coordinate that is not smaller than the prime of the field.
        assertNull("X out of range", P256.publicKey(byteArrayOf(0x04) + ByteArray(32) { -1 } + point.copyOfRange(33, 65)))
    }

    @Test
    fun signatureFormats() {
        val one = P256.fixed(BigInteger.ONE)
        val raw = one + P256.fixed(P256.halfOrder)
        val der = P256.derSignature(raw)
        assertNotNull(der)
        assertArrayEquals(raw, P256.rawSignature(der!!))

        // rawSignature changes a high value of s into the low value.
        val high = P256.order.subtract(BigInteger.TWO)
        val highBytes = high.toByteArray()
        val highDer = byteArrayOf(0x30, (5 + highBytes.size).toByte(), 0x02, 0x01, 0x01, 0x02, highBytes.size.toByte()) + highBytes
        assertArrayEquals(one + P256.fixed(BigInteger.TWO), P256.rawSignature(highDer))

        // derSignature does not accept values that are out of range.
        val zero = ByteArray(32)
        assertNull(P256.derSignature(zero + one))
        assertNull(P256.derSignature(one + zero))
        assertNull(P256.derSignature(P256.fixed(P256.order) + one))
        assertNull(P256.derSignature(one + P256.fixed(P256.halfOrder.add(BigInteger.ONE))))
        assertNull(P256.derSignature(one + P256.fixed(P256.order.subtract(BigInteger.ONE))))
        assertNull(P256.derSignature(raw.copyOf(63)))
        assertNotNull(P256.derSignature(P256.fixed(P256.order.subtract(BigInteger.ONE)) + one))
    }

    @Test
    fun mlkemKeyCheck() {
        val key = SoftwareKeys.create().publicKeys.mlkem.encoded
        assertTrue(PublicKeys.isReduced(key))
        assertFalse(PublicKeys.isReduced(key.copyOf(key.size - 1)))

        // 0x0D01 = 3329 in the first value.
        var bytes = key.copyOf()
        bytes[0] = 0x01
        bytes[1] = ((bytes[1].toInt() and 0xF0) or 0x0D).toByte()
        assertFalse(PublicKeys.isReduced(bytes))
        // 3328 is the largest permitted value.
        bytes[0] = 0x00
        assertTrue(PublicKeys.isReduced(bytes))
        // The second value of the first three bytes.
        bytes = key.copyOf()
        bytes[1] = (bytes[1].toInt() or 0xF0).toByte()
        bytes[2] = 0xFF.toByte()
        assertFalse(PublicKeys.isReduced(bytes))
        // The last value before the seed.
        bytes = key.copyOf()
        bytes[1535] = 0xFF.toByte()
        assertFalse(PublicKeys.isReduced(bytes))
        // The seed has no limit.
        bytes = key.copyOf()
        for (index in 1536 until 1568) bytes[index] = 0xFF.toByte()
        assertTrue(PublicKeys.isReduced(bytes))
    }

    @Test
    fun identifiers() {
        for (id in listOf("a", "device-1", "com.example.app_key-2", "x".repeat(64), "A.b_C-9", ".", "..")) {
            assertNull(id, errorOf { PQSeal.validate(id) })
        }
        for (id in listOf("", "x".repeat(65), "with space", "ñ", "a/b", "a:b", "tab\t", "emoji📍", "a\u0000b", "١")) {
            assertEquals(id, PQSealError.INVALID_ID, errorOf { PQSeal.validate(id) })
        }
    }

    @Test
    fun text() {
        assertEquals("", PQSeal.text(ByteArray(0)))
        assertEquals("Ubicación 📍", PQSeal.text("Ubicación 📍".toByteArray()))
        for (bytes in listOf(byteArrayOf(-1, -2), byteArrayOf(0xC3.toByte()), byteArrayOf(0xED.toByte(), 0xA0.toByte(), 0x80.toByte()))) {
            assertEquals(PQSealError.INVALID_TEXT, errorOf { PQSeal.text(bytes) })
        }
    }
}
