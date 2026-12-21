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
        assertEquals(6408, Format.SEAL_OVERHEAD)
        assertEquals(1633, Format.RESPONSE_SIZE)
        assertEquals(16_777_216, Format.MAXIMUM_DATA_SIZE)
    }

    @Test
    fun labels() {
        assertEquals("5051534c0101", hex(Format.label(Format.Purpose.SIGN)))
        assertEquals("5051534c0102", hex(Format.label(Format.Purpose.SEAL_SIGN)))
        assertEquals("5051534c0103", hex(Format.label(Format.Purpose.ENCRYPT)))
        assertEquals("5051534c0104", hex(Format.label(Format.Purpose.SEAL_ENCRYPT)))
        assertEquals("00000000", hex(Format.u32(0)))
        assertEquals("000010c4", hex(Format.u32(4292)))
        assertEquals("01020304", hex(Format.u32(0x01020304)))
        assertEquals("", hex(Format.concat()))
        assertEquals("010203", hex(Format.concat(byteArrayOf(1), byteArrayOf(), byteArrayOf(2, 3))))
    }

    /**
     * The expected values come from an independent calculation in Python with
     * hashlib and hmac. The Go package and the Swift package have the same
     * test.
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
            "b21ebabfb74bb5da5410ee991af43a9eb3a89cf57ca35547650475bf106b604576b7465e49e8f13455449fb6",
            derive(Format.Purpose.SEAL_ENCRYPT),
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
     * The expected value comes from an independent calculation in Python with
     * hashlib. The Go package and the Swift package have the same test.
     */
    @Test
    fun signedMessageKnownAnswer() {
        val publicKey = ByteArray(4292) { (it % 251).toByte() }
        val message = Operations.signedMessage(
            Format.Purpose.SIGN, Format.sha512(publicKey), Format.sha512("abc".toByteArray()),
        )
        assertEquals(
            "5051534c0101" +
                // SHA-512 of the public key.
                "bd8720ee97188329ac3d70fb7ca51f0cebf417c52f226abe3521b26f82d18a8b" +
                "516d64b4b21ff9a15d9c2bb7b1ae757552a956966bc1cbebdfd9cb00de55c676" +
                // SHA-512 of the data.
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" +
                "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            hex(message),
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
        assertTrue(rejected(ciphertext, Format.Kind.SEALED))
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

        // Sealed data contains the fingerprint of the sender and a
        // signature. Thus its minimum size is 6408 bytes, and the library rejects smaller sizes before it uses the
        // private keys.
        val smallest = ciphertext.copyOf(6408).also { it[1] = Format.Kind.SEALED.value }
        assertEquals(Format.SEAL_OVERHEAD, smallest.size)
        assertFalse(rejected(smallest, Format.Kind.SEALED))
        assertTrue(rejected(smallest.copyOf(6407), Format.Kind.SEALED))
        assertTrue(rejected(smallest.copyOf(ciphertext.size), Format.Kind.SEALED))
        assertTrue(rejected(smallest.copyOf(1651), Format.Kind.SEALED))

        // The maximum sizes. The other bytes have a correct format.
        val long = ciphertext.copyOf(Format.ENCRYPT_OVERHEAD + Format.MAXIMUM_DATA_SIZE)
        assertEquals(16_778_867, long.size)
        assertFalse(rejected(long))
        assertTrue(rejected(long.copyOf(long.size + 1)))

        val sealed = ciphertext.copyOf(Format.SEAL_OVERHEAD + Format.MAXIMUM_DATA_SIZE)
        sealed[1] = Format.Kind.SEALED.value
        assertEquals(16_783_624, sealed.size)
        assertFalse(rejected(sealed, Format.Kind.SEALED))
        assertTrue(rejected(sealed.copyOf(sealed.size + 1), Format.Kind.SEALED))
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
