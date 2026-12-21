package dev.eaceto.libs.pqseal

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The texts of the QR codes of a public key. */
class QRCodeTest {
    private fun errorOf(block: () -> Unit): PQSealError? = try {
        block()
        null
    } catch (e: PQSealException) {
        e.error
    }

    /** The test vectors of spec/vectors/qrcode.json. The Go package makes this file. */
    @Test
    fun vectors() {
        val stream = QRCodeTest::class.java.classLoader!!.getResourceAsStream("qrcode.json")
            ?: error("The file qrcode.json is not in the test resources.")
        val root = JSONObject(stream.use { it.readBytes().toString(Charsets.UTF_8) })
        fun texts(item: JSONObject): List<String> =
            item.getJSONArray("texts").let { array -> (0 until array.length()).map { array.getString(it) } }

        val valid = root.getJSONArray("valid").objects()
        val invalid = root.getJSONArray("invalid").objects()
        assertTrue(valid.size >= 3 && invalid.size >= 17)
        for (item in valid) {
            val name = item.getString("name")
            val publicKey = item.bytes("public_key")
            assertEquals(name, texts(item), PQSealQRCode.texts(publicKey))
            assertArrayEquals(name, publicKey, PQSealQRCode.publicKey(texts(item)))
            assertArrayEquals(name, publicKey, PQSealQRCode.publicKey(texts(item).reversed()))
        }
        for (item in invalid) {
            assertEquals(
                item.getString("name"), PQSealError.INVALID_PUBLIC_KEY, errorOf { PQSealQRCode.publicKey(texts(item)) },
            )
        }
    }

    @Test
    fun textsOfANewPublicKey() {
        val publicKey = SoftwareKeys.create().publicKeys.raw
        val texts = PQSealQRCode.texts(publicKey)
        assertEquals(PQSealQRCode.COUNT, texts.size)
        val permitted = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
        for (text in texts) {
            assertEquals(1637, text.length)
            assertTrue(text.all { it in permitted })
        }
        assertArrayEquals(publicKey, PQSealQRCode.publicKey(listOf(texts[2], texts[0], texts[3], texts[1])))
        assertEquals(
            PQSealError.INVALID_PUBLIC_KEY, errorOf { PQSealQRCode.texts(publicKey.copyOf(publicKey.size - 1)) },
        )
    }

    @Test
    fun base45() {
        // The examples of RFC 9285.
        val examples = mapOf("AB" to "BB8", "Hello!!" to "%69 VD92EX0", "base-45" to "UJCLQE7W581", "ietf!" to "QED8WEX0")
        for ((text, encoded) in examples) {
            assertEquals(encoded, PQSealQRCode.encode(text.toByteArray()))
            assertArrayEquals(text.toByteArray(), PQSealQRCode.decode(encoded))
        }
        for (text in listOf("A", "ABCD", "GGW", ":::", "ab", "::")) {
            assertNull(text, PQSealQRCode.decode(text))
        }
        assertArrayEquals(ByteArray(0), PQSealQRCode.decode(""))
    }
}
