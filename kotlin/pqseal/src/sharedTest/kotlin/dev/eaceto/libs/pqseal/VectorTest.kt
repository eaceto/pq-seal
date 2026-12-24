package dev.eaceto.libs.pqseal

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The test vectors of spec/vectors/v1.json. */
class VectorTest {
    private val vectors = Vectors.load()

    @Test
    fun fileIsComplete() {
        assertEquals(1, vectors.formatVersion)
        assertEquals(3, vectors.identities.size)
        for ((name, minimum) in mapOf(
            "public_keys" to 20, "signatures" to 30, "ciphertexts" to 19, "sealed" to 38, "sealed_many" to 4,
        )) {
            assertTrue(name, vectors.cases(name).size >= minimum)
        }
    }

    @Test
    fun publicKeyComesFromPrivateKey() {
        for ((name, identity) in vectors.identities) {
            val keys = SoftwareKeys.parse(identity.privateKey)
            assertArrayEquals("identity $name", identity.publicKey, keys.publicKeys.raw)
            assertArrayEquals("identity $name", identity.privateKey, keys.privateKey)
        }
    }

    @Test
    fun publicKeys() {
        for (case in vectors.cases("public_keys")) {
            val name = case.getString("name")
            val publicKey = case.bytes("public_key")
            val valid = case.getBoolean("valid")
            assertEquals("public key: $name", valid, errorOf { PublicKeys.parse(publicKey) } == null)
            val expected = if (valid) null else PQSealError.INVALID_PUBLIC_KEY
            assertEquals("encrypt with public key: $name", expected, errorOf { PQSeal.encrypt(ByteArray(0), publicKey) })
        }
    }

    @Test
    fun signatures() {
        for (case in vectors.cases("signatures")) {
            val name = "signature: ${case.getString("name")}"
            // A vector has the name of an identity or a public key.
            assertTrue(name, case.has("signer") != case.has("public_key"))
            val publicKey =
                if (case.has("public_key")) case.bytes("public_key") else vectors.publicKey(case.getString("signer"))
            // The public key is always correct. Thus only the signature can
            // be the cause of the result.
            assertNull(name, errorOf { PublicKeys.parse(publicKey) })
            // A vector without a context gets no context.
            val context = case.optionalBytes("context")
            val valid = if (context == null) {
                PQSeal.verify(case.bytes("signature"), case.bytes("data"), publicKey)
            } else {
                PQSeal.verify(case.bytes("signature"), case.bytes("data"), publicKey, context)
            }
            assertEquals(name, case.getBoolean("valid"), valid)
        }
    }

    @Test
    fun ciphertexts() {
        for (case in vectors.cases("ciphertexts")) {
            val name = "ciphertext: ${case.getString("name")}"
            val keys = vectors.keys(case.getString("recipient"))
            try {
                val data = keys.decrypt(Format.Kind.CIPHERTEXT, Format.Purpose.ENCRYPT, case.bytes("ciphertext"))
                assertNull(name, case.optionalText("error"))
                assertArrayEquals(name, case.optionalBytes("data"), data)
            } catch (e: PQSealException) {
                assertEquals(name, case.optionalText("error"), vectorName(e.error))
            }
        }
    }

    /** Compares the result of an operation with the expected data or the expected error of a vector. */
    private fun examine(name: String, expectedData: ByteArray?, expectedError: String?, operation: () -> ByteArray) {
        try {
            val data = operation()
            assertNull(name, expectedError)
            assertArrayEquals(name, expectedData, data)
        } catch (e: PQSealException) {
            assertEquals(name, expectedError, vectorName(e.error))
        }
    }

    @Test
    fun sealed() {
        for (case in vectors.cases("sealed")) {
            val name = "sealed: ${case.getString("name")}"
            val keys = vectors.keys(case.getString("recipient"))
            val sender = PublicKeys.parse(vectors.publicKey(case.getString("sender")))
            val context = case.optionalBytes("context")
            examine(name, case.optionalBytes("data"), case.optionalText("error")) {
                if (context == null) keys.open(case.bytes("sealed"), sender) else keys.open(case.bytes("sealed"), sender, context)
            }
        }
    }

    /**
     * Each vector has one body and the slots of its recipients. The test
     * opens the body with each slot, and it opens the slot joined with the
     * body as sealed data. The two results must be the same.
     */
    @Test
    fun sealedForManyRecipients() {
        var slots = 0
        for (case in vectors.cases("sealed_many")) {
            val sender = PublicKeys.parse(vectors.publicKey(case.getString("sender")))
            val context = case.optionalBytes("context") ?: ByteArray(0)
            val body = case.bytes("body")
            case.getJSONArray("slots").objects().forEachIndexed { index, item ->
                val name = "sealed for many: ${case.getString("name")}, slot $index"
                val keys = vectors.keys(item.getString("recipient"))
                val slot = item.bytes("slot")
                val error = item.optionalText("error")
                val data = if (error == null) case.bytes("data") else null
                examine(name, data, error) {
                    val (opened, from) = keys.open(SealedMessage.parse(body, slot), listOf(sender), context)
                    assertArrayEquals(name, sender.raw, from.raw)
                    opened
                }
                // The slot, then the body, is sealed data.
                examine("$name, joined", data, error) { keys.open(slot + body, sender, context) }
                slots++
            }
        }
        assertEquals(23, slots)
    }

    @Test
    fun vectorsHaveTheNecessaryCases() {
        // The file must contain valid cases and invalid cases of each type.
        assertTrue(vectors.cases("public_keys").any { it.getBoolean("valid") })
        assertTrue(vectors.cases("public_keys").any { !it.getBoolean("valid") })
        assertTrue(vectors.cases("signatures").any { it.getBoolean("valid") })
        assertTrue(vectors.cases("signatures").any { !it.getBoolean("valid") })
        assertTrue(vectors.cases("signatures").any { it.has("public_key") })
        assertTrue(vectors.cases("signatures").any { it.has("context") && it.getBoolean("valid") })
        assertTrue(vectors.cases("signatures").any { it.has("context") && !it.getBoolean("valid") })
        assertTrue(vectors.cases("sealed").any { it.optionalText("error") == "invalidSignature" })
        assertTrue(vectors.cases("sealed").any { it.has("context") && it.isNull("error") })
        assertTrue(vectors.cases("sealed").any { it.has("context") && !it.isNull("error") })
        // Bodies for 1, 2 and 16 recipients, and slots with each result.
        val many = vectors.cases("sealed_many")
        assertEquals(setOf(1, 2, 4, 16), many.map { it.getJSONArray("slots").length() }.toSet())
        assertTrue(many.any { it.has("context") })
        val slotErrors = many.flatMap { it.getJSONArray("slots").objects() }.map { it.optionalText("error") }.toSet()
        assertEquals(setOf(null, "invalidCiphertext", "invalidSignature"), slotErrors)
        for (name in listOf("ciphertexts", "sealed")) {
            assertTrue(vectors.cases(name).any { it.isNull("error") })
            assertTrue(vectors.cases(name).any { !it.isNull("error") })
        }
    }
}
