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
        for ((name, minimum) in mapOf("public_keys" to 18, "signatures" to 20, "ciphertexts" to 15, "sealed" to 12)) {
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
            val valid = PQSeal.verify(case.bytes("signature"), case.bytes("data"), publicKey)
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

    @Test
    fun sealed() {
        for (case in vectors.cases("sealed")) {
            val name = "sealed: ${case.getString("name")}"
            val keys = vectors.keys(case.getString("recipient"))
            val sender = PublicKeys.parse(vectors.publicKey(case.getString("sender")))
            try {
                val data = keys.open(case.bytes("sealed"), sender)
                assertNull(name, case.optionalText("error"))
                assertArrayEquals(name, case.optionalBytes("data"), data)
            } catch (e: PQSealException) {
                assertEquals(name, case.optionalText("error"), vectorName(e.error))
            }
        }
    }

    @Test
    fun vectorsHaveTheNecessaryCases() {
        // The file must contain valid cases and invalid cases of each type.
        assertTrue(vectors.cases("public_keys").any { it.getBoolean("valid") })
        assertTrue(vectors.cases("public_keys").any { !it.getBoolean("valid") })
        assertTrue(vectors.cases("signatures").any { it.getBoolean("valid") })
        assertTrue(vectors.cases("signatures").any { !it.getBoolean("valid") })
        assertTrue(vectors.cases("signatures").any { it.has("public_key") })
        assertTrue(vectors.cases("sealed").any { it.optionalText("error") == "invalidSignature" })
        for (name in listOf("ciphertexts", "sealed")) {
            assertTrue(vectors.cases(name).any { it.isNull("error") })
            assertTrue(vectors.cases(name).any { !it.isNull("error") })
        }
    }
}
