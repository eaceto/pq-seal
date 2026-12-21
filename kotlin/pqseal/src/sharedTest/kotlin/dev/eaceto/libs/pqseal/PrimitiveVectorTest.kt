package dev.eaceto.libs.pqseal

import java.math.BigInteger
import java.security.SecureRandom
import java.security.Signature
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithContext
import org.bouncycastle.crypto.signers.MLDSASigner
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The test vectors of spec/vectors/primitives.json: public test vectors for
 * the algorithms. The script spec/tools/primitives.py makes the file from the
 * vectors of NIST and of Project Wycheproof.
 *
 * The tests run on the computer and on the device. Thus they also examine
 * the algorithms of the Android system.
 */
class PrimitiveVectorTest {
    private val root: JSONObject = PrimitiveVectorTest::class.java.classLoader!!
        .getResourceAsStream("primitives.json")!!
        .use { JSONObject(it.readBytes().toString(Charsets.UTF_8)) }

    private fun cases(name: String): List<JSONObject> = root.getJSONArray(name).objects()

    private fun JSONObject.id(): String = getString("id")

    @Test
    fun fileIsComplete() {
        val counts = mapOf(
            "mlkem1024_keygen" to 10, "mlkem1024_encap" to 10, "mlkem1024_decap" to 16, "mldsa87_keygen" to 5,
            "mldsa87_verify" to 15, "ecdsa_p256_sha256_verify" to 15, "ecdh_p256" to 25, "aes256_gcm" to 75,
            "hkdf_sha384" to 77,
        )
        for ((name, count) in counts) {
            assertEquals(name, count, cases(name).size)
        }
        for (name in listOf("mldsa87_verify", "ecdsa_p256_sha256_verify", "aes256_gcm")) {
            assertTrue(name, cases(name).any { it.getBoolean("valid") } && cases(name).any { !it.getBoolean("valid") })
        }
    }

    @Test
    fun mlkem() {
        for (case in cases("mlkem1024_keygen")) {
            val key = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, case.bytes("seed"))
            assertArrayEquals(case.id(), case.bytes("ek"), key.publicKeyParameters.encoded)
        }
        for (case in cases("mlkem1024_encap")) {
            // The generator gets the value m as its random bytes.
            val m = case.bytes("m")
            val random = object : SecureRandom() {
                override fun nextBytes(bytes: ByteArray) {
                    assertEquals(m.size, bytes.size)
                    m.copyInto(bytes)
                }
            }
            val key = MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_1024, case.bytes("ek"))
            val encapsulation = MLKEMGenerator(random).generateEncapsulated(key)
            assertArrayEquals(case.id(), case.bytes("c"), encapsulation.encapsulation)
            assertArrayEquals(case.id(), case.bytes("k"), encapsulation.secret)
        }
        for (case in cases("mlkem1024_decap")) {
            val key = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, case.bytes("seed"))
            assertArrayEquals(case.id(), case.bytes("ek"), key.publicKeyParameters.encoded)
            assertArrayEquals(case.id(), case.bytes("k"), MLKEMExtractor(key).extractSecret(case.bytes("c")))
        }
    }

    @Test
    fun mldsa() {
        for (case in cases("mldsa87_keygen")) {
            val key = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, case.bytes("seed"))
            assertArrayEquals(case.id(), case.bytes("pk"), key.publicKeyParameters.encoded)
        }
        for (case in cases("mldsa87_verify")) {
            val key = MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_87, case.bytes("pk"))
            val message = case.bytes("message")
            val valid = MLDSASigner().run {
                init(false, ParametersWithContext(key, case.bytes("context")))
                update(message, 0, message.size)
                verifySignature(case.bytes("signature"))
            }
            assertEquals(case.id(), case.getBoolean("valid"), valid)
        }
    }

    @Test
    fun ecdsa() {
        for (case in cases("ecdsa_p256_sha256_verify")) {
            val key = P256.publicKey(case.bytes("public_key"))
            assertNotNull(case.id(), key)
            // The library accepts only the low value of `s`. The vectors do
            // not have this rule. The two values of `s` are equal for the
            // algorithm.
            val raw = case.bytes("signature")
            val s = BigInteger(1, raw.copyOfRange(32, 64))
            val low = if (s > P256.halfOrder && s < P256.order) {
                Format.concat(raw.copyOfRange(0, 32), P256.fixed(P256.order.subtract(s)))
            } else {
                raw
            }
            val der = P256.derSignature(low)
            val valid = der != null && Signature.getInstance("SHA256withECDSA").run {
                initVerify(key)
                update(case.bytes("message"))
                verify(der)
            }
            assertEquals(case.id(), case.getBoolean("valid"), valid)
        }
    }

    @Test
    fun ecdh() {
        for (case in cases("ecdh_p256")) {
            val secret = KeyAgreement.getInstance("ECDH").run {
                init(P256Software.privateKey(case.bytes("private_key")))
                doPhase(P256.publicKey(case.bytes("public_key")), true)
                Operations.sharedSecret(generateSecret())
            }
            assertArrayEquals(case.id(), case.bytes("secret"), secret)
        }
    }

    /** The library makes its cipher with `Operations.cipher`. The material is the key, then the nonce. */
    @Test
    fun aesGcm() {
        for (case in cases("aes256_gcm")) {
            val material = Format.concat(case.bytes("key"), case.bytes("nonce"))
            assertEquals(case.id(), Format.AEAD_KEY_SIZE + Format.AEAD_NONCE_SIZE, material.size)
            val sealed = Format.concat(case.bytes("ciphertext"), case.bytes("tag"))
            val plaintext = try {
                Operations.cipher(Cipher.DECRYPT_MODE, material).run {
                    updateAAD(case.bytes("aad"))
                    doFinal(sealed)
                }
            } catch (e: javax.crypto.AEADBadTagException) {
                null
            }
            assertEquals(case.id(), case.getBoolean("valid"), plaintext != null)
            if (plaintext == null) continue
            assertArrayEquals(case.id(), case.bytes("plaintext"), plaintext)
            val again = Operations.cipher(Cipher.ENCRYPT_MODE, material).run {
                updateAAD(case.bytes("aad"))
                doFinal(plaintext)
            }
            assertArrayEquals(case.id(), sealed, again)
            // A second cipher of the platform, without the function of the library.
            val direct = Cipher.getInstance("AES/GCM/NoPadding").run {
                init(
                    Cipher.DECRYPT_MODE, SecretKeySpec(case.bytes("key"), "AES"),
                    GCMParameterSpec(Format.AEAD_TAG_SIZE * 8, case.bytes("nonce")),
                )
                updateAAD(case.bytes("aad"))
                doFinal(sealed)
            }
            assertArrayEquals(case.id(), plaintext, direct)
        }
    }

    /** The function of the library gives a maximum of 48 bytes, and it needs a salt. */
    @Test
    fun hkdf() {
        var count = 0
        for (case in cases("hkdf_sha384")) {
            val size = case.getInt("size")
            if (size > 48) continue
            // RFC 5869: an empty salt is the same as 48 bytes with the value
            // zero. The function of the library always gets a salt.
            val salt = case.bytes("salt").let { if (it.isEmpty()) ByteArray(48) else it }
            val key = Operations.hkdfSha384(case.bytes("ikm"), salt, case.bytes("info"), size)
            assertArrayEquals(case.id(), case.bytes("okm"), key)
            count++
        }
        assertTrue("$count vectors", count >= 30)
    }
}
