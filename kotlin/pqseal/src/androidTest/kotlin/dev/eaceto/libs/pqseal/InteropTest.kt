package dev.eaceto.libs.pqseal

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.util.Base64
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Tests with the other libraries. The private keys of this library are in
 * the Android Keystore of this device.
 *
 * The script interop/run-android.sh does the tests with the Go package in
 * this sequence:
 *
 * 1. `export`: an identity of this device makes data for the Go package.
 * 2. The Go program examines that data and makes data for the identity.
 * 3. `import`: the identity of this device examines the data from Go.
 *
 * The script interop/run-devices.sh does the tests with the Swift library.
 * Each of the two libraries has its private keys in secure hardware. Thus no
 * library has the private keys of the other one. The sequence is:
 *
 * 1. `export`: each library makes an identity, and gives its public key and
 *    a signature.
 * 2. `peerExport`: each library examines the signature of the other library,
 *    then encrypts data and seals data for it.
 * 3. `peerImport`: each library decrypts and opens the data from the other
 *    library.
 *
 * The tests run only if the script gives the argument `pqsealInteropPhase`.
 */
@RunWith(AndroidJUnit4::class)
class InteropTest {
    private val phase = InstrumentationRegistry.getArguments().getString("pqsealInteropPhase")
    private val directory = File(Device.context.filesDir, "interop")
    private val id = "pqseal-interop"
    private val data = "Made by the Kotlin library with Android Keystore keys.".toByteArray()

    private fun base64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    @Test
    fun export() {
        assumeTrue(phase == "export")
        val bob = Vectors.load().publicKey("bob")
        Device.deleteIdentity(id)
        val publicKey = Device.createIdentity(id)

        val output = JSONObject()
            .put("public_key", base64(publicKey))
            .put("data", base64(data))
            .put("signature", base64(Device.sign(data, id)))
            .put("ciphertext_for_bob", base64(PQSeal.encrypt(data, bob)))
            .put("sealed_for_bob", base64(Device.seal(data, id, bob)))
        // Delete the files of an earlier sequence.
        directory.deleteRecursively()
        directory.mkdirs()
        File(directory, "device.json").writeText(output.toString())
    }

    @Test
    fun import() {
        assumeTrue(phase == "import")
        try {
            val bob = Vectors.load().publicKey("bob")
            val input = JSONObject(File(directory, "go.json").readText())
            val expected = input.bytes("data")

            assertTrue(PQSeal.verify(input.bytes("signature_from_bob"), expected, bob))
            assertArrayEquals(expected, Device.decrypt(input.bytes("ciphertext"), id))
            // The Go program makes this ciphertext with code that does not
            // use the Go package. Its ECDH secret starts with a zero byte.
            // The Android Keystore must give a secret of 32 bytes.
            assertArrayEquals(expected, Device.decrypt(input.bytes("ciphertext_zero_secret"), id))
            assertArrayEquals(expected, Device.open(input.bytes("sealed_from_bob"), id, bob))
            // Carol made this sealed data. It must not open as data from Bob.
            assertEquals(
                PQSealError.INVALID_SIGNATURE, errorOf { Device.open(input.bytes("sealed_from_carol"), id, bob) },
            )
        } finally {
            Device.deleteIdentity(id)
            directory.deleteRecursively()
        }
    }

    /**
     * Examines the signature of the identity of the other library, then
     * makes data for that identity. The file peer-device.json is the file
     * device.json of the other library.
     */
    @Test
    fun peerExport() {
        assumeTrue(phase == "peerExport")
        val mine = JSONObject(File(directory, "device.json").readText())
        val peer = JSONObject(File(directory, "peer-device.json").readText())
        val publicKey = mine.bytes("public_key")
        val peerPublicKey = peer.bytes("public_key")
        val peerData = peer.bytes("data")
        assertArrayEquals(publicKey, PQSeal.publicKey(id))
        assertEquals(4292, peerPublicKey.size)
        assertFalse(peerPublicKey.contentEquals(publicKey))
        assertTrue(peerData.isNotEmpty())
        assertFalse(peerData.contentEquals(data))

        assertTrue(PQSeal.verify(peer.bytes("signature"), peerData, peerPublicKey))
        // The signature is valid only for the public key and the data of the
        // other identity.
        assertFalse(PQSeal.verify(peer.bytes("signature"), peerData, publicKey))
        assertFalse(PQSeal.verify(peer.bytes("signature"), data, peerPublicKey))
        assertFalse(PQSeal.verify(mine.bytes("signature"), data, peerPublicKey))

        val output = JSONObject()
            .put("data", base64(data))
            .put("ciphertext", base64(PQSeal.encrypt(data, peerPublicKey)))
            .put("sealed", base64(Device.seal(data, id, peerPublicKey)))
        File(directory, "for-peer.json").writeText(output.toString())
    }

    /**
     * Decrypts and opens the data from the identity of the other library.
     * The file from-peer.json is the file for-peer.json of the other
     * library.
     */
    @Test
    fun peerImport() {
        assumeTrue(phase == "peerImport")
        try {
            val bob = Vectors.load().publicKey("bob")
            val publicKey = JSONObject(File(directory, "device.json").readText()).bytes("public_key")
            val peer = JSONObject(File(directory, "peer-device.json").readText())
            val peerPublicKey = peer.bytes("public_key")
            val input = JSONObject(File(directory, "from-peer.json").readText())
            val expected = input.bytes("data")
            assertArrayEquals(peer.bytes("data"), expected)

            assertArrayEquals(expected, Device.decrypt(input.bytes("ciphertext"), id))
            assertArrayEquals(expected, Device.open(input.bytes("sealed"), id, peerPublicKey))
            // The sealed data must not open as data from a different sender.
            for (sender in listOf(bob, publicKey)) {
                assertEquals(PQSealError.INVALID_SIGNATURE, errorOf { Device.open(input.bytes("sealed"), id, sender) })
            }
            // Sealed data is not a ciphertext, and a ciphertext is not sealed
            // data.
            assertEquals(PQSealError.INVALID_CIPHERTEXT, errorOf { Device.decrypt(input.bytes("sealed"), id) })
            assertEquals(
                PQSealError.INVALID_CIPHERTEXT, errorOf { Device.open(input.bytes("ciphertext"), id, peerPublicKey) },
            )
        } finally {
            Device.deleteIdentity(id)
            directory.deleteRecursively()
        }
    }
}
