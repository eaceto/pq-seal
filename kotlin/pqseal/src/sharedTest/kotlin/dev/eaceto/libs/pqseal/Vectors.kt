package dev.eaceto.libs.pqseal

import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject

/**
 * The test vectors of spec/vectors/v1.json. The Go package makes this file.
 * Each library must pass the vectors.
 */
internal class Vectors private constructor(private val root: JSONObject) {
    class Identity(val privateKey: ByteArray, val publicKey: ByteArray)

    val formatVersion: Int = root.getInt("format_version")

    val identities: Map<String, Identity> = root.getJSONObject("identities").let { all ->
        all.keys().asSequence().associateWith { name ->
            val item = all.getJSONObject(name)
            Identity(item.bytes("private_key"), item.bytes("public_key"))
        }
    }

    fun cases(name: String): List<JSONObject> = root.getJSONArray(name).objects()

    fun keys(name: String): SoftwareKeys = SoftwareKeys.parse(identities.getValue(name).privateKey)

    fun publicKey(name: String): ByteArray = identities.getValue(name).publicKey

    companion object {
        fun load(): Vectors {
            val stream = Vectors::class.java.classLoader!!.getResourceAsStream("v1.json")
                ?: error("The file v1.json is not in the test resources.")
            return Vectors(JSONObject(stream.use { it.readBytes().toString(Charsets.UTF_8) }))
        }
    }
}

internal fun JSONObject.bytes(name: String): ByteArray = Base64.getDecoder().decode(getString(name))

/** Returns null if the value is `null` in the file. */
internal fun JSONObject.optionalBytes(name: String): ByteArray? = if (isNull(name)) null else bytes(name)

internal fun JSONObject.optionalText(name: String): String? = if (isNull(name)) null else getString(name)

internal fun JSONArray.objects(): List<JSONObject> = (0 until length()).map { getJSONObject(it) }

/** The name of an error in the vector file. */
internal fun vectorName(error: PQSealError): String = when (error) {
    PQSealError.INVALID_CIPHERTEXT -> "invalidCiphertext"
    PQSealError.INVALID_SIGNATURE -> "invalidSignature"
    else -> error.name
}

/** Returns a copy of the data with one bit changed at the index. */
internal fun flip(data: ByteArray, index: Int): ByteArray =
    data.copyOf().also { it[index] = (it[index].toInt() xor 0x01).toByte() }

internal fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

/** Does the block and returns the error of the library that it throws. */
internal fun errorOf(block: () -> Unit): PQSealError? = try {
    block()
    null
} catch (e: PQSealException) {
    e.error
}

/** Does the block and returns the exception of the library that it throws. */
internal fun exceptionOf(block: () -> Unit): PQSealException? = try {
    block()
    null
} catch (e: PQSealException) {
    e
}

/** Private keys that keep a copy of each message that they sign. */
internal class RecordingKeys(private val keys: SoftwareKeys) : PrivateKeys {
    val messages = mutableListOf<ByteArray>()

    override val publicKeys: PublicKeys get() = keys.publicKeys

    override fun mldsaSignature(message: ByteArray): ByteArray {
        messages += message.copyOf()
        return keys.mldsaSignature(message)
    }

    override fun ecdsaSignature(message: ByteArray): ByteArray {
        messages += message.copyOf()
        return keys.ecdsaSignature(message)
    }

    override fun ecdhSecret(publicKey: java.security.PublicKey): ByteArray = keys.ecdhSecret(publicKey)

    override fun mlkemSecret(ciphertext: ByteArray): ByteArray = keys.mlkemSecret(ciphertext)
}
