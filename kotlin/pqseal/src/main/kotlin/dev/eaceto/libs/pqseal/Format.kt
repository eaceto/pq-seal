package dev.eaceto.libs.pqseal

import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters

/** The byte formats of spec/format.md, version 1. */
internal object Format {
    const val VERSION: Byte = 0x01

    /** The second byte of each format. */
    enum class Kind(val value: Byte) {
        PUBLIC_KEY(0x01),
        PRIVATE_KEY(0x02),
        SIGNATURE(0x03),
        CIPHERTEXT(0x04),
        SEALED(0x05),
    }

    /** The purpose keeps the uses of the keys apart. */
    enum class Purpose(val value: Byte) {
        SIGN(0x01),
        SEAL_SIGN(0x02),
        ENCRYPT(0x03),
        SEAL_ENCRYPT(0x04),
    }

    const val HEADER_SIZE = 2

    // Sizes of the parts, in bytes.
    const val MLDSA_PUBLIC_KEY_SIZE = 2592
    const val MLDSA_SIGNATURE_SIZE = 4627
    const val MLDSA_SEED_SIZE = 32
    const val MLKEM_PUBLIC_KEY_SIZE = 1568
    const val MLKEM_CIPHERTEXT_SIZE = 1568
    const val MLKEM_SEED_SIZE = 64
    const val P256_PUBLIC_KEY_SIZE = 65
    const val P256_SCALAR_SIZE = 32
    const val ECDSA_SIGNATURE_SIZE = 64
    const val AEAD_KEY_SIZE = 32
    const val AEAD_NONCE_SIZE = 12
    const val AEAD_TAG_SIZE = 16

    /** The size of the ephemeral public key and the ML-KEM ciphertext. */
    const val RESPONSE_SIZE = P256_PUBLIC_KEY_SIZE + MLKEM_CIPHERTEXT_SIZE

    // Sizes of the formats, in bytes.
    const val PUBLIC_KEY_SIZE =
        HEADER_SIZE + MLDSA_PUBLIC_KEY_SIZE + P256_PUBLIC_KEY_SIZE + MLKEM_PUBLIC_KEY_SIZE + P256_PUBLIC_KEY_SIZE
    const val PRIVATE_KEY_SIZE =
        HEADER_SIZE + MLDSA_SEED_SIZE + P256_SCALAR_SIZE + MLKEM_SEED_SIZE + P256_SCALAR_SIZE
    const val SIGNATURE_SIZE = HEADER_SIZE + MLDSA_SIGNATURE_SIZE + ECDSA_SIGNATURE_SIZE
    const val ENCRYPT_OVERHEAD = HEADER_SIZE + RESPONSE_SIZE + AEAD_TAG_SIZE
    /** The size of the fingerprint of a public key: its SHA-512 hash. */
    const val FINGERPRINT_SIZE = 64
    const val SEAL_OVERHEAD = ENCRYPT_OVERHEAD + FINGERPRINT_SIZE + SIGNATURE_SIZE

    /** The maximum size of the data for `encrypt` and `seal`: 16 MiB. */
    const val MAXIMUM_DATA_SIZE = 1 shl 24

    /** Returns the 6 bytes that start each signed message and each key derivation. */
    fun label(purpose: Purpose): ByteArray =
        byteArrayOf(0x50, 0x51, 0x53, 0x4C, VERSION, purpose.value) // "PQSL"

    fun header(kind: Kind): ByteArray = byteArrayOf(VERSION, kind.value)

    /** Tells if the data starts with the header of the kind. */
    fun hasHeader(data: ByteArray, kind: Kind): Boolean =
        data.size >= HEADER_SIZE && data[0] == VERSION && data[1] == kind.value

    /** Returns the integer as 4 bytes. The most significant byte is first. */
    fun u32(value: Int): ByteArray =
        byteArrayOf((value ushr 24).toByte(), (value ushr 16).toByte(), (value ushr 8).toByte(), value.toByte())

    fun sha512(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-512").digest(data)

    /** Joins the parts. */
    fun concat(vararg parts: ByteArray): ByteArray {
        val result = ByteArray(parts.sumOf { it.size })
        var offset = 0
        for (part in parts) {
            part.copyInto(result, offset)
            offset += part.size
        }
        return result
    }
}

/** The P-256 curve and the operations on its points and on the values of an ECDSA signature. */
internal object P256 {
    val parameters: ECParameterSpec =
        AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(ECParameterSpec::class.java)
        }

    private val prime: BigInteger = (parameters.curve.field as ECFieldFp).p
    val order: BigInteger = parameters.order

    /** The order divided by 2. */
    val halfOrder: BigInteger = order.shiftRight(1)

    /**
     * Reads an uncompressed point: the byte 0x04, then X, then Y. Returns null
     * if the format is incorrect or the point is not on the curve.
     *
     * The function does the check of the point. It does not rely on the
     * provider, because the providers are different on each platform.
     */
    fun publicKey(bytes: ByteArray): PublicKey? {
        if (bytes.size != Format.P256_PUBLIC_KEY_SIZE || bytes[0] != 0x04.toByte()) return null
        val x = BigInteger(1, bytes.copyOfRange(1, 33))
        val y = BigInteger(1, bytes.copyOfRange(33, 65))
        if (x >= prime || y >= prime) return null
        // y^2 = x^3 + a*x + b. The point at infinity has no such encoding.
        val left = y.multiply(y).mod(prime)
        val right = x.multiply(x).add(parameters.curve.a).multiply(x).add(parameters.curve.b).mod(prime)
        if (left != right) return null
        return try {
            KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), parameters))
        } catch (e: Exception) {
            null
        }
    }

    /** Writes a public key as an uncompressed point. */
    fun encode(publicKey: PublicKey): ByteArray {
        val point = (publicKey as ECPublicKey).w
        return Format.concat(byteArrayOf(0x04), fixed(point.affineX), fixed(point.affineY))
    }

    /** Returns the integer as 32 bytes. The most significant byte is first. */
    fun fixed(value: BigInteger): ByteArray {
        val bytes = value.toByteArray()
        val result = ByteArray(Format.P256_SCALAR_SIZE)
        val length = minOf(bytes.size, result.size)
        // toByteArray can give a sign byte of 0 at the start. Copy the end.
        bytes.copyInto(result, result.size - length, bytes.size - length, bytes.size)
        return result
    }

    /** Changes a signature from the DER format into `r`, then `s`, with the low value of `s`. */
    fun rawSignature(der: ByteArray): ByteArray {
        var offset = 0
        fun next(): Int = der[offset++].toInt() and 0xFF
        fun integer(): BigInteger {
            require(next() == 0x02)
            val length = next()
            require(length in 1..33 && offset + length <= der.size)
            val value = BigInteger(1, der.copyOfRange(offset, offset + length))
            offset += length
            return value
        }
        require(der.size >= 8 && next() == 0x30)
        require(next() == der.size - 2)
        val r = integer()
        var s = integer()
        require(offset == der.size)
        // The format permits only the low value of s.
        if (s > halfOrder) s = order.subtract(s)
        return Format.concat(fixed(r), fixed(s))
    }

    /**
     * Changes `r` and `s` into the DER format. Returns null if a value is out
     * of range or `s` is not the low value.
     */
    fun derSignature(raw: ByteArray): ByteArray? {
        if (raw.size != Format.ECDSA_SIGNATURE_SIZE) return null
        val r = BigInteger(1, raw.copyOfRange(0, 32))
        val s = BigInteger(1, raw.copyOfRange(32, 64))
        if (r.signum() == 0 || r >= order || s.signum() == 0 || s > halfOrder) return null
        val rBytes = r.toByteArray()
        val sBytes = s.toByteArray()
        return Format.concat(
            byteArrayOf(0x30, (4 + rBytes.size + sBytes.size).toByte(), 0x02, rBytes.size.toByte()),
            rBytes,
            byteArrayOf(0x02, sBytes.size.toByte()),
            sBytes,
        )
    }
}

/** The four public keys of one owner. */
internal class PublicKeys private constructor(
    val mldsa: MLDSAPublicKeyParameters,
    val ecdsa: PublicKey,
    val mlkem: MLKEMPublicKeyParameters,
    val ecdh: PublicKey,
    /** The public key bytes. */
    val raw: ByteArray,
) {
    /** The SHA-512 hash of the public key bytes. */
    val hash: ByteArray = Format.sha512(raw)

    companion object {
        /** Reads a public key. Throws `INVALID_PUBLIC_KEY` if the format is incorrect. */
        fun parse(data: ByteArray): PublicKeys {
            if (!Format.hasHeader(data, Format.Kind.PUBLIC_KEY) || data.size != Format.PUBLIC_KEY_SIZE) {
                throw PQSealException(PQSealError.INVALID_PUBLIC_KEY)
            }
            var offset = Format.HEADER_SIZE
            fun next(size: Int): ByteArray = data.copyOfRange(offset, offset + size).also { offset += size }
            val mldsaBytes = next(Format.MLDSA_PUBLIC_KEY_SIZE)
            val ecdsaBytes = next(Format.P256_PUBLIC_KEY_SIZE)
            val mlkemBytes = next(Format.MLKEM_PUBLIC_KEY_SIZE)
            val ecdhBytes = next(Format.P256_PUBLIC_KEY_SIZE)

            val ecdsa = P256.publicKey(ecdsaBytes)
            val ecdh = P256.publicKey(ecdhBytes)
            // One key must not do the work of the signature and of the key
            // agreement. A point has only one encoding, thus equal points
            // have equal bytes.
            if (ecdsa == null || ecdh == null || ecdsaBytes.contentEquals(ecdhBytes) || !isReduced(mlkemBytes)) {
                throw PQSealException(PQSealError.INVALID_PUBLIC_KEY)
            }
            try {
                return PublicKeys(
                    MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_87, mldsaBytes),
                    ecdsa,
                    MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_1024, mlkemBytes),
                    ecdh,
                    data.copyOf(),
                )
            } catch (e: Exception) {
                throw PQSealException(PQSealError.INVALID_PUBLIC_KEY, e)
            }
        }

        /** Writes a public key from its four parts. */
        fun encode(mldsa: ByteArray, ecdsa: PublicKey, mlkem: ByteArray, ecdh: PublicKey): ByteArray =
            Format.concat(Format.header(Format.Kind.PUBLIC_KEY), mldsa, P256.encode(ecdsa), mlkem, P256.encode(ecdh))

        /**
         * Does the check of FIPS 203, section 7.2: each value in the ML-KEM
         * encapsulation key must be smaller than 3329.
         *
         * The key contains 1024 values of 12 bits, then 32 bytes of seed.
         */
        fun isReduced(mlkemKey: ByteArray): Boolean {
            if (mlkemKey.size != Format.MLKEM_PUBLIC_KEY_SIZE) return false
            var index = 0
            while (index < mlkemKey.size - 32) {
                val b0 = mlkemKey[index].toInt() and 0xFF
                val b1 = mlkemKey[index + 1].toInt() and 0xFF
                val b2 = mlkemKey[index + 2].toInt() and 0xFF
                val first = b0 or ((b1 and 0x0F) shl 8)
                val second = (b1 shr 4) or (b2 shl 4)
                if (first >= 3329 || second >= 3329) return false
                index += 3
            }
            return true
        }
    }
}

/**
 * The parts of a ciphertext or of sealed data.
 *
 * [parse] examines the parts that are not secret: the size, the header and
 * the ephemeral public key. It uses no private key. Thus the library can do
 * this check before the system asks the user for approval.
 */
internal class EncryptedMessage private constructor(
    val ephemeral: PublicKey,
    /** The ephemeral public key, then the ML-KEM ciphertext. */
    val response: ByteArray,
    /** All the bytes. The encrypted data and the tag start at [DATA_OFFSET]. */
    val bytes: ByteArray,
) {
    fun mlkemCiphertext(): ByteArray = response.copyOfRange(Format.P256_PUBLIC_KEY_SIZE, response.size)

    companion object {
        const val DATA_OFFSET = Format.HEADER_SIZE + Format.RESPONSE_SIZE

        /** Reads a ciphertext or sealed data. Throws `INVALID_CIPHERTEXT` if the format is incorrect. */
        fun parse(data: ByteArray, kind: Format.Kind): EncryptedMessage {
            // Sealed data contains the fingerprint of the sender, a signature
            // and the data. Thus sealed data without space for a fingerprint
            // and a signature is not correct.
            val minimum = if (kind == Format.Kind.SEALED) Format.SEAL_OVERHEAD else Format.ENCRYPT_OVERHEAD
            val maximum = minimum + Format.MAXIMUM_DATA_SIZE
            if (!Format.hasHeader(data, kind) || data.size < minimum || data.size > maximum) {
                throw PQSealException(PQSealError.INVALID_CIPHERTEXT)
            }
            val response = data.copyOfRange(Format.HEADER_SIZE, DATA_OFFSET)
            val ephemeral = P256.publicKey(response.copyOf(Format.P256_PUBLIC_KEY_SIZE))
                ?: throw PQSealException(PQSealError.INVALID_CIPHERTEXT)
            return EncryptedMessage(ephemeral, response, data)
        }
    }
}
