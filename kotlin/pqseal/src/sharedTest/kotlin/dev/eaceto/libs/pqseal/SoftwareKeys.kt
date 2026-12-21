package dev.eaceto.libs.pqseal

import java.math.BigInteger
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.security.spec.ECPrivateKeySpec
import javax.crypto.KeyAgreement
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.signers.MLDSASigner

/**
 * Private keys in memory.
 *
 * This type is part of the tests. The library does not contain it: the
 * identities of an app always have their private keys in the Android
 * Keystore. The tests use this type to read the test vectors of spec/vectors,
 * which contain private keys in the format of spec/format.md, section 6, and
 * to do the operations on a computer.
 */
internal class SoftwareKeys private constructor(
    private val mldsa: MLDSAPrivateKeyParameters,
    private val ecdsa: PrivateKey,
    private val mlkem: MLKEMPrivateKeyParameters,
    private val ecdh: PrivateKey,
    /** The private keys in the format of spec/format.md, section 6. */
    val privateKey: ByteArray,
) : PrivateKeys {
    override val publicKeys: PublicKeys = PublicKeys.parse(
        PublicKeys.encode(
            mldsa.publicKeyParameters.encoded,
            P256Software.publicKey(ecdsa),
            mlkem.publicKeyParameters.encoded,
            P256Software.publicKey(ecdh),
        ),
    )

    companion object {
        /** Makes new random keys. */
        fun create(): SoftwareKeys {
            val random = SecureRandom()
            val bytes = ByteArray(Format.PRIVATE_KEY_SIZE)
            while (true) {
                random.nextBytes(bytes)
                Format.header(Format.Kind.PRIVATE_KEY).copyInto(bytes)
                // A random scalar is out of range with a probability of 2^-32.
                try {
                    return parse(bytes)
                } catch (e: PQSealException) {
                    continue
                }
            }
        }

        /** Reads a private key. Throws `HARDWARE_FAILURE` if the format is incorrect. */
        fun parse(privateKey: ByteArray): SoftwareKeys {
            if (!Format.hasHeader(privateKey, Format.Kind.PRIVATE_KEY) || privateKey.size != Format.PRIVATE_KEY_SIZE) {
                throw PQSealException(PQSealError.HARDWARE_FAILURE)
            }
            var offset = Format.HEADER_SIZE
            fun next(size: Int): ByteArray = privateKey.copyOfRange(offset, offset + size).also { offset += size }
            val mldsaSeed = next(Format.MLDSA_SEED_SIZE)
            val ecdsaScalar = next(Format.P256_SCALAR_SIZE)
            val mlkemSeed = next(Format.MLKEM_SEED_SIZE)
            val ecdhScalar = next(Format.P256_SCALAR_SIZE)
            // The key for signatures and the key for the key agreement must
            // be different keys.
            if (ecdsaScalar.contentEquals(ecdhScalar)) {
                throw PQSealException(PQSealError.HARDWARE_FAILURE)
            }
            try {
                return SoftwareKeys(
                    MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, mldsaSeed),
                    P256Software.privateKey(ecdsaScalar),
                    MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, mlkemSeed),
                    P256Software.privateKey(ecdhScalar),
                    privateKey.copyOf(),
                )
            } catch (e: Exception) {
                throw PQSealException(PQSealError.HARDWARE_FAILURE, e)
            }
        }
    }

    override fun mldsaSignature(message: ByteArray): ByteArray = MLDSASigner().run {
        init(true, ParametersWithRandom(mldsa, SecureRandom()))
        update(message, 0, message.size)
        generateSignature()
    }

    override fun ecdsaSignature(message: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
        initSign(ecdsa)
        update(message)
        P256.rawSignature(sign())
    }

    override fun ecdhSecret(publicKey: PublicKey): ByteArray = KeyAgreement.getInstance("ECDH").run {
        init(ecdh)
        doPhase(publicKey, true)
        Operations.sharedSecret(generateSecret())
    }

    override fun mlkemSecret(ciphertext: ByteArray): ByteArray = MLKEMExtractor(mlkem).extractSecret(ciphertext)
}

/** P-256 private keys in memory. */
internal object P256Software {
    /** Reads a scalar of 32 bytes. The scalar must be in the range 1 to order - 1. */
    fun privateKey(scalar: ByteArray): PrivateKey {
        val value = BigInteger(1, scalar)
        require(value.signum() > 0 && value < P256.order)
        return KeyFactory.getInstance("EC").generatePrivate(ECPrivateKeySpec(value, P256.parameters))
    }

    /** Calculates the public key: the scalar times the base point. */
    fun publicKey(privateKey: PrivateKey): PublicKey {
        val scalar = (privateKey as ECPrivateKey).s
        val point = org.bouncycastle.asn1.x9.ECNamedCurveTable.getByName("secp256r1").g.multiply(scalar).normalize()
        val encoded = point.getEncoded(false)
        return P256.publicKey(encoded) ?: throw PQSealException(PQSealError.HARDWARE_FAILURE)
    }
}
