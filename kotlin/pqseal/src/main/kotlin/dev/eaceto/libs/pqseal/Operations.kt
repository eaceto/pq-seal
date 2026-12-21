package dev.eaceto.libs.pqseal

import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.signers.MLDSASigner

/**
 * The operations that need the four private keys of one identity.
 *
 * The keys of the Android Keystore do these operations in the library. Keys
 * in memory do them in the tests.
 *
 * The functions throw only [PQSealException]. They do not throw for incorrect
 * input from a different person. Thus an exception from these functions is
 * always a failure of the hardware or of the user approval.
 */
internal interface PrivateKeys {
    val publicKeys: PublicKeys

    /** Returns an ML-DSA-87 signature of the message. The context is empty. */
    fun mldsaSignature(message: ByteArray): ByteArray

    /** Returns an ECDSA P-256 signature of the message as `r`, then `s`. */
    fun ecdsaSignature(message: ByteArray): ByteArray

    /** Returns the X coordinate of the ECDH shared point. */
    fun ecdhSecret(publicKey: PublicKey): ByteArray

    /** Returns the ML-KEM-1024 shared secret. */
    fun mlkemSecret(ciphertext: ByteArray): ByteArray
}

/**
 * Signs the data for `PQSeal.sign`. The signed message includes the public key
 * of the identity. Thus the signature is valid only for this public key.
 */
internal fun PrivateKeys.sign(data: ByteArray): ByteArray =
    sign(Format.Purpose.SIGN, publicKeys.hash, Format.sha512(data))

/** Signs the label and the parts. Each part must have a fixed size. */
internal fun PrivateKeys.sign(purpose: Format.Purpose, vararg parts: ByteArray): ByteArray {
    val message = Operations.signedMessage(purpose, *parts)
    val mldsaSignature = mldsaSignature(message)
    val ecdsaSignature = ecdsaSignature(message)
    if (mldsaSignature.size != Format.MLDSA_SIGNATURE_SIZE || ecdsaSignature.size != Format.ECDSA_SIGNATURE_SIZE) {
        throw PQSealException(PQSealError.HARDWARE_FAILURE)
    }
    return Format.concat(Format.header(Format.Kind.SIGNATURE), mldsaSignature, ecdsaSignature)
}

internal fun PrivateKeys.decrypt(kind: Format.Kind, purpose: Format.Purpose, ciphertext: ByteArray): ByteArray =
    decrypt(EncryptedMessage.parse(ciphertext, kind), purpose)

internal fun PrivateKeys.decrypt(message: EncryptedMessage, purpose: Format.Purpose): ByteArray {
    // These two operations use the private keys. Their errors are not errors
    // of the ciphertext. An incorrect ML-KEM ciphertext gives a secret that
    // is not correct, and no error. Then the check of the tag fails.
    val ecdhSecret = ecdhSecret(message.ephemeral)
    val mlkemSecret = try {
        mlkemSecret(message.mlkemCiphertext())
    } catch (e: Throwable) {
        ecdhSecret.fill(0)
        throw e
    }
    val material = try {
        Operations.deriveMaterial(purpose, ecdhSecret, mlkemSecret, publicKeys.raw, message.response)
    } finally {
        ecdhSecret.fill(0)
        mlkemSecret.fill(0)
    }
    try {
        // The encrypted data and the tag are the input of the cipher.
        return Operations.cipher(Cipher.DECRYPT_MODE, material).doFinal(
            message.bytes, EncryptedMessage.DATA_OFFSET, message.bytes.size - EncryptedMessage.DATA_OFFSET,
        )
    } catch (e: Exception) {
        throw PQSealException(PQSealError.INVALID_CIPHERTEXT)
    } finally {
        material.fill(0)
    }
}

internal fun PrivateKeys.seal(data: ByteArray, recipient: PublicKeys): ByteArray {
    if (data.size > Format.MAXIMUM_DATA_SIZE) {
        throw PQSealException(PQSealError.DATA_TOO_LARGE)
    }
    // The signature includes the two public keys. Thus the recipient cannot
    // send the signed data to a different person as if it came from the
    // sender.
    val signature = sign(Format.Purpose.SEAL_SIGN, publicKeys.hash, recipient.hash, Format.sha512(data))
    // The fingerprint tells the recipient which public key verifies the
    // signature. It is not a proof: the signature is the proof.
    return recipient.encrypt(Format.Kind.SEALED, Format.Purpose.SEAL_ENCRYPT, publicKeys.hash, signature, data)
}

internal fun PrivateKeys.open(sealed: ByteArray, sender: PublicKeys): ByteArray =
    open(EncryptedMessage.parse(sealed, Format.Kind.SEALED), listOf(sender)).first

/**
 * Decrypts sealed data, finds the sender in the list with the fingerprint in
 * the sealed data, and verifies the signature. The function gives no data
 * before all the checks are complete.
 *
 * @return The data and the sender.
 */
internal fun PrivateKeys.open(message: EncryptedMessage, senders: List<PublicKeys>): Pair<ByteArray, PublicKeys> {
    val inner = decrypt(message, Format.Purpose.SEAL_ENCRYPT)
    val signatureStart = Format.FINGERPRINT_SIZE
    val dataStart = signatureStart + Format.SIGNATURE_SIZE
    if (inner.size < dataStart) {
        throw PQSealException(PQSealError.INVALID_CIPHERTEXT)
    }
    val fingerprint = inner.copyOfRange(0, signatureStart)
    val signature = inner.copyOfRange(signatureStart, dataStart)
    val data = inner.copyOfRange(dataStart, inner.size)
    val sender = senders.firstOrNull { MessageDigest.isEqual(it.hash, fingerprint) }
    if (sender == null ||
        !sender.verify(signature, Format.Purpose.SEAL_SIGN, sender.hash, publicKeys.hash, Format.sha512(data))
    ) {
        throw PQSealException(PQSealError.INVALID_SIGNATURE)
    }
    return Pair(data, sender)
}

/** Tells if the signature from `PQSeal.sign` is correct for the data and this public key. */
internal fun PublicKeys.verify(signature: ByteArray, data: ByteArray): Boolean =
    verify(signature, Format.Purpose.SIGN, hash, Format.sha512(data))

/**
 * Tells if the signature is correct for the label and the parts. The two
 * parts of the signature must be correct.
 */
internal fun PublicKeys.verify(signature: ByteArray, purpose: Format.Purpose, vararg parts: ByteArray): Boolean {
    if (!Format.hasHeader(signature, Format.Kind.SIGNATURE) || signature.size != Format.SIGNATURE_SIZE) {
        return false
    }
    val mldsaEnd = Format.HEADER_SIZE + Format.MLDSA_SIGNATURE_SIZE
    val message = Operations.signedMessage(purpose, *parts)
    return try {
        val mldsaValid = MLDSASigner().run {
            init(false, mldsa)
            update(message, 0, message.size)
            verifySignature(signature.copyOfRange(Format.HEADER_SIZE, mldsaEnd))
        }
        val der = P256.derSignature(signature.copyOfRange(mldsaEnd, signature.size))
        val ecdsaValid = der != null && Signature.getInstance("SHA256withECDSA").run {
            initVerify(ecdsa)
            update(message)
            verify(der)
        }
        mldsaValid && ecdsaValid
    } catch (e: Exception) {
        false
    }
}

/**
 * Encrypts the parts as one message. The caller examines the size of the
 * data.
 *
 * The cipher writes into the result. Thus the function makes no other copy of
 * the data.
 */
internal fun PublicKeys.encrypt(kind: Format.Kind, purpose: Format.Purpose, vararg parts: ByteArray): ByteArray {
    try {
        // ECDH P-256 with a new key for each message.
        val ephemeral = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }
        val ecdhSecret = KeyAgreement.getInstance("ECDH").run {
            init(ephemeral.private)
            doPhase(ecdh, true)
            Operations.sharedSecret(generateSecret())
        }
        // ML-KEM-1024.
        val encapsulation = MLKEMGenerator(SecureRandom()).generateEncapsulated(mlkem)
        val mlkemSecret = encapsulation.secret

        val response = Format.concat(P256.encode(ephemeral.public), encapsulation.encapsulation)
        val material = try {
            Operations.deriveMaterial(purpose, ecdhSecret, mlkemSecret, raw, response)
        } finally {
            ecdhSecret.fill(0)
            mlkemSecret.fill(0)
            encapsulation.destroy()
        }
        try {
            val cipher = Operations.cipher(Cipher.ENCRYPT_MODE, material)
            val result = ByteArray(Format.ENCRYPT_OVERHEAD + parts.sumOf { it.size })
            Format.header(kind).copyInto(result)
            response.copyInto(result, Format.HEADER_SIZE)
            // The cipher writes the encrypted data, then the tag.
            var offset = Format.HEADER_SIZE + Format.RESPONSE_SIZE
            for (part in parts) {
                offset += cipher.update(part, 0, part.size, result, offset)
            }
            offset += cipher.doFinal(result, offset)
            if (offset != result.size) throw PQSealException(PQSealError.HARDWARE_FAILURE)
            return result
        } finally {
            material.fill(0)
        }
    } catch (e: Exception) {
        throw PQSealException(PQSealError.HARDWARE_FAILURE, e)
    }
}

internal object Operations {
    /** Returns the bytes that the two algorithms sign: the label, then the parts. */
    fun signedMessage(purpose: Format.Purpose, vararg parts: ByteArray): ByteArray =
        Format.concat(Format.label(purpose), *parts)

    /**
     * Returns 32 bytes of key, then 12 bytes of nonce.
     *
     * The derivation follows the CatKDF construction of ETSI TS 103 744 in
     * static mode, with HKDF and SHA-384. See spec/format.md, section 8.1.
     */
    fun deriveMaterial(
        purpose: Format.Purpose,
        ecdhSecret: ByteArray,
        mlkemSecret: ByteArray,
        recipientPublicKey: ByteArray,
        response: ByteArray,
    ): ByteArray {
        val context = MessageDigest.getInstance("SHA-384").run {
            update(Format.u32(0)) // The info field is empty.
            update(Format.u32(recipientPublicKey.size))
            update(recipientPublicKey)
            update(Format.u32(response.size))
            update(response)
            digest()
        }
        val secret = Format.concat(ecdhSecret, mlkemSecret)
        try {
            return hkdfSha384(secret, Format.label(purpose), context, Format.AEAD_KEY_SIZE + Format.AEAD_NONCE_SIZE)
        } finally {
            secret.fill(0)
        }
    }

    /** HKDF of RFC 5869 with SHA-384. The length is not more than one hash output. */
    fun hkdfSha384(inputKey: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..48)
        val mac = Mac.getInstance("HmacSHA384")
        mac.init(SecretKeySpec(salt, "HmacSHA384"))
        val pseudoRandomKey = mac.doFinal(inputKey)
        mac.init(SecretKeySpec(pseudoRandomKey, "HmacSHA384"))
        mac.update(info)
        mac.update(0x01)
        val block = mac.doFinal()
        pseudoRandomKey.fill(0)
        return block.copyOf(length).also { block.fill(0) }
    }

    /**
     * Returns the AES-256-GCM cipher for one message.
     *
     * The header, the public key of the recipient and the response are inputs
     * of the key. A change of one of them gives a different key. Thus the
     * additional data can be empty.
     */
    fun cipher(mode: Int, material: ByteArray): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(
                mode,
                SecretKeySpec(material, 0, Format.AEAD_KEY_SIZE, "AES"),
                GCMParameterSpec(Format.AEAD_TAG_SIZE * 8, material, Format.AEAD_KEY_SIZE, Format.AEAD_NONCE_SIZE),
            )
        }

    /** Makes sure that the ECDH secret has 32 bytes. A provider can remove zero bytes at the start. */
    fun sharedSecret(secret: ByteArray): ByteArray {
        if (secret.size == Format.P256_SCALAR_SIZE) return secret
        if (secret.size > Format.P256_SCALAR_SIZE) throw PQSealException(PQSealError.HARDWARE_FAILURE)
        val result = ByteArray(Format.P256_SCALAR_SIZE)
        secret.copyInto(result, result.size - secret.size)
        secret.fill(0)
        return result
    }
}
