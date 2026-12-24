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
 *
 * With a context, the signature is valid only for that context. An empty
 * context is the same as no context. Throws `DATA_TOO_LARGE` if the context
 * is too large.
 */
internal fun PrivateKeys.sign(data: ByteArray, context: ByteArray = ByteArray(0)): ByteArray {
    Operations.requireContext(context)
    val (purpose, parts) = Operations.signParts(publicKeys.hash, context, data)
    return sign(purpose, *parts)
}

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

/**
 * Signs the data one time and encrypts it one time, for a list of
 * recipients. See spec/format.md, section 9.5.
 *
 * The function uses the private keys one time, for one signature, for each
 * number of recipients.
 *
 * @return One body, and one slot for each recipient, in the sequence of the
 *   list.
 */
internal fun PrivateKeys.seal(
    data: ByteArray, recipients: List<PublicKeys>, context: ByteArray = ByteArray(0), padding: Int = 0,
): PQSealSealed {
    val padded = Operations.paddedSizeForSeal(data.size, recipients.size, context, padding)
    // One secret for the body, and one salt for each recipient.
    val random = SecureRandom()
    val secret = ByteArray(Format.BODY_SECRET_SIZE).also(random::nextBytes)
    val salts = recipients.map { ByteArray(Format.SALT_SIZE).also(random::nextBytes) }
    try {
        // The commitments tell each recipient that the sender made the data
        // for it. They do not show the public keys of the recipients.
        val list = ByteArray(1 + Format.COMMITMENT_SIZE * recipients.size)
        list[0] = recipients.size.toByte()
        recipients.forEachIndexed { index, recipient ->
            Operations.commitment(salts[index], recipient.hash).copyInto(list, 1 + Format.COMMITMENT_SIZE * index)
        }
        // The block is the size of the data, the data and the padding. The
        // function does not join them. Thus it makes no copy of the data.
        val block = arrayOf(Format.u32(data.size), data, ByteArray(padded - data.size))

        val signature = sign(Format.Purpose.SEAL_SIGN, *Operations.sealParts(publicKeys.hash, context, list, *block))
        // The fingerprint tells the recipient which public key verifies the
        // signature. It is not a proof: the signature is the proof.
        val body = Operations.encryptBody(secret, publicKeys.hash, signature, list, *block)
        val slots = recipients.mapIndexed { index, recipient ->
            recipient.encrypt(Format.Kind.SLOT, Format.Purpose.SLOT, salts[index], secret)
        }
        return PQSealSealed(body, slots)
    } finally {
        secret.fill(0)
        salts.forEach { it.fill(0) }
    }
}

/**
 * Seals the data for one recipient.
 *
 * @return The slot of the recipient, then the body.
 */
internal fun PrivateKeys.seal(
    data: ByteArray, recipient: PublicKeys, context: ByteArray = ByteArray(0), padding: Int = 0,
): ByteArray = seal(data, listOf(recipient), context, padding).let { Format.concat(it.slots[0], it.body) }

internal fun PrivateKeys.open(sealed: ByteArray, sender: PublicKeys, context: ByteArray = ByteArray(0)): ByteArray =
    open(SealedMessage.parse(sealed), listOf(sender), context).first

/**
 * Decrypts the slot and the body, makes sure that the data is for this
 * identity, finds the sender in the list with the fingerprint in the body,
 * and verifies the signature. See spec/format.md, section 9.6. The function
 * gives no data before all the checks are complete.
 *
 * @return The data and the sender.
 */
internal fun PrivateKeys.open(
    message: SealedMessage, senders: List<PublicKeys>, context: ByteArray = ByteArray(0),
): Pair<ByteArray, PublicKeys> {
    val invalidCiphertext = { PQSealException(PQSealError.INVALID_CIPHERTEXT) }
    val invalidSignature = { PQSealException(PQSealError.INVALID_SIGNATURE) }

    // The slot gives the salt of this recipient, then the secret of the body.
    val slotInner = decrypt(message.slot, Format.Purpose.SLOT)
    val own: ByteArray
    val inner: ByteArray
    try {
        if (slotInner.size != Format.SLOT_INNER_SIZE) throw invalidCiphertext()
        val salt = slotInner.copyOf(Format.SALT_SIZE)
        val secret = slotInner.copyOfRange(Format.SALT_SIZE, slotInner.size)
        try {
            own = Operations.commitment(salt, publicKeys.hash)
            inner = Operations.decryptBody(secret, message.bytes, message.bodyOffset)
        } finally {
            salt.fill(0)
            secret.fill(0)
        }
    } finally {
        slotInner.fill(0)
    }

    // The parts of the body: the fingerprint of the sender, the signature,
    // the list of commitments and the block.
    val signatureStart = Format.FINGERPRINT_SIZE
    val listStart = signatureStart + Format.SIGNATURE_SIZE
    if (inner.size <= listStart) throw invalidCiphertext()
    val count = inner[listStart].toInt() and 0xFF
    val listSize = 1 + Format.COMMITMENT_SIZE * count
    val blockStart = listStart + listSize
    if (count == 0 || inner.size < blockStart + 4) throw invalidCiphertext()
    val dataStart = blockStart + 4
    // The size of the data is an integer of 32 bits without a sign.
    var size = 0L
    for (index in blockStart until dataStart) size = (size shl 8) or (inner[index].toLong() and 0xFF)
    val paddedSize = inner.size - dataStart
    if (size > paddedSize || paddedSize > Format.MAXIMUM_DATA_SIZE) throw invalidCiphertext()
    val dataEnd = dataStart + size.toInt()
    var padding = 0
    for (index in dataEnd until inner.size) padding = padding or inner[index].toInt()
    if (padding != 0) throw invalidCiphertext()

    // The data must be for this identity. The function examines all the
    // commitments, thus the time does not show the position.
    var found = false
    for (index in 0 until count) {
        val start = listStart + 1 + Format.COMMITMENT_SIZE * index
        found = MessageDigest.isEqual(own, inner.copyOfRange(start, start + Format.COMMITMENT_SIZE)) || found
    }
    if (!found) throw invalidSignature()

    val fingerprint = inner.copyOfRange(0, signatureStart)
    val sender = senders.firstOrNull { MessageDigest.isEqual(it.hash, fingerprint) }
    if (sender == null || context.size > Format.MAXIMUM_CONTEXT_SIZE) throw invalidSignature()
    val parts = arrayOf(
        sender.hash,
        Format.sha512(context),
        Format.sha512(inner, listStart, listSize),
        Format.sha512(inner, blockStart, inner.size - blockStart),
    )
    if (!sender.verify(inner.copyOfRange(signatureStart, listStart), Format.Purpose.SEAL_SIGN, *parts)) {
        throw invalidSignature()
    }
    return Pair(inner.copyOfRange(dataStart, dataEnd), sender)
}

/**
 * Tells if the signature from `PQSeal.sign` is correct for the data, this
 * public key and the context. The result is false if the context is too
 * large.
 */
internal fun PublicKeys.verify(signature: ByteArray, data: ByteArray, context: ByteArray = ByteArray(0)): Boolean {
    if (context.size > Format.MAXIMUM_CONTEXT_SIZE) return false
    val (purpose, parts) = Operations.signParts(hash, context, data)
    return verify(signature, purpose, *parts)
}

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
 * Encrypts the parts as one ciphertext or as one slot. The caller examines
 * the size of the data.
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
            return Operations.encryptParts(Format.concat(Format.header(kind), response), material, parts)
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
     * Returns the purpose and the parts of the signed message of `sign`. A
     * signature without a context has the signed message of the earlier
     * releases.
     */
    fun signParts(publicHash: ByteArray, context: ByteArray, data: ByteArray): Pair<Format.Purpose, Array<ByteArray>> =
        if (context.isEmpty()) {
            Pair(Format.Purpose.SIGN, arrayOf(publicHash, Format.sha512(data)))
        } else {
            Pair(Format.Purpose.SIGN_CONTEXT, arrayOf(publicHash, Format.sha512(context), Format.sha512(data)))
        }

    /**
     * Returns the parts of the signed message of sealed data: the
     * fingerprint of the sender, and the hashes of the context, of the list
     * of commitments and of the block. The list starts with the number of
     * recipients. The block is the size of the data, the data and the
     * padding. The caller can give the block in more than one part.
     */
    fun sealParts(
        senderHash: ByteArray, context: ByteArray, list: ByteArray, vararg block: ByteArray,
    ): Array<ByteArray> = arrayOf(senderHash, Format.sha512(context), Format.sha512(list), Format.sha512(*block))

    /**
     * Returns the commitment to one recipient: the first 32 bytes of the
     * SHA-512 hash of a label, the salt and the fingerprint of the recipient.
     */
    fun commitment(salt: ByteArray, recipientHash: ByteArray): ByteArray =
        Format.sha512(Format.label(Format.Purpose.COMMITMENT), salt, recipientHash).copyOf(Format.COMMITMENT_SIZE)

    /** Throws `DATA_TOO_LARGE` if the context is too large. */
    fun requireContext(context: ByteArray) {
        if (context.size > Format.MAXIMUM_CONTEXT_SIZE) throw PQSealException(PQSealError.DATA_TOO_LARGE)
    }

    /**
     * Examines the inputs of `seal` that are not keys, and returns the size
     * of the data after the padding. The caller examines the public keys of
     * the recipients first.
     *
     * Throws `INVALID_PUBLIC_KEY` if there are no recipients. Throws
     * `DATA_TOO_LARGE` if there are too many recipients, if the context is
     * too large, if the size of a block is not in its range, or if the data
     * with the padding is too large.
     */
    fun paddedSizeForSeal(dataSize: Int, recipients: Int, context: ByteArray, padding: Int): Int {
        if (recipients == 0) throw PQSealException(PQSealError.INVALID_PUBLIC_KEY)
        val padded = Format.paddedSize(dataSize, padding)
        if (padded == null || context.size > Format.MAXIMUM_CONTEXT_SIZE || recipients > Format.MAXIMUM_RECIPIENTS) {
            throw PQSealException(PQSealError.DATA_TOO_LARGE)
        }
        return padded
    }

    /**
     * Returns the key and the nonce of a body. Each body has a new secret.
     * Thus the nonce is used only one time.
     */
    fun bodyMaterial(secret: ByteArray): ByteArray =
        hkdfSha384(secret, Format.label(Format.Purpose.BODY), ByteArray(0), Format.AEAD_KEY_SIZE + Format.AEAD_NONCE_SIZE)

    /** Encrypts the parts as one body, with the key and the nonce from the secret. */
    fun encryptBody(secret: ByteArray, vararg parts: ByteArray): ByteArray {
        try {
            val material = bodyMaterial(secret)
            try {
                return encryptParts(Format.header(Format.Kind.BODY), material, parts)
            } finally {
                material.fill(0)
            }
        } catch (e: Exception) {
            throw PQSealException(PQSealError.HARDWARE_FAILURE, e)
        }
    }

    /**
     * Decrypts the body that starts at the offset. Throws
     * `INVALID_CIPHERTEXT` if the header, the size or the tag is not correct.
     */
    fun decryptBody(secret: ByteArray, data: ByteArray, offset: Int = 0): ByteArray {
        if (!Format.isBody(data, offset)) throw PQSealException(PQSealError.INVALID_CIPHERTEXT)
        val material = bodyMaterial(secret)
        try {
            // The encrypted bytes and the tag are the input of the cipher.
            val start = offset + Format.HEADER_SIZE
            return cipher(Cipher.DECRYPT_MODE, material).doFinal(data, start, data.size - start)
        } catch (e: Exception) {
            throw PQSealException(PQSealError.INVALID_CIPHERTEXT)
        } finally {
            material.fill(0)
        }
    }

    /**
     * Encrypts the parts as one message and returns the prefix, the
     * encrypted bytes and the tag.
     *
     * The cipher writes into the result. Thus the function makes no other
     * copy of the data.
     */
    fun encryptParts(prefix: ByteArray, material: ByteArray, parts: Array<out ByteArray>): ByteArray {
        val cipher = cipher(Cipher.ENCRYPT_MODE, material)
        val result = ByteArray(prefix.size + parts.sumOf { it.size } + Format.AEAD_TAG_SIZE)
        prefix.copyInto(result)
        var offset = prefix.size
        for (part in parts) {
            offset += cipher.update(part, 0, part.size, result, offset)
        }
        offset += cipher.doFinal(result, offset)
        if (offset != result.size) throw PQSealException(PQSealError.HARDWARE_FAILURE)
        return result
    }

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
     * For a ciphertext and for a slot, the header, the public key of the
     * recipient and the response are inputs of the key. A change of one of
     * them gives a different key. Thus the additional data can be empty. A
     * body has a key from a secret that is for this body only.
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
