package dev.eaceto.libs.pqseal

import java.security.SecureRandom

/**
 * The parts of sealed data before the encryption. A test changes one part to
 * make sealed data that is not correct, and that only a person with the
 * private keys or with the secret of the body can make.
 *
 * A padding of 0 gives no padding.
 */
internal class SealedParts(
    private val sender: PrivateKeys,
    data: ByteArray,
    private val recipients: List<PublicKeys>,
    padding: Int = 0,
    private val context: ByteArray = ByteArray(0),
) {
    val secret: ByteArray = random(Format.BODY_SECRET_SIZE)
    val salts: List<ByteArray> = recipients.map { random(Format.SALT_SIZE) }
    var fingerprint: ByteArray = sender.publicKeys.hash.copyOf()

    /** The number of recipients, then the commitments. */
    var list: ByteArray = recipients.foldIndexed(byteArrayOf(recipients.size.toByte())) { index, list, recipient ->
        list + Operations.commitment(salts[index], recipient.hash)
    }

    /** The size of the data, the data and the padding. */
    var block: ByteArray = testBlock(data, Format.paddedSize(data.size, padding)!!)
    var signature: ByteArray = ByteArray(0)

    init {
        sign()
    }

    /** Makes the signature again, for the parts as they are now. */
    fun sign(): SealedParts {
        signature =
            sender.sign(Format.Purpose.SEAL_SIGN, *Operations.sealParts(sender.publicKeys.hash, context, list, block))
        return this
    }

    fun inner(): ByteArray = Format.concat(fingerprint, signature, list, block)

    /** Encrypts the parts. The result has a correct tag. */
    fun body(): ByteArray = Operations.encryptBody(secret, inner())

    /** Makes a slot for the recipient with the salt of the position. */
    fun slot(position: Int, recipient: PublicKeys): ByteArray =
        recipient.encrypt(Format.Kind.SLOT, Format.Purpose.SLOT, salts[position], secret)

    /** Returns the slot of the first recipient, then the body. */
    fun sealed(): ByteArray = slot(0, recipients[0]) + body()

    companion object {
        private fun random(size: Int): ByteArray = ByteArray(size).also(SecureRandom()::nextBytes)

        /**
         * Returns the size of the data, the data, and zero bytes until the
         * data and the zero bytes have the padded size.
         */
        fun testBlock(data: ByteArray, padded: Int): ByteArray =
            Format.u32(data.size) + data + ByteArray(maxOf(padded, data.size) - data.size)

        /**
         * Returns sealed data for the recipient with a body that is one byte
         * shorter than the minimum size. The slot and the tag of the body
         * are correct. Each person who has the public key of the recipient
         * can make such sealed data.
         */
        fun withShortBody(recipient: PublicKeys): ByteArray {
            val parts = SealedParts(SoftwareKeys.create(), ByteArray(0), listOf(recipient))
            val inner = parts.inner()
            return parts.slot(0, recipient) + Operations.encryptBody(parts.secret, inner.copyOf(inner.size - 1))
        }
    }
}

/** Returns the salt and the secret of a slot. */
internal fun PrivateKeys.openSlot(slot: ByteArray): Pair<ByteArray, ByteArray> {
    val inner = decrypt(Format.Kind.SLOT, Format.Purpose.SLOT, slot)
    return Pair(inner.copyOf(Format.SALT_SIZE), inner.copyOfRange(Format.SALT_SIZE, inner.size))
}
