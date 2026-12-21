package dev.eaceto.libs.pqseal

/**
 * Changes a public key into the texts of four QR codes, and the texts of
 * four QR codes into a public key.
 *
 * A public key has 4292 bytes. This is too large for one QR code. Thus one
 * person shows four QR codes, and a different person reads them, in each
 * sequence. This object makes and reads the texts only. It does not make or
 * read the images.
 *
 * A text has only digits, capital letters and the characters of the
 * alphanumeric mode of QR codes. Use that mode, and not the byte mode, to
 * get small images. Each text has 1637 characters.
 *
 * The QR codes do not tell who owns the public key. The persons must make
 * sure that the QR codes come from the correct person, for example because
 * one person sees the screen of the other.
 */
public object PQSealQRCode {
    /** The number of QR codes for one public key. */
    public const val COUNT: Int = 4

    private const val PREFIX = "PQSL1"
    private const val CHECK_SIZE = 8
    private const val ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"

    /**
     * Returns the texts of the four QR codes for a public key.
     *
     * @throws PQSealException with [PQSealError.INVALID_PUBLIC_KEY] if the
     *   public key has an incorrect format.
     */
    public fun texts(publicKey: ByteArray): List<String> {
        val check = check(PQSeal.fingerprint(publicKey))
        val partSize = publicKey.size / COUNT
        return (0 until COUNT).map { index ->
            val part = publicKey.copyOfRange(index * partSize, (index + 1) * partSize)
            "$PREFIX:${index + 1}:$COUNT:$check:${encode(part)}"
        }
    }

    /**
     * Returns the public key from the texts of its four QR codes. The texts
     * can be in each sequence.
     *
     * @throws PQSealException with [PQSealError.INVALID_PUBLIC_KEY] if a
     *   text is absent or not correct, if the texts are not from the same
     *   public key, or if the result is not a correct public key.
     */
    public fun publicKey(texts: List<String>): ByteArray {
        if (texts.size != COUNT) throw invalid()
        val parts = arrayOfNulls<ByteArray>(COUNT)
        var check: String? = null
        for (text in texts) {
            val fields = text.split(":", limit = 5)
            if (fields.size != 5 || fields[0] != PREFIX || fields[2] != COUNT.toString()) throw invalid()
            val index = if (fields[1].length == 1) "1234".indexOf(fields[1]) else -1
            if (index < 0 || parts[index] != null) throw invalid()
            if (fields[3].length != 2 * CHECK_SIZE || fields[3] != (check ?: fields[3])) throw invalid()
            check = fields[3]
            parts[index] = decode(fields[4]) ?: throw invalid()
        }
        val size = parts.sumOf { it!!.size }
        if (size % COUNT != 0 || parts.any { it!!.size != size / COUNT }) throw invalid()
        val publicKey = ByteArray(size)
        parts.forEachIndexed { index, part -> part!!.copyInto(publicKey, index * (size / COUNT)) }
        if (check(PQSeal.fingerprint(publicKey)) != check) throw invalid()
        return publicKey
    }

    private fun invalid() = PQSealException(PQSealError.INVALID_PUBLIC_KEY)

    /** The first 8 bytes of the fingerprint, in hexadecimal with capital letters. */
    private fun check(fingerprint: ByteArray): String =
        fingerprint.take(CHECK_SIZE).joinToString("") { "%02X".format(it.toInt() and 0xFF) }

    /** Writes bytes in Base45 (RFC 9285). */
    internal fun encode(data: ByteArray): String {
        val text = StringBuilder(data.size / 2 * 3 + 2)
        var offset = 0
        while (offset + 1 < data.size) {
            val value = (data[offset].toInt() and 0xFF shl 8) or (data[offset + 1].toInt() and 0xFF)
            text.append(ALPHABET[value % 45]).append(ALPHABET[value / 45 % 45]).append(ALPHABET[value / 2025])
            offset += 2
        }
        if (offset < data.size) {
            val value = data[offset].toInt() and 0xFF
            text.append(ALPHABET[value % 45]).append(ALPHABET[value / 45])
        }
        return text.toString()
    }

    /** Reads Base45 (RFC 9285). The result is null if the text is not correct. */
    internal fun decode(text: String): ByteArray? {
        if (text.length % 3 == 1) return null
        val data = java.io.ByteArrayOutputStream(text.length / 3 * 2 + 1)
        var offset = 0
        while (offset < text.length) {
            val size = minOf(3, text.length - offset)
            var value = 0
            var scale = 1
            for (n in 0 until size) {
                val digit = ALPHABET.indexOf(text[offset + n])
                if (digit < 0) return null
                value += digit * scale
                scale *= 45
            }
            if (size == 3) {
                if (value > 0xFFFF) return null
                data.write(value shr 8)
                data.write(value and 0xFF)
            } else {
                if (value > 0xFF) return null
                data.write(value)
            }
            offset += size
        }
        return data.toByteArray()
    }
}
