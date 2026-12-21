package dev.eaceto.libs.pqseal

import android.content.Context
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * The data that the library keeps for one identity.
 *
 * The private keys for ML-DSA, ECDSA and ECDH stay in the Android Keystore.
 * The record contains the ML-KEM private key in encrypted form. Only a key in
 * the Android Keystore of this device can decrypt it.
 */
internal class IdentityRecord(
    val userPresence: Boolean,
    val publicKey: ByteArray,
    val wrapNonce: ByteArray,
    val wrappedMlkemSeed: ByteArray,
) {
    /** Writes the record: the header, the flags, then the three fields. */
    fun encode(): ByteArray = Format.concat(
        HEADER, byteArrayOf(if (userPresence) 0x01 else 0x00), publicKey, wrapNonce, wrappedMlkemSeed,
    )

    companion object {
        const val NONCE_SIZE = 12
        const val WRAPPED_SEED_SIZE = Format.MLKEM_SEED_SIZE + Format.AEAD_TAG_SIZE

        /** "CUBR", then the version of the record format. */
        private val HEADER = byteArrayOf(0x50, 0x51, 0x53, 0x52, 0x01)
        private val SIZE = HEADER.size + 1 + Format.PUBLIC_KEY_SIZE + NONCE_SIZE + WRAPPED_SEED_SIZE

        /**
         * Reads a record. Throws `IDENTITY_INVALID` if the format is
         * incorrect: the record is damaged, and the identity cannot work.
         */
        fun decode(bytes: ByteArray): IdentityRecord {
            val flags = bytes.getOrNull(HEADER.size)?.toInt()
            if (bytes.size != SIZE || !bytes.copyOf(HEADER.size).contentEquals(HEADER) || (flags != 0 && flags != 1)) {
                throw PQSealException(PQSealError.IDENTITY_INVALID)
            }
            var offset = HEADER.size + 1
            fun next(size: Int): ByteArray = bytes.copyOfRange(offset, offset + size).also { offset += size }
            return IdentityRecord(flags == 1, next(Format.PUBLIC_KEY_SIZE), next(NONCE_SIZE), next(WRAPPED_SEED_SIZE))
        }
    }
}

/**
 * Keeps the records of the identities in files.
 *
 * The files are in the private storage of the app. The system does not
 * include them in a backup, because the keys do not work on a different
 * device. The files are available after the first unlock of the device.
 */
internal class IdentityStore(private val directory: File) {
    constructor(context: Context) : this(File(context.noBackupFilesDir, "pqseal/identities"))

    /** Adds a record. Throws `IDENTITY_EXISTS` if the identifier is in use. */
    fun add(record: IdentityRecord, id: String) {
        val file = file(id)
        if (file.exists()) throw PQSealException(PQSealError.IDENTITY_EXISTS)
        try {
            directory.mkdirs()
            // Write all the bytes to a different file, then give the file its
            // name. Thus a record is complete or it does not exist.
            val temporary = File.createTempFile("new", null, directory)
            try {
                FileOutputStream(temporary).use { stream ->
                    stream.write(record.encode())
                    stream.fd.sync()
                }
                Files.move(temporary.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE)
            } finally {
                temporary.delete()
            }
        } catch (e: IOException) {
            throw PQSealException(PQSealError.HARDWARE_FAILURE, e)
        }
    }

    /**
     * Gets a record. Throws `IDENTITY_NOT_FOUND` if there is no record for
     * the identifier. Throws `IDENTITY_INVALID` if the record is damaged.
     */
    fun read(id: String): IdentityRecord {
        val file = file(id)
        if (!file.exists()) throw PQSealException(PQSealError.IDENTITY_NOT_FOUND)
        val bytes = try {
            file.readBytes()
        } catch (e: IOException) {
            throw PQSealException(PQSealError.HARDWARE_FAILURE, e)
        }
        return IdentityRecord.decode(bytes)
    }

    /** Tells if a record exists for the identifier. */
    fun contains(id: String): Boolean = file(id).exists()

    /** Returns the identifiers of all the records, in alphabetical order. */
    fun ids(): List<String> {
        val names = directory.list() ?: return emptyList()
        return names.filter { it.endsWith(SUFFIX) }.mapNotNull { name ->
            val hex = name.removeSuffix(SUFFIX)
            if (hex.isEmpty() || hex.length % 2 != 0) return@mapNotNull null
            val bytes = ByteArray(hex.length / 2) {
                hex.substring(it * 2, it * 2 + 2).toIntOrNull(16)?.toByte() ?: return@mapNotNull null
            }
            // A name that this class did not make is not a record.
            String(bytes, Charsets.UTF_8).takeIf { file(it).name == name }
        }.sorted()
    }

    /** Deletes a record. Does nothing if there is no record for the identifier. */
    fun delete(id: String) {
        val file = file(id)
        if (file.exists() && !file.delete()) throw PQSealException(PQSealError.HARDWARE_FAILURE)
    }

    /**
     * The name of the file is the identifier in hexadecimal. Thus an
     * identifier such as ".." is safe, and two identifiers that are different
     * only in upper case and lower case get different files.
     */
    private fun file(id: String): File =
        File(directory, id.toByteArray(Charsets.UTF_8).joinToString("") { "%02x".format(it) } + SUFFIX)

    private companion object {
        const val SUFFIX = ".identity"
    }
}
