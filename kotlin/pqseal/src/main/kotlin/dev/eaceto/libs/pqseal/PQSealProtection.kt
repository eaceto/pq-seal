package dev.eaceto.libs.pqseal

/** The place where a device keeps a private key. */
public enum class PQSealProtection {
    /** The key is in the Secure Enclave. Only the Swift library gives this value. */
    SECURE_ENCLAVE,

    /** The key is in a StrongBox: a separate secure chip of an Android device. */
    STRONGBOX,

    /** The key is in the trusted execution environment of an Android device. */
    TRUSTED_ENVIRONMENT,

    /**
     * The library uses the key in software. It keeps the key in encrypted
     * form, and the key that decrypts it is in a StrongBox.
     */
    SOFTWARE_WRAPPED_BY_STRONGBOX,

    /**
     * The library uses the key in software. It keeps the key in encrypted
     * form, and the key that decrypts it is in the trusted execution
     * environment.
     */
    SOFTWARE_WRAPPED_BY_TRUSTED_ENVIRONMENT,
}

/**
 * The place of each of the four private keys of an identity.
 *
 * On Android, the ML-KEM-1024 key is always a key that the library uses in
 * software, because the Android Keystore has no ML-KEM.
 */
public class PQSealKeyProtection(
    /** The ML-DSA-87 key. */
    public val mldsa: PQSealProtection,
    /** The ECDSA P-256 key. */
    public val ecdsa: PQSealProtection,
    /** The ML-KEM-1024 key. */
    public val mlkem: PQSealProtection,
    /** The ECDH P-256 key. */
    public val ecdh: PQSealProtection,
) {
    override fun equals(other: Any?): Boolean = other is PQSealKeyProtection &&
        mldsa == other.mldsa && ecdsa == other.ecdsa && mlkem == other.mlkem && ecdh == other.ecdh

    override fun hashCode(): Int = listOf(mldsa, ecdsa, mlkem, ecdh).hashCode()

    override fun toString(): String = "PQSealKeyProtection(mldsa=$mldsa, ecdsa=$ecdsa, mlkem=$mlkem, ecdh=$ecdh)"
}

/**
 * The result of `PQSeal.seal` with a list of recipients.
 *
 * A recipient needs the body and its own slot. The slot of a recipient, then
 * the body, is sealed data that `PQSeal.open` accepts.
 */
public class PQSealSealed(
    /** The body. It is the same for all the recipients. */
    public val body: ByteArray,
    /** One slot of 1715 bytes for each recipient, in the sequence of the list of recipients. */
    public val slots: List<ByteArray>,
) {
    /** The body. For a destructuring declaration. */
    public operator fun component1(): ByteArray = body

    /** The slots. For a destructuring declaration. */
    public operator fun component2(): List<ByteArray> = slots
}

/**
 * The result of `PQSeal.open` with a list of senders.
 */
public class PQSealOpened(
    /** The data. */
    public val data: ByteArray,
    /** The public key of the sender, from the list. */
    public val senderPublicKey: ByteArray,
) {
    /** The data. For a destructuring declaration. */
    public operator fun component1(): ByteArray = data

    /** The public key of the sender. For a destructuring declaration. */
    public operator fun component2(): ByteArray = senderPublicKey
}
