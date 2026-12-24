package dev.eaceto.libs.pqseal

/** The errors that the library gives. */
public enum class PQSealError {
    /** The device does not have the necessary secure hardware. */
    HARDWARE_NOT_AVAILABLE,

    /** The device has no screen lock. An identity with user presence needs one. */
    DEVICE_LOCK_NOT_SET,

    /**
     * The identifier is empty, too long, or contains a character that is not
     * permitted.
     */
    INVALID_ID,

    /** An identity with this identifier exists. */
    IDENTITY_EXISTS,

    /** No identity has this identifier. */
    IDENTITY_NOT_FOUND,

    /**
     * The private keys are not available at this time. This occurs before the
     * first unlock after the device started.
     */
    IDENTITY_LOCKED,

    /**
     * The identity cannot work again on this device. A private key is absent
     * or permanently not valid, or the data of the identity is damaged. Delete
     * the identity and make a new one. The library does not delete the
     * identity.
     */
    IDENTITY_INVALID,

    /** The user did not approve the operation, or the approval failed. */
    USER_AUTHENTICATION_FAILED,

    /** The public key has an incorrect format. */
    INVALID_PUBLIC_KEY,

    /**
     * The data for `encrypt` or `seal` has more than 16 777 216 bytes
     * (16 MiB), also with the padding. Or a context has more than 255 bytes,
     * the size of a block for the padding is not in its range, or `seal` has
     * more than 255 recipients.
     */
    DATA_TOO_LARGE,

    /** The decryption failed. The library gives the same error for all causes. */
    INVALID_CIPHERTEXT,

    /**
     * The sealed data did not come from the expected sender, it is not for
     * this identity, or the context is different.
     */
    INVALID_SIGNATURE,

    /** The decrypted data is not UTF-8 text. */
    INVALID_TEXT,

    /**
     * The secure hardware or the storage gave an error, and the library does
     * not know if the cause is permanent.
     */
    HARDWARE_FAILURE,
}

/** The exception that all functions of the library throw. */
public class PQSealException(
    /** The cause of the failure. */
    public val error: PQSealError,
    cause: Throwable? = null,
) : Exception(error.name, cause)
