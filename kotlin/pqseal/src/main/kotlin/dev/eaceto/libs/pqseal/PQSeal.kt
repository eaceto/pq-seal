package dev.eaceto.libs.pqseal

import android.security.keystore.KeyProperties
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/**
 * Signs, verifies, encrypts and decrypts data with hybrid post-quantum keys.
 *
 * An identity has an identifier and four private keys. Make an identity with
 * [createIdentity]. Give its public key to the persons who verify your
 * signatures or encrypt data for you.
 *
 * The private keys for ML-DSA-87, ECDSA and ECDH stay in the secure hardware
 * of the device. The Android Keystore has no ML-KEM. Thus the library does
 * ML-KEM-1024 in software. It keeps the ML-KEM private key in encrypted form,
 * and the key that decrypts it stays in the secure hardware. During a
 * decryption, the ML-KEM private key is in the memory of the app.
 *
 * The library uses one fixed set of algorithms:
 *
 * - Signatures: ML-DSA-87 and ECDSA P-256. A signature is valid only if the
 *   two parts are valid.
 * - Encryption: ML-KEM-1024 and ECDH P-256, then AES-256-GCM.
 *
 * All functions throw [PQSealException].
 *
 * Only [deleteIdentity] deletes an identity. A function that fails does not
 * delete or replace keys. If a function throws [PQSealError.IDENTITY_INVALID],
 * the identity cannot work again: delete it and make a new one.
 */
public object PQSeal {

    // Identities

    /**
     * Tells if this device has the necessary secure hardware: a hardware
     * keystore that can make ML-DSA signatures.
     */
    public val isAvailable: Boolean
        get() = Platform.isAvailable

    /**
     * Makes a new identity and returns its public key.
     *
     * The private keys do not go out of this device, and the system does not
     * include them in a backup. See [PQSeal] for the place of each key. If the
     * system cannot keep a key in the secure hardware, the function throws
     * [PQSealError.HARDWARE_NOT_AVAILABLE] and makes no identity.
     *
     * If [userPresence] is false, the private keys work after the first
     * unlock of the device, also while the device is locked. If
     * [userPresence] is true, each use of the private keys needs the approval
     * of the user, with biometrics or the screen lock credential. The app
     * must be in the foreground to show the system prompt.
     *
     * @param id The identifier of the identity. It has 1 to 64 characters.
     *   The permitted characters are letters, digits, `.`, `_` and `-`.
     * @param userPresence Set to true if each use needs the approval of the
     *   user.
     * @return The public key of the identity.
     * @throws PQSealException with [PQSealError.IDENTITY_EXISTS] if the
     *   identifier is in use.
     */
    public suspend fun createIdentity(id: String, userPresence: Boolean = false): ByteArray =
        createIdentity(id, userPresence, Hardware.standard)

    /**
     * Returns the public key of an identity.
     *
     * The function reads the public key that the library keeps. It does not
     * use the Android Keystore.
     *
     * @throws PQSealException with [PQSealError.IDENTITY_NOT_FOUND] if the
     *   identity does not exist.
     */
    public fun publicKey(id: String): ByteArray {
        validate(id)
        return IdentityStore(Platform.unlockedContext()).read(id).publicKey
    }

    /**
     * Tells where the device keeps each private key of an identity.
     *
     * The function reads the properties of the keys in the Android Keystore.
     * It does not use the private keys, thus it needs no approval of the
     * user.
     *
     * @throws PQSealException with [PQSealError.IDENTITY_NOT_FOUND] if the
     *   identity does not exist, and with [PQSealError.IDENTITY_INVALID] if a
     *   key is absent.
     */
    public fun protection(id: String): PQSealKeyProtection = protection(id, Hardware.standard)

    /**
     * Returns the identifiers of the identities that the library keeps, in
     * alphabetical order.
     *
     * The list includes the identities that give
     * [PQSealError.IDENTITY_INVALID]. The function does not use the Android
     * Keystore.
     *
     * @throws PQSealException with [PQSealError.IDENTITY_LOCKED] if the
     *   device started and the user did not unlock it.
     */
    public fun identities(): List<String> = IdentityStore(Platform.unlockedContext()).ids()

    /**
     * Returns the fingerprint of a public key: the SHA-512 hash of its
     * bytes. The fingerprint has 64 bytes.
     *
     * Two persons can compare the fingerprints of a public key to make sure
     * that they have the same public key. The fingerprint does not tell who
     * owns the public key.
     *
     * @throws PQSealException with [PQSealError.INVALID_PUBLIC_KEY] if the
     *   public key has an incorrect format.
     */
    public fun fingerprint(publicKey: ByteArray): ByteArray = PublicKeys.parse(publicKey).hash.copyOf()

    /**
     * Tells if the public key has a correct format.
     *
     * A correct format does not tell who owns the public key.
     */
    public fun isValidPublicKey(publicKey: ByteArray): Boolean = try {
        PublicKeys.parse(publicKey)
        true
    } catch (e: PQSealException) {
        false
    }

    /**
     * Deletes an identity. You cannot get the private keys back.
     *
     * The function does nothing if the identity does not exist. It also
     * deletes an identity that gives [PQSealError.IDENTITY_INVALID].
     */
    public fun deleteIdentity(id: String): Unit = deleteIdentity(id, Hardware.standard)

    // Signatures

    /**
     * Signs the data with the private keys of the identity.
     *
     * The signature is valid only for the full public key of the identity.
     * The data has no maximum size.
     *
     * A context tells the purpose of the data, for example
     * `example.org/devices/1`. The signature includes the context and does
     * not contain it. [verify] gives true only with the same context. Thus a
     * signature for one purpose is not valid for a different purpose. An
     * empty context is the same as no context.
     *
     * @param context The context. It has a maximum of 255 bytes.
     * @return The signature. It has 4693 bytes.
     * @throws PQSealException with [PQSealError.DATA_TOO_LARGE] if the
     *   context is too large.
     */
    public suspend fun sign(data: ByteArray, id: String, context: ByteArray = ByteArray(0)): ByteArray =
        sign(data, id, Hardware.standard, context)

    /**
     * Tells if the signature is correct for the data, the public key and the
     * context.
     *
     * The result is false if the signature or the public key has an incorrect
     * format, or if the context has more than 255 bytes.
     *
     * @param context The context of the signature. See [sign].
     */
    public fun verify(
        signature: ByteArray, data: ByteArray, publicKey: ByteArray, context: ByteArray = ByteArray(0),
    ): Boolean {
        val keys = try {
            PublicKeys.parse(publicKey)
        } catch (e: PQSealException) {
            return false
        }
        return keys.verify(signature, data, context)
    }

    // Encryption

    /**
     * Encrypts the data for the owner of the public key.
     *
     * This function does not show who sent the data. Use [seal] if the
     * recipient must know the sender.
     *
     * @param data The data. It has a maximum of 16 777 216 bytes (16 MiB).
     * @return The ciphertext. It has 1651 bytes more than the data.
     * @throws PQSealException with [PQSealError.DATA_TOO_LARGE] if the data is
     *   too large.
     */
    public fun encrypt(data: ByteArray, publicKey: ByteArray): ByteArray {
        val recipient = PublicKeys.parse(publicKey)
        requireSize(data)
        return recipient.encrypt(Format.Kind.CIPHERTEXT, Format.Purpose.ENCRYPT, data)
    }

    /**
     * Decrypts the ciphertext with the private keys of the identity.
     *
     * The library examines the format of the ciphertext before it uses the
     * private keys. Thus the system does not ask the user to approve the
     * decryption of a ciphertext with an incorrect format.
     *
     * @throws PQSealException with [PQSealError.INVALID_CIPHERTEXT] if the
     *   decryption fails.
     */
    public suspend fun decrypt(ciphertext: ByteArray, id: String): ByteArray =
        decrypt(ciphertext, id, Hardware.standard)

    // Sealed data

    /**
     * Signs the data with the private keys of the identity, then encrypts the
     * signature and the data for the recipient.
     *
     * Only the recipient can read the data. The recipient can make sure that
     * the data came from this identity.
     *
     * The result is the slot of the recipient, then the body: the two results
     * of [seal] with a list of one recipient.
     *
     * A context tells the purpose of the data. [open] is correct only with
     * the same context. The sealed data does not contain the context. An
     * empty context is the same as no context.
     *
     * The padding hides the size of the data in a block. With a block of
     * [padding] bytes, the function adds zero bytes to the data before the
     * encryption, until the size is a multiple of the block. Data of 0 bytes
     * to [padding] bytes gets the size of one block. A block of 0 or 1 gives
     * no padding. [open] removes the padding.
     *
     * @param data The data. With the padding, it has a maximum of
     *   16 777 216 bytes (16 MiB).
     * @param context The context. It has a maximum of 255 bytes.
     * @param padding The size of a block, 0 to 16 777 216 bytes.
     * @return The sealed data. With no padding, it has 6527 bytes more than
     *   the data.
     * @throws PQSealException with [PQSealError.DATA_TOO_LARGE] if the data
     *   with the padding is too large, if the context is too large, or if
     *   the size of a block is not in its range.
     */
    public suspend fun seal(
        data: ByteArray, id: String, recipientPublicKey: ByteArray, context: ByteArray = ByteArray(0), padding: Int = 0,
    ): ByteArray = seal(data, id, recipientPublicKey, Hardware.standard, context, padding)

    /**
     * Signs the data one time and encrypts it one time, for a list of 1 to
     * 255 recipients.
     *
     * The results are one body and one slot for each recipient, in the
     * sequence of the list. A recipient needs the body and its own slot. Thus
     * you can send the body one time. The slot of a recipient, then the
     * body, is sealed data that [open] accepts.
     *
     * Each recipient can make sure that the data came from this identity and
     * that it is one of the recipients. A recipient learns the number of
     * recipients. It does not learn their public keys.
     *
     * The function uses the private keys one time, for each number of
     * recipients. See [seal] with one recipient for the context and the
     * padding.
     *
     * @return The body and the slots. With no padding, the body has 4780
     *   bytes and 32 bytes for each recipient more than the data. A slot has
     *   1715 bytes.
     * @throws PQSealException with [PQSealError.INVALID_PUBLIC_KEY] if the
     *   list is empty or if a public key has an incorrect format, or with
     *   [PQSealError.DATA_TOO_LARGE] if the list has more than 255 public
     *   keys, if the data with the padding is too large, if the context is
     *   too large, or if the size of a block is not in its range.
     */
    public suspend fun seal(
        data: ByteArray,
        id: String,
        recipientPublicKeys: List<ByteArray>,
        context: ByteArray = ByteArray(0),
        padding: Int = 0,
    ): PQSealSealed = seal(data, id, recipientPublicKeys, Hardware.standard, context, padding)

    /**
     * Decrypts the sealed data with the private keys of the identity, then
     * verifies the signature with the public key of the sender.
     *
     * The library examines the format of the sealed data before it uses the
     * private keys. Thus the system does not ask the user to approve the
     * opening of sealed data with an incorrect format.
     *
     * @param context The context that the sender gave to [seal].
     * @throws PQSealException with [PQSealError.INVALID_CIPHERTEXT] if the
     *   decryption fails, or with [PQSealError.INVALID_SIGNATURE] if the data
     *   did not come from the sender, if it is not for this identity, or if
     *   the context is different.
     */
    public suspend fun open(
        sealed: ByteArray, id: String, senderPublicKey: ByteArray, context: ByteArray = ByteArray(0),
    ): ByteArray = open(sealed, id, listOf(senderPublicKey), Hardware.standard, context).data

    /**
     * Decrypts the sealed data with the private keys of the identity, then
     * verifies the signature with the public key of one of the senders.
     *
     * Use this function when the data can come from more than one sender.
     * The sealed data contains the fingerprint of the public key of its
     * sender. The function decrypts one time, finds the sender with this
     * fingerprint in the list, and verifies the signature with the public
     * key of that sender.
     *
     * @param context The context that the sender gave to [seal].
     * @return The data, and the public key of the sender from the list.
     * @throws PQSealException with [PQSealError.INVALID_PUBLIC_KEY] if a
     *   public key in the list has an incorrect format, with
     *   [PQSealError.INVALID_CIPHERTEXT] if the decryption fails, or with
     *   [PQSealError.INVALID_SIGNATURE] if the sender is not in the list, if
     *   the signature is not valid, if the data is not for this identity, or
     *   if the context is different.
     */
    public suspend fun open(
        sealed: ByteArray, id: String, senderPublicKeys: List<ByteArray>, context: ByteArray = ByteArray(0),
    ): PQSealOpened = open(sealed, id, senderPublicKeys, Hardware.standard, context)

    /**
     * Opens a body from [seal] for a list of recipients, with the slot of
     * this identity.
     *
     * The function is the same as [open] for the slot, then the body, and it
     * throws the same errors. A slot does not open a different body, and it
     * does not open for a different identity.
     *
     * @return The data, and the public key of the sender from the list.
     */
    public suspend fun open(
        body: ByteArray,
        slot: ByteArray,
        id: String,
        senderPublicKeys: List<ByteArray>,
        context: ByteArray = ByteArray(0),
    ): PQSealOpened = open(body, slot, id, senderPublicKeys, Hardware.standard, context)

    // Text

    /** Signs the text. The library signs the UTF-8 bytes of the text. See [sign] for the context. */
    public suspend fun signText(text: String, id: String, context: ByteArray = ByteArray(0)): ByteArray =
        sign(text.toByteArray(Charsets.UTF_8), id, context)

    /** Tells if the signature is correct for the text, the public key and the context. */
    public fun verifyText(
        signature: ByteArray, text: String, publicKey: ByteArray, context: ByteArray = ByteArray(0),
    ): Boolean = verify(signature, text.toByteArray(Charsets.UTF_8), publicKey, context)

    /** Encrypts the text for the owner of the public key. */
    public fun encryptText(text: String, publicKey: ByteArray): ByteArray =
        encrypt(text.toByteArray(Charsets.UTF_8), publicKey)

    /**
     * Decrypts the ciphertext and returns the text.
     *
     * @throws PQSealException with [PQSealError.INVALID_TEXT] if the data is not
     *   UTF-8 text.
     */
    public suspend fun decryptText(ciphertext: ByteArray, id: String): String = text(decrypt(ciphertext, id))

    /**
     * Signs the text, then encrypts the signature and the text for the
     * recipient. See [seal] for the context and the padding.
     */
    public suspend fun sealText(
        text: String, id: String, recipientPublicKey: ByteArray, context: ByteArray = ByteArray(0), padding: Int = 0,
    ): ByteArray = seal(text.toByteArray(Charsets.UTF_8), id, recipientPublicKey, context, padding)

    /**
     * Decrypts the sealed data, verifies the signature and returns the text.
     *
     * @param context The context that the sender gave to [sealText].
     * @throws PQSealException with [PQSealError.INVALID_TEXT] if the data is not
     *   UTF-8 text.
     */
    public suspend fun openText(
        sealed: ByteArray, id: String, senderPublicKey: ByteArray, context: ByteArray = ByteArray(0),
    ): String = text(open(sealed, id, senderPublicKey, context))

    // Internal functions

    /** Only one thread at a time makes or deletes an identity. */
    private val identityLock = Any()

    // The public functions call these functions with the standard hardware.
    // The tests on an emulator call them with different hardware. Thus the
    // tests examine the same steps.

    // The functions below examine the inputs that are not secret before they
    // get the private keys. Thus an incorrect input is the first error, and
    // the system does not ask the user to approve an operation that cannot be
    // correct.

    internal suspend fun sign(
        data: ByteArray, id: String, hardware: Hardware, context: ByteArray = ByteArray(0),
    ): ByteArray {
        validate(id)
        Operations.requireContext(context)
        return withPrivateKeys(id, hardware = hardware) { keys -> keys.sign(data, context) }
    }

    internal suspend fun decrypt(ciphertext: ByteArray, id: String, hardware: Hardware): ByteArray {
        validate(id)
        val message = EncryptedMessage.parse(ciphertext, Format.Kind.CIPHERTEXT)
        return withPrivateKeys(id, hardware = hardware) { keys -> keys.decrypt(message, Format.Purpose.ENCRYPT) }
    }

    internal suspend fun seal(
        data: ByteArray,
        id: String,
        recipientPublicKey: ByteArray,
        hardware: Hardware,
        context: ByteArray = ByteArray(0),
        padding: Int = 0,
    ): ByteArray {
        val sealed = seal(data, id, listOf(recipientPublicKey), hardware, context, padding)
        return Format.concat(sealed.slots[0], sealed.body)
    }

    internal suspend fun seal(
        data: ByteArray,
        id: String,
        recipientPublicKeys: List<ByteArray>,
        hardware: Hardware,
        context: ByteArray = ByteArray(0),
        padding: Int = 0,
    ): PQSealSealed {
        validate(id)
        // The public keys are examined first. Then an empty list and an
        // incorrect public key give the same error.
        val recipients = recipientPublicKeys.map { PublicKeys.parse(it) }
        Operations.paddedSizeForSeal(data.size, recipients.size, context, padding)
        return withPrivateKeys(id, hardware = hardware) { keys -> keys.seal(data, recipients, context, padding) }
    }

    internal suspend fun open(
        sealed: ByteArray, id: String, senderPublicKey: ByteArray, hardware: Hardware, context: ByteArray = ByteArray(0),
    ): ByteArray = open(sealed, id, listOf(senderPublicKey), hardware, context).data

    internal suspend fun open(
        sealed: ByteArray,
        id: String,
        senderPublicKeys: List<ByteArray>,
        hardware: Hardware,
        context: ByteArray = ByteArray(0),
    ): PQSealOpened {
        validate(id)
        val senders = senderPublicKeys.map { PublicKeys.parse(it) }
        return open(SealedMessage.parse(sealed), id, senders, hardware, context)
    }

    internal suspend fun open(
        body: ByteArray,
        slot: ByteArray,
        id: String,
        senderPublicKeys: List<ByteArray>,
        hardware: Hardware,
        context: ByteArray = ByteArray(0),
    ): PQSealOpened {
        validate(id)
        val senders = senderPublicKeys.map { PublicKeys.parse(it) }
        return open(SealedMessage.parse(body, slot), id, senders, hardware, context)
    }

    private suspend fun open(
        message: SealedMessage, id: String, senders: List<PublicKeys>, hardware: Hardware, context: ByteArray,
    ): PQSealOpened = withPrivateKeys(id, hardware = hardware) { keys ->
        val (data, sender) = keys.open(message, senders, context)
        PQSealOpened(data, sender.raw.copyOf())
    }

    /** Throws `DATA_TOO_LARGE` if the data is too large for `encrypt` and `seal`. */
    private fun requireSize(data: ByteArray) {
        if (data.size > Format.MAXIMUM_DATA_SIZE) {
            throw PQSealException(PQSealError.DATA_TOO_LARGE)
        }
    }

    internal suspend fun createIdentity(id: String, userPresence: Boolean, hardware: Hardware): ByteArray {
        validate(id)
        return Platform.background {
            val context = Platform.unlockedContext()
            val store = IdentityStore(context)
            synchronized(identityLock) {
                // Do not make keys if the identifier is in use.
                if (store.contains(id)) throw PQSealException(PQSealError.IDENTITY_EXISTS)
                if (userPresence && !Platform.isDeviceSecure(context)) {
                    throw PQSealException(PQSealError.DEVICE_LOCK_NOT_SET)
                }
                val record = KeystoreKeys.create(id, userPresence, hardware)
                try {
                    store.add(record, id)
                } catch (e: Exception) {
                    KeystoreKeys.delete(id, hardware)
                    throw e
                }
                record.publicKey
            }
        }
    }

    internal fun protection(id: String, hardware: Hardware): PQSealKeyProtection {
        validate(id)
        IdentityStore(Platform.unlockedContext()).read(id)
        val levels = KeystoreKeys.securityLevels(id, hardware).map {
            when (it) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> PQSealProtection.STRONGBOX
                // The level "unknown secure" is a minimum of the trusted
                // execution environment.
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
                KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE,
                -> PQSealProtection.TRUSTED_ENVIRONMENT
                // Only the tests of the library can make such a key.
                else -> throw PQSealException(PQSealError.HARDWARE_NOT_AVAILABLE)
            }
        }
        return PQSealKeyProtection(
            mldsa = levels[0],
            ecdsa = levels[1],
            mlkem = if (levels[2] == PQSealProtection.STRONGBOX) {
                PQSealProtection.SOFTWARE_WRAPPED_BY_STRONGBOX
            } else {
                PQSealProtection.SOFTWARE_WRAPPED_BY_TRUSTED_ENVIRONMENT
            },
            ecdh = levels[3],
        )
    }

    internal fun deleteIdentity(id: String, hardware: Hardware) {
        validate(id)
        val store = IdentityStore(Platform.unlockedContext())
        synchronized(identityLock) {
            store.delete(id)
            KeystoreKeys.delete(id, hardware)
        }
    }

    /**
     * Gets the private keys of the identity and does the operation on a
     * background thread.
     *
     * The function makes sure that the record of the identity agrees with
     * the keys in the Android Keystore. Then, for an identity with user
     * presence, it shows the system prompt before the operation. The tests
     * set [interactionAllowed] to false. Then the function shows no prompt.
     *
     * The function does not delete or replace keys if it fails.
     */
    internal suspend fun <T> withPrivateKeys(
        id: String,
        interactionAllowed: Boolean = true,
        hardware: Hardware = Hardware.standard,
        operation: (PrivateKeys) -> T,
    ): T {
        validate(id)
        return Platform.background {
            val context = Platform.unlockedContext()
            val record = IdentityStore(context).read(id)
            val keys = KeystoreKeys(id, record, hardware)
            if (record.userPresence && interactionAllowed) {
                UserPresence.confirm(context)
            }
            operation(keys)
        }
    }

    /**
     * An identifier has 1 to 64 characters. The permitted characters are
     * ASCII letters, digits, `.`, `_` and `-`.
     */
    internal fun validate(id: String) {
        val permitted = id.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '.' || it == '_' || it == '-' }
        if (!permitted || id.length !in 1..64) {
            throw PQSealException(PQSealError.INVALID_ID)
        }
    }

    /** Changes UTF-8 bytes into text. Throws `INVALID_TEXT` if the bytes are not UTF-8. */
    internal fun text(data: ByteArray): String = try {
        Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(data))
            .toString()
    } catch (e: CharacterCodingException) {
        throw PQSealException(PQSealError.INVALID_TEXT)
    }
}
