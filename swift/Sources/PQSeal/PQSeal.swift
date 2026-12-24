import CryptoKit
import Foundation
import os

/// Signs, verifies, encrypts and decrypts data with hybrid post-quantum
/// keys. The private keys stay in the Secure Enclave of the device.
///
/// An identity has an identifier and four private keys. Make an identity
/// with ``createIdentity(id:userPresence:)``. Give its public key to the
/// persons who verify your signatures or encrypt data for you.
///
/// The library uses one fixed set of algorithms:
///
/// - Signatures: ML-DSA-87 and ECDSA P-256. A signature is valid only if
///   the two parts are valid.
/// - Encryption: ML-KEM-1024 and ECDH P-256, then AES-256-GCM.
///
/// All functions give errors of the type ``PQSealError``.
///
/// Only ``deleteIdentity(id:)`` deletes an identity. A function that fails
/// does not delete or replace keys. If a function gives
/// ``PQSealError/identityInvalid``, the identity cannot work again: delete it
/// and make a new one.
public enum PQSeal {

    // MARK: - Identities

    /// Tells if this device has the necessary secure hardware: a Secure
    /// Enclave that can make the four keys of an identity.
    ///
    /// The first call makes two test keys in the Secure Enclave, and the
    /// device does not keep them. Thus the first call can be slow.
    public static var isAvailable: Bool {
        SecureEnclaveKeys.isAvailable
    }

    /// The text that the system prompt for user presence shows. It tells the
    /// user the reason for the approval.
    ///
    /// The default value is `nil`, and then the system shows its own text.
    /// Set this value one time, when the app starts. On iOS, the prompt for
    /// Face ID shows the text of `NSFaceIDUsageDescription` and not this
    /// text.
    public static var userPresenceReason: String? {
        get { settings.withLock { $0.userPresenceReason } }
        set { settings.withLock { $0.userPresenceReason = newValue } }
    }

    /// The keychain access group for the identities.
    ///
    /// The default value is `nil`, and then only this app can use its
    /// identities. Set a keychain access group that the app and its app
    /// extensions have in their entitlements, and they use the same
    /// identities. Set this value one time, when the app or the extension
    /// starts, before all other functions. An identity stays in the access
    /// group in which the library made it.
    public static var keychainAccessGroup: String? {
        get { settings.withLock { $0.keychainAccessGroup } }
        set { settings.withLock { $0.keychainAccessGroup = newValue } }
    }

    private struct Settings: Sendable {
        var userPresenceReason: String?
        var keychainAccessGroup: String?
    }

    private static let settings = OSAllocatedUnfairLock(initialState: Settings())

    /// Makes a new identity and returns its public key.
    ///
    /// The private keys stay in the secure hardware. You cannot move them
    /// to a different device.
    ///
    /// If `userPresence` is false, the private keys work after the first
    /// unlock of the device, also while the device is locked. If
    /// `userPresence` is true, each use of the private keys needs the
    /// approval of the user, with biometrics or the passcode.
    ///
    /// On macOS, the app must have a keychain entitlement. Without it, the
    /// function gives ``PQSealError/hardwareFailure``.
    ///
    /// - Parameters:
    ///   - id: The identifier of the identity. It has 1 to 64 characters.
    ///     The permitted characters are letters, digits, `.`, `_` and `-`.
    ///   - userPresence: Set to true if each use needs the approval of the
    ///     user.
    /// - Returns: The public key of the identity.
    /// - Throws: ``PQSealError/identityExists`` if the identifier is in use.
    @discardableResult
    public static func createIdentity(id: String, userPresence: Bool = false) async throws -> Data {
        try await createIdentity(id: id, userPresence: userPresence, store: .standard)
    }

    /// Returns the public key of an identity.
    ///
    /// The function reads the public key that the library keeps. It does
    /// not use the Secure Enclave.
    ///
    /// - Throws: ``PQSealError/identityNotFound`` if the identity does not
    ///   exist.
    public static func publicKey(id: String) throws -> Data {
        try publicKey(id: id, store: .standard)
    }

    /// Tells where the device keeps each private key of an identity.
    ///
    /// The function gets the keys from the Secure Enclave, but it does not
    /// use them. Thus it needs no approval of the user.
    ///
    /// - Throws: ``PQSealError/identityNotFound`` if the identity does not
    ///   exist, and ``PQSealError/identityInvalid`` if the identity cannot
    ///   work again.
    public static func protection(id: String) throws -> PQSealKeyProtection {
        try protection(id: id, store: .standard)
    }

    /// Returns the identifiers of the identities that the library keeps,
    /// in alphabetical order.
    ///
    /// The list includes the identities that give
    /// ``PQSealError/identityInvalid``. The function does not use the
    /// Secure Enclave. With ``keychainAccessGroup``, the list has only the
    /// identities of that group.
    ///
    /// - Throws: ``PQSealError/identityLocked`` if the device started and
    ///   the user did not unlock it.
    public static func identities() throws -> [String] {
        try IdentityStore.standard.ids()
    }

    /// Returns the fingerprint of a public key: the SHA-512 hash of its
    /// bytes. The fingerprint has 64 bytes.
    ///
    /// Two persons can compare the fingerprints of a public key to make
    /// sure that they have the same public key. The fingerprint does not
    /// tell who owns the public key.
    ///
    /// - Throws: ``PQSealError/invalidPublicKey`` if the public key has an
    ///   incorrect format.
    public static func fingerprint(publicKey: Data) throws -> Data {
        try PublicKeys(publicKey).hash
    }

    /// Tells if the public key has a correct format.
    ///
    /// A correct format does not tell who owns the public key.
    public static func isValidPublicKey(_ publicKey: Data) -> Bool {
        (try? PublicKeys(publicKey)) != nil
    }

    /// Deletes an identity. You cannot get the private keys back.
    ///
    /// The function does nothing if the identity does not exist. It also
    /// deletes an identity that gives ``PQSealError/identityInvalid``.
    public static func deleteIdentity(id: String) throws {
        try deleteIdentity(id: id, store: .standard)
    }

    // MARK: - Signatures

    /// Signs the data with the private keys of the identity.
    ///
    /// The signature is valid only for the full public key of the identity.
    /// The data has no maximum size.
    ///
    /// A context tells the purpose of the data, for example
    /// `example.org/devices/1`. The signature includes the context, and
    /// the result does not contain it. The verification is correct only
    /// with the same context. Thus a signature for one purpose is not valid
    /// for a different purpose. An empty context is the same as no context.
    ///
    /// - Parameter context: The context. It has a maximum of 255 bytes.
    /// - Returns: The signature. It has 4693 bytes.
    /// - Throws: ``PQSealError/dataTooLarge`` if the context is too large.
    public static func sign(_ data: Data, id: String, context: Data = Data()) async throws -> Data {
        try validate(id: id)
        guard context.count <= Format.maximumContextSize else {
            throw PQSealError.dataTooLarge
        }
        return try await withPrivateKeys(id: id) { keys in
            try keys.sign(data, context: context)
        }
    }

    /// Tells if the signature is correct for the data, the public key and
    /// the context.
    ///
    /// The result is false if the signature or the public key has an
    /// incorrect format, or if the context has more than 255 bytes.
    ///
    /// - Parameter context: The context of the signature.
    public static func verify(_ signature: Data, data: Data, publicKey: Data, context: Data = Data()) -> Bool {
        guard let keys = try? PublicKeys(publicKey) else { return false }
        return keys.verify(signature, data: data, context: context)
    }

    // MARK: - Encryption

    /// Encrypts the data for the owner of the public key.
    ///
    /// This function does not show who sent the data. Use
    /// ``seal(_:id:recipientPublicKey:context:padding:)`` if the recipient must know the
    /// sender.
    ///
    /// - Parameter data: The data. It has a maximum of 16 777 216 bytes
    ///   (16 MiB).
    /// - Returns: The ciphertext. It has 1651 bytes more than the data.
    /// - Throws: ``PQSealError/dataTooLarge`` if the data is too large.
    public static func encrypt(_ data: Data, publicKey: Data) throws -> Data {
        let recipient = try PublicKeys(publicKey)
        guard data.count <= Format.maximumDataSize else {
            throw PQSealError.dataTooLarge
        }
        return try recipient.encrypt(.ciphertext, .encrypt, data)
    }

    /// Decrypts the ciphertext with the private keys of the identity.
    ///
    /// The library examines the format of the ciphertext before it uses the
    /// private keys. Thus the system does not ask the user to approve the
    /// decryption of a ciphertext with an incorrect format.
    ///
    /// - Throws: ``PQSealError/invalidCiphertext`` if the decryption fails.
    public static func decrypt(_ ciphertext: Data, id: String) async throws -> Data {
        try validate(id: id)
        let message = try EncryptedMessage(ciphertext, kind: .ciphertext)
        return try await withPrivateKeys(id: id) { keys in
            try keys.decrypt(message, .encrypt)
        }
    }

    // MARK: - Sealed data

    /// Signs the data with the private keys of the identity, then encrypts
    /// the signature and the data for the recipient.
    ///
    /// Only the recipient can read the data. The recipient can make sure
    /// that the data came from this identity.
    ///
    /// The result is the slot of the recipient, then the body: the two
    /// results of ``seal(_:id:recipientPublicKeys:context:padding:)`` for
    /// one recipient.
    ///
    /// - Parameters:
    ///   - data: The data. After the padding, it has a maximum of
    ///     16 777 216 bytes (16 MiB).
    ///   - context: The context. It has a maximum of 255 bytes. The
    ///     recipient must give the same context to open the data. See
    ///     ``sign(_:id:context:)``.
    ///   - padding: The size of a block. The library adds zero bytes to the
    ///     data before the encryption, until the size is a multiple of the
    ///     block. Data of 0 bytes to one block gets the size of one block.
    ///     Thus an observer knows only the number of blocks. A block of 0
    ///     or 1 gives no padding.
    /// - Returns: The sealed data. With no padding, it has 6527 bytes more
    ///   than the data.
    /// - Throws: ``PQSealError/dataTooLarge`` if the data, the context or
    ///   the block is too large.
    public static func seal(
        _ data: Data, id: String, recipientPublicKey: Data, context: Data = Data(), padding: Int = 0
    ) async throws -> Data {
        let (body, slots) = try await seal(
            data, id: id, recipientPublicKeys: [recipientPublicKey], context: context, padding: padding)
        return slots[0] + body
    }

    /// Signs the data one time and encrypts it one time, for a list of
    /// recipients.
    ///
    /// The results are one body and one slot for each recipient, in the
    /// sequence of the list. A recipient needs the body and its own slot.
    /// Thus the sender can send the body one time. A slot has 1715 bytes.
    /// The slot of a recipient, then the body, is sealed data that
    /// ``open(_:id:senderPublicKey:context:)`` accepts.
    ///
    /// Each recipient can make sure that the data came from this identity
    /// and that it is one of the recipients. A recipient learns the number
    /// of recipients. It does not learn their public keys.
    ///
    /// The identity uses its private keys one time, for each number of
    /// recipients.
    ///
    /// - Parameters:
    ///   - data: The data. After the padding, it has a maximum of
    ///     16 777 216 bytes (16 MiB).
    ///   - recipientPublicKeys: The public keys of 1 to 255 recipients.
    ///   - context: The context. It has a maximum of 255 bytes.
    ///   - padding: The size of a block. A block of 0 or 1 gives no
    ///     padding.
    /// - Returns: The body and the slots. With no padding, the body has
    ///   4780 bytes and 32 bytes for each recipient more than the data.
    /// - Throws: ``PQSealError/invalidPublicKey`` if the list is empty or
    ///   if a public key has an incorrect format.
    ///   ``PQSealError/dataTooLarge`` if the list has more than 255 public
    ///   keys, or if the data, the context or the block is too large.
    public static func seal(
        _ data: Data, id: String, recipientPublicKeys: [Data], context: Data = Data(), padding: Int = 0
    ) async throws -> (body: Data, slots: [Data]) {
        try validate(id: id)
        guard !recipientPublicKeys.isEmpty else {
            throw PQSealError.invalidPublicKey
        }
        let recipients = try recipientPublicKeys.map { try PublicKeys($0) }
        _ = try Operations.paddedSize(
            of: data.count, recipients: recipients.count, context: context, block: padding)
        return try await withPrivateKeys(id: id) { keys in
            try keys.seal(data, for: recipients, context: context, padding: padding)
        }
    }

    /// Decrypts the sealed data with the private keys of the identity, then
    /// verifies the signature with the public key of the sender.
    ///
    /// The library examines the format of the sealed data before it uses
    /// the private keys.
    ///
    /// - Parameter context: The context that the sender gave to `seal`.
    /// - Throws: ``PQSealError/invalidCiphertext`` if the decryption fails.
    ///   ``PQSealError/invalidSignature`` if the data did not come from the
    ///   sender, if it is not for this identity, or if the context is
    ///   different.
    public static func open(
        _ sealed: Data, id: String, senderPublicKey: Data, context: Data = Data()
    ) async throws -> Data {
        try await open(sealed, id: id, senderPublicKeys: [senderPublicKey], context: context).data
    }

    /// Decrypts the sealed data with the private keys of the identity, then
    /// verifies the signature with the public key of one of the senders.
    ///
    /// Use this function when the data can come from more than one sender.
    /// The sealed data contains the fingerprint of the public key of its
    /// sender. The function decrypts one time, finds the sender with this
    /// fingerprint in the list, and verifies the signature with the public
    /// key of that sender.
    ///
    /// - Parameter context: The context that the sender gave to `seal`.
    /// - Returns: The data, and the public key of the sender from the list.
    /// - Throws: ``PQSealError/invalidPublicKey`` if a public key in the
    ///   list has an incorrect format. ``PQSealError/invalidCiphertext`` if
    ///   the decryption fails. ``PQSealError/invalidSignature`` if the
    ///   sender is not in the list, if the signature is not valid, if the
    ///   data is not for this identity, or if the context is different.
    public static func open(
        _ sealed: Data, id: String, senderPublicKeys: [Data], context: Data = Data()
    ) async throws -> (data: Data, senderPublicKey: Data) {
        // Sealed data is a slot, then a body. A slot has a fixed size.
        try await open(
            body: sealed.dropFirst(Format.slotSize), slot: sealed.prefix(Format.slotSize), id: id,
            senderPublicKeys: senderPublicKeys, context: context)
    }

    /// Opens a body from ``seal(_:id:recipientPublicKeys:context:padding:)``
    /// with the slot of this identity.
    ///
    /// The function is the same as
    /// ``open(_:id:senderPublicKeys:context:)`` for the slot, then the
    /// body, and it gives the same errors. A slot does not open a different
    /// body. Thus keep each slot together with its body.
    ///
    /// - Returns: The data, and the public key of the sender from the list.
    public static func open(
        body: Data, slot: Data, id: String, senderPublicKeys: [Data], context: Data = Data()
    ) async throws -> (data: Data, senderPublicKey: Data) {
        try validate(id: id)
        let senders = try senderPublicKeys.map { try PublicKeys($0) }
        // Examine the sizes and the headers before the operations with the
        // private keys. Thus the system does not ask the user to approve
        // the opening of sealed data with an incorrect format.
        let message = try SealedMessage(body: body, slot: slot)
        return try await withPrivateKeys(id: id) { keys in
            let (data, sender) = try keys.open(message, from: senders, context: context)
            return (data, sender.raw)
        }
    }

    // MARK: - Text

    /// Signs the text. The library signs the UTF-8 bytes of the text.
    public static func signText(_ text: String, id: String, context: Data = Data()) async throws -> Data {
        try await sign(Data(text.utf8), id: id, context: context)
    }

    /// Tells if the signature is correct for the text, the public key and
    /// the context.
    public static func verifyText(
        _ signature: Data, text: String, publicKey: Data, context: Data = Data()
    ) -> Bool {
        verify(signature, data: Data(text.utf8), publicKey: publicKey, context: context)
    }

    /// Encrypts the text for the owner of the public key.
    public static func encryptText(_ text: String, publicKey: Data) throws -> Data {
        try encrypt(Data(text.utf8), publicKey: publicKey)
    }

    /// Decrypts the ciphertext and returns the text.
    ///
    /// - Throws: ``PQSealError/invalidText`` if the data is not UTF-8 text.
    public static func decryptText(_ ciphertext: Data, id: String) async throws -> String {
        try text(from: try await decrypt(ciphertext, id: id))
    }

    /// Signs the text, then encrypts the signature and the text for the
    /// recipient.
    public static func sealText(
        _ text: String, id: String, recipientPublicKey: Data, context: Data = Data(), padding: Int = 0
    ) async throws -> Data {
        try await seal(
            Data(text.utf8), id: id, recipientPublicKey: recipientPublicKey, context: context, padding: padding)
    }

    /// Decrypts the sealed data, verifies the signature and returns the
    /// text.
    ///
    /// - Throws: ``PQSealError/invalidText`` if the data is not UTF-8 text.
    public static func openText(
        _ sealed: Data, id: String, senderPublicKey: Data, context: Data = Data()
    ) async throws -> String {
        try text(from: try await open(sealed, id: id, senderPublicKey: senderPublicKey, context: context))
    }
}

// MARK: - Internal functions

extension PQSeal {
    static func createIdentity(id: String, userPresence: Bool, store: IdentityStore) async throws -> Data {
        try validate(id: id)
        return try await background {
            // Do not make keys if the identifier is in use.
            guard try !store.contains(id: id) else {
                throw PQSealError.identityExists
            }
            let record = try SecureEnclaveKeys.create(userPresence: userPresence)
            try store.add(record, id: id)
            return record.publicKey
        }
    }

    static func publicKey(id: String, store: IdentityStore) throws -> Data {
        try validate(id: id)
        return try store.read(id: id).publicKey
    }

    static func protection(id: String, store: IdentityStore) throws -> PQSealKeyProtection {
        try validate(id: id)
        // The four keys are keys of the Secure Enclave, or the load fails.
        do {
            _ = try SecureEnclaveKeys(record: try store.read(id: id), interactionAllowed: false)
        } catch {
            throw SecureEnclaveKeys.pqsealError(error)
        }
        return PQSealKeyProtection(
            mldsa: .secureEnclave, ecdsa: .secureEnclave, mlkem: .secureEnclave, ecdh: .secureEnclave)
    }

    static func deleteIdentity(id: String, store: IdentityStore) throws {
        try validate(id: id)
        try store.delete(id: id)
    }

    /// Gets the private keys of the identity and does the operation on a
    /// background queue. The secure hardware can be slow, and it can wait
    /// for the user.
    ///
    /// The tests set `interactionAllowed` to false. Then the system does
    /// not show a prompt.
    static func withPrivateKeys<Result: Sendable>(
        id: String, store: IdentityStore = .standard, interactionAllowed: Bool = true,
        _ operation: @escaping @Sendable (SecureEnclaveKeys) throws -> Result
    ) async throws -> Result {
        try validate(id: id)
        return try await background {
            let record = try store.read(id: id)
            let keys = try SecureEnclaveKeys(record: record, interactionAllowed: interactionAllowed)
            return try operation(keys)
        }
    }

    /// An identifier has 1 to 64 characters. The permitted characters are
    /// ASCII letters, digits, `.`, `_` and `-`.
    static func validate(id: String) throws {
        let permitted = id.utf8.allSatisfy { byte in
            switch byte {
            case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "A")...UInt8(ascii: "Z"),
                UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "."), UInt8(ascii: "_"), UInt8(ascii: "-"):
                return true
            default:
                return false
            }
        }
        guard permitted, (1...64).contains(id.utf8.count) else {
            throw PQSealError.invalidId
        }
    }

    static func text(from data: Data) throws -> String {
        guard let text = String(data: data, encoding: .utf8) else {
            throw PQSealError.invalidText
        }
        return text
    }

    /// Does the work on a background queue. All errors become `PQSealError`
    /// values.
    static func background<Result: Sendable>(
        _ work: @escaping @Sendable () throws -> Result
    ) async throws -> Result {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    continuation.resume(returning: try work())
                } catch {
                    continuation.resume(throwing: SecureEnclaveKeys.pqsealError(error))
                }
            }
        }
    }
}
