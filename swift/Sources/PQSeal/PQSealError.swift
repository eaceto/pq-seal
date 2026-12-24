/// The errors that the library gives.
public enum PQSealError: Error, Equatable, Sendable {
    /// The device does not have the necessary secure hardware.
    case hardwareNotAvailable
    /// The device has no passcode or password. An identity with user
    /// presence needs one.
    case deviceLockNotSet
    /// The identifier is empty, too long, or contains a character that is
    /// not permitted.
    case invalidId
    /// An identity with this identifier exists.
    case identityExists
    /// No identity has this identifier.
    case identityNotFound
    /// The private keys are not available at this time. This occurs before
    /// the first unlock after the device started.
    case identityLocked
    /// The identity cannot work again on this device. A private key is
    /// absent or permanently not valid, or the data of the identity is
    /// damaged. Delete the identity and make a new one. The library does
    /// not delete the identity.
    case identityInvalid
    /// The user did not approve the operation, or the approval failed.
    case userAuthenticationFailed
    /// The public key has an incorrect format.
    case invalidPublicKey
    /// The data for `encrypt` or `seal` has more than 16 777 216 bytes
    /// (16 MiB). This is also the error if a context has more than 255
    /// bytes, if `seal` gets more than 255 recipients, or if the size of a
    /// block for the padding is not correct.
    case dataTooLarge
    /// The decryption failed. The library gives the same error for all
    /// causes.
    case invalidCiphertext
    /// The sealed data did not come from the expected sender, it is not for
    /// this identity, or the context is different.
    case invalidSignature
    /// The decrypted data is not UTF-8 text.
    case invalidText
    /// The secure hardware or the keychain gave an error, and the library
    /// does not know if the cause is permanent. On macOS, this is also the
    /// error if the app has no keychain entitlement.
    case hardwareFailure
}
