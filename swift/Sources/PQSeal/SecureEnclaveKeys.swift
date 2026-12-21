import CryptoKit
import CryptoTokenKit
import Foundation
import LocalAuthentication
import Security
import os

/// The data that the library keeps for one identity.
///
/// The four `...Key` fields are the encrypted private keys from the Secure
/// Enclave. Only the Secure Enclave of this device can use them. Each field
/// starts with one byte that tells the type of the key: see `KeyType`.
struct IdentityRecord: Codable {
    /// The version of this record. It is not the version of the formats
    /// that go out of the device.
    static let currentVersion = 2

    var formatVersion = IdentityRecord.currentVersion
    var userPresence: Bool
    var mldsaKey: Data
    var ecdsaKey: Data
    var mlkemKey: Data
    var ecdhKey: Data
    var publicKey: Data
}

/// The type of a private key in a record. The value is the first byte of
/// the field of the key.
///
/// The library examines this byte before it gives the key to CryptoKit. On
/// macOS 26, CryptoKit stops the program if it gets an ML-DSA-87 key as an
/// ML-KEM-1024 key. Damaged data in the keychain can contain the keys in a
/// different sequence.
enum KeyType: UInt8 {
    case mldsa = 1
    case ecdsa = 2
    case mlkem = 3
    case ecdh = 4

    /// Returns the field for a record: the type, then the key.
    func field(_ key: Data) -> Data {
        Data([rawValue]) + key
    }

    /// Returns the key from a field of a record. Gives
    /// `PQSealError.identityInvalid` if the field has a different type.
    func key(from field: Data) throws -> Data {
        guard field.first == rawValue else {
            throw PQSealError.identityInvalid
        }
        return Data(field.dropFirst())
    }
}

/// Private keys in the Secure Enclave.
struct SecureEnclaveKeys: PrivateKeys {
    private let mldsa: SecureEnclave.MLDSA87.PrivateKey
    private let ecdsa: SecureEnclave.P256.Signing.PrivateKey
    private let mlkem: SecureEnclave.MLKEM1024.PrivateKey
    private let ecdh: SecureEnclave.P256.KeyAgreement.PrivateKey
    let publicKeys: PublicKeys

    /// Tells if the Secure Enclave of this device can make the keys of an
    /// identity.
    ///
    /// CryptoKit tells only if the device has a Secure Enclave. It does not
    /// tell if the Secure Enclave has the post-quantum algorithms. Thus the
    /// function makes one ML-KEM-1024 key and one ML-DSA-87 key. The device
    /// does not keep these keys. After the first success, the function does
    /// not make keys again.
    static var isAvailable: Bool {
        guard SecureEnclave.isAvailable else { return false }
        if postQuantumKeysWork.withLock({ $0 }) { return true }
        do {
            let access = try accessControl(userPresence: false)
            _ = try SecureEnclave.MLKEM1024.PrivateKey(accessControl: access)
            _ = try SecureEnclave.MLDSA87.PrivateKey(accessControl: access)
        } catch {
            // Before the first unlock, the Secure Enclave makes no keys.
            // Then the function cannot do the test. It does not say that
            // the hardware is absent.
            return pqsealError(error) == .identityLocked
        }
        postQuantumKeysWork.withLock { $0 = true }
        return true
    }

    private static let postQuantumKeysWork = OSAllocatedUnfairLock(initialState: false)

    /// Makes four new private keys in the Secure Enclave and returns the
    /// record to keep.
    static func create(userPresence: Bool) throws -> IdentityRecord {
        guard isAvailable else {
            throw PQSealError.hardwareNotAvailable
        }
        if userPresence {
            // User presence needs a passcode or a password on the device.
            var error: NSError?
            guard LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
                throw PQSealError.deviceLockNotSet
            }
        }
        let access = try accessControl(userPresence: userPresence)
        do {
            let mldsa = try SecureEnclave.MLDSA87.PrivateKey(accessControl: access)
            let ecdsa = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
            let mlkem = try SecureEnclave.MLKEM1024.PrivateKey(accessControl: access)
            let ecdh = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
            return IdentityRecord(
                userPresence: userPresence,
                mldsaKey: KeyType.mldsa.field(mldsa.dataRepresentation),
                ecdsaKey: KeyType.ecdsa.field(ecdsa.dataRepresentation),
                mlkemKey: KeyType.mlkem.field(mlkem.dataRepresentation),
                ecdhKey: KeyType.ecdh.field(ecdh.dataRepresentation),
                publicKey: PublicKeys.encode(
                    mldsa: mldsa.publicKey, ecdsa: ecdsa.publicKey, mlkem: mlkem.publicKey, ecdh: ecdh.publicKey))
        } catch {
            throw SecureEnclaveKeys.pqsealError(error)
        }
    }

    /// Gets the private keys of a record.
    ///
    /// If `interactionAllowed` is false, the system does not show a prompt.
    /// Then an operation that needs the approval of the user fails.
    init(record: IdentityRecord, interactionAllowed: Bool = true) throws {
        // One context for the four keys. Thus the user approves one time
        // for one operation.
        let context = LAContext()
        context.interactionNotAllowed = !interactionAllowed
        if let reason = PQSeal.userPresenceReason, !reason.isEmpty {
            // The system prompt shows this text.
            context.localizedReason = reason
        }
        // This library cannot read a record of a different version.
        guard record.formatVersion == IdentityRecord.currentVersion else {
            throw PQSealError.identityInvalid
        }
        do {
            mldsa = try SecureEnclave.MLDSA87.PrivateKey(
                dataRepresentation: try KeyType.mldsa.key(from: record.mldsaKey), authenticationContext: context)
            ecdsa = try SecureEnclave.P256.Signing.PrivateKey(
                dataRepresentation: try KeyType.ecdsa.key(from: record.ecdsaKey), authenticationContext: context)
            mlkem = try SecureEnclave.MLKEM1024.PrivateKey(
                dataRepresentation: try KeyType.mlkem.key(from: record.mlkemKey), authenticationContext: context)
            ecdh = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                dataRepresentation: try KeyType.ecdh.key(from: record.ecdhKey), authenticationContext: context)
        } catch {
            throw SecureEnclaveKeys.loadError(error)
        }
        // The public key in the record must be the public key of the four
        // keys in the Secure Enclave. If not, the record is damaged, and
        // the signatures of this identity would not be valid for the public
        // key that the other persons have.
        let fromHardware = PublicKeys.encode(
            mldsa: mldsa.publicKey, ecdsa: ecdsa.publicKey, mlkem: mlkem.publicKey, ecdh: ecdh.publicKey)
        guard fromHardware == record.publicKey, let publicKeys = try? PublicKeys(fromHardware) else {
            throw PQSealError.identityInvalid
        }
        self.publicKeys = publicKeys
    }

    /// Changes an error from the load of a key into an error of the library.
    ///
    /// If the system tells that the data of the key is damaged, the identity
    /// cannot work again: the result is `PQSealError.identityInvalid`. For all
    /// other errors, the library does not know if the cause is permanent.
    static func loadError(_ error: Error) -> PQSealError {
        let systemError = error as NSError
        if systemError.domain == TKErrorDomain, systemError.code == TKError.Code.corruptedData.rawValue {
            return .identityInvalid
        }
        return pqsealError(error)
    }

    /// Without user presence, the keys work after the first unlock of the
    /// device, also while the device is locked. With user presence, each
    /// use needs biometrics or the passcode.
    private static func accessControl(userPresence: Bool) throws -> SecAccessControl {
        let protection =
            userPresence ? kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly : kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let flags: SecAccessControlCreateFlags = userPresence ? [.privateKeyUsage, .userPresence] : [.privateKeyUsage]
        guard let access = SecAccessControlCreateWithFlags(nil, protection, flags, nil) else {
            throw PQSealError.hardwareFailure
        }
        return access
    }

    /// Changes an error of the system into an error of the library.
    static func pqsealError(_ error: Error) -> PQSealError {
        if let error = error as? PQSealError {
            return error
        }
        let systemError = error as NSError
        if systemError.domain == LAError.errorDomain {
            return .userAuthenticationFailed
        }
        if systemError.domain == NSOSStatusErrorDomain {
            switch OSStatus(systemError.code) {
            case errSecUserCanceled, errSecAuthFailed: return .userAuthenticationFailed
            case errSecInteractionNotAllowed: return .identityLocked
            default: break
            }
        }
        return .hardwareFailure
    }

    func mldsaSignature(for message: Data) throws -> Data {
        do { return try mldsa.signature(for: message) } catch { throw SecureEnclaveKeys.pqsealError(error) }
    }

    func ecdsaSignature(for message: Data) throws -> Data {
        do { return try ecdsa.signature(for: message).rawRepresentation } catch {
            throw SecureEnclaveKeys.pqsealError(error)
        }
    }

    func ecdhSecret(with publicKey: P256.KeyAgreement.PublicKey) throws -> SharedSecret {
        do { return try ecdh.sharedSecretFromKeyAgreement(with: publicKey) } catch {
            throw SecureEnclaveKeys.pqsealError(error)
        }
    }

    func mlkemSecret(from ciphertext: Data) throws -> SymmetricKey {
        do { return try mlkem.decapsulate(ciphertext) } catch { throw SecureEnclaveKeys.pqsealError(error) }
    }
}
