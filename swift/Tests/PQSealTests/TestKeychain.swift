import CryptoKit
import Foundation
import Security

@testable import PQSeal

/// Selects the keychain for the tests.
///
/// The command `swift test` makes a program without a keychain entitlement.
/// On macOS, such a program cannot use the data protection keychain. Then
/// the tests use the file-based keychain of the user. An app always uses the
/// data protection keychain.
enum TestKeychain {
    /// Tells if this program can use the data protection keychain.
    ///
    /// On iOS, the result is always true. On macOS, the only sure test is
    /// to add an item: a query for an item gives "not found" with and
    /// without the entitlement.
    static let dataProtectionIsAvailable: Bool = {
        #if os(macOS)
            let probe: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: "pqseal.probe",
                kSecAttrAccount as String: UUID().uuidString,
                kSecUseDataProtectionKeychain as String: true,
            ]
            var attributes = probe
            attributes[kSecValueData as String] = Data()
            let status = SecItemAdd(attributes as CFDictionary, nil)
            if status == errSecSuccess {
                SecItemDelete(probe as CFDictionary)
            }
            return status != errSecMissingEntitlement
        #else
            return true
        #endif
    }()

    /// Selects the keychain. Each suite that uses the keychain calls this
    /// function before its tests.
    static func prepare() {
        _ = selection
    }

    private static let selection: Void = {
        #if os(macOS)
            if !dataProtectionIsAvailable {
                IdentityStore.useFileKeychainForTests()
            }
        #endif
    }()
}

/// Private keys that keep a copy of each message that they sign.
final class RecordingKeys: PrivateKeys, @unchecked Sendable {
    private let keys: SoftwareKeys
    private(set) var messages: [Data] = []

    init(_ keys: SoftwareKeys) {
        self.keys = keys
    }

    var publicKeys: PublicKeys { keys.publicKeys }

    func mldsaSignature(for message: Data) throws -> Data {
        messages.append(message)
        return try keys.mldsaSignature(for: message)
    }

    func ecdsaSignature(for message: Data) throws -> Data {
        messages.append(message)
        return try keys.ecdsaSignature(for: message)
    }

    func ecdhSecret(with publicKey: P256.KeyAgreement.PublicKey) throws -> SharedSecret {
        try keys.ecdhSecret(with: publicKey)
    }

    func mlkemSecret(from ciphertext: Data) throws -> SymmetricKey {
        try keys.mlkemSecret(from: ciphertext)
    }

    func forget() {
        messages.removeAll()
    }
}
