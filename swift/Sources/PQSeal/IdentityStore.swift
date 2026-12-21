import Foundation
import Security
import os

/// Keeps the records of the identities in the keychain.
///
/// The records contain private keys that only the Secure Enclave of this
/// device can use. The keychain items stay on this device. They are
/// available after the first unlock of the device.
///
/// The store of an app always uses the data protection keychain. On macOS,
/// an app needs a keychain entitlement for this keychain. Without the
/// entitlement, the store gives `PQSealError.hardwareFailure` when it adds a
/// record. It does not use a different keychain as a replacement.
struct IdentityStore: Sendable {
    enum Keychain: Sendable {
        /// The data protection keychain.
        case dataProtection
        /// The file-based keychain of macOS. Only the tests of the library
        /// use it.
        case file
    }

    /// The store of the app. It uses the keychain access group that the app
    /// set, if there is one.
    static var standard: IdentityStore {
        IdentityStore(service: "pqseal.identity", accessGroup: PQSeal.keychainAccessGroup)
    }

    let service: String
    let keychain: Keychain
    /// The keychain access group of the records. If the value is `nil`,
    /// the system uses the default access group of the app.
    let accessGroup: String?

    init(service: String, keychain: Keychain = IdentityStore.defaultKeychain, accessGroup: String? = nil) {
        self.service = service
        self.keychain = keychain
        self.accessGroup = accessGroup
    }

    /// The keychain of a new store: the data protection keychain.
    static var defaultKeychain: Keychain {
        #if DEBUG && os(macOS)
            if fileKeychainForTests.withLock({ $0 }) {
                return .file
            }
        #endif
        return .dataProtection
    }

    #if DEBUG && os(macOS)
        private static let fileKeychainForTests = OSAllocatedUnfairLock(initialState: false)

        /// Makes the new stores use the file-based keychain of macOS.
        ///
        /// Only the tests of the library call this function. The command
        /// `swift test` makes a program without a keychain entitlement, and
        /// such a program cannot use the data protection keychain. A release
        /// build does not contain this function.
        static func useFileKeychainForTests() {
            fileKeychainForTests.withLock { $0 = true }
        }
    #endif

    /// Adds a record. Gives `PQSealError.identityExists` if the identifier is
    /// in use.
    func add(_ record: IdentityRecord, id: String) throws {
        let data: Data
        do {
            data = try PropertyListEncoder().encode(record)
        } catch {
            throw PQSealError.hardwareFailure
        }
        var attributes = query(id: id)
        attributes[kSecValueData as String] = data
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        switch SecItemAdd(attributes as CFDictionary, nil) {
        case errSecSuccess: return
        case errSecDuplicateItem: throw PQSealError.identityExists
        case errSecInteractionNotAllowed: throw PQSealError.identityLocked
        // This includes errSecMissingEntitlement: an app on macOS without a
        // keychain entitlement.
        default: throw PQSealError.hardwareFailure
        }
    }

    /// Gets a record. Gives `PQSealError.identityNotFound` if there is no
    /// record for the identifier. Gives `PQSealError.identityInvalid` if the
    /// record is damaged.
    func read(id: String) throws -> IdentityRecord {
        var attributes = query(id: id)
        attributes[kSecReturnData as String] = true
        attributes[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        switch SecItemCopyMatching(attributes as CFDictionary, &result) {
        case errSecSuccess: break
        case errSecItemNotFound: throw PQSealError.identityNotFound
        case errSecInteractionNotAllowed: throw PQSealError.identityLocked
        default: throw PQSealError.hardwareFailure
        }
        guard let data = result as? Data,
            let record = try? PropertyListDecoder().decode(IdentityRecord.self, from: data)
        else {
            // The item exists, but its content is not a record.
            throw PQSealError.identityInvalid
        }
        return record
    }

    /// Tells if a record exists for the identifier.
    func contains(id: String) throws -> Bool {
        var attributes = query(id: id)
        attributes[kSecMatchLimit as String] = kSecMatchLimitOne
        switch SecItemCopyMatching(attributes as CFDictionary, nil) {
        case errSecSuccess, errSecInteractionNotAllowed: return true
        case errSecItemNotFound: return false
        default: throw PQSealError.hardwareFailure
        }
    }

    /// Returns the identifiers of all the records, in alphabetical order.
    func ids() throws -> [String] {
        var attributes = query(id: nil)
        attributes[kSecReturnAttributes as String] = true
        attributes[kSecMatchLimit as String] = kSecMatchLimitAll
        var result: CFTypeRef?
        switch SecItemCopyMatching(attributes as CFDictionary, &result) {
        case errSecSuccess: break
        case errSecItemNotFound: return []
        case errSecInteractionNotAllowed: throw PQSealError.identityLocked
        default: throw PQSealError.hardwareFailure
        }
        guard let items = result as? [[String: Any]] else {
            throw PQSealError.hardwareFailure
        }
        return items.compactMap { $0[kSecAttrAccount as String] as? String }.sorted()
    }

    /// Deletes a record. Does nothing if there is no record for the
    /// identifier.
    func delete(id: String) throws {
        let status = SecItemDelete(query(id: id) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw PQSealError.hardwareFailure
        }
    }

    /// The attributes that find the record of an identifier. Without an
    /// identifier, they find all the records of the store.
    func query(id: String?) -> [String: Any] {
        var attributes: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrSynchronizable as String: false,
        ]
        if let id {
            attributes[kSecAttrAccount as String] = id
        }
        if keychain == .dataProtection {
            attributes[kSecUseDataProtectionKeychain as String] = true
            // Only the data protection keychain has access groups.
            if let accessGroup, !accessGroup.isEmpty {
                attributes[kSecAttrAccessGroup as String] = accessGroup
            }
        }
        return attributes
    }
}
