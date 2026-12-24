import CryptoKit
import Foundation
import Security
import Testing

@testable import PQSeal

/// Tests of the public functions with private keys in the Secure Enclave of
/// this computer. The tests keep the identities in the keychain and delete
/// them at the end.
///
/// The tests do not run on a computer without a Secure Enclave.
@Suite("Identities in the Secure Enclave", .serialized, .enabled(if: SecureEnclave.isAvailable))
struct SecureEnclaveTests {
    let data = Data("location 52.37, 4.89".utf8)

    init() {
        TestKeychain.prepare()
    }

    /// Makes an identifier that no other test uses.
    static func newId(_ name: String = "test") -> String {
        "pqseal-\(name)-\(UUID().uuidString.prefix(8))"
    }

    /// Makes identities, does the test, then deletes the identities.
    func withIdentities(
        _ count: Int, userPresence: Bool = false,
        _ test: (_ ids: [String], _ publicKeys: [Data]) async throws -> Void
    ) async throws {
        var ids: [String] = []
        var publicKeys: [Data] = []
        do {
            for _ in 0..<count {
                let id = SecureEnclaveTests.newId()
                ids.append(id)
                publicKeys.append(try await PQSeal.createIdentity(id: id, userPresence: userPresence))
            }
            try await test(ids, publicKeys)
        } catch {
            for id in ids { try? PQSeal.deleteIdentity(id: id) }
            throw error
        }
        for id in ids { try PQSeal.deleteIdentity(id: id) }
    }

    @Test func hardwareIsAvailable() {
        #expect(PQSeal.isAvailable)
        // The second call uses the result of the first call.
        let start = ContinuousClock.now
        #expect(PQSeal.isAvailable)
        #expect(ContinuousClock.now - start < .milliseconds(5))
    }

    @Test func createReadAndDeleteAnIdentity() async throws {
        let id = SecureEnclaveTests.newId()
        defer { try? PQSeal.deleteIdentity(id: id) }
        #expect(throws: PQSealError.identityNotFound) { try PQSeal.publicKey(id: id) }

        let publicKey = try await PQSeal.createIdentity(id: id)
        #expect(publicKey.count == Format.publicKeySize)
        #expect(try PQSeal.publicKey(id: id) == publicKey)
        // The public key has the format that the other libraries read.
        let keys = try PublicKeys(publicKey)
        #expect(keys.ecdsa.rawRepresentation != keys.ecdh.rawRepresentation)

        await #expect(throws: PQSealError.identityExists) { try await PQSeal.createIdentity(id: id) }
        // The failed call did not change the identity.
        #expect(try PQSeal.publicKey(id: id) == publicKey)

        let ciphertext = try PQSeal.encrypt(data, publicKey: publicKey)
        try PQSeal.deleteIdentity(id: id)
        #expect(throws: PQSealError.identityNotFound) { try PQSeal.publicKey(id: id) }
        await #expect(throws: PQSealError.identityNotFound) { try await PQSeal.sign(data, id: id) }
        await #expect(throws: PQSealError.identityNotFound) { try await PQSeal.decrypt(ciphertext, id: id) }
        // A second deletion does nothing.
        try PQSeal.deleteIdentity(id: id)
    }

    /// The library examines the inputs that are not secret before it gets
    /// the private keys. Thus an incorrect input is the first error, also
    /// if the identity does not exist, and the system does not ask the user
    /// to approve an operation that cannot be correct.
    @Test func inputsAreExaminedBeforeThePrivateKeys() async throws {
        let absent = SecureEnclaveTests.newId("absent")
        let software = try SoftwareKeys()
        let publicKey = software.publicKeys.raw
        let ciphertext = try PQSeal.encrypt(data, publicKey: publicKey)
        let sealed = try software.seal(data, for: software.publicKeys)
        let tooLarge = Data(count: Format.maximumDataSize + 1)
        let data = self.data

        await #expect(throws: PQSealError.invalidId) { try await PQSeal.decrypt(Data(), id: "not valid") }
        await #expect(throws: PQSealError.invalidCiphertext) { try await PQSeal.decrypt(Data(count: 2000), id: absent) }
        await #expect(throws: PQSealError.invalidCiphertext) { try await PQSeal.decrypt(flip(ciphertext, 2), id: absent) }
        await #expect(throws: PQSealError.invalidCiphertext) { try await PQSeal.decrypt(sealed, id: absent) }
        await #expect(throws: PQSealError.identityNotFound) { try await PQSeal.decrypt(ciphertext, id: absent) }

        await #expect(throws: PQSealError.invalidId) {
            try await PQSeal.seal(tooLarge, id: "not valid", recipientPublicKey: Data())
        }
        await #expect(throws: PQSealError.invalidPublicKey) {
            try await PQSeal.seal(tooLarge, id: absent, recipientPublicKey: Data())
        }
        await #expect(throws: PQSealError.dataTooLarge) {
            try await PQSeal.seal(tooLarge, id: absent, recipientPublicKey: publicKey)
        }
        await #expect(throws: PQSealError.identityNotFound) {
            try await PQSeal.seal(data, id: absent, recipientPublicKey: publicKey)
        }

        await #expect(throws: PQSealError.invalidId) {
            try await PQSeal.open(Data(), id: "not valid", senderPublicKey: Data())
        }
        await #expect(throws: PQSealError.invalidPublicKey) {
            try await PQSeal.open(Data(), id: absent, senderPublicKey: Data())
        }
        await #expect(throws: PQSealError.invalidCiphertext) {
            try await PQSeal.open(ciphertext, id: absent, senderPublicKey: publicKey)
        }
        await #expect(throws: PQSealError.invalidCiphertext) {
            try await PQSeal.open(flip(sealed, 66), id: absent, senderPublicKey: publicKey)
        }
        // Sealed data with correct tags and a body with no space for a
        // signature and one recipient.
        let parts = try SealedParts(from: software, Data(), for: [software])
        let slot = try parts.slot(0, for: software)
        let short = try slot + Operations.encryptBody(parts.inner.dropLast(), secret: parts.secret)
        #expect(short.count == 6526)
        await #expect(throws: PQSealError.invalidCiphertext) {
            try await PQSeal.open(short, id: absent, senderPublicKey: publicKey)
        }
        await #expect(throws: PQSealError.invalidCiphertext) {
            try await PQSeal.open(sealed.prefix(1715), id: absent, senderPublicKey: publicKey)
        }
        await #expect(throws: PQSealError.invalidCiphertext) {
            try await PQSeal.open(flip(sealed, 1716), id: absent, senderPublicKey: publicKey)
        }
        await #expect(throws: PQSealError.identityNotFound) {
            try await PQSeal.open(sealed, id: absent, senderPublicKey: publicKey)
        }

        // The body and the slot as separate values, and a list of senders.
        let body = Data(sealed.dropFirst(1715))
        await #expect(throws: PQSealError.invalidId) {
            _ = try await PQSeal.open(body: Data(), slot: Data(), id: "not valid", senderPublicKeys: [Data()])
        }
        await #expect(throws: PQSealError.invalidPublicKey) {
            _ = try await PQSeal.open(body: Data(), slot: Data(), id: absent, senderPublicKeys: [publicKey, Data()])
        }
        await #expect(throws: PQSealError.invalidCiphertext) {
            _ = try await PQSeal.open(body: body.prefix(4811), slot: slot, id: absent, senderPublicKeys: [publicKey])
        }
        await #expect(throws: PQSealError.invalidCiphertext) {
            _ = try await PQSeal.open(body: body, slot: slot.dropLast(), id: absent, senderPublicKeys: [publicKey])
        }
        await #expect(throws: PQSealError.invalidCiphertext) {
            _ = try await PQSeal.open(body: slot, slot: body, id: absent, senderPublicKeys: [publicKey])
        }
        await #expect(throws: PQSealError.invalidCiphertext) {
            _ = try await PQSeal.open(body: ciphertext, slot: slot, id: absent, senderPublicKeys: [publicKey])
        }
        await #expect(throws: PQSealError.identityNotFound) {
            _ = try await PQSeal.open(body: body, slot: slot, id: absent, senderPublicKeys: [])
        }
        // The context is not a part of the format. The library examines
        // it after the decryption.
        await #expect(throws: PQSealError.identityNotFound) {
            try await PQSeal.open(sealed, id: absent, senderPublicKey: publicKey, context: Data(count: 256))
        }

        // The list of recipients, the context and the padding.
        let many = [Data](repeating: publicKey, count: 256)
        await #expect(throws: PQSealError.invalidPublicKey) {
            _ = try await PQSeal.seal(tooLarge, id: absent, recipientPublicKeys: [], context: Data(count: 256))
        }
        await #expect(throws: PQSealError.invalidPublicKey) {
            _ = try await PQSeal.seal(data, id: absent, recipientPublicKeys: [publicKey, Data([1, 2, 3])])
        }
        await #expect(throws: PQSealError.invalidPublicKey) {
            _ = try await PQSeal.seal(data, id: absent, recipientPublicKeys: many + [Data([1, 2, 3])])
        }
        await #expect(throws: PQSealError.dataTooLarge) {
            _ = try await PQSeal.seal(data, id: absent, recipientPublicKeys: many)
        }
        await #expect(throws: PQSealError.identityNotFound) {
            _ = try await PQSeal.seal(data, id: absent, recipientPublicKeys: Array(many.prefix(255)))
        }
        await #expect(throws: PQSealError.dataTooLarge) {
            try await PQSeal.seal(data, id: absent, recipientPublicKey: publicKey, context: Data(count: 256))
        }
        await #expect(throws: PQSealError.identityNotFound) {
            try await PQSeal.seal(data, id: absent, recipientPublicKey: publicKey, context: Data(count: 255))
        }
        for block in [-1, Format.maximumDataSize + 1] {
            await #expect(throws: PQSealError.dataTooLarge) {
                try await PQSeal.seal(data, id: absent, recipientPublicKey: publicKey, padding: block)
            }
        }
        await #expect(throws: PQSealError.dataTooLarge) {
            try await PQSeal.seal(
                Data(count: Format.maximumDataSize), id: absent, recipientPublicKey: publicKey, padding: 3)
        }
        await #expect(throws: PQSealError.identityNotFound) {
            try await PQSeal.seal(data, id: absent, recipientPublicKey: publicKey, padding: Format.maximumDataSize)
        }

        await #expect(throws: PQSealError.invalidId) {
            try await PQSeal.sign(data, id: "not valid", context: Data(count: 256))
        }
        await #expect(throws: PQSealError.dataTooLarge) {
            try await PQSeal.sign(data, id: absent, context: Data(count: 256))
        }
        await #expect(throws: PQSealError.identityNotFound) {
            try await PQSeal.sign(data, id: absent, context: Data(count: 255))
        }
    }

    /// The public key in the record of an identity must be the public key
    /// of the four keys in the Secure Enclave.
    @Test func recordMustAgreeWithTheHardwareKeys() throws {
        let first = try SecureEnclaveKeys.create(userPresence: false)
        let second = try SecureEnclaveKeys.create(userPresence: false)
        #expect(try SecureEnclaveKeys(record: first).publicKeys.raw == first.publicKey)

        var changed = first
        changed.publicKey = second.publicKey
        #expect(throws: PQSealError.identityInvalid) { try SecureEnclaveKeys(record: changed) }
        changed.publicKey = flip(first.publicKey, 3000)
        #expect(throws: PQSealError.identityInvalid) { try SecureEnclaveKeys(record: changed) }

        let keys: [WritableKeyPath<IdentityRecord, Data>] = [\.mldsaKey, \.ecdsaKey, \.mlkemKey, \.ecdhKey]
        for key in keys {
            // A key of a different identity.
            var changed = first
            changed[keyPath: key] = second[keyPath: key]
            #expect(throws: PQSealError.identityInvalid) { try SecureEnclaveKeys(record: changed) }
            // Data that the Secure Enclave cannot read as a key.
            let original = first[keyPath: key]
            for damaged in [Data(repeating: 0x41, count: original.count), Data(), original.dropLast()] {
                changed[keyPath: key] = damaged
                #expect(throws: PQSealError.identityInvalid) { try SecureEnclaveKeys(record: changed) }
            }
        }

        // The keys in a different sequence. Without the type of each key,
        // CryptoKit stops the program for an ML-DSA key as an ML-KEM key.
        let pairs: [(WritableKeyPath<IdentityRecord, Data>, WritableKeyPath<IdentityRecord, Data>)] = [
            (\.mldsaKey, \.mlkemKey), (\.ecdsaKey, \.ecdhKey), (\.mldsaKey, \.ecdsaKey), (\.mlkemKey, \.ecdhKey),
        ]
        for (a, b) in pairs {
            var changed = first
            changed[keyPath: a] = first[keyPath: b]
            changed[keyPath: b] = first[keyPath: a]
            #expect(throws: PQSealError.identityInvalid) { try SecureEnclaveKeys(record: changed) }
        }
        // A key without its type, and a key with the type of a different key.
        for key in keys {
            var changed = first
            changed[keyPath: key] = Data(first[keyPath: key].dropFirst())
            #expect(throws: PQSealError.identityInvalid) { try SecureEnclaveKeys(record: changed) }
            changed[keyPath: key] = Data([9]) + first[keyPath: key].dropFirst()
            #expect(throws: PQSealError.identityInvalid) { try SecureEnclaveKeys(record: changed) }
        }
        // A record of a different version.
        var old = first
        old.formatVersion = 1
        #expect(throws: PQSealError.identityInvalid) { try SecureEnclaveKeys(record: old) }

        // A change at the end of a key. The system can read such a key, and
        // then the operation with the key fails. The library does not know
        // if this cause is permanent. It must give an error and no result.
        var damaged = first
        damaged.ecdsaKey = flip(first.ecdsaKey, first.ecdsaKey.count - 1)
        do {
            let keys = try SecureEnclaveKeys(record: damaged)
            #expect(throws: PQSealError.hardwareFailure) { try keys.sign(data) }
        } catch {
            #expect(error as? PQSealError == .identityInvalid)
        }
    }

    /// The library tells where the device keeps each private key.
    @Test func protectionOfTheKeys() async throws {
        #expect(throws: PQSealError.identityNotFound) { try PQSeal.protection(id: SecureEnclaveTests.newId()) }
        #expect(throws: PQSealError.invalidId) { try PQSeal.protection(id: "not valid") }
        for userPresence in [false, true] {
            try await withIdentities(1, userPresence: userPresence) { ids, _ in
                // No prompt, also for an identity with user presence.
                let protection = try PQSeal.protection(id: ids[0])
                #expect(protection.mldsa == .secureEnclave && protection.ecdsa == .secureEnclave)
                #expect(protection.mlkem == .secureEnclave && protection.ecdh == .secureEnclave)
            }
        }
        // An identity that cannot work again.
        let store = IdentityStore(service: "pqseal.test.\(UUID().uuidString)")
        let id = SecureEnclaveTests.newId()
        defer { try? store.delete(id: id) }
        var record = try SecureEnclaveKeys.create(userPresence: false)
        record.mlkemKey = record.mldsaKey
        try store.add(record, id: id)
        #expect(throws: PQSealError.identityInvalid) { try PQSeal.protection(id: id, store: store) }
    }

    /// The settings of the app: the text of the prompt and the keychain
    /// access group.
    @Test func settingsOfTheApp() throws {
        #expect(PQSeal.userPresenceReason == nil)
        #expect(PQSeal.keychainAccessGroup == nil)
        #expect(IdentityStore.standard.accessGroup == nil)

        // Only the data protection keychain has access groups.
        let group = "TEAMID.pqseal.test"
        let shared = IdentityStore(service: "pqseal.test", keychain: .dataProtection, accessGroup: group)
        #expect(shared.query(id: "a")[kSecAttrAccessGroup as String] as? String == group)
        let own = IdentityStore(service: "pqseal.test", keychain: .dataProtection)
        #expect(own.query(id: "a")[kSecAttrAccessGroup as String] == nil)
        let empty = IdentityStore(service: "pqseal.test", keychain: .dataProtection, accessGroup: "")
        #expect(empty.query(id: "a")[kSecAttrAccessGroup as String] == nil)
        let file = IdentityStore(service: "pqseal.test", keychain: .file, accessGroup: group)
        #expect(file.query(id: "a")[kSecAttrAccessGroup as String] == nil)
    }

    /// An identity that cannot work stays in the keychain until the app
    /// deletes it. The library does not delete it and does not replace it.
    @Test func invalidIdentityStaysUntilTheAppDeletesIt() async throws {
        let store = IdentityStore(service: "pqseal.test.\(UUID().uuidString)")
        let id = SecureEnclaveTests.newId()
        let other = SecureEnclaveTests.newId()
        defer {
            try? store.delete(id: id)
            try? store.delete(id: other)
        }
        let data = self.data

        // A record with the keys of one identity and the public key of a
        // different identity.
        let correct = try SecureEnclaveKeys.create(userPresence: false)
        var record = try SecureEnclaveKeys.create(userPresence: false)
        record.publicKey = correct.publicKey
        try store.add(record, id: id)
        try store.add(correct, id: other)

        let ciphertext = try PQSeal.encrypt(data, publicKey: correct.publicKey)
        for _ in 0..<2 {
            await #expect(throws: PQSealError.identityInvalid) {
                try await PQSeal.withPrivateKeys(id: id, store: store, interactionAllowed: false) { try $0.sign(data) }
            }
            await #expect(throws: PQSealError.identityInvalid) {
                try await PQSeal.withPrivateKeys(id: id, store: store, interactionAllowed: false) {
                    try $0.decrypt(.ciphertext, .encrypt, ciphertext)
                }
            }
        }
        // The identity is not deleted, and a new identity cannot take its
        // identifier.
        #expect(try store.contains(id: id))
        #expect(try PQSeal.publicKey(id: id, store: store) == correct.publicKey)
        await #expect(throws: PQSealError.identityExists) {
            try await PQSeal.createIdentity(id: id, userPresence: false, store: store)
        }
        // The other identity works.
        let plain = try await PQSeal.withPrivateKeys(id: other, store: store, interactionAllowed: false) {
            try $0.decrypt(.ciphertext, .encrypt, ciphertext)
        }
        #expect(plain == data)

        // The app deletes the identity and makes a new one.
        try PQSeal.deleteIdentity(id: id, store: store)
        #expect(try !store.contains(id: id))
        let publicKey = try await PQSeal.createIdentity(id: id, userPresence: false, store: store)
        #expect(publicKey != correct.publicKey)
        let signature = try await PQSeal.withPrivateKeys(id: id, store: store, interactionAllowed: false) {
            try $0.sign(data)
        }
        #expect(PQSeal.verify(signature, data: data, publicKey: publicKey))
    }

    /// A keychain item that is not a record of the library.
    @Test func damagedRecordIsAnInvalidIdentity() async throws {
        let store = IdentityStore(service: "pqseal.test.\(UUID().uuidString)")
        let id = SecureEnclaveTests.newId()
        defer { try? store.delete(id: id) }
        var attributes: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: store.service,
            kSecAttrAccount as String: id,
            kSecAttrSynchronizable as String: false,
            kSecValueData as String: Data("not a record".utf8),
        ]
        if store.keychain == .dataProtection {
            attributes[kSecUseDataProtectionKeychain as String] = true
        }
        #expect(SecItemAdd(attributes as CFDictionary, nil) == errSecSuccess)

        #expect(try store.contains(id: id))
        #expect(throws: PQSealError.identityInvalid) { try store.read(id: id) }
        #expect(throws: PQSealError.identityInvalid) { try PQSeal.publicKey(id: id, store: store) }
        let data = self.data
        await #expect(throws: PQSealError.identityInvalid) {
            try await PQSeal.withPrivateKeys(id: id, store: store, interactionAllowed: false) { try $0.sign(data) }
        }
        await #expect(throws: PQSealError.identityExists) {
            try await PQSeal.createIdentity(id: id, userPresence: false, store: store)
        }
        try PQSeal.deleteIdentity(id: id, store: store)
        #expect(try !store.contains(id: id))
    }

    /// A program without a keychain entitlement cannot keep an identity.
    /// The library does not use a different keychain as a replacement.
    @Test(.enabled(if: !TestKeychain.dataProtectionIsAvailable))
    func identityNeedsTheDataProtectionKeychain() async throws {
        #expect(IdentityStore(service: "pqseal.test").keychain == .file)
        let service = "pqseal.test.\(UUID().uuidString)"
        let store = IdentityStore(service: service, keychain: .dataProtection)
        let id = SecureEnclaveTests.newId()
        await #expect(throws: PQSealError.hardwareFailure) {
            try await PQSeal.createIdentity(id: id, userPresence: false, store: store)
        }
        #expect(throws: PQSealError.identityNotFound) { try PQSeal.publicKey(id: id, store: store) }
        #expect(try !IdentityStore(service: service, keychain: .file).contains(id: id))
    }

    @Test func maximumDataSize() async throws {
        try await withIdentities(2) { ids, publicKeys in
            let maximum = Data(repeating: 0xA5, count: Format.maximumDataSize)
            let tooLarge = Data(count: Format.maximumDataSize + 1)

            let ciphertext = try PQSeal.encrypt(maximum, publicKey: publicKeys[1])
            #expect(try await PQSeal.decrypt(ciphertext, id: ids[1]) == maximum)
            let sealed = try await PQSeal.seal(maximum, id: ids[0], recipientPublicKey: publicKeys[1])
            #expect(sealed.count == Format.maximumDataSize + Format.sealOverhead)
            #expect(try await PQSeal.open(sealed, id: ids[1], senderPublicKey: publicKeys[0]) == maximum)

            #expect(throws: PQSealError.dataTooLarge) { try PQSeal.encrypt(tooLarge, publicKey: publicKeys[1]) }
            await #expect(throws: PQSealError.dataTooLarge) {
                try await PQSeal.seal(tooLarge, id: ids[0], recipientPublicKey: publicKeys[1])
            }
            // A signature has no maximum, because it does not contain the
            // data.
            let signature = try await PQSeal.sign(tooLarge, id: ids[0])
            #expect(PQSeal.verify(signature, data: tooLarge, publicKey: publicKeys[0]))

            // A message that is too long is not correct.
            let recipient = try PublicKeys(publicKeys[1])
            let long = try recipient.encrypt(.ciphertext, .encrypt, tooLarge)
            await #expect(throws: PQSealError.invalidCiphertext) { try await PQSeal.decrypt(long, id: ids[1]) }
            // A body for 255 recipients with one byte more than the maximum
            // size of the data. The tags are correct.
            let secret = try Operations.random(Format.bodySecretSize)
            let longSealed =
                try recipient.encrypt(.slot, .slot, try Operations.random(Format.saltSize) + secret)
                + Operations.encryptBody(
                    Data(count: 4762 + 32 * 255 + Format.maximumDataSize + 1), secret: secret)
            #expect(longSealed.count == 1715 + 16_790_157)
            await #expect(throws: PQSealError.invalidCiphertext) {
                try await PQSeal.open(longSealed, id: ids[1], senderPublicKey: publicKeys[0])
            }
        }
    }

    /// A signature of a hardware identity is valid only for its full public
    /// key.
    @Test func listOfIdentitiesAndOpenWithAListOfSenders() async throws {
        try await withIdentities(3) { ids, publicKeys in
            let list = try PQSeal.identities()
            #expect(ids.allSatisfy { list.contains($0) })
            #expect(list == list.sorted())

            let sealed = try await PQSeal.seal(data, id: ids[2], recipientPublicKey: publicKeys[0])
            let opened = try await PQSeal.open(sealed, id: ids[0], senderPublicKeys: [publicKeys[1], publicKeys[2]])
            #expect(opened.data == data)
            #expect(opened.senderPublicKey == publicKeys[2])
            await #expect(throws: PQSealError.invalidSignature) {
                _ = try await PQSeal.open(sealed, id: ids[0], senderPublicKeys: [publicKeys[1]])
            }
            await #expect(throws: PQSealError.invalidPublicKey) {
                _ = try await PQSeal.open(sealed, id: ids[0], senderPublicKeys: [publicKeys[2], Data([1])])
            }
            #expect(try PQSeal.fingerprint(publicKey: publicKeys[0]).count == 64)

            try PQSeal.deleteIdentity(id: ids[1])
            #expect(!(try PQSeal.identities().contains(ids[1])))
        }
    }

    @Test func signatureIsBoundToThePublicKey() async throws {
        try await withIdentities(2) { ids, publicKeys in
            let signature = try await PQSeal.sign(data, id: ids[0])
            #expect(PQSeal.verify(signature, data: data, publicKey: publicKeys[0]))
            // The signing keys of the first identity with the encryption
            // keys of the second identity.
            let mixed = publicKeys[0].prefix(2659) + publicKeys[1].suffix(1633)
            #expect((try? PublicKeys(mixed)) != nil)
            #expect(!PQSeal.verify(signature, data: data, publicKey: mixed))
        }
    }

    @Test func identitiesAreDifferent() async throws {
        try await withIdentities(2) { ids, publicKeys in
            #expect(publicKeys[0] != publicKeys[1])
            // The same identifier after a deletion gives new keys.
            try PQSeal.deleteIdentity(id: ids[0])
            let again = try await PQSeal.createIdentity(id: ids[0])
            #expect(again != publicKeys[0])
        }
    }

    @Test func invalidIdentifiers() async throws {
        for id in ["", "with space", String(repeating: "x", count: 65), "a/b"] {
            await #expect(throws: PQSealError.invalidId) { try await PQSeal.createIdentity(id: id) }
            #expect(throws: PQSealError.invalidId) { try PQSeal.publicKey(id: id) }
            #expect(throws: PQSealError.invalidId) { try PQSeal.deleteIdentity(id: id) }
            await #expect(throws: PQSealError.invalidId) { try await PQSeal.sign(data, id: id) }
            await #expect(throws: PQSealError.invalidId) { try await PQSeal.decrypt(data, id: id) }
        }
    }

    @Test func signAndVerify() async throws {
        try await withIdentities(2) { ids, publicKeys in
            let signature = try await PQSeal.sign(data, id: ids[0])
            #expect(signature.count == Format.signatureSize)
            #expect(PQSeal.verify(signature, data: data, publicKey: publicKeys[0]))
            #expect(!PQSeal.verify(signature, data: Data("location 0, 0".utf8), publicKey: publicKeys[0]))
            #expect(!PQSeal.verify(signature, data: data, publicKey: publicKeys[1]))
            #expect(!PQSeal.verify(flip(signature, 100), data: data, publicKey: publicKeys[0]))
            #expect(!PQSeal.verify(flip(signature, 4640), data: data, publicKey: publicKeys[0]))

            // The hardware makes a different signature each time.
            let second = try await PQSeal.sign(data, id: ids[0])
            #expect(second != signature)
            #expect(PQSeal.verify(second, data: data, publicKey: publicKeys[0]))

            let empty = try await PQSeal.sign(Data(), id: ids[0])
            #expect(PQSeal.verify(empty, data: Data(), publicKey: publicKeys[0]))
            let large = Data(repeating: 0x7E, count: 1_000_000)
            #expect(PQSeal.verify(try await PQSeal.sign(large, id: ids[0]), data: large, publicKey: publicKeys[0]))
        }
    }

    @Test func hardwareSignaturesHaveLowS() async throws {
        try await withIdentities(1) { ids, publicKeys in
            for _ in 0..<24 {
                let signature = [UInt8](try await PQSeal.sign(data, id: ids[0]))
                #expect(!P256Order.isLarger(Array(signature[4661...]), than: P256Order.halfOrder))
                #expect(PQSeal.verify(Data(signature), data: data, publicKey: publicKeys[0]))
            }
        }
    }

    @Test func encryptAndDecrypt() async throws {
        try await withIdentities(2) { ids, publicKeys in
            for size in [0, 1, 100, 70000] {
                let plain = Data(repeating: 0xA5, count: size)
                let ciphertext = try PQSeal.encrypt(plain, publicKey: publicKeys[0])
                #expect(ciphertext.count == size + Format.encryptOverhead)
                #expect(try await PQSeal.decrypt(ciphertext, id: ids[0]) == plain)
            }
            let ciphertext = try PQSeal.encrypt(data, publicKey: publicKeys[0])
            await #expect(throws: PQSealError.invalidCiphertext) { try await PQSeal.decrypt(ciphertext, id: ids[1]) }
            for index in [0, 1, 2, 12, 567, 1635, ciphertext.count - 1] {
                await #expect(throws: PQSealError.invalidCiphertext, "bit changed at \(index)") {
                    try await PQSeal.decrypt(flip(ciphertext, index), id: ids[0])
                }
            }
            await #expect(throws: PQSealError.invalidCiphertext) { try await PQSeal.decrypt(Data(), id: ids[0]) }
            await #expect(throws: PQSealError.invalidCiphertext) {
                try await PQSeal.decrypt(ciphertext.dropLast(), id: ids[0])
            }
        }
    }

    @Test func sealAndOpen() async throws {
        try await withIdentities(3) { ids, publicKeys in
            let sealed = try await PQSeal.seal(data, id: ids[0], recipientPublicKey: publicKeys[1])
            #expect(sealed.count == data.count + Format.sealOverhead)
            #expect(try await PQSeal.open(sealed, id: ids[1], senderPublicKey: publicKeys[0]) == data)

            await #expect(throws: PQSealError.invalidSignature) {
                try await PQSeal.open(sealed, id: ids[1], senderPublicKey: publicKeys[2])
            }
            await #expect(throws: PQSealError.invalidCiphertext) {
                try await PQSeal.open(sealed, id: ids[2], senderPublicKey: publicKeys[0])
            }
            await #expect(throws: PQSealError.invalidCiphertext) {
                try await PQSeal.open(flip(sealed, sealed.count - 1), id: ids[1], senderPublicKey: publicKeys[0])
            }
            await #expect(throws: PQSealError.invalidCiphertext) { try await PQSeal.decrypt(sealed, id: ids[1]) }
            await #expect(throws: PQSealError.invalidPublicKey) {
                try await PQSeal.seal(data, id: ids[0], recipientPublicKey: publicKeys[1].dropLast())
            }
            await #expect(throws: PQSealError.invalidPublicKey) {
                try await PQSeal.open(sealed, id: ids[1], senderPublicKey: Data())
            }

            let empty = try await PQSeal.seal(Data(), id: ids[1], recipientPublicKey: publicKeys[0])
            #expect(try await PQSeal.open(empty, id: ids[0], senderPublicKey: publicKeys[1]) == Data())
        }
    }

    /// The forwarding test with hardware keys: the recipient cannot send
    /// the signed data to a different identity as if it came from the
    /// sender.
    @Test func sealPreventsForwarding() async throws {
        try await withIdentities(3) { ids, publicKeys in
            let sealed = try await PQSeal.seal(data, id: ids[0], recipientPublicKey: publicKeys[1])
            // The recipient gets the salt and the secret of the body from
            // its slot, and makes a slot for the other identity.
            let slotInner = try await PQSeal.withPrivateKeys(id: ids[1]) { keys in
                try keys.decrypt(.slot, .slot, sealed.prefix(1715))
            }
            #expect(slotInner.count == 64)
            let forwarded = try PublicKeys(publicKeys[2]).encrypt(.slot, .slot, slotInner) + sealed.dropFirst(1715)
            await #expect(throws: PQSealError.invalidSignature) {
                try await PQSeal.open(forwarded, id: ids[2], senderPublicKey: publicKeys[0])
            }
        }
    }

    /// One body and one slot for each recipient, with a context and with
    /// padding. Two recipients have hardware keys and one has software
    /// keys.
    @Test func sealForManyRecipientsWithContextAndPadding() async throws {
        let software = try SoftwareKeys()
        let context = Data("example.org/devices/1".utf8)
        try await withIdentities(3) { ids, publicKeys in
            let (body, slots) = try await PQSeal.seal(
                data, id: ids[0], recipientPublicKeys: [publicKeys[1], publicKeys[2], software.publicKeys.raw],
                context: context, padding: 64)
            #expect(slots.count == 3)
            #expect(slots.allSatisfy { $0.count == 1715 })
            // The fixed parts, 3 commitments and one block of data.
            #expect(body.count == 4940)

            let senders = [publicKeys[2], publicKeys[0]]
            let opened = try await PQSeal.open(
                body: body, slot: slots[0], id: ids[1], senderPublicKeys: senders, context: context)
            #expect(opened.data == data)
            #expect(opened.senderPublicKey == publicKeys[0])
            // The slot, then the body, is sealed data.
            let sealedForSecond = slots[1] + body
            let fromOneSender = try await PQSeal.open(
                sealedForSecond, id: ids[2], senderPublicKey: publicKeys[0], context: context)
            #expect(fromOneSender == data)
            let joined = try await PQSeal.open(
                sealedForSecond, id: ids[2], senderPublicKeys: senders, context: context)
            #expect(joined.data == data)
            #expect(joined.senderPublicKey == publicKeys[0])
            let sender = try PublicKeys(publicKeys[0])
            let sealedForSoftware = slots[2] + body
            #expect(try software.open(sealedForSoftware, from: sender, context: context) == data)

            // The slot of a different recipient does not open.
            await #expect(throws: PQSealError.invalidCiphertext) {
                _ = try await PQSeal.open(
                    body: body, slot: slots[1], id: ids[1], senderPublicKeys: senders, context: context)
            }
            // A different context, no context, and a context that is too
            // long.
            for other in [Data("example.org/zones/1".utf8), Data(), Data(count: 256)] {
                await #expect(throws: PQSealError.invalidSignature) {
                    _ = try await PQSeal.open(
                        body: body, slot: slots[0], id: ids[1], senderPublicKeys: senders, context: other)
                }
            }
            let sealedForFirst = slots[0] + body
            await #expect(throws: PQSealError.invalidSignature) {
                try await PQSeal.open(sealedForFirst, id: ids[1], senderPublicKey: publicKeys[0])
            }
            // The sender is not in the list.
            await #expect(throws: PQSealError.invalidSignature) {
                _ = try await PQSeal.open(
                    body: body, slot: slots[0], id: ids[1], senderPublicKeys: [publicKeys[2]], context: context)
            }

            // Sealed data for one recipient with a context and padding.
            let sealed = try await PQSeal.seal(
                data, id: ids[1], recipientPublicKey: publicKeys[0], context: context, padding: 256)
            #expect(sealed.count == Format.sealOverhead + 256)
            let openedWithContext = try await PQSeal.open(
                sealed, id: ids[0], senderPublicKey: publicKeys[1], context: context)
            #expect(openedWithContext == data)
            // Software keys seal for hardware keys.
            let fromSoftware = try software.seal(
                data, for: [try PublicKeys(publicKeys[0]), try PublicKeys(publicKeys[1])], context: context, padding: 32)
            let fromSoftwareOpened = try await PQSeal.open(
                body: fromSoftware.body, slot: fromSoftware.slots[1], id: ids[1],
                senderPublicKeys: [software.publicKeys.raw], context: context)
            #expect(fromSoftwareOpened.data == data)
        }
    }

    /// A signature of a hardware identity with a context is valid only
    /// with that context.
    @Test func signAndVerifyWithAContext() async throws {
        let context = Data("example.org/devices/1".utf8)
        try await withIdentities(1) { ids, publicKeys in
            let signature = try await PQSeal.sign(data, id: ids[0], context: context)
            #expect(signature.count == 4693)
            #expect(PQSeal.verify(signature, data: data, publicKey: publicKeys[0], context: context))
            #expect(!PQSeal.verify(signature, data: data, publicKey: publicKeys[0]))
            #expect(!PQSeal.verify(signature, data: data, publicKey: publicKeys[0], context: Data("other".utf8)))
            // An empty context is the same as no context.
            let empty = try await PQSeal.sign(data, id: ids[0], context: Data())
            #expect(PQSeal.verify(empty, data: data, publicKey: publicKeys[0]))
            let none = try await PQSeal.sign(data, id: ids[0])
            #expect(PQSeal.verify(none, data: data, publicKey: publicKeys[0], context: Data()))
            #expect(!PQSeal.verify(none, data: data, publicKey: publicKeys[0], context: context))

            let text = "Ubicación: 52.37, 4.89"
            let textSignature = try await PQSeal.signText(text, id: ids[0], context: context)
            #expect(PQSeal.verifyText(textSignature, text: text, publicKey: publicKeys[0], context: context))
            #expect(!PQSeal.verifyText(textSignature, text: text, publicKey: publicKeys[0]))
        }
    }

    /// Hardware keys and software keys must use the same formats.
    @Test func hardwareAndSoftwareKeysWorkTogether() async throws {
        let software = try SoftwareKeys()
        try await withIdentities(1) { ids, publicKeys in
            let hardware = try PublicKeys(publicKeys[0])

            let toHardware = try software.seal(data, for: hardware)
            #expect(try await PQSeal.open(toHardware, id: ids[0], senderPublicKey: software.publicKeys.raw) == data)

            let toSoftware = try await PQSeal.seal(data, id: ids[0], recipientPublicKey: software.publicKeys.raw)
            #expect(try software.open(toSoftware, from: hardware) == data)

            let signature = try software.sign(data)
            #expect(PQSeal.verify(signature, data: data, publicKey: software.publicKeys.raw))
        }
    }

    /// The identity of the test vectors seals for a hardware identity.
    @Test func hardwareOpensDataFromTheVectorIdentity() async throws {
        let vectors = try Vectors.load()
        let alice = try vectors.keys("alice")
        try await withIdentities(1) { ids, publicKeys in
            let sealed = try alice.seal(data, for: try PublicKeys(publicKeys[0]))
            #expect(try await PQSeal.open(sealed, id: ids[0], senderPublicKey: vectors.publicKey("alice")) == data)
        }
    }

    @Test func textFunctions() async throws {
        try await withIdentities(2) { ids, publicKeys in
            let text = "Ubicación: 52.37, 4.89 📍"
            let signature = try await PQSeal.signText(text, id: ids[0])
            #expect(PQSeal.verifyText(signature, text: text, publicKey: publicKeys[0]))
            #expect(!PQSeal.verifyText(signature, text: text + "!", publicKey: publicKeys[0]))
            #expect(PQSeal.verify(signature, data: Data(text.utf8), publicKey: publicKeys[0]))

            let ciphertext = try PQSeal.encryptText(text, publicKey: publicKeys[1])
            #expect(try await PQSeal.decryptText(ciphertext, id: ids[1]) == text)

            let sealed = try await PQSeal.sealText(text, id: ids[0], recipientPublicKey: publicKeys[1])
            #expect(try await PQSeal.openText(sealed, id: ids[1], senderPublicKey: publicKeys[0]) == text)

            // Data that is not UTF-8 text.
            let binary = try PQSeal.encrypt(Data([0xFF, 0xFE, 0xFD]), publicKey: publicKeys[1])
            await #expect(throws: PQSealError.invalidText) { try await PQSeal.decryptText(binary, id: ids[1]) }
            let sealedBinary = try await PQSeal.seal(Data([0xC3]), id: ids[0], recipientPublicKey: publicKeys[1])
            await #expect(throws: PQSealError.invalidText) {
                try await PQSeal.openText(sealedBinary, id: ids[1], senderPublicKey: publicKeys[0])
            }
        }
    }

    @Test func concurrentOperations() async throws {
        try await withIdentities(2) { ids, publicKeys in
            let data = self.data
            try await withThrowingTaskGroup(of: Bool.self) { group in
                for index in 0..<16 {
                    group.addTask {
                        let message = data + Data([UInt8(index)])
                        let sealed = try await PQSeal.seal(message, id: ids[0], recipientPublicKey: publicKeys[1])
                        let opened = try await PQSeal.open(sealed, id: ids[1], senderPublicKey: publicKeys[0])
                        let signature = try await PQSeal.sign(message, id: ids[1])
                        return opened == message && PQSeal.verify(signature, data: message, publicKey: publicKeys[1])
                    }
                }
                for try await correct in group {
                    #expect(correct)
                }
            }
        }
    }

    /// An identity with user presence needs the approval of the user for
    /// each use of the private keys. This test does not permit a prompt.
    /// Thus the operations that use the private keys must fail.
    @Test func userPresenceNeedsApproval() async throws {
        try await withIdentities(1, userPresence: true) { ids, publicKeys in
            let store = IdentityStore.standard
            #expect(try store.read(id: ids[0]).userPresence)

            // These functions do not use the private keys.
            #expect(try PQSeal.publicKey(id: ids[0]) == publicKeys[0])
            let ciphertext = try PQSeal.encrypt(data, publicKey: publicKeys[0])

            // The library gets the keys and compares them with the record
            // without the approval of the user.
            let loaded = try SecureEnclaveKeys(record: try store.read(id: ids[0]), interactionAllowed: false)
            #expect(loaded.publicKeys.raw == publicKeys[0])

            await #expect(throws: PQSealError.userAuthenticationFailed) {
                try await PQSeal.withPrivateKeys(id: ids[0], interactionAllowed: false) { keys in
                    try keys.sign(Data("data".utf8))
                }
            }
            await #expect(throws: PQSealError.userAuthenticationFailed) {
                try await PQSeal.withPrivateKeys(id: ids[0], interactionAllowed: false) { keys in
                    try keys.decrypt(.ciphertext, .encrypt, ciphertext)
                }
            }
        }
    }

    /// An identity without user presence must work if no prompt is
    /// permitted. This is the condition of a background service.
    @Test func noUserPresenceWorksWithoutInteraction() async throws {
        try await withIdentities(1) { ids, publicKeys in
            #expect(try IdentityStore.standard.read(id: ids[0]).userPresence == false)
            let signature = try await PQSeal.withPrivateKeys(id: ids[0], interactionAllowed: false) { keys in
                try keys.sign(Data("data".utf8))
            }
            #expect(PQSeal.verify(signature, data: Data("data".utf8), publicKey: publicKeys[0]))
        }
    }

    @Test func storeKeepsRecordsApart() throws {
        let first = IdentityStore(service: "pqseal.test.\(UUID().uuidString)")
        let second = IdentityStore(service: "pqseal.test.\(UUID().uuidString)")
        let record = try SecureEnclaveKeys.create(userPresence: false)
        let id = SecureEnclaveTests.newId()
        defer {
            try? first.delete(id: id)
            try? second.delete(id: id)
        }

        #expect(try !first.contains(id: id))
        try first.add(record, id: id)
        #expect(try first.contains(id: id))
        #expect(try !second.contains(id: id))
        #expect(throws: PQSealError.identityNotFound) { try second.read(id: id) }
        #expect(throws: PQSealError.identityExists) { try first.add(record, id: id) }

        let read = try first.read(id: id)
        #expect(read.publicKey == record.publicKey)
        #expect(read.mldsaKey == record.mldsaKey)
        #expect(read.mlkemKey == record.mlkemKey)
        #expect(read.formatVersion == 2)
        // The record does not contain a private key that works on a
        // different device. The public key is the only key in the clear.
        #expect(read.mldsaKey != record.publicKey)

        try first.delete(id: id)
        #expect(try !first.contains(id: id))
        try first.delete(id: id)
    }
}
