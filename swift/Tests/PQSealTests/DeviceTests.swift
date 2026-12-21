#if os(iOS)
    import CryptoKit
    import Foundation
    import Security
    import Testing
    import UIKit

    @testable import PQSeal

    /// Tests that need an iOS device and a test app as their host. The app
    /// has a code signature and two keychain access groups.
    @Suite("An iOS device", .serialized)
    struct DeviceTests {
        let data = Data("location 52.37, 4.89".utf8)

        /// Returns the default keychain access group of the app: the team
        /// identifier, a period, then the bundle identifier.
        static func defaultAccessGroup() throws -> String {
            let probe: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: "pqseal.test.probe",
                kSecAttrAccount as String: UUID().uuidString,
                kSecUseDataProtectionKeychain as String: true,
            ]
            var attributes = probe
            attributes[kSecValueData as String] = Data()
            attributes[kSecReturnAttributes as String] = true
            var result: CFTypeRef?
            let status = SecItemAdd(attributes as CFDictionary, &result)
            defer { SecItemDelete(probe as CFDictionary) }
            guard status == errSecSuccess, let item = result as? [String: Any],
                let group = item[kSecAttrAccessGroup as String] as? String
            else {
                throw PQSealError.hardwareFailure
            }
            return group
        }

        /// The library keeps an identity in the keychain access group that
        /// the app sets. An app extension with the same group can then use
        /// the identity.
        @Test func keychainAccessGroup() async throws {
            let own = try DeviceTests.defaultAccessGroup()
            let team = try #require(own.split(separator: ".").first)
            let group = "\(team).dev.eaceto.libs.pqseal.shared"
            #expect(own != group)

            let service = "pqseal.test.\(UUID().uuidString)"
            let shared = IdentityStore(service: service, accessGroup: group)
            let id = SecureEnclaveTests.newId("group")
            defer { try? shared.delete(id: id) }
            let data = self.data

            let publicKey = try await PQSeal.createIdentity(id: id, userPresence: false, store: shared)
            // The record is in the group of the setting, not in the default group.
            var query = shared.query(id: id)
            query[kSecReturnAttributes as String] = true
            var result: CFTypeRef?
            #expect(SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess)
            #expect((result as? [String: Any])?[kSecAttrAccessGroup as String] as? String == group)
            #expect(throws: PQSealError.identityNotFound) {
                try IdentityStore(service: service, accessGroup: own).read(id: id)
            }
            // A store without a group searches all the groups of the app.
            #expect(try IdentityStore(service: service).read(id: id).publicKey == publicKey)

            let signature = try await PQSeal.withPrivateKeys(id: id, store: shared) { try $0.sign(data) }
            #expect(PQSeal.verify(signature, data: data, publicKey: publicKey))
            #expect(try PQSeal.protection(id: id, store: shared).mlkem == .secureEnclave)

            // A group that the app does not have.
            let other = IdentityStore(service: service, accessGroup: "\(team).dev.eaceto.libs.pqseal.absent")
            let otherId = SecureEnclaveTests.newId("group")
            await #expect(throws: PQSealError.hardwareFailure) {
                try await PQSeal.createIdentity(id: otherId, userPresence: false, store: other)
            }

            try shared.delete(id: id)
            #expect(throws: PQSealError.identityNotFound) { try shared.read(id: id) }
        }

        /// An identity without user presence works while the device is
        /// locked. This is the case of an app in the background.
        ///
        /// A person must lock the device after the test starts. The test
        /// waits for a maximum of 3 minutes. To do the test, give the
        /// environment variable `PQSEAL_LOCKED` with the value `1`.
        @Test(
            .enabled(if: ProcessInfo.processInfo.environment["PQSEAL_LOCKED"] == "1"),
            .timeLimit(.minutes(6)))
        func identityWorksWhileTheDeviceIsLocked() async throws {
            let ids = [SecureEnclaveTests.newId("locked"), SecureEnclaveTests.newId("locked")]
            let presence = SecureEnclaveTests.newId("locked")
            let later = SecureEnclaveTests.newId("locked")
            defer { for id in ids + [presence, later] { try? PQSeal.deleteIdentity(id: id) } }
            let a = try await PQSeal.createIdentity(id: ids[0])
            let b = try await PQSeal.createIdentity(id: ids[1])
            _ = try await PQSeal.createIdentity(id: presence, userPresence: true)

            // The system keeps the app in operation for a short time after
            // the device locks.
            let task = await UIApplication.shared.beginBackgroundTask()
            defer { Task { @MainActor in UIApplication.shared.endBackgroundTask(task) } }
            print("PQSEAL: lock the device now")
            var seconds = 0.0
            while await UIApplication.shared.isProtectedDataAvailable, seconds < 180 {
                try await Task.sleep(for: .milliseconds(500))
                seconds += 0.5
            }
            let locked = await !UIApplication.shared.isProtectedDataAvailable
            print("PQSEAL: locked=\(locked) after \(seconds) s")
            try #require(locked, "The device did not lock in 3 minutes.")

            #expect(try PQSeal.publicKey(id: ids[0]) == a)
            let signature = try await PQSeal.sign(data, id: ids[0])
            #expect(PQSeal.verify(signature, data: data, publicKey: a))
            let ciphertext = try PQSeal.encrypt(data, publicKey: a)
            #expect(try await PQSeal.decrypt(ciphertext, id: ids[0]) == data)
            let sealed = try await PQSeal.seal(data, id: ids[0], recipientPublicKey: b)
            #expect(try await PQSeal.open(sealed, id: ids[1], senderPublicKey: a) == data)
            #expect(try PQSeal.protection(id: ids[0]).mldsa == .secureEnclave)
            // A new identity can also be made while the device is locked.
            let c = try await PQSeal.createIdentity(id: later)
            #expect(PQSeal.verify(try await PQSeal.sign(data, id: later), data: data, publicKey: c))

            // An identity with user presence does not work without the user.
            // On an iPhone with iOS 27.2, the error was `identityLocked`.
            let data = self.data
            do {
                _ = try await PQSeal.withPrivateKeys(id: presence, interactionAllowed: false) { try $0.sign(data) }
                Issue.record("An identity with user presence made a signature while the device was locked.")
            } catch {
                print("PQSEAL: user presence while locked: \(error)")
            }
        }
    }
#endif
