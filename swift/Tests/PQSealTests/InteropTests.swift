import CryptoKit
import Foundation
import Testing

@testable import PQSeal

/// Tests with the other libraries. The private keys of this library are in
/// the Secure Enclave of this computer.
///
/// The script interop/run.sh does the tests with the Go package in this
/// sequence:
///
/// 1. `export`: a Secure Enclave identity makes data for the Go package.
/// 2. The Go program examines that data and makes data for the identity.
/// 3. `import`: the Secure Enclave identity examines the data from Go.
///
/// The script interop/run-devices.sh does the tests with the Kotlin library.
/// Each of the two libraries has its private keys in secure hardware. Thus
/// no library has the private keys of the other one. The sequence is:
///
/// 1. `export`: each library makes an identity, and gives its public key and
///    a signature.
/// 2. `peerExport`: each library examines the signature of the other
///    library, then encrypts data and seals data for it.
/// 3. `peerImport`: each library decrypts and opens the data from the other
///    library.
///
/// The tests run only if the script sets the environment variables.
@Suite("Interoperation with the other libraries", .serialized)
struct InteropTests {
    /// The folder of the files for the other libraries. On a computer, the
    /// script gives it. On an iOS device, it is the folder `interop` in the
    /// documents of the test app, and the script copies the files to and
    /// from the device.
    static let directory: String? = {
        if let directory = ProcessInfo.processInfo.environment["PQSEAL_INTEROP_DIR"] {
            return directory
        }
        #if os(iOS)
            let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            let folder = documents.appendingPathComponent("interop")
            try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            return folder.path
        #else
            return nil
        #endif
    }()
    static let phase = ProcessInfo.processInfo.environment["PQSEAL_INTEROP_PHASE"]
    static let id = "pqseal-interop"
    static let data = Data("Made by the Swift library with Secure Enclave keys.".utf8)

    init() {
        TestKeychain.prepare()
    }

    /// The data that the `export` test of a library makes. The file has the
    /// same format in the Swift library and in the Kotlin library.
    struct FromDevice: Codable {
        let publicKey: Data
        let data: Data
        let signature: Data
        let ciphertextForBob: Data
        let sealedForBob: Data
    }

    /// The data that an identity of one library makes for an identity of the
    /// other library.
    struct ForPeer: Codable {
        let data: Data
        let ciphertext: Data
        let sealed: Data
    }

    struct FromGo: Codable {
        let data: Data
        let signatureFromBob: Data
        let ciphertext: Data
        /// A ciphertext with an ECDH secret that starts with a zero byte.
        /// The Go program makes it with code that does not use the Go
        /// package.
        let ciphertextZeroSecret: Data
        let sealedFromBob: Data
        let sealedFromCarol: Data
    }

    static func url(_ name: String) -> URL {
        URL(fileURLWithPath: directory!).appendingPathComponent(name)
    }

    static func read<Value: Decodable>(_ name: String) throws -> Value {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(Value.self, from: Data(contentsOf: url(name)))
    }

    static func write<Value: Encodable>(_ value: Value, to name: String) throws {
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        try encoder.encode(value).write(to: url(name))
    }

    @Test(.enabled(if: phase == "export" && SecureEnclave.isAvailable))
    func export() async throws {
        let vectors = try Vectors.load()
        try PQSeal.deleteIdentity(id: InteropTests.id)
        let publicKey = try await PQSeal.createIdentity(id: InteropTests.id)
        let bob = vectors.publicKey("bob")

        let output = FromDevice(
            publicKey: publicKey,
            data: InteropTests.data,
            signature: try await PQSeal.sign(InteropTests.data, id: InteropTests.id),
            ciphertextForBob: try PQSeal.encrypt(InteropTests.data, publicKey: bob),
            sealedForBob: try await PQSeal.seal(InteropTests.data, id: InteropTests.id, recipientPublicKey: bob))
        try InteropTests.write(output, to: "device.json")
    }

    @Test(.enabled(if: phase == "import" && SecureEnclave.isAvailable))
    func `import`() async throws {
        defer { try? PQSeal.deleteIdentity(id: InteropTests.id) }
        let vectors = try Vectors.load()
        let input: FromGo = try InteropTests.read("go.json")
        let bob = vectors.publicKey("bob")

        #expect(PQSeal.verify(input.signatureFromBob, data: input.data, publicKey: bob))
        #expect(try await PQSeal.decrypt(input.ciphertext, id: InteropTests.id) == input.data)
        // The Secure Enclave must give an ECDH secret of 32 bytes, also if
        // the secret starts with a zero byte.
        #expect(try await PQSeal.decrypt(input.ciphertextZeroSecret, id: InteropTests.id) == input.data)
        #expect(try await PQSeal.open(input.sealedFromBob, id: InteropTests.id, senderPublicKey: bob) == input.data)
        // Carol made this sealed data. It must not open as data from Bob.
        await #expect(throws: PQSealError.invalidSignature) {
            try await PQSeal.open(input.sealedFromCarol, id: InteropTests.id, senderPublicKey: bob)
        }
    }

    /// Examines the signature of the identity of the other library, then
    /// makes data for that identity. The file peer-device.json is the file
    /// device.json of the other library.
    @Test(.enabled(if: phase == "peerExport" && SecureEnclave.isAvailable))
    func peerExport() async throws {
        let id = InteropTests.id
        let mine: FromDevice = try InteropTests.read("device.json")
        let peer: FromDevice = try InteropTests.read("peer-device.json")
        #expect(try PQSeal.publicKey(id: id) == mine.publicKey)
        #expect(peer.publicKey.count == 4292)
        #expect(peer.publicKey != mine.publicKey)
        #expect(!peer.data.isEmpty)
        #expect(peer.data != mine.data)

        #expect(PQSeal.verify(peer.signature, data: peer.data, publicKey: peer.publicKey))
        // The signature is valid only for the public key and the data of the
        // other identity.
        #expect(!PQSeal.verify(peer.signature, data: peer.data, publicKey: mine.publicKey))
        #expect(!PQSeal.verify(peer.signature, data: mine.data, publicKey: peer.publicKey))
        #expect(!PQSeal.verify(mine.signature, data: mine.data, publicKey: peer.publicKey))

        let output = ForPeer(
            data: mine.data,
            ciphertext: try PQSeal.encrypt(mine.data, publicKey: peer.publicKey),
            sealed: try await PQSeal.seal(mine.data, id: id, recipientPublicKey: peer.publicKey))
        try InteropTests.write(output, to: "for-peer.json")
    }

    /// Decrypts and opens the data from the identity of the other library.
    /// The file from-peer.json is the file for-peer.json of the other
    /// library.
    @Test(.enabled(if: phase == "peerImport" && SecureEnclave.isAvailable))
    func peerImport() async throws {
        let id = InteropTests.id
        defer { try? PQSeal.deleteIdentity(id: id) }
        let vectors = try Vectors.load()
        let mine: FromDevice = try InteropTests.read("device.json")
        let peer: FromDevice = try InteropTests.read("peer-device.json")
        let input: ForPeer = try InteropTests.read("from-peer.json")
        #expect(input.data == peer.data)

        #expect(try await PQSeal.decrypt(input.ciphertext, id: id) == input.data)
        #expect(try await PQSeal.open(input.sealed, id: id, senderPublicKey: peer.publicKey) == input.data)
        // The sealed data must not open as data from a different sender.
        for sender in [vectors.publicKey("bob"), mine.publicKey] {
            await #expect(throws: PQSealError.invalidSignature) {
                try await PQSeal.open(input.sealed, id: id, senderPublicKey: sender)
            }
        }
        // Sealed data is not a ciphertext, and a ciphertext is not sealed
        // data.
        await #expect(throws: PQSealError.invalidCiphertext) {
            try await PQSeal.decrypt(input.sealed, id: id)
        }
        await #expect(throws: PQSealError.invalidCiphertext) {
            try await PQSeal.open(input.ciphertext, id: id, senderPublicKey: peer.publicKey)
        }
    }
}

/// A test that shows the system prompt for user presence. A person must
/// approve the prompts. To do the test, run:
///
///     PQSEAL_INTERACTIVE=1 swift test --filter InteractiveTests
///
/// The system must show one prompt for the signature and one prompt for the
/// decryption.
@Suite("User presence with a prompt", .serialized)
struct InteractiveTests {
    static let enabled = ProcessInfo.processInfo.environment["PQSEAL_INTERACTIVE"] == "1"

    init() {
        TestKeychain.prepare()
    }

    @Test(.enabled(if: enabled && SecureEnclave.isAvailable))
    func signAndDecryptWithApproval() async throws {
        let id = SecureEnclaveTests.newId("interactive")
        defer { try? PQSeal.deleteIdentity(id: id) }
        let publicKey = try await PQSeal.createIdentity(id: id, userPresence: true)
        let data = Data("data".utf8)

        let signature = try await PQSeal.sign(data, id: id)
        #expect(PQSeal.verify(signature, data: data, publicKey: publicKey))

        let ciphertext = try PQSeal.encrypt(data, publicKey: publicKey)
        #expect(try await PQSeal.decrypt(ciphertext, id: id) == data)
    }
}
