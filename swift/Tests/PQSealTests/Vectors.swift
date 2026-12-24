import Foundation

@testable import PQSeal

/// The test vectors of spec/vectors/v1.json. The Go package makes this
/// file. Each library must pass the vectors.
struct Vectors: Decodable {
    struct Identity: Decodable {
        let privateKey: Data
        let publicKey: Data
    }
    struct PublicKey: Decodable {
        let name: String
        let publicKey: Data
        let valid: Bool
    }
    struct Signature: Decodable {
        let name: String
        /// The name of the identity that owns the public key.
        let signer: String?
        /// A public key that is not the public key of one identity.
        let publicKey: Data?
        let data: Data
        /// The context for the verification. It is absent if the
        /// verification has no context.
        let context: Data?
        let signature: Data
        let valid: Bool
    }
    struct Ciphertext: Decodable {
        let name: String
        let recipient: String
        let ciphertext: Data
        let data: Data?
        let error: String?
    }
    struct Sealed: Decodable {
        let name: String
        let sender: String
        let recipient: String
        /// The context for the function that opens. It is absent if that
        /// function gets no context.
        let context: Data?
        let sealed: Data
        let data: Data?
        let error: String?
    }
    /// One body with the slots of its recipients.
    struct SealedMany: Decodable {
        struct Slot: Decodable {
            let recipient: String
            let slot: Data
            let error: String?
        }
        let name: String
        let sender: String
        let context: Data?
        let body: Data
        /// The expected result for each slot that has no error.
        let data: Data
        let slots: [Slot]
    }

    let formatVersion: Int
    let identities: [String: Identity]
    let publicKeys: [PublicKey]
    let signatures: [Signature]
    let ciphertexts: [Ciphertext]
    let sealed: [Sealed]
    let sealedMany: [SealedMany]

    static let url = Vectors.file("v1.json")

    /// Returns the location of a file of spec/vectors.
    ///
    /// On a computer, the file is in the repository. On an iOS device, the
    /// repository is not available, and the file is a resource of the test
    /// bundle.
    static func file(_ name: String) -> URL {
        let inRepository = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("spec/vectors/\(name)")
        if FileManager.default.fileExists(atPath: inRepository.path) {
            return inRepository
        }
        final class Marker {}
        let bundle = Bundle(for: Marker.self)
        return bundle.url(forResource: name, withExtension: nil) ?? inRepository
    }

    static func load() throws -> Vectors {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(Vectors.self, from: Data(contentsOf: url))
    }

    func keys(_ name: String) throws -> SoftwareKeys {
        try SoftwareKeys(privateKey: identities[name]!.privateKey)
    }

    func publicKey(_ name: String) -> Data {
        identities[name]!.publicKey
    }
}

/// The name of an error in the vector file.
func vectorName(of error: Error) -> String {
    switch error as? PQSealError {
    case .invalidCiphertext: return "invalidCiphertext"
    case .invalidSignature: return "invalidSignature"
    default: return "\(error)"
    }
}

/// Returns a copy of the data with one bit changed at the index.
func flip(_ data: Data, _ index: Int) -> Data {
    var bytes = [UInt8](data)
    bytes[index] ^= 0x01
    return Data(bytes)
}

func hex(_ bytes: some Sequence<UInt8>) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

/// Returns a copy of the bytes of a key or of a secret.
func bytes(of secret: some ContiguousBytes) -> [UInt8] {
    secret.withUnsafeBytes { Array($0) }
}
