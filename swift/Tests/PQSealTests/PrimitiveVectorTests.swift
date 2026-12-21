import CryptoKit
import Foundation
import Testing

@testable import PQSeal

/// The content of spec/vectors/primitives.json: public test vectors for the
/// algorithms. The script spec/tools/primitives.py makes the file from the
/// vectors of NIST and of Project Wycheproof.
struct PrimitiveVectors: Decodable {
    struct MLKEMKeygen: Decodable {
        let id: String
        let seed: Data
        let ek: Data
    }
    struct MLKEMDecap: Decodable {
        let id: String
        let seed: Data
        let ek: Data
        let c: Data
        let k: Data
    }
    struct MLDSAKeygen: Decodable {
        let id: String
        let seed: Data
        let pk: Data
    }
    struct MLDSAVerify: Decodable {
        let id: String
        let pk: Data
        let message: Data
        let context: Data
        let signature: Data
        let valid: Bool
    }
    struct ECDSAVerify: Decodable {
        let id: String
        let publicKey: Data
        let message: Data
        let signature: Data
        let valid: Bool
    }
    struct ECDH: Decodable {
        let id: String
        let publicKey: Data
        let privateKey: Data
        let secret: Data
    }
    struct AESGCM: Decodable {
        let id: String
        let key: Data
        let nonce: Data
        let aad: Data
        let ciphertext: Data
        let tag: Data
        let plaintext: Data?
        let valid: Bool
    }
    struct HKDFCase: Decodable {
        let id: String
        let ikm: Data
        let salt: Data
        let info: Data
        let size: Int
        let okm: Data
    }

    let mlkem1024Keygen: [MLKEMKeygen]
    let mlkem1024Decap: [MLKEMDecap]
    let mldsa87Keygen: [MLDSAKeygen]
    let mldsa87Verify: [MLDSAVerify]
    let ecdsaP256Sha256Verify: [ECDSAVerify]
    let ecdhP256: [ECDH]
    let aes256Gcm: [AESGCM]
    let hkdfSha384: [HKDFCase]

    static func load() throws -> PrimitiveVectors {
        let url = Vectors.file("primitives.json")
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(PrimitiveVectors.self, from: Data(contentsOf: url))
    }
}

/// CryptoKit has no encapsulation with a given random value. Thus the
/// encapsulation vectors of the file are not part of these tests.
@Suite("Test vectors of the algorithms")
struct PrimitiveVectorTests {
    let vectors: PrimitiveVectors

    init() throws {
        vectors = try PrimitiveVectors.load()
    }

    @Test func fileIsComplete() {
        #expect(vectors.mlkem1024Keygen.count == 10)
        #expect(vectors.mlkem1024Decap.count == 16)
        #expect(vectors.mldsa87Keygen.count == 5)
        #expect(vectors.mldsa87Verify.count == 15)
        #expect(vectors.ecdsaP256Sha256Verify.count == 15)
        #expect(vectors.ecdhP256.count == 25)
        #expect(vectors.aes256Gcm.count == 75)
        #expect(vectors.hkdfSha384.count == 77)
        #expect(vectors.mldsa87Verify.contains { $0.valid } && vectors.mldsa87Verify.contains { !$0.valid })
        #expect(
            vectors.ecdsaP256Sha256Verify.contains { $0.valid } && vectors.ecdsaP256Sha256Verify.contains { !$0.valid })
        #expect(vectors.aes256Gcm.contains { $0.valid } && vectors.aes256Gcm.contains { !$0.valid })
    }

    @Test func mlkem() throws {
        for vector in vectors.mlkem1024Keygen {
            let key = try MLKEM1024.PrivateKey(seedRepresentation: vector.seed, publicKey: nil)
            #expect(key.publicKey.rawRepresentation == vector.ek, "\(vector.id)")
        }
        for vector in vectors.mlkem1024Decap {
            let key = try MLKEM1024.PrivateKey(seedRepresentation: vector.seed, publicKey: nil)
            #expect(key.publicKey.rawRepresentation == vector.ek, "\(vector.id)")
            let secret = try key.decapsulate(vector.c)
            #expect(secret.withUnsafeBytes { Data($0) } == vector.k, "\(vector.id)")
        }
    }

    @Test func mldsa() throws {
        for vector in vectors.mldsa87Keygen {
            let key = try MLDSA87.PrivateKey(seedRepresentation: vector.seed, publicKey: nil)
            #expect(key.publicKey.rawRepresentation == vector.pk, "\(vector.id)")
        }
        for vector in vectors.mldsa87Verify {
            let key = try MLDSA87.PublicKey(rawRepresentation: vector.pk)
            let valid = key.isValidSignature(vector.signature, for: vector.message, context: vector.context)
            #expect(valid == vector.valid, "\(vector.id)")
        }
    }

    @Test func ecdsa() throws {
        for vector in vectors.ecdsaP256Sha256Verify {
            let key = try P256.Signing.PublicKey(x963Representation: vector.publicKey)
            let signature = try P256.Signing.ECDSASignature(rawRepresentation: vector.signature)
            #expect(key.isValidSignature(signature, for: vector.message) == vector.valid, "\(vector.id)")
        }
    }

    @Test func ecdh() throws {
        for vector in vectors.ecdhP256 {
            let privateKey = try P256.KeyAgreement.PrivateKey(rawRepresentation: vector.privateKey)
            let publicKey = try P256.KeyAgreement.PublicKey(x963Representation: vector.publicKey)
            let secret = try privateKey.sharedSecretFromKeyAgreement(with: publicKey)
            #expect(secret.withUnsafeBytes { Data($0) } == vector.secret, "\(vector.id)")
        }
    }

    @Test func aesGCM() throws {
        for vector in vectors.aes256Gcm {
            let key = SymmetricKey(data: vector.key)
            let nonce = try AES.GCM.Nonce(data: vector.nonce)
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: vector.ciphertext, tag: vector.tag)
            let plaintext = try? AES.GCM.open(box, using: key, authenticating: vector.aad)
            #expect((plaintext != nil) == vector.valid, "\(vector.id)")
            guard vector.valid, let expected = vector.plaintext else { continue }
            #expect(plaintext == expected, "\(vector.id)")
            let sealed = try AES.GCM.seal(expected, using: key, nonce: nonce, authenticating: vector.aad)
            #expect(sealed.ciphertext == vector.ciphertext && sealed.tag == vector.tag, "\(vector.id)")
        }
    }

    @Test func hkdf() {
        for vector in vectors.hkdfSha384 {
            let key = HKDF<SHA384>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: vector.ikm), salt: vector.salt, info: vector.info,
                outputByteCount: vector.size)
            #expect(key.withUnsafeBytes { Data($0) } == vector.okm, "\(vector.id)")
        }
    }
}
