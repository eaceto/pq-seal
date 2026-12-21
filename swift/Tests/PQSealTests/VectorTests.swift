import Foundation
import Testing

@testable import PQSeal

@Suite("Test vectors of spec/vectors/v1.json")
struct VectorTests {
    let vectors: Vectors

    init() throws {
        vectors = try Vectors.load()
    }

    @Test func fileIsComplete() {
        #expect(vectors.formatVersion == 1)
        #expect(vectors.identities.count == 3)
        #expect(vectors.publicKeys.count >= 18)
        #expect(vectors.signatures.count >= 20)
        #expect(vectors.ciphertexts.count >= 15)
        #expect(vectors.sealed.count >= 12)
        // The file has vectors for the two results.
        #expect(vectors.publicKeys.contains { $0.valid } && vectors.publicKeys.contains { !$0.valid })
        #expect(vectors.signatures.contains { $0.valid } && vectors.signatures.contains { !$0.valid })
        #expect(vectors.signatures.contains { $0.publicKey != nil })
        #expect(vectors.ciphertexts.contains { $0.error == nil } && vectors.ciphertexts.contains { $0.error != nil })
        #expect(vectors.sealed.contains { $0.error == "invalidSignature" })
    }

    @Test func publicKeyComesFromPrivateKey() throws {
        for (name, identity) in vectors.identities {
            let keys = try SoftwareKeys(privateKey: identity.privateKey)
            #expect(keys.publicKeys.raw == identity.publicKey, "identity \(name)")
            #expect(keys.privateKey == identity.privateKey, "identity \(name)")
        }
    }

    @Test func publicKeys() {
        for vector in vectors.publicKeys {
            let accepted = (try? PublicKeys(vector.publicKey)) != nil
            #expect(accepted == vector.valid, "public key: \(vector.name)")
            let encrypted = (try? PQSeal.encrypt(Data(), publicKey: vector.publicKey)) != nil
            #expect(encrypted == vector.valid, "encrypt with public key: \(vector.name)")
        }
    }

    @Test func signatures() throws {
        for vector in vectors.signatures {
            // A vector has the name of an identity or a public key.
            #expect((vector.signer == nil) != (vector.publicKey == nil), "signature: \(vector.name)")
            let publicKey = try #require(
                vector.publicKey ?? vector.signer.map { vectors.publicKey($0) }, "signature: \(vector.name)")
            // The public key is always correct. Thus only the signature can
            // be the cause of the result.
            #expect((try? PublicKeys(publicKey)) != nil, "public key of signature: \(vector.name)")
            let valid = PQSeal.verify(vector.signature, data: vector.data, publicKey: publicKey)
            #expect(valid == vector.valid, "signature: \(vector.name)")
        }
    }

    @Test func ciphertexts() throws {
        for vector in vectors.ciphertexts {
            let keys = try vectors.keys(vector.recipient)
            do {
                let data = try keys.decrypt(.ciphertext, .encrypt, vector.ciphertext)
                #expect(vector.error == nil, "ciphertext: \(vector.name)")
                #expect(data == vector.data, "ciphertext: \(vector.name)")
            } catch {
                #expect(vectorName(of: error) == vector.error, "ciphertext: \(vector.name)")
            }
        }
    }

    @Test func sealed() throws {
        for vector in vectors.sealed {
            let keys = try vectors.keys(vector.recipient)
            let sender = try PublicKeys(vectors.publicKey(vector.sender))
            do {
                let data = try keys.open(vector.sealed, from: sender)
                #expect(vector.error == nil, "sealed: \(vector.name)")
                #expect(data == vector.data, "sealed: \(vector.name)")
            } catch {
                #expect(vectorName(of: error) == vector.error, "sealed: \(vector.name)")
            }
        }
    }
}
