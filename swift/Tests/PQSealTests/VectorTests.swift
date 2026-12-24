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
        #expect(vectors.publicKeys.count >= 20)
        #expect(vectors.signatures.count >= 30)
        #expect(vectors.ciphertexts.count >= 19)
        #expect(vectors.sealed.count >= 38)
        #expect(vectors.sealedMany.count >= 4)
        // The file has vectors for the two results.
        #expect(vectors.publicKeys.contains { $0.valid } && vectors.publicKeys.contains { !$0.valid })
        #expect(vectors.signatures.contains { $0.valid } && vectors.signatures.contains { !$0.valid })
        #expect(vectors.signatures.contains { $0.publicKey != nil })
        #expect(vectors.ciphertexts.contains { $0.error == nil } && vectors.ciphertexts.contains { $0.error != nil })
        #expect(vectors.sealed.contains { $0.error == "invalidSignature" })
        #expect(vectors.sealed.contains { $0.error == "invalidCiphertext" })
        #expect(vectors.signatures.contains { $0.context != nil && $0.valid })
        #expect(vectors.sealed.contains { $0.context != nil && $0.error == nil })
        #expect(vectors.sealedMany.contains { $0.context != nil })
        #expect(Set(vectors.sealedMany.map { $0.slots.count }).isSuperset(of: [1, 2, 16]))
        #expect(vectors.sealedMany.contains { $0.slots.contains { $0.error == "invalidCiphertext" } })
        #expect(vectors.sealedMany.contains { $0.slots.contains { $0.error == "invalidSignature" } })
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
            // A vector without a context gets no context.
            let valid =
                if let context = vector.context {
                    PQSeal.verify(vector.signature, data: vector.data, publicKey: publicKey, context: context)
                } else {
                    PQSeal.verify(vector.signature, data: vector.data, publicKey: publicKey)
                }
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
            // A vector without a context gets no context.
            let result = Result {
                if let context = vector.context {
                    try keys.open(vector.sealed, from: sender, context: context)
                } else {
                    try keys.open(vector.sealed, from: sender)
                }
            }
            check(result, data: vector.data, error: vector.error, "sealed: \(vector.name)")
        }
    }

    /// Each slot opens the body. The slot, then the body, is sealed data,
    /// and it must give the same result.
    @Test func sealedMany() throws {
        for vector in vectors.sealedMany {
            let sender = try PublicKeys(vectors.publicKey(vector.sender))
            let context = vector.context ?? Data()
            for (index, slot) in vector.slots.enumerated() {
                let name = "\(vector.name), slot \(index)"
                let keys = try vectors.keys(slot.recipient)
                let want = slot.error == nil ? vector.data : nil

                let separate = Result {
                    let message = try SealedMessage(body: vector.body, slot: slot.slot)
                    let opened = try keys.open(message, from: [sender], context: context)
                    #expect(opened.sender.raw == sender.raw, "sealed for many: \(name)")
                    return opened.data
                }
                check(separate, data: want, error: slot.error, "sealed for many: \(name)")

                let joined = Result { try keys.open(slot.slot + vector.body, from: sender, context: context) }
                check(joined, data: want, error: slot.error, "sealed for many, joined: \(name)")
            }
        }
    }

    /// Compares a result with the expected data or the expected error of
    /// a vector.
    private func check(_ result: Result<Data, Error>, data: Data?, error: String?, _ name: String) {
        switch result {
        case .success(let got):
            #expect(error == nil, "\(name)")
            #expect(got == data, "\(name)")
        case .failure(let failure):
            #expect(error != nil && vectorName(of: failure) == error, "\(name)")
        }
    }
}
