import CryptoKit
import Foundation

@testable import PQSeal

/// Private keys in memory.
///
/// This type is part of the tests. The library does not contain it: the
/// identities of an app always have their private keys in the Secure
/// Enclave. The tests use this type to read the test vectors of
/// spec/vectors, which contain private keys in the format of
/// spec/format.md, section 6, and to do the operations on a computer
/// without a Secure Enclave.
struct SoftwareKeys: PrivateKeys {
    private let mldsa: MLDSA87.PrivateKey
    private let ecdsa: P256.Signing.PrivateKey
    private let mlkem: MLKEM1024.PrivateKey
    private let ecdh: P256.KeyAgreement.PrivateKey
    let publicKeys: PublicKeys

    /// Makes new random keys.
    init() throws {
        try self.init(
            mldsa: try MLDSA87.PrivateKey(), ecdsa: P256.Signing.PrivateKey(),
            mlkem: try MLKEM1024.PrivateKey(), ecdh: P256.KeyAgreement.PrivateKey())
    }

    /// Reads a private key. Gives `PQSealError.hardwareFailure` if the format
    /// is incorrect.
    init(privateKey: Data) throws {
        guard let bytes = Format.bytes(of: privateKey, kind: .privateKey), bytes.count == Format.privateKeySize
        else {
            throw PQSealError.hardwareFailure
        }
        var offset = Format.headerSize
        func next(_ size: Int) -> Data {
            defer { offset += size }
            return Data(bytes[offset..<(offset + size)])
        }
        let mldsaSeed = next(Format.mldsaSeedSize)
        let ecdsaScalar = next(Format.p256ScalarSize)
        let mlkemSeed = next(Format.mlkemSeedSize)
        let ecdhScalar = next(Format.p256ScalarSize)
        // The key for signatures and the key for the key agreement must be
        // different keys.
        guard ecdsaScalar != ecdhScalar else {
            throw PQSealError.hardwareFailure
        }
        do {
            try self.init(
                mldsa: try MLDSA87.PrivateKey(seedRepresentation: mldsaSeed, publicKey: nil),
                ecdsa: try P256.Signing.PrivateKey(rawRepresentation: ecdsaScalar),
                mlkem: try MLKEM1024.PrivateKey(seedRepresentation: mlkemSeed, publicKey: nil),
                ecdh: try P256.KeyAgreement.PrivateKey(rawRepresentation: ecdhScalar))
        } catch {
            throw PQSealError.hardwareFailure
        }
    }

    private init(
        mldsa: MLDSA87.PrivateKey, ecdsa: P256.Signing.PrivateKey,
        mlkem: MLKEM1024.PrivateKey, ecdh: P256.KeyAgreement.PrivateKey
    ) throws {
        self.mldsa = mldsa
        self.ecdsa = ecdsa
        self.mlkem = mlkem
        self.ecdh = ecdh
        publicKeys = try PublicKeys(
            PublicKeys.encode(
                mldsa: mldsa.publicKey, ecdsa: ecdsa.publicKey, mlkem: mlkem.publicKey, ecdh: ecdh.publicKey))
    }

    /// The private keys in the format of spec/format.md, section 6.
    var privateKey: Data {
        Format.header(.privateKey) + mldsa.seedRepresentation + ecdsa.rawRepresentation
            + mlkem.seedRepresentation + ecdh.rawRepresentation
    }

    func mldsaSignature(for message: Data) throws -> Data {
        do { return try mldsa.signature(for: message) } catch { throw PQSealError.hardwareFailure }
    }

    func ecdsaSignature(for message: Data) throws -> Data {
        do { return try ecdsa.signature(for: message).rawRepresentation } catch { throw PQSealError.hardwareFailure }
    }

    func ecdhSecret(with publicKey: P256.KeyAgreement.PublicKey) throws -> SharedSecret {
        do { return try ecdh.sharedSecretFromKeyAgreement(with: publicKey) } catch { throw PQSealError.hardwareFailure }
    }

    func mlkemSecret(from ciphertext: Data) throws -> SymmetricKey {
        do { return try mlkem.decapsulate(ciphertext) } catch { throw PQSealError.hardwareFailure }
    }
}
