import CryptoKit
import Foundation

/// The operations that need the four private keys of one identity.
///
/// The secure hardware does these operations in the library. The tests also
/// do them with keys in memory.
///
/// The functions give only `PQSealError` values. They do not give an error
/// for incorrect input from a different person. Thus an error from these
/// functions is always a failure of the hardware or of the user approval.
protocol PrivateKeys {
    var publicKeys: PublicKeys { get }
    /// Returns an ML-DSA-87 signature of the message. The context is empty.
    func mldsaSignature(for message: Data) throws -> Data
    /// Returns an ECDSA P-256 signature of the message as `r`, then `s`.
    func ecdsaSignature(for message: Data) throws -> Data
    /// Returns the ECDH shared secret: the X coordinate of the shared point.
    func ecdhSecret(with publicKey: P256.KeyAgreement.PublicKey) throws -> SharedSecret
    /// Returns the ML-KEM-1024 shared secret.
    func mlkemSecret(from ciphertext: Data) throws -> SymmetricKey
}

extension PrivateKeys {
    /// Signs the data for `PQSeal.sign`. The signed message includes the
    /// public key of the identity. Thus the signature is valid only for
    /// this public key.
    func sign(_ data: Data) throws -> Data {
        try sign(.sign, [publicKeys.hash, Format.sha512(data)])
    }

    /// Signs the label and the parts. Each part must have a fixed size.
    func sign(_ purpose: Format.Purpose, _ parts: [Data]) throws -> Data {
        let message = Operations.signedMessage(purpose, parts)
        let mldsaSignature = try mldsaSignature(for: message)
        var ecdsaSignature = [UInt8](try ecdsaSignature(for: message))
        guard mldsaSignature.count == Format.mldsaSignatureSize,
            ecdsaSignature.count == Format.ecdsaSignatureSize
        else {
            throw PQSealError.hardwareFailure
        }
        // The format permits only the low value of s.
        let s = Array(ecdsaSignature[32..<64])
        if P256Order.isLarger(s, than: P256Order.halfOrder) {
            ecdsaSignature.replaceSubrange(32..<64, with: P256Order.negate(s))
        }
        return Format.header(.signature) + mldsaSignature + Data(ecdsaSignature)
    }

    func decrypt(_ kind: Format.Kind, _ purpose: Format.Purpose, _ ciphertext: Data) throws -> Data {
        try decrypt(EncryptedMessage(ciphertext, kind: kind), purpose)
    }

    func decrypt(_ message: EncryptedMessage, _ purpose: Format.Purpose) throws -> Data {
        // These two operations use the private keys. Their errors are not
        // errors of the ciphertext. An incorrect ML-KEM ciphertext gives a
        // secret that is not correct, and no error. Then the check of the
        // tag fails.
        let ecdhSecret = try ecdhSecret(with: message.ephemeral)
        let mlkemSecret = try mlkemSecret(from: message.mlkemCiphertext)

        do {
            let (key, nonce) = try Operations.deriveCipher(
                purpose, ecdhSecret: ecdhSecret, mlkemSecret: mlkemSecret,
                recipientPublicKey: publicKeys.raw, response: message.response)
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: message.encryptedData, tag: message.tag)
            return try AES.GCM.open(box, using: key)
        } catch {
            throw PQSealError.invalidCiphertext
        }
    }

    func seal(_ data: Data, for recipient: PublicKeys) throws -> Data {
        guard data.count <= Format.maximumDataSize else {
            throw PQSealError.dataTooLarge
        }
        // The signature includes the two public keys. Thus the recipient
        // cannot send the signed data to a different person as if it came
        // from the sender.
        let signature = try sign(.sealSign, [publicKeys.hash, recipient.hash, Format.sha512(data)])
        // The fingerprint tells the recipient which public key verifies
        // the signature. It is not a proof: the signature is the proof.
        return try recipient.encrypt(.sealed, .sealEncrypt, publicKeys.hash + signature + data)
    }

    func open(_ sealed: Data, from sender: PublicKeys) throws -> Data {
        try open(EncryptedMessage(sealed, kind: .sealed), from: [sender]).data
    }

    /// Decrypts sealed data, finds the sender in the list with the
    /// fingerprint in the sealed data, and verifies the signature. The
    /// function gives no data before all the checks are complete.
    func open(_ message: EncryptedMessage, from senders: [PublicKeys]) throws -> (data: Data, sender: PublicKeys) {
        let inner = [UInt8](try decrypt(message, .sealEncrypt))
        let signatureStart = Format.fingerprintSize
        let dataStart = signatureStart + Format.signatureSize
        guard inner.count >= dataStart else {
            throw PQSealError.invalidCiphertext
        }
        let fingerprint = Data(inner[..<signatureStart])
        let signature = Data(inner[signatureStart..<dataStart])
        let data = Data(inner[dataStart...])
        guard let sender = senders.first(where: { $0.hash == fingerprint }),
            sender.verify(signature, .sealSign, [sender.hash, publicKeys.hash, Format.sha512(data)])
        else {
            throw PQSealError.invalidSignature
        }
        return (data, sender)
    }
}

extension PublicKeys {
    /// Tells if the signature from `PQSeal.sign` is correct for the data and
    /// this public key.
    func verify(_ signature: Data, data: Data) -> Bool {
        verify(signature, .sign, [hash, Format.sha512(data)])
    }

    /// Tells if the signature is correct for the label and the parts. The
    /// two parts of the signature must be correct.
    func verify(_ signature: Data, _ purpose: Format.Purpose, _ parts: [Data]) -> Bool {
        guard let bytes = Format.bytes(of: signature, kind: .signature), bytes.count == Format.signatureSize else {
            return false
        }
        let mldsaEnd = Format.headerSize + Format.mldsaSignatureSize
        let message = Operations.signedMessage(purpose, parts)

        let mldsaValid = mldsa.isValidSignature(Data(bytes[Format.headerSize..<mldsaEnd]), for: message)

        let r = Array(bytes[mldsaEnd..<(mldsaEnd + 32)])
        let s = Array(bytes[(mldsaEnd + 32)...])
        var ecdsaValid = false
        if !P256Order.isZero(r), P256Order.isLarger(P256Order.order, than: r),
            !P256Order.isZero(s), !P256Order.isLarger(s, than: P256Order.halfOrder),
            let ecdsaSignature = try? P256.Signing.ECDSASignature(rawRepresentation: Data(r + s))
        {
            ecdsaValid = ecdsa.isValidSignature(ecdsaSignature, for: message)
        }
        return mldsaValid && ecdsaValid
    }

    /// Encrypts the data. The caller examines the size of the data.
    func encrypt(_ kind: Format.Kind, _ purpose: Format.Purpose, _ data: Data) throws -> Data {
        do {
            // ECDH P-256 with a new key for each message.
            let ephemeral = P256.KeyAgreement.PrivateKey()
            let ecdhSecret = try ephemeral.sharedSecretFromKeyAgreement(with: ecdh)
            // ML-KEM-1024.
            let encapsulation = try mlkem.encapsulate()

            let response = ephemeral.publicKey.x963Representation + encapsulation.encapsulated
            let (key, nonce) = try Operations.deriveCipher(
                purpose, ecdhSecret: ecdhSecret, mlkemSecret: encapsulation.sharedSecret,
                recipientPublicKey: raw, response: response)
            let box = try AES.GCM.seal(data, using: key, nonce: nonce)
            return Format.header(kind) + response + box.ciphertext + box.tag
        } catch {
            throw PQSealError.hardwareFailure
        }
    }
}

enum Operations {
    /// Returns the bytes that the two algorithms sign: the label, then the
    /// parts.
    static func signedMessage(_ purpose: Format.Purpose, _ parts: [Data]) -> Data {
        parts.reduce(Format.label(purpose)) { $0 + $1 }
    }

    /// Returns 32 bytes of key, then 12 bytes of nonce.
    ///
    /// The derivation follows the CatKDF construction of ETSI TS 103 744 in
    /// static mode, with HKDF and SHA-384. See spec/format.md, section 8.1.
    ///
    /// The secrets stay in the types of CryptoKit, which erase their memory
    /// at the end of their life. The function makes one copy of the two
    /// secrets and erases it.
    static func deriveMaterial(
        _ purpose: Format.Purpose, ecdhSecret: some ContiguousBytes, mlkemSecret: some ContiguousBytes,
        recipientPublicKey: Data, response: Data
    ) -> SymmetricKey {
        var context = SHA384()
        context.update(data: Format.u32(0))  // The info field is empty.
        context.update(data: Format.u32(recipientPublicKey.count))
        context.update(data: recipientPublicKey)
        context.update(data: Format.u32(response.count))
        context.update(data: response)

        // The ECDH secret, then the ML-KEM secret. The capacity is the full
        // size, thus the array does not move while it gets the bytes.
        var secret: [UInt8] = []
        secret.reserveCapacity(2 * Format.p256ScalarSize)
        ecdhSecret.withUnsafeBytes { secret.append(contentsOf: $0) }
        mlkemSecret.withUnsafeBytes { secret.append(contentsOf: $0) }
        defer { erase(&secret) }

        return HKDF<SHA384>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: secret),
            salt: Format.label(purpose),
            info: Data(context.finalize()),
            outputByteCount: Format.aeadKeySize + Format.aeadNonceSize)
    }

    /// Combines the two shared secrets and returns the AES-256-GCM key and
    /// the nonce for one message.
    ///
    /// The header, the public key of the recipient and the response are
    /// inputs of the key. A change of one of them gives a different key.
    /// Thus the additional data of AES-GCM can be empty.
    static func deriveCipher(
        _ purpose: Format.Purpose, ecdhSecret: some ContiguousBytes, mlkemSecret: some ContiguousBytes,
        recipientPublicKey: Data, response: Data
    ) throws -> (SymmetricKey, AES.GCM.Nonce) {
        let material = deriveMaterial(
            purpose, ecdhSecret: ecdhSecret, mlkemSecret: mlkemSecret,
            recipientPublicKey: recipientPublicKey, response: response)
        return try material.withUnsafeBytes { bytes in
            let key = SymmetricKey(data: UnsafeRawBufferPointer(rebasing: bytes[..<Format.aeadKeySize]))
            let nonce = try AES.GCM.Nonce(data: Data(bytes[Format.aeadKeySize...]))
            return (key, nonce)
        }
    }

    /// Writes zeros into the bytes. The compiler does not remove this
    /// operation.
    static func erase(_ bytes: inout [UInt8]) {
        bytes.withUnsafeMutableBytes { buffer in
            guard let address = buffer.baseAddress else { return }
            _ = memset_s(address, buffer.count, 0, buffer.count)
        }
    }
}
