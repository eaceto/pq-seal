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
    /// this public key. With a context, the signature is valid only for
    /// that context.
    func sign(_ data: Data, context: Data = Data()) throws -> Data {
        guard context.count <= Format.maximumContextSize else {
            throw PQSealError.dataTooLarge
        }
        let (purpose, parts) = Operations.signParts(publicKeys.hash, context: context, data: data)
        return try sign(purpose, parts)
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

    /// Seals the data for one recipient. The result is the slot of the
    /// recipient, then the body.
    func seal(_ data: Data, for recipient: PublicKeys, context: Data = Data(), padding: Int = 0) throws -> Data {
        let (body, slots) = try seal(data, for: [recipient], context: context, padding: padding)
        return slots[0] + body
    }

    /// Signs the data one time and encrypts it one time, for a list of
    /// recipients. The results are one body and one slot for each
    /// recipient, in the sequence of the list. See spec/format.md,
    /// section 9.5.
    func seal(
        _ data: Data, for recipients: [PublicKeys], context: Data = Data(), padding: Int = 0
    ) throws -> (body: Data, slots: [Data]) {
        let padded = try Operations.paddedSize(
            of: data.count, recipients: recipients.count, context: context, block: padding)

        // One secret for the body, and one salt for each recipient.
        var secret = try Operations.random(Format.bodySecretSize)
        var salts = try Operations.random(Format.saltSize * recipients.count)
        defer {
            Operations.erase(&secret)
            Operations.erase(&salts)
        }
        func salt(_ index: Int) -> ArraySlice<UInt8> {
            salts[(index * Format.saltSize)..<((index + 1) * Format.saltSize)]
        }

        // The commitments tell each recipient that the sender made the
        // data for it. They do not show the public keys of the recipients.
        var list = Data([UInt8(recipients.count)])
        for (index, recipient) in recipients.enumerated() {
            list += Operations.commitment(salt: salt(index), recipientHash: recipient.hash)
        }
        let block = Format.u32(data.count) + data + Data(count: padded - data.count)

        // The private keys do only this operation, for each number of
        // recipients.
        let signature = try sign(
            .sealSign, Operations.sealParts(senderHash: publicKeys.hash, context: context, list: list, block: block))
        // The fingerprint tells the recipient which public key verifies
        // the signature. It is not a proof: the signature is the proof.
        let body = try Operations.encryptBody(publicKeys.hash + signature + list + block, secret: secret)

        var slots: [Data] = []
        for (index, recipient) in recipients.enumerated() {
            var slotInner = Array(salt(index)) + secret
            defer { Operations.erase(&slotInner) }
            slots.append(try recipient.encrypt(.slot, .slot, slotInner))
        }
        return (body, slots)
    }

    func open(_ sealed: Data, from sender: PublicKeys, context: Data = Data()) throws -> Data {
        try open(SealedMessage(sealed), from: [sender], context: context).data
    }

    /// Decrypts the slot and the body, makes sure that the data is for
    /// this identity, finds the sender in the list with the fingerprint in
    /// the body, and verifies the signature. The function gives no data
    /// before all the checks are complete. See spec/format.md, section 9.6.
    func open(
        _ message: SealedMessage, from senders: [PublicKeys], context: Data = Data()
    ) throws -> (data: Data, sender: PublicKeys) {
        var slotInner = [UInt8](try decrypt(message.slot, .slot))
        defer { Operations.erase(&slotInner) }
        guard slotInner.count == Format.slotInnerSize else {
            throw PQSealError.invalidCiphertext
        }
        let salt = slotInner[..<Format.saltSize]
        let inner = try Operations.decryptBody(message.body, secret: slotInner[Format.saltSize...])

        // Divide the bytes into the fingerprint, the signature, the list
        // and the block.
        let signatureStart = Format.fingerprintSize
        let listStart = signatureStart + Format.signatureSize
        guard inner.count > listStart else {
            throw PQSealError.invalidCiphertext
        }
        let count = Int(inner[listStart])
        let blockStart = listStart + 1 + Format.commitmentSize * count
        let dataStart = blockStart + 4
        guard count > 0, inner.count >= dataStart else {
            throw PQSealError.invalidCiphertext
        }
        let size = inner[blockStart..<dataStart].reduce(0) { $0 << 8 | Int($1) }
        let paddedSize = inner.count - dataStart
        guard size <= paddedSize, paddedSize <= Format.maximumDataSize,
            inner[(dataStart + size)...].allSatisfy({ $0 == 0 })
        else {
            throw PQSealError.invalidCiphertext
        }
        let fingerprint = Data(inner[..<signatureStart])
        let signature = Data(inner[signatureStart..<listStart])
        let list = Data(inner[listStart..<blockStart])
        let block = Data(inner[blockStart...])

        // The data must be for this identity.
        let own = Operations.commitment(salt: salt, recipientHash: publicKeys.hash)
        var found = false
        for index in 0..<count {
            let start = list.startIndex + 1 + index * Format.commitmentSize
            if list[start..<(start + Format.commitmentSize)] == own {
                found = true
            }
        }
        guard found else {
            throw PQSealError.invalidSignature
        }
        guard let sender = senders.first(where: { $0.hash == fingerprint }),
            context.count <= Format.maximumContextSize,
            sender.verify(
                signature, .sealSign,
                Operations.sealParts(senderHash: sender.hash, context: context, list: list, block: block))
        else {
            throw PQSealError.invalidSignature
        }
        return (Data(inner[dataStart..<(dataStart + size)]), sender)
    }
}

extension PublicKeys {
    /// Tells if the signature from `PQSeal.sign` is correct for the data,
    /// this public key and the context.
    func verify(_ signature: Data, data: Data, context: Data = Data()) -> Bool {
        guard context.count <= Format.maximumContextSize else { return false }
        let (purpose, parts) = Operations.signParts(hash, context: context, data: data)
        return verify(signature, purpose, parts)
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
    func encrypt(_ kind: Format.Kind, _ purpose: Format.Purpose, _ data: some DataProtocol) throws -> Data {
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

    /// Returns the purpose and the parts of the signed message of
    /// `PQSeal.sign`. An empty context is the same as no context. A
    /// signature without a context has the same signed message as in
    /// release 0.0.2.
    static func signParts(_ publicHash: Data, context: Data, data: Data) -> (Format.Purpose, [Data]) {
        if context.isEmpty {
            return (.sign, [publicHash, Format.sha512(data)])
        }
        return (.signContext, [publicHash, Format.sha512(context), Format.sha512(data)])
    }

    /// Returns the parts of the signed message of sealed data: the
    /// fingerprint of the sender, and the hashes of the context, of the
    /// list of commitments and of the block. The list starts with the
    /// number of recipients. The block is the size of the data, the data
    /// and the padding.
    static func sealParts(senderHash: Data, context: Data, list: Data, block: Data) -> [Data] {
        [senderHash, Format.sha512(context), Format.sha512(list), Format.sha512(block)]
    }

    /// Returns the commitment to one recipient: the first 32 bytes of the
    /// SHA-512 hash of a label, the salt and the fingerprint of the
    /// recipient.
    static func commitment(salt: some DataProtocol, recipientHash: Data) -> Data {
        var hash = SHA512()
        hash.update(data: Format.label(.commitment))
        hash.update(data: salt)
        hash.update(data: recipientHash)
        return Data(hash.finalize().prefix(Format.commitmentSize))
    }

    /// Examines the inputs of `seal` that are not public keys, and returns
    /// the size of the data after the padding.
    ///
    /// A block of 0 or 1 gives no padding. A larger block gives a multiple
    /// of the block, and a minimum of one block. The function gives
    /// `PQSealError.invalidPublicKey` if there are no recipients. It gives
    /// `PQSealError.dataTooLarge` if there are too many recipients, if the
    /// context is too large, if the block is not correct, or if the result
    /// is larger than the maximum size of the data.
    static func paddedSize(of size: Int, recipients: Int, context: Data, block: Int) throws -> Int {
        guard recipients > 0 else {
            throw PQSealError.invalidPublicKey
        }
        guard recipients <= Format.maximumRecipients, context.count <= Format.maximumContextSize,
            (0...Format.maximumDataSize).contains(block), size <= Format.maximumDataSize
        else {
            throw PQSealError.dataTooLarge
        }
        if block <= 1 {
            return size
        }
        let padded = block * max(1, (size + block - 1) / block)
        guard padded <= Format.maximumDataSize else {
            throw PQSealError.dataTooLarge
        }
        return padded
    }

    /// Returns bytes from the random source of the system.
    static func random(_ count: Int) throws -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: count)
        guard SecRandomCopyBytes(kSecRandomDefault, count, &bytes) == errSecSuccess else {
            throw PQSealError.hardwareFailure
        }
        return bytes
    }

    /// Returns the AES-256-GCM key and the nonce of a body. Each body has a
    /// new secret. Thus the nonce is used only one time.
    static func deriveBodyCipher(secret: some ContiguousBytes) throws -> (SymmetricKey, AES.GCM.Nonce) {
        try cipher(from: deriveBodyMaterial(secret: secret))
    }

    /// Returns 32 bytes of key, then 12 bytes of nonce, for a body. See
    /// spec/format.md, section 9.2.
    static func deriveBodyMaterial(secret: some ContiguousBytes) -> SymmetricKey {
        secret.withUnsafeBytes { bytes in
            HKDF<SHA384>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: bytes),
                salt: Format.label(.body),
                info: Data(),
                outputByteCount: Format.aeadKeySize + Format.aeadNonceSize)
        }
    }

    /// Encrypts the bytes of a body with the secret. The caller makes a
    /// new secret for each body.
    static func encryptBody(_ inner: Data, secret: some ContiguousBytes) throws -> Data {
        do {
            let (key, nonce) = try deriveBodyCipher(secret: secret)
            let box = try AES.GCM.seal(inner, using: key, nonce: nonce)
            return Format.header(.body) + box.ciphertext + box.tag
        } catch {
            throw PQSealError.hardwareFailure
        }
    }

    /// Decrypts a body with the secret and examines the tag. Gives
    /// `PQSealError.invalidCiphertext` for all failures.
    static func decryptBody(_ body: EncryptedBody, secret: some ContiguousBytes) throws -> [UInt8] {
        do {
            let (key, nonce) = try deriveBodyCipher(secret: secret)
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: body.encryptedData, tag: body.tag)
            return [UInt8](try AES.GCM.open(box, using: key))
        } catch {
            throw PQSealError.invalidCiphertext
        }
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
        try cipher(
            from: deriveMaterial(
                purpose, ecdhSecret: ecdhSecret, mlkemSecret: mlkemSecret,
                recipientPublicKey: recipientPublicKey, response: response))
    }

    /// Divides the material into the key and the nonce. The key is the
    /// first 32 bytes. The nonce is the other 12 bytes.
    static func cipher(from material: SymmetricKey) throws -> (SymmetricKey, AES.GCM.Nonce) {
        try material.withUnsafeBytes { bytes in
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
