import CryptoKit
import Foundation
import Testing

@testable import PQSeal

/// Tests of the operations with keys in memory. These tests do not use the
/// Secure Enclave. Thus they also run on a computer without one.
@Suite("Operations with software keys")
struct SoftwareTests {
    let alice: SoftwareKeys
    let bob: SoftwareKeys
    let carol: SoftwareKeys
    let data = Data("location 52.37, 4.89".utf8)

    init() throws {
        alice = try SoftwareKeys()
        bob = try SoftwareKeys()
        carol = try SoftwareKeys()
    }

    @Test func keysHaveTheCorrectSizes() throws {
        #expect(alice.publicKeys.raw.count == Format.publicKeySize)
        #expect(alice.privateKey.count == Format.privateKeySize)
        #expect(alice.publicKeys.raw != bob.publicKeys.raw)
        let loaded = try SoftwareKeys(privateKey: alice.privateKey)
        #expect(loaded.publicKeys.raw == alice.publicKeys.raw)
    }

    @Test func privateKeyFormatIsExamined() {
        let key = alice.privateKey
        #expect(throws: PQSealError.hardwareFailure) { try SoftwareKeys(privateKey: key.dropLast()) }
        #expect(throws: PQSealError.hardwareFailure) { try SoftwareKeys(privateKey: key + Data([0])) }
        #expect(throws: PQSealError.hardwareFailure) { try SoftwareKeys(privateKey: flip(key, 0)) }
        #expect(throws: PQSealError.hardwareFailure) { try SoftwareKeys(privateKey: flip(key, 1)) }
        // An ECDSA scalar of zero.
        var zero = [UInt8](key)
        for index in 34..<66 { zero[index] = 0 }
        #expect(throws: PQSealError.hardwareFailure) { try SoftwareKeys(privateKey: Data(zero)) }
        // The same scalar for ECDSA and for ECDH.
        var same = [UInt8](key)
        same.replaceSubrange(130..<162, with: same[34..<66])
        #expect(throws: PQSealError.hardwareFailure) { try SoftwareKeys(privateKey: Data(same)) }
    }

    /// The ECDSA key and the ECDH key of a public key must be different.
    @Test func publicKeyNeedsTwoDifferentP256Keys() throws {
        var same = [UInt8](alice.publicKeys.raw)
        same.replaceSubrange(4227..<4292, with: same[2594..<2659])
        let publicKey = Data(same)
        #expect(throws: PQSealError.invalidPublicKey) { try PublicKeys(publicKey) }
        #expect(throws: PQSealError.invalidPublicKey) { try PQSeal.encrypt(data, publicKey: publicKey) }
        #expect(!PQSeal.verify(try alice.sign(data), data: data, publicKey: publicKey))
        // The same change in the other direction.
        same = [UInt8](alice.publicKeys.raw)
        same.replaceSubrange(2594..<2659, with: same[4227..<4292])
        #expect(throws: PQSealError.invalidPublicKey) { try PublicKeys(Data(same)) }
    }

    /// The two algorithms sign the same bytes. The bytes contain the public
    /// key of the signer. The test calculates the expected bytes without
    /// the functions of the library.
    @Test func signedMessages() throws {
        let recorder = RecordingKeys(alice)
        func hash(_ data: Data) -> Data { Data(SHA512.hash(data: data)) }

        _ = try recorder.sign(data)
        let forSign = Data("PQSL".utf8) + Data([0x01, 0x01]) + hash(alice.publicKeys.raw) + hash(data)
        #expect(forSign.count == 134)
        #expect(recorder.messages == [forSign, forSign])

        // With a context, the signed message has a different purpose and
        // the hash of the context.
        let context = Data("example.org/devices/1".utf8)
        recorder.forget()
        _ = try recorder.sign(data, context: context)
        let forContext =
            Data("PQSL".utf8) + Data([0x01, 0x08]) + hash(alice.publicKeys.raw) + hash(context) + hash(data)
        #expect(forContext.count == 198)
        #expect(recorder.messages == [forContext, forContext])
        // An empty context is the same as no context.
        recorder.forget()
        _ = try recorder.sign(data, context: Data())
        #expect(recorder.messages == [forSign, forSign])

        // Sealed data: the list of commitments and the block. The test
        // gets the salt from the slot of the recipient.
        recorder.forget()
        let sealed = try recorder.seal(data, for: bob.publicKeys, context: context, padding: 32)
        let salt = try SealedParts.open(slot: sealed.prefix(1715), with: bob).salt
        let commitment =
            hash(Data("PQSL".utf8) + Data([0x01, 0x0C]) + Data(salt) + hash(bob.publicKeys.raw)).prefix(32)
        let list = Data([1]) + commitment
        let block = Data([0, 0, 0, 20]) + data + Data(count: 12)
        let forSeal =
            Data("PQSL".utf8) + Data([0x01, 0x09]) + hash(alice.publicKeys.raw) + hash(context) + hash(list)
            + hash(block)
        #expect(forSeal.count == 262)
        #expect(recorder.messages == [forSeal, forSeal])
    }

    /// The sender uses its private keys one time for each number of
    /// recipients: one ML-DSA signature and one ECDSA signature.
    @Test func sealSignsOneTime() throws {
        let recorder = RecordingKeys(alice)
        let recipients = [bob.publicKeys, carol.publicKeys, alice.publicKeys, bob.publicKeys]
        let (body, slots) = try recorder.seal(data, for: recipients)
        #expect(slots.count == 4)
        #expect(recorder.messages.count == 2)
        #expect(recorder.messages[0] == recorder.messages[1])
        #expect(try carol.open(slots[1] + body, from: alice.publicKeys) == data)
    }

    /// A signature from `sign` is valid only for the full public key of the
    /// signer. A different public key that contains some of the same keys
    /// must not accept it.
    @Test func signatureIsBoundToThePublicKey() throws {
        let eve = carol
        let a = [UInt8](alice.publicKeys.raw)
        let e = [UInt8](eve.publicKeys.raw)
        let fromAlice = [UInt8](try alice.sign(data))
        let fromEve = [UInt8](try eve.sign(data))
        #expect(PQSeal.verify(Data(fromAlice), data: data, publicKey: Data(a)))

        let ecdsaKey = 2594
        let mlkemKey = 2659
        let ecdsaPart = 4629
        // The signing keys of alice with the encryption keys of eve.
        let encryptionChanged = Data(a[..<mlkemKey] + e[mlkemKey...])
        // The ML-DSA key of alice with the other keys of eve.
        let ecdsaChanged = Data(a[..<ecdsaKey] + e[ecdsaKey...])
        // The ML-DSA key of eve with the ECDSA key of alice.
        let mldsaChanged = Data(e[..<ecdsaKey] + a[ecdsaKey..<mlkemKey] + e[mlkemKey...])
        for (name, key) in [
            ("encryption keys changed", encryptionChanged), ("ECDSA key changed", ecdsaChanged),
            ("ML-DSA key changed", mldsaChanged),
        ] {
            #expect((try? PublicKeys(key)) != nil, "\(name): the public key is not correct")
            #expect(!PQSeal.verify(Data(fromAlice), data: data, publicKey: key), "\(name)")
        }

        // Parts of two signatures.
        #expect(
            !PQSeal.verify(Data(fromAlice[..<ecdsaPart] + fromEve[ecdsaPart...]), data: data, publicKey: ecdsaChanged))
        #expect(
            !PQSeal.verify(Data(fromEve[..<ecdsaPart] + fromAlice[ecdsaPart...]), data: data, publicKey: mldsaChanged))

        // Eve makes her ECDSA part for the changed public key. This part is
        // valid. The ML-DSA part of alice is for the public key of alice,
        // thus the signature is not valid.
        let message = Operations.signedMessage(.sign, [Format.sha512(ecdsaChanged), Format.sha512(data)])
        var fromEveForChanged = [UInt8](try eve.ecdsaSignature(for: message))
        let s = Array(fromEveForChanged[32...])
        if P256Order.isLarger(s, than: P256Order.halfOrder) {
            fromEveForChanged.replaceSubrange(32..<64, with: P256Order.negate(s))
        }
        let ecdsaSignature = try P256.Signing.ECDSASignature(rawRepresentation: Data(fromEveForChanged))
        #expect(try PublicKeys(ecdsaChanged).ecdsa.isValidSignature(ecdsaSignature, for: message))
        #expect(!PQSeal.verify(Data(fromAlice[..<ecdsaPart] + fromEveForChanged), data: data, publicKey: ecdsaChanged))

        // A signed message without the public key is not valid.
        let withoutKey = try alice.sign(.sign, [Format.sha512(data)])
        #expect(!PQSeal.verify(withoutKey, data: data, publicKey: Data(a)))
    }

    @Test func maximumDataSize() throws {
        let maximum = Data(repeating: 0xA5, count: Format.maximumDataSize)
        let tooLarge = Data(count: Format.maximumDataSize + 1)

        let ciphertext = try PQSeal.encrypt(maximum, publicKey: bob.publicKeys.raw)
        #expect(ciphertext.count == Format.maximumDataSize + Format.encryptOverhead)
        #expect(try bob.decrypt(.ciphertext, .encrypt, ciphertext) == maximum)
        let sealed = try alice.seal(maximum, for: bob.publicKeys)
        #expect(sealed.count == Format.maximumDataSize + Format.sealOverhead)
        #expect(try bob.open(sealed, from: alice.publicKeys) == maximum)

        #expect(throws: PQSealError.dataTooLarge) { try PQSeal.encrypt(tooLarge, publicKey: bob.publicKeys.raw) }
        #expect(throws: PQSealError.dataTooLarge) { try alice.seal(tooLarge, for: bob.publicKeys) }
        // An incorrect public key is the first error.
        #expect(throws: PQSealError.invalidPublicKey) { try PQSeal.encrypt(tooLarge, publicKey: Data()) }

        // A signature has no maximum, because it does not contain the data.
        #expect(PQSeal.verify(try alice.sign(tooLarge), data: tooLarge, publicKey: alice.publicKeys.raw))

        // A message that is too long is not correct. Its other bytes are
        // correct, thus only the size is the cause of the error.
        let long = try bob.publicKeys.encrypt(.ciphertext, .encrypt, tooLarge)
        #expect(throws: PQSealError.invalidCiphertext) { try bob.decrypt(.ciphertext, .encrypt, long) }
        // A body for 255 recipients with one byte more than the maximum
        // size of the data. The tag is correct.
        let parts = try SealedParts(from: alice, Data(), for: [bob])
        let longBody = try Operations.encryptBody(
            Data(count: Format.bodyFixedSize - Format.headerSize - Format.aeadTagSize + 32 * 255 + Format.maximumDataSize + 1),
            secret: parts.secret)
        #expect(longBody.count == 16_790_157)
        let longSealed = try parts.slot(0, for: bob) + longBody
        #expect(throws: PQSealError.invalidCiphertext) { try bob.open(longSealed, from: alice.publicKeys) }
        // A body for one recipient with a block that is too large. Its size
        // is permitted for a body with more recipients, thus the
        // examination of the block rejects it.
        var large = try SealedParts(from: alice, Data(), for: [bob])
        large.block = SealedParts.block(Data(), padded: Format.maximumDataSize + 1)
        try large.sign()
        #expect(throws: PQSealError.invalidCiphertext) { try bob.open(large.sealed(), from: alice.publicKeys) }
        large.block = SealedParts.block(Data(), padded: Format.maximumDataSize)
        try large.sign()
        #expect(try bob.open(large.sealed(), from: alice.publicKeys) == Data())
    }

    @Test func signAndVerify() throws {
        let signature = try alice.sign(data)
        #expect(signature.count == Format.signatureSize)
        let alicePublic = alice.publicKeys.raw
        #expect(PQSeal.verify(signature, data: data, publicKey: alicePublic))
        #expect(!PQSeal.verify(signature, data: Data("location 0, 0".utf8), publicKey: alicePublic))
        #expect(!PQSeal.verify(signature, data: data, publicKey: bob.publicKeys.raw))
        #expect(!PQSeal.verify(flip(signature, 0), data: data, publicKey: alicePublic))
        #expect(!PQSeal.verify(flip(signature, 1), data: data, publicKey: alicePublic))
        #expect(!PQSeal.verify(flip(signature, 100), data: data, publicKey: alicePublic))
        #expect(!PQSeal.verify(flip(signature, 4640), data: data, publicKey: alicePublic))
        #expect(!PQSeal.verify(flip(signature, 4680), data: data, publicKey: alicePublic))
        #expect(!PQSeal.verify(signature.dropLast(), data: data, publicKey: alicePublic))
        #expect(!PQSeal.verify(signature + Data([0]), data: data, publicKey: alicePublic))
        #expect(!PQSeal.verify(Data(), data: data, publicKey: alicePublic))
        #expect(!PQSeal.verify(signature, data: data, publicKey: alicePublic.dropLast()))
        #expect(!PQSeal.verify(signature, data: data, publicKey: signature))

        let empty = try alice.sign(Data())
        #expect(PQSeal.verify(empty, data: Data(), publicKey: alicePublic))

        // A signature with a context has the same size, and it is valid
        // only with that context.
        let context = Data("example.org/devices/1".utf8)
        let withContext = try alice.sign(data, context: context)
        #expect(withContext.count == Format.signatureSize)
        #expect(PQSeal.verify(withContext, data: data, publicKey: alicePublic, context: context))
        #expect(!PQSeal.verify(withContext, data: data, publicKey: alicePublic))
        #expect(!PQSeal.verify(signature, data: data, publicKey: alicePublic, context: context))
        #expect(PQSeal.verify(signature, data: data, publicKey: alicePublic, context: Data()))
    }

    @Test func signaturesAreRandomizedAndHaveLowS() throws {
        for _ in 0..<16 {
            let first = try alice.sign(data)
            let second = try alice.sign(data)
            #expect(first != second)
            let s = Array([UInt8](first)[4661...])
            #expect(!P256Order.isLarger(s, than: P256Order.halfOrder))

            // The same signature with the high value of s is not valid.
            var high = [UInt8](first)
            high.replaceSubrange(4661..<4693, with: P256Order.negate(s))
            #expect(!PQSeal.verify(Data(high), data: data, publicKey: alice.publicKeys.raw))
        }
    }

    @Test func signatureNeedsTwoParts() throws {
        let fromAlice = [UInt8](try alice.sign(data))
        let fromBob = [UInt8](try bob.sign(data))
        let mixed = Data(fromAlice[..<4629] + fromBob[4629...])
        #expect(!PQSeal.verify(mixed, data: data, publicKey: alice.publicKeys.raw))
        #expect(!PQSeal.verify(mixed, data: data, publicKey: bob.publicKeys.raw))

        // Out of range values of r and s.
        for (offset, value) in [(4629, [UInt8](repeating: 0, count: 32)), (4629, P256Order.order),
            (4661, [UInt8](repeating: 0, count: 32)), (4661, P256Order.order)]
        {
            var changed = fromAlice
            changed.replaceSubrange(offset..<(offset + 32), with: value)
            #expect(!PQSeal.verify(Data(changed), data: data, publicKey: alice.publicKeys.raw))
        }
    }

    @Test func purposesAreSeparate() throws {
        let digest = Data(count: 64)
        let signature = try alice.sign(.sealSign, [digest])
        #expect(alice.publicKeys.verify(signature, .sealSign, [digest]))
        #expect(!alice.publicKeys.verify(signature, .sign, [digest]))
        #expect(!alice.publicKeys.verify(signature, .signContext, [digest]))
    }

    @Test(arguments: [0, 1, 100, 70000])
    func encryptAndDecrypt(size: Int) throws {
        let data = Data(repeating: 0xA5, count: size)
        let ciphertext = try PQSeal.encrypt(data, publicKey: bob.publicKeys.raw)
        #expect(ciphertext.count == size + Format.encryptOverhead)
        #expect(try bob.decrypt(.ciphertext, .encrypt, ciphertext) == data)
    }

    @Test func decryptRejectsChangedCiphertexts() throws {
        let ciphertext = try PQSeal.encrypt(data, publicKey: bob.publicKeys.raw)
        #expect(ciphertext != (try PQSeal.encrypt(data, publicKey: bob.publicKeys.raw)))

        let changed: [(String, Data)] = [
            ("ephemeral key changed", flip(ciphertext, 12)),
            ("ephemeral key format", flip(ciphertext, 2)),
            ("ML-KEM changed", flip(ciphertext, 567)),
            ("data changed", flip(ciphertext, 1635)),
            ("tag changed", flip(ciphertext, ciphertext.count - 1)),
            ("wrong version", flip(ciphertext, 0)),
            ("wrong kind", flip(ciphertext, 1)),
            ("short", ciphertext.prefix(Format.encryptOverhead - 1)),
            ("one byte removed", ciphertext.dropLast()),
            ("one byte added", ciphertext + Data([0])),
            ("empty", Data()),
        ]
        for (name, input) in changed {
            #expect(throws: PQSealError.invalidCiphertext, "\(name)") {
                try bob.decrypt(.ciphertext, .encrypt, input)
            }
        }
        #expect(throws: PQSealError.invalidCiphertext) { try alice.decrypt(.ciphertext, .encrypt, ciphertext) }
        #expect(throws: PQSealError.invalidPublicKey) { try PQSeal.encrypt(data, publicKey: bob.publicKeys.raw.dropLast()) }
    }

    @Test(arguments: [0, 1, 100, 70000])
    func sealAndOpen(size: Int) throws {
        let data = Data(repeating: 0x5A, count: size)
        let sealed = try alice.seal(data, for: bob.publicKeys)
        #expect(sealed.count == size + Format.sealOverhead)
        #expect(try bob.open(sealed, from: alice.publicKeys) == data)
    }

    /// Sealed data contains a signature. Thus a body that has no space for a
    /// fingerprint, a signature and one recipient is not correct, also with
    /// a correct tag. The library must reject it before it uses the private
    /// keys.
    @Test func minimumSizeOfSealedData() throws {
        // The minimum is sealed data for empty data.
        let smallest = try alice.seal(Data(), for: bob.publicKeys)
        #expect(smallest.count == 6527)
        #expect(try bob.open(smallest, from: alice.publicKeys) == Data())

        // A body with one byte less and a correct tag. Each person who has
        // the public key of the recipient can make it, with a new slot.
        let parts = try SealedParts(from: alice, Data(), for: [bob])
        let inner = parts.inner
        let slot = try parts.slot(0, for: bob)
        for size in [inner.count - 1, 1, 0] {
            let body = try Operations.encryptBody(inner.prefix(size), secret: parts.secret)
            #expect(body.count == Format.headerSize + size + Format.aeadTagSize)
            #expect(throws: PQSealError.invalidCiphertext) { try bob.open(slot + body, from: alice.publicKeys) }
            // The tag is correct. Thus the examination of the size rejects
            // the body, before the private keys.
            #expect(throws: PQSealError.invalidCiphertext) { try EncryptedBody(body) }
            #expect(throws: PQSealError.invalidCiphertext) { try SealedMessage(body: body, slot: slot) }
        }
        // A slot with a correct tag and an incorrect size.
        let body = try parts.body()
        for size in [Format.slotInnerSize - 1, Format.slotInnerSize + 1, 0] {
            let slot = try bob.publicKeys.encrypt(.slot, .slot, Data(count: size))
            #expect(throws: PQSealError.invalidCiphertext) { try SealedMessage(body: body, slot: slot) }
            #expect(throws: PQSealError.invalidCiphertext) { try bob.open(slot + body, from: alice.publicKeys) }
        }
        // Sealed data with no body, and with no bytes.
        for short in [smallest.prefix(1715), smallest.prefix(1714), Data()] {
            #expect(throws: PQSealError.invalidCiphertext) { try bob.open(short, from: alice.publicKeys) }
        }

        // A ciphertext has no signature. Its minimum does not change.
        let ciphertext = try PQSeal.encrypt(Data(), publicKey: bob.publicKeys.raw)
        #expect(ciphertext.count == 1651)
        #expect(try bob.decrypt(.ciphertext, .encrypt, ciphertext) == Data())
    }

    /// Sealed data contains the fingerprint of its sender. With it, the
    /// recipient finds the sender in a list and decrypts only one time.
    @Test func openFindsTheSenderInAList() throws {
        let sealed = try carol.seal(data, for: bob.publicKeys)
        let message = try SealedMessage(sealed)
        let opened = try bob.open(message, from: [alice.publicKeys, carol.publicKeys])
        #expect(opened.data == data)
        #expect(opened.sender.raw == carol.publicKeys.raw)
        // The sender is not in the list.
        #expect(throws: PQSealError.invalidSignature) { try bob.open(message, from: [alice.publicKeys]) }
        #expect(throws: PQSealError.invalidSignature) { try bob.open(message, from: []) }

        // The first bytes of the body are the fingerprint of the sender.
        let slot = sealed.prefix(Format.slotSize)
        let secret = try SealedParts.open(slot: slot, with: bob).secret
        let inner = try SealedParts.inner(ofBody: sealed.dropFirst(Format.slotSize), secret: secret)
        #expect(inner.prefix(Format.fingerprintSize) == carol.publicKeys.hash)
        // The fingerprint of a different sender in the list, before the
        // signature of carol: an attacker cannot select the sender.
        let forged = try Operations.encryptBody(
            alice.publicKeys.hash + inner.dropFirst(Format.fingerprintSize), secret: secret)
        #expect(throws: PQSealError.invalidSignature) {
            try bob.open(SealedMessage(body: forged, slot: slot), from: [alice.publicKeys, carol.publicKeys])
        }
    }

    @Test func fingerprintAndValidPublicKey() throws {
        let publicKey = alice.publicKeys.raw
        #expect(try PQSeal.fingerprint(publicKey: publicKey) == Data(SHA512.hash(data: publicKey)))
        #expect(try PQSeal.fingerprint(publicKey: publicKey).count == 64)
        #expect(try PQSeal.fingerprint(publicKey: publicKey) != PQSeal.fingerprint(publicKey: bob.publicKeys.raw))
        #expect(throws: PQSealError.invalidPublicKey) { try PQSeal.fingerprint(publicKey: publicKey.dropLast()) }
        #expect(PQSeal.isValidPublicKey(publicKey))
        #expect(!PQSeal.isValidPublicKey(Data()))
        #expect(!PQSeal.isValidPublicKey(publicKey.dropLast()))
        #expect(!PQSeal.isValidPublicKey(publicKey + [0]))
        #expect(!PQSeal.isValidPublicKey(flip(publicKey, 1)))
    }

    @Test func openExaminesSenderAndRecipient() throws {
        let sealed = try alice.seal(data, for: bob.publicKeys)
        #expect(throws: PQSealError.invalidSignature) { try bob.open(sealed, from: carol.publicKeys) }
        #expect(throws: PQSealError.invalidCiphertext) { try carol.open(sealed, from: alice.publicKeys) }
        #expect(throws: PQSealError.invalidCiphertext) {
            try bob.open(flip(sealed, sealed.count - 1), from: alice.publicKeys)
        }
        // Sealed data and a ciphertext are different formats.
        #expect(throws: PQSealError.invalidCiphertext) { try bob.decrypt(.ciphertext, .encrypt, sealed) }
        let ciphertext = try PQSeal.encrypt(data, publicKey: bob.publicKeys.raw)
        #expect(throws: PQSealError.invalidCiphertext) { try bob.open(ciphertext, from: alice.publicKeys) }
        var asCiphertext = [UInt8](sealed)
        asCiphertext[1] = Format.Kind.ciphertext.rawValue
        #expect(throws: PQSealError.invalidCiphertext) { try bob.decrypt(.ciphertext, .encrypt, Data(asCiphertext)) }
        // A slot and a body are not a ciphertext, also with the kind of a
        // ciphertext.
        let slot = sealed.prefix(Format.slotSize)
        #expect(throws: PQSealError.invalidCiphertext) { try bob.decrypt(.ciphertext, .encrypt, slot) }
        #expect(throws: PQSealError.invalidCiphertext) {
            try bob.decrypt(.ciphertext, .encrypt, Data([0x01, 0x04]) + slot.dropFirst(2))
        }
        #expect(throws: PQSealError.invalidCiphertext) {
            try bob.decrypt(.ciphertext, .encrypt, sealed.dropFirst(Format.slotSize))
        }
        // A ciphertext of 64 bytes with the kind of a slot is not a slot.
        let ciphertextOfSlotSize = try PQSeal.encrypt(Data(count: Format.slotInnerSize), publicKey: bob.publicKeys.raw)
        #expect(ciphertextOfSlotSize.count == Format.slotSize)
        #expect(throws: PQSealError.invalidCiphertext) {
            try bob.open(
                Data([0x01, 0x0A]) + ciphertextOfSlotSize.dropFirst(2) + sealed.dropFirst(Format.slotSize),
                from: alice.publicKeys)
        }
    }

    /// The recipient must not be able to send the signed data to a
    /// different person as if it came from the sender. The recipient has
    /// the salt and the secret of the body, and makes a slot for the other
    /// person. The commitment in the body is not for that person.
    @Test func sealPreventsForwarding() throws {
        let sealed = try alice.seal(Data("meet me at 10".utf8), for: bob.publicKeys)
        let (salt, secret) = try SealedParts.open(slot: sealed.prefix(Format.slotSize), with: bob)
        let forwarded =
            try carol.publicKeys.encrypt(.slot, .slot, salt + secret) + sealed.dropFirst(Format.slotSize)
        #expect(throws: PQSealError.invalidSignature) { try carol.open(forwarded, from: alice.publicKeys) }
    }

    @Test func slicesOfDataAreAccepted() throws {
        // The offsets of a slice of data do not start at 0.
        let prefix = Data([0xEE, 0xEE, 0xEE])
        let signature = (prefix + (try alice.sign(data))).dropFirst(3)
        let publicKey = (prefix + alice.publicKeys.raw).dropFirst(3)
        let message = (prefix + data).dropFirst(3)
        #expect(PQSeal.verify(signature, data: message, publicKey: publicKey))

        let ciphertext = (prefix + (try PQSeal.encrypt(message, publicKey: (prefix + bob.publicKeys.raw).dropFirst(3))))
            .dropFirst(3)
        #expect(try bob.decrypt(.ciphertext, .encrypt, ciphertext) == data)

        let sealed = (prefix + (try alice.seal(message, for: bob.publicKeys))).dropFirst(3)
        #expect(try bob.open(sealed, from: alice.publicKeys) == data)
        let opened = try bob.open(
            SealedMessage(body: sealed.dropFirst(Format.slotSize), slot: sealed.prefix(Format.slotSize)),
            from: [alice.publicKeys])
        #expect(opened.data == data)
    }

    @Test func textFunctions() throws {
        let text = "Ubicación: 52.37, 4.89 📍"
        let signature = try alice.sign(Data(text.utf8))
        #expect(PQSeal.verifyText(signature, text: text, publicKey: alice.publicKeys.raw))
        #expect(!PQSeal.verifyText(signature, text: text + " ", publicKey: alice.publicKeys.raw))
        let context = Data("example.org/devices/1".utf8)
        let withContext = try alice.sign(Data(text.utf8), context: context)
        #expect(PQSeal.verifyText(withContext, text: text, publicKey: alice.publicKeys.raw, context: context))
        #expect(!PQSeal.verifyText(withContext, text: text, publicKey: alice.publicKeys.raw))
        #expect(!PQSeal.verifyText(signature, text: text, publicKey: alice.publicKeys.raw, context: context))

        let ciphertext = try PQSeal.encryptText(text, publicKey: bob.publicKeys.raw)
        #expect(try PQSeal.text(from: try bob.decrypt(.ciphertext, .encrypt, ciphertext)) == text)
        #expect(throws: PQSealError.invalidText) { try PQSeal.text(from: Data([0xFF, 0xFE])) }
        #expect(try PQSeal.text(from: Data()) == "")
    }

    @Test func identifiers() throws {
        for id in ["a", "device-1", "com.example.app_key-2", String(repeating: "x", count: 64), "A.b_C-9"] {
            try PQSeal.validate(id: id)
        }
        for id in ["", String(repeating: "x", count: 65), "with space", "ñ", "a/b", "a:b", "tab\t", "emoji📍", "a\u{0}b"] {
            #expect(throws: PQSealError.invalidId, "\(id.debugDescription)") { try PQSeal.validate(id: id) }
        }
    }
}
