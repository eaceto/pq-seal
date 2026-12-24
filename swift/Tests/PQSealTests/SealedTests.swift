import CryptoKit
import Foundation
import Testing

@testable import PQSeal

/// Tests of sealed data with keys in memory: many recipients, the context,
/// the padding and the structure of a body. The Go package has the same
/// tests. See spec/format.md, section 9.
@Suite("Sealed data with software keys")
struct SealedTests {
    let alice: SoftwareKeys
    let bob: SoftwareKeys
    let carol: SoftwareKeys
    let data = Data("data".utf8)

    init() throws {
        alice = try SoftwareKeys()
        bob = try SoftwareKeys()
        carol = try SoftwareKeys()
    }

    /// Opens a body with a slot.
    func open(
        _ keys: SoftwareKeys, body: Data, slot: Data, from senders: [SoftwareKeys], context: Data = Data()
    ) throws -> (data: Data, sender: PublicKeys) {
        try keys.open(SealedMessage(body: body, slot: slot), from: senders.map { $0.publicKeys }, context: context)
    }

    /// Sealed data is a slot, then a body. The body encrypts the
    /// fingerprint of the sender, the signature, the list of commitments
    /// and the block, in this sequence.
    @Test func sealedLayout() throws {
        let sealed = try alice.seal(data, for: bob.publicKeys)
        #expect(sealed.count == 6527 + data.count)
        let slot = sealed.prefix(1715)
        let body = Data(sealed.dropFirst(1715))
        #expect(slot.prefix(2) == Data([0x01, 0x0A]))
        #expect(body.prefix(2) == Data([0x01, 0x0B]))

        let (salt, secret) = try SealedParts.open(slot: slot, with: bob)
        let inner = [UInt8](try SealedParts.inner(ofBody: body, secret: secret))
        #expect(Data(inner[..<64]) == alice.publicKeys.hash)
        let signature = Data(inner[64..<4757])
        #expect(signature.prefix(2) == Data([0x01, 0x03]))
        // The list has the one commitment to the recipient.
        #expect(inner[4757] == 1)
        #expect(Data(inner[4758..<4790]) == Operations.commitment(salt: salt, recipientHash: bob.publicKeys.hash))
        // The block is the size of the data, then the data.
        #expect(Data(inner[4790...]) == Data([0, 0, 0, 4]) + data)
        // The signature in sealed data must not be valid as a signature of
        // `sign`.
        #expect(!PQSeal.verify(signature, data: data, publicKey: alice.publicKeys.raw))

        // Each seal has a new secret, new salts and new ephemeral keys.
        let second = try alice.seal(data, for: bob.publicKeys)
        let (secondSalt, secondSecret) = try SealedParts.open(slot: second.prefix(1715), with: bob)
        #expect(secondSalt != salt)
        #expect(secondSecret != secret)
        #expect(second.prefix(1715) != slot)

        let ciphertext = try PQSeal.encrypt(data, publicKey: bob.publicKeys.raw)
        #expect(ciphertext.prefix(2) == Data([0x01, 0x04]))
    }

    /// One body and one slot for each recipient. Each recipient opens the
    /// body with its own slot.
    @Test(arguments: [1, 2, 16])
    func sealForManyRecipients(count: Int) throws {
        let data = Data("52.37, 4.89".utf8)
        let recipients = try (0..<count).map { _ in try SoftwareKeys() }
        let (body, slots) = try alice.seal(data, for: recipients.map { $0.publicKeys })
        #expect(slots.count == count)
        #expect(body.count == 4812 + (count - 1) * 32 + data.count)

        for (index, recipient) in recipients.enumerated() {
            #expect(slots[index].count == 1715)
            let opened = try open(recipient, body: body, slot: slots[index], from: [alice])
            #expect(opened.data == data)
            #expect(opened.sender.raw == alice.publicKeys.raw)
            // The slot, then the body, is sealed data.
            #expect(try recipient.open(slots[index] + body, from: alice.publicKeys) == data)
            // The slot of a different recipient does not open.
            if count > 1 {
                #expect(throws: PQSealError.invalidCiphertext) {
                    try open(recipient, body: body, slot: slots[(index + 1) % count], from: [alice])
                }
            }
        }
        // A slot does not open a different body.
        let other = try alice.seal(data, for: recipients.map { $0.publicKeys })
        #expect(throws: PQSealError.invalidCiphertext) {
            try open(recipients[0], body: other.body, slot: slots[0], from: [alice])
        }
        // A person who is not a recipient cannot open the body.
        #expect(throws: PQSealError.invalidCiphertext) { try alice.open(slots[0] + body, from: alice.publicKeys) }
    }

    /// The size of one message for 4 recipients, with 500 bytes of data.
    /// See spec/format.md, section 9.7.
    @Test func sizeForFourRecipients() throws {
        let recipients = try (0..<4).map { _ in try SoftwareKeys().publicKeys }
        let (body, slots) = try alice.seal(Data(count: 500), for: recipients)
        #expect(body.count == 5408)
        #expect(body.count + slots.reduce(0) { $0 + $1.count } == 12268)
    }

    @Test func sealRejectsIncorrectLists() throws {
        #expect(throws: PQSealError.invalidPublicKey) { try alice.seal(data, for: []) }
        let tooMany = [PublicKeys](repeating: bob.publicKeys, count: 256)
        #expect(throws: PQSealError.dataTooLarge) { try alice.seal(data, for: tooMany) }
        // No recipients is the first error.
        #expect(throws: PQSealError.invalidPublicKey) {
            try alice.seal(data, for: [], context: Data(count: 256), padding: -1)
        }

        // The maximum number, and the same recipient more than one time.
        let (body, slots) = try alice.seal(data, for: Array(tooMany.prefix(255)))
        #expect(slots.count == 255)
        #expect(body.count == 4780 + 32 * 255 + data.count)
        #expect(Set(slots).count == 255)
        for index in [0, 254] {
            #expect(try open(bob, body: body, slot: slots[index], from: [alice]).data == data)
        }
    }

    /// A recipient has the secret of the body. It must not be able to make
    /// a second item, with different data, that a different recipient
    /// accepts as data from the sender.
    @Test func recipientCannotChangeTheData() throws {
        let (body, slots) = try alice.seal(Data("pay 10".utf8), for: [bob.publicKeys, carol.publicKeys])
        // Bob opens his slot, decrypts the body and encrypts a changed
        // body with the same secret. Carol has a slot for this secret.
        let secret = try SealedParts.open(slot: slots[0], with: bob).secret
        let inner = try SealedParts.inner(ofBody: body, secret: secret)
        let changed = inner.dropLast(2) + Data("99".utf8)
        let forged = try Operations.encryptBody(changed, secret: secret)
        #expect(throws: PQSealError.invalidSignature) {
            try open(carol, body: forged, slot: slots[1], from: [alice])
        }
        // The same bytes with the same secret are the correct body.
        #expect(try Operations.encryptBody(inner, secret: secret) == body)
        #expect(try open(carol, body: body, slot: slots[1], from: [alice]).data == Data("pay 10".utf8))

        // Bob as the sender: Carol accepts it only as data from Bob.
        let fromBob = try bob.seal(Data("pay 99".utf8), for: carol.publicKeys)
        #expect(throws: PQSealError.invalidSignature) { try carol.open(fromBob, from: alice.publicKeys) }
        #expect(try carol.open(fromBob, from: bob.publicKeys) == Data("pay 99".utf8))
    }

    /// A signature and sealed data for one context are not valid for a
    /// different context or for no context.
    @Test func context() throws {
        let contexts: [(name: String, context: Data?)] = [
            ("none", nil), ("empty", Data()), ("a", Data("example.org/devices/1".utf8)),
            ("b", Data("example.org/zones/1".utf8)),
        ]
        // An empty context is the same as no context.
        func same(_ first: Data?, _ second: Data?) -> Bool {
            (first ?? Data()) == (second ?? Data())
        }
        let alicePublic = alice.publicKeys.raw
        for (made, context) in contexts {
            let signature = try context.map { try alice.sign(data, context: $0) } ?? alice.sign(data)
            let sealed =
                try context.map { try alice.seal(data, for: bob.publicKeys, context: $0) }
                ?? alice.seal(data, for: bob.publicKeys)
            // The context does not change a size.
            #expect(signature.count == Format.signatureSize)
            #expect(sealed.count == Format.sealOverhead + data.count)

            for (used, other) in contexts {
                let name = "made with the context \(made), used with the context \(used)"
                let valid =
                    other.map { PQSeal.verify(signature, data: data, publicKey: alicePublic, context: $0) }
                    ?? PQSeal.verify(signature, data: data, publicKey: alicePublic)
                #expect(valid == same(context, other), "signature \(name)")

                let opened = Result {
                    try other.map { try bob.open(sealed, from: alice.publicKeys, context: $0) }
                        ?? bob.open(sealed, from: alice.publicKeys)
                }
                switch opened {
                case .success(let got):
                    #expect(same(context, other) && got == data, "sealed data \(name)")
                case .failure(let error):
                    #expect(!same(context, other) && error as? PQSealError == .invalidSignature, "sealed data \(name)")
                }
            }
        }

        let maximum = Data(count: 255)
        let tooLong = Data(count: 256)
        let signature = try alice.sign(data, context: maximum)
        #expect(PQSeal.verify(signature, data: data, publicKey: alicePublic, context: maximum))
        #expect(throws: PQSealError.dataTooLarge) { try alice.sign(data, context: tooLong) }
        #expect(!PQSeal.verify(signature, data: data, publicKey: alicePublic, context: tooLong))
        #expect(throws: PQSealError.dataTooLarge) { try alice.seal(data, for: bob.publicKeys, context: tooLong) }
        let sealed = try alice.seal(data, for: bob.publicKeys, context: maximum)
        #expect(try bob.open(sealed, from: alice.publicKeys, context: maximum) == data)
        #expect(throws: PQSealError.invalidSignature) { try bob.open(sealed, from: alice.publicKeys, context: tooLong) }
        // Sealed data with an incorrect format and a long context: the
        // format is the first error.
        #expect(throws: PQSealError.invalidCiphertext) {
            try bob.open(flip(sealed, sealed.count - 1), from: alice.publicKeys, context: tooLong)
        }
    }

    /// Data of different sizes in the same block gives sealed data of the
    /// same size. The function that opens removes the padding.
    @Test func padding() throws {
        for (size, padded) in [(0, 256), (1, 256), (255, 256), (256, 256), (257, 512), (1000, 1024)] {
            let data = Data(repeating: 0xA5, count: size)
            let sealed = try alice.seal(data, for: bob.publicKeys, padding: 256)
            #expect(sealed.count == Format.sealOverhead + padded, "\(size) bytes of data")
            #expect(try bob.open(sealed, from: alice.publicKeys) == data, "\(size) bytes of data")
        }
        // No padding.
        for block in [0, 1] {
            let sealed = try alice.seal(data, for: bob.publicKeys, padding: block)
            #expect(sealed.count == Format.sealOverhead + 4, "block of \(block)")
        }
        // A block that is not correct, and a padded size that is too large.
        for block in [-1, Format.maximumDataSize + 1, Int.min, Int.max] {
            #expect(throws: PQSealError.dataTooLarge, "block of \(block)") {
                try alice.seal(data, for: bob.publicKeys, padding: block)
            }
        }
        #expect(throws: PQSealError.dataTooLarge) {
            try alice.seal(
                Data(count: Format.maximumDataSize), for: bob.publicKeys, padding: Format.maximumDataSize - 1)
        }
        // Data that ends with zero bytes keeps them.
        let zeros = Data([1, 0, 0, 0])
        let sealed = try alice.seal(zeros, for: bob.publicKeys, padding: 64)
        #expect(sealed.count == Format.sealOverhead + 64)
        #expect(try bob.open(sealed, from: alice.publicKeys) == zeros)
        // With many recipients.
        let context = Data("c".utf8)
        let (body, slots) = try alice.seal(
            zeros, for: [bob.publicKeys, alice.publicKeys], context: context, padding: 64)
        #expect(body.count == 4812 + 32 + 64)
        #expect(try open(alice, body: body, slot: slots[1], from: [alice], context: context).data == zeros)
        #expect(throws: PQSealError.invalidSignature) {
            try open(alice, body: body, slot: slots[1], from: [alice])
        }
    }

    /// The body must have a correct structure. The sender signs each of
    /// these bodies, thus only the structure is the cause of the error.
    @Test func openRejectsIncorrectBodies() throws {
        func make(_ change: (inout SealedParts) -> Void) throws -> Data {
            var parts = try SealedParts(from: alice, data, padding: 16, for: [bob])
            change(&parts)
            try parts.sign()
            return try parts.sealed()
        }
        #expect(try bob.open(make { _ in }, from: alice.publicKeys) == data)

        let invalid: [(String, (inout SealedParts) -> Void)] = [
            ("no recipients", { $0.list = Data([0]) }),
            ("more recipients than commitments", { $0.list[0] = 2 }),
            ("fewer recipients than commitments", { $0.list += $0.list.dropFirst() }),
            ("size of the data larger than the block", { $0.block[3] = 17 }),
            ("size of the data is very large", { $0.block[0] = 0xFF }),
            ("padding is not zero", { $0.block[$0.block.count - 1] = 1 }),
            ("first byte of the padding is not zero", { $0.block[8] = 1 }),
            ("block without the size of the data", { $0.block = $0.block.prefix(3) }),
            ("no block", { $0.block = Data() }),
        ]
        for (name, change) in invalid {
            #expect(throws: PQSealError.invalidCiphertext, "\(name)") {
                try bob.open(make(change), from: alice.publicKeys)
            }
        }
    }

    /// The function that opens must reject sealed data if the sender
    /// signed for a different recipient, with a different sender key or
    /// for a different context.
    @Test func openExaminesTheSignedParts() throws {
        let correct = try SealedParts(from: alice, data, for: [bob])
        #expect(try bob.open(correct.sealed(), from: alice.publicKeys) == data)

        // The sender made the commitment for Carol, and the slot for Bob.
        let forCarol = try SealedParts(from: alice, data, for: [carol])
        let otherRecipient = try forCarol.slot(0, for: bob) + forCarol.body()
        // The signed message has the fingerprint of Carol as the sender.
        var otherSender = try SealedParts(from: alice, data, for: [bob])
        otherSender.signature = try alice.sign(
            .sealSign,
            Operations.sealParts(
                senderHash: carol.publicKeys.hash, context: Data(), list: otherSender.list, block: otherSender.block))
        // A recipient has the secret of the body. It changes the data and
        // keeps the signature.
        var changed = try SealedParts(from: alice, data, for: [bob, carol])
        changed.block = SealedParts.block(Data("DATA".utf8), padded: 4)
        // A recipient changes the padding and keeps the signature.
        var padded = try SealedParts(from: alice, data, for: [bob])
        padded.block = SealedParts.block(data, padded: 16)
        // A recipient adds a commitment for a different person.
        var added = try SealedParts(from: alice, data, for: [bob])
        added.list[0] = 2
        added.list += Operations.commitment(salt: added.salts[0], recipientHash: carol.publicKeys.hash)
        // The signature is a signature of `sign` for the data.
        var fromSign = try SealedParts(from: alice, data, for: [bob])
        fromSign.signature = try alice.sign(data)

        let invalid: [(String, Data)] = [
            ("signed for a different recipient", otherRecipient),
            ("signed with a different sender", try otherSender.sealed()),
            ("data changed by a recipient", try changed.slot(1, for: carol) + changed.body()),
            ("padding changed by a recipient", try padded.sealed()),
            ("commitment added by a recipient", try added.slot(0, for: carol) + added.body()),
            ("signed for a context", try SealedParts(from: alice, data, context: Data("context".utf8), for: [bob]).sealed()),
            ("signature of sign", try fromSign.sealed()),
        ]
        for (name, sealed) in invalid {
            var signatureErrors = 0
            for recipient in [bob, carol] {
                do {
                    _ = try recipient.open(sealed, from: alice.publicKeys)
                    Issue.record("\(name): the sealed data opened")
                } catch PQSealError.invalidCiphertext {
                    // The slot is for the other recipient.
                } catch {
                    #expect(error as? PQSealError == .invalidSignature, "\(name)")
                    signatureErrors += 1
                }
            }
            // The owner of the slot gets to the examination of the
            // signed parts.
            #expect(signatureErrors == 1, "\(name)")
        }
        // A slot that a recipient makes for a different person, with its
        // own salt and the correct body.
        let forwarded = try correct.slot(0, for: carol) + correct.body()
        #expect(throws: PQSealError.invalidSignature) { try carol.open(forwarded, from: alice.publicKeys) }
    }
}
