import CryptoKit
import Foundation
import Testing

@testable import PQSeal

@Suite("Formats and key derivation")
struct FormatTests {
    @Test func sizes() {
        #expect(Format.publicKeySize == 4292)
        #expect(Format.privateKeySize == 162)
        #expect(Format.signatureSize == 4693)
        #expect(Format.encryptOverhead == 1651)
        #expect(Format.fingerprintSize == 64)
        #expect(Format.slotSize == 1715)
        #expect(Format.bodyOverhead == 4812)
        #expect(Format.bodyFixedSize == 4780)
        #expect(Format.commitmentSize == 32)
        #expect(Format.sealOverhead == 6527)
        #expect(Format.maximumRecipients == 255)
        #expect(Format.maximumContextSize == 255)
        #expect(Format.responseSize == 1633)
        #expect(Format.maximumDataSize == 16_777_216)
    }

    @Test func labels() {
        #expect(hex(Format.label(.sign)) == "5051534c0101")
        #expect(hex(Format.label(.encrypt)) == "5051534c0103")
        #expect(hex(Format.label(.signContext)) == "5051534c0108")
        #expect(hex(Format.label(.sealSign)) == "5051534c0109")
        #expect(hex(Format.label(.slot)) == "5051534c010a")
        #expect(hex(Format.label(.body)) == "5051534c010b")
        #expect(hex(Format.label(.commitment)) == "5051534c010c")
        #expect(Format.header(.slot) == Data([0x01, 0x0A]))
        #expect(Format.header(.body) == Data([0x01, 0x0B]))
        #expect(hex(Format.u32(0)) == "00000000")
        #expect(hex(Format.u32(4292)) == "000010c4")
        #expect(hex(Format.u32(0x0102_0304)) == "01020304")
    }

    /// The expected values come from the script spec/tools/known_answers.py,
    /// which uses only hashlib and hmac. The Go package has the same test.
    @Test func keyDerivationKnownAnswer() throws {
        let ecdhSecret = Data((0..<32).map { UInt8($0) })
        let mlkemSecret = Data((32..<64).map { UInt8($0) })
        let recipient = Data((0..<4292).map { UInt8($0 % 251) })
        let response = Data((0..<1633).map { UInt8(($0 * 7) % 256) })

        let expected: [(Format.Purpose, String)] = [
            (.encrypt, "70d69b507706e25b0944d64d3103b817a90d8492e13055aef135bea63d5b56463a026096da6b85ad856b3c60"),
            (.slot, "bb23ad2f21e0c394050a465d0294bd49ae4e733eff45f78cb5fce51316b3369858e5191d27afd7ee0ef7876d"),
        ]
        for (purpose, want) in expected {
            let material = Operations.deriveMaterial(
                purpose, ecdhSecret: ecdhSecret, mlkemSecret: mlkemSecret,
                recipientPublicKey: recipient, response: response)
            #expect(hex(bytes(of: material)) == want)

            // The key is the first 32 bytes. The nonce is the last 12 bytes.
            let (key, nonce) = try Operations.deriveCipher(
                purpose, ecdhSecret: ecdhSecret, mlkemSecret: mlkemSecret,
                recipientPublicKey: recipient, response: response)
            #expect(hex(bytes(of: key)) == String(want.prefix(64)))
            #expect(hex(bytes(of: nonce)) == String(want.suffix(24)))
        }

        // The types of CryptoKit for the secrets give the same result.
        let fromTypes = Operations.deriveMaterial(
            .encrypt, ecdhSecret: SymmetricKey(data: ecdhSecret), mlkemSecret: SymmetricKey(data: mlkemSecret),
            recipientPublicKey: recipient, response: response)
        #expect(hex(bytes(of: fromTypes)) == expected[0].1)

        // Each input must change the result.
        func derive(_ ecdh: Data, _ mlkem: Data, _ recipient: Data, _ response: Data) -> [UInt8] {
            bytes(
                of: Operations.deriveMaterial(
                    .encrypt, ecdhSecret: ecdh, mlkemSecret: mlkem, recipientPublicKey: recipient,
                    response: response))
        }
        let base = derive(ecdhSecret, mlkemSecret, recipient, response)
        #expect(derive(flip(ecdhSecret, 0), mlkemSecret, recipient, response) != base)
        #expect(derive(ecdhSecret, flip(mlkemSecret, 0), recipient, response) != base)
        #expect(derive(ecdhSecret, mlkemSecret, flip(recipient, 4000), response) != base)
        #expect(derive(ecdhSecret, mlkemSecret, recipient, flip(response, 1600)) != base)
        #expect(derive(mlkemSecret, ecdhSecret, recipient, response) != base)
    }

    /// The expected values come from the script spec/tools/known_answers.py,
    /// which uses only hashlib. The Go package has the same test. See
    /// spec/format.md, section 7.1.
    @Test func signedMessageKnownAnswer() {
        let publicHash = Format.sha512(Data((0..<4292).map { UInt8($0 % 251) }))
        let data = Data("abc".utf8)
        // SHA-512 of the public key.
        let keyHash =
            "bd8720ee97188329ac3d70fb7ca51f0cebf417c52f226abe3521b26f82d18a8b"
            + "516d64b4b21ff9a15d9c2bb7b1ae757552a956966bc1cbebdfd9cb00de55c676"
        // SHA-512 of the data.
        let dataHash =
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            + "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        // SHA-512 of the context.
        let contextHash =
            "a62cd8d9a24217446c03c403a3d18c270210c75a95fb4e8e9ab93f81deb1d7cb"
            + "293a479222ae40625fd512bcfb611c46f404f233a931c21037fbbf907a4a4481"
        // SHA-512 of zero bytes.
        let emptyHash =
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
            + "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"

        let message = Operations.signedMessage(.sign, [publicHash, Format.sha512(data)])
        #expect(hex(message) == "5051534c0101" + keyHash + dataHash)

        // With no context and with an empty context.
        var (purpose, parts) = Operations.signParts(publicHash, context: Data(), data: data)
        #expect(purpose == .sign)
        #expect(hex(Operations.signedMessage(purpose, parts)) == "5051534c0101" + keyHash + dataHash)

        // With a context.
        (purpose, parts) = Operations.signParts(publicHash, context: Data("context".utf8), data: data)
        #expect(purpose == .signContext)
        #expect(hex(Operations.signedMessage(purpose, parts)) == "5051534c0108" + keyHash + contextHash + dataHash)

        // Sealed data: the fingerprint of the sender, then the hashes of
        // the context, of the list of commitments and of the block.
        let list = Data([2] + (0..<64).map { UInt8($0) })
        let block = Data([0, 0, 0, 3]) + data + Data(count: 5)
        let listAndBlock =
            "8cda6e33c0ff95081df7f6325a294a0fb0d0a2dddcd236eef945c3a251150138"
            + "ebde7b36f2bd818a50d88ce869b8f793b16af032a205e5f72a6407c52da5ccb0"
            + "fca458cdef41eb2a5d53a1a2bf6892a30ff4a0a64eee3ec48e1ab467f4ad0447"
            + "f527a5c1f2fd91b77bf60b0c8e82d282b0eb4f6cb8765a0e046d410dd4d088e0"
        let sealed = Operations.signedMessage(
            .sealSign,
            Operations.sealParts(senderHash: publicHash, context: Data("context".utf8), list: list, block: block))
        #expect(sealed.count == 262)
        #expect(hex(sealed) == "5051534c0109" + keyHash + contextHash + listAndBlock)
        let withoutContext = Operations.signedMessage(
            .sealSign, Operations.sealParts(senderHash: publicHash, context: Data(), list: list, block: block))
        #expect(hex(withoutContext) == "5051534c0109" + keyHash + emptyHash + listAndBlock)
    }

    /// The expected values come from the script spec/tools/known_answers.py.
    /// The Go package has the same test. See spec/format.md, section 9.
    @Test func bodyKnownAnswers() throws {
        let secret = (0..<32).map { UInt8($0) }
        let salt = (32..<64).map { UInt8($0) }
        let want = "c35dfd893b1a80a3ca604bdc4cc293493b2ebdf0f95676f1c429ea72ed42095def7c1d5a41dc556644292c5d"
        #expect(hex(bytes(of: Operations.deriveBodyMaterial(secret: secret))) == want)
        // The key is the first 32 bytes. The nonce is the last 12 bytes.
        let (key, nonce) = try Operations.deriveBodyCipher(secret: secret)
        #expect(hex(bytes(of: key)) == String(want.prefix(64)))
        #expect(hex(bytes(of: nonce)) == String(want.suffix(24)))

        let publicHash = Format.sha512(Data((0..<4292).map { UInt8($0 % 251) }))
        #expect(
            hex(Operations.commitment(salt: salt, recipientHash: publicHash))
                == "017d790871a63f4669c4bbcd45acdcc2c9c89db4db0e195f481e5d15bbcc01a6")
    }

    /// The size of the data after the padding. See spec/format.md,
    /// section 9.4.
    @Test func paddedSizes() throws {
        func padded(_ size: Int, _ block: Int) throws -> Int {
            try Operations.paddedSize(of: size, recipients: 1, context: Data(), block: block)
        }
        let maximum = Format.maximumDataSize
        for (size, block, want) in [
            (0, 0, 0), (5, 0, 5), (5, 1, 5), (maximum, 0, maximum), (maximum, 1, maximum),
            (0, 256, 256), (1, 256, 256), (255, 256, 256), (256, 256, 256), (257, 256, 512), (1000, 256, 1024),
            (0, 2, 2), (3, 2, 4), (0, maximum, maximum), (maximum, maximum, maximum), (maximum, 2, maximum),
            (maximum - 1, 2, maximum),
        ] {
            #expect(try padded(size, block) == want, "\(size) bytes, block of \(block)")
        }
        for (size, block) in [
            (maximum + 1, 0), (0, -1), (0, Int.min), (0, maximum + 1), (0, Int.max), (maximum, 3),
            (maximum, maximum - 1), (maximum + 1, maximum),
        ] {
            #expect(throws: PQSealError.dataTooLarge, "\(size) bytes, block of \(block)") { try padded(size, block) }
        }

        // The other inputs.
        func examine(recipients: Int, context: Int) throws -> Int {
            try Operations.paddedSize(of: 4, recipients: recipients, context: Data(count: context), block: 0)
        }
        #expect(try examine(recipients: 255, context: 255) == 4)
        #expect(throws: PQSealError.invalidPublicKey) { try examine(recipients: 0, context: 0) }
        #expect(throws: PQSealError.invalidPublicKey) { try examine(recipients: 0, context: 256) }
        #expect(throws: PQSealError.dataTooLarge) { try examine(recipients: 256, context: 0) }
        #expect(throws: PQSealError.dataTooLarge) { try examine(recipients: 1, context: 256) }
    }

    @Test func eraseWritesZeros() {
        var secret: [UInt8] = [1, 2, 3, 0xFF]
        Operations.erase(&secret)
        #expect(secret == [0, 0, 0, 0])
        var empty: [UInt8] = []
        Operations.erase(&empty)
        #expect(empty.isEmpty)
    }

    /// The library examines the parts of a ciphertext that are not secret
    /// before it uses a private key.
    @Test func encryptedMessageFormat() throws {
        let keys = try SoftwareKeys()
        let ciphertext = try PQSeal.encrypt(Data("data".utf8), publicKey: keys.publicKeys.raw)
        let message = try EncryptedMessage(ciphertext, kind: .ciphertext)
        #expect(message.ephemeral.x963Representation == ciphertext[2..<67])
        #expect(message.response == ciphertext[2..<1635])
        #expect(message.mlkemCiphertext == ciphertext[67..<1635])
        #expect(message.encryptedData == ciphertext[1635..<1639])
        #expect(message.tag == ciphertext[1639...])

        func rejected(_ data: Data, _ kind: Format.Kind = .ciphertext) -> Bool {
            do {
                _ = try EncryptedMessage(data, kind: kind)
                return false
            } catch {
                return error as? PQSealError == .invalidCiphertext
            }
        }
        #expect(rejected(ciphertext, .slot))
        #expect(rejected(flip(ciphertext, 0)))
        #expect(rejected(flip(ciphertext, 1)))
        #expect(rejected(Data()))
        #expect(rejected(ciphertext.prefix(1650)))
        // The smallest size has a correct format. Only the tag is incorrect.
        #expect(!rejected(ciphertext.prefix(1651)))

        // The ephemeral public key: a compressed point, a point that is not
        // on the curve, and a coordinate that is not smaller than the prime
        // of the field.
        #expect(rejected(flip(ciphertext, 2)))
        #expect(rejected(flip(ciphertext, 66)))
        var point = [UInt8](ciphertext)
        point.replaceSubrange(3..<35, with: [UInt8](repeating: 0xFF, count: 32))
        #expect(rejected(Data(point)))

        // The maximum size. The other bytes have a correct format.
        var long = ciphertext + Data(count: Format.maximumDataSize - 4)
        #expect(long.count == 16_778_867)
        #expect(!rejected(long))
        long.append(0)
        #expect(rejected(long))

        // A slot has one size only.
        var slot = ciphertext + Data(count: 1715 - ciphertext.count)
        slot[1] = Format.Kind.slot.rawValue
        #expect(!rejected(slot, .slot))
        #expect(rejected(slot))
        #expect(rejected(slot.dropLast(), .slot))
        #expect(rejected(slot + Data([0]), .slot))
        #expect(rejected(flip(slot, 0), .slot))
        #expect(rejected(flip(slot, 2), .slot))
        #expect(rejected(slot.prefix(1651), .slot))
        #expect(rejected(Data(), .slot))
    }

    /// The library examines the size and the header of a slot and of a
    /// body before it uses a private key. See spec/format.md, section 9.6.
    @Test func sealedMessageFormat() throws {
        let keys = try SoftwareKeys()
        let sealed = try keys.seal(Data("data".utf8), for: keys.publicKeys)
        let slot = sealed.prefix(1715)
        let body = Data(sealed.dropFirst(1715))
        #expect(body.count == 4816)

        let message = try SealedMessage(sealed)
        #expect(message.slot.response == sealed[2..<1635])
        #expect(message.slot.encryptedData == sealed[1635..<1699])
        #expect(message.slot.tag == sealed[1699..<1715])
        #expect(message.body.encryptedData == body[2..<4800])
        #expect(message.body.tag == body[4800...])
        let separate = try SealedMessage(body: body, slot: slot)
        #expect(separate.body.encryptedData == message.body.encryptedData)
        // The offsets of a slice of data do not start at 0.
        let slice = try EncryptedBody((Data([0xEE, 0xEE, 0xEE]) + body).dropFirst(3))
        #expect(slice.encryptedData == message.body.encryptedData)
        #expect(slice.tag == message.body.tag)

        func rejected(_ make: () throws -> Any) -> Bool {
            do {
                _ = try make()
                return false
            } catch {
                return error as? PQSealError == .invalidCiphertext
            }
        }
        // A body without space for a fingerprint, a signature and one
        // recipient is not correct.
        let smallest = body.prefix(4812)
        #expect(smallest.count == Format.bodyOverhead)
        #expect(!rejected { try EncryptedBody(smallest) })
        #expect(rejected { try EncryptedBody(smallest.dropLast()) })
        #expect(rejected { try EncryptedBody(Data()) })
        #expect(rejected { try EncryptedBody(Data([0x01])) })
        #expect(rejected { try EncryptedBody(Data([0x01, 0x0B])) })
        #expect(rejected { try EncryptedBody(flip(body, 0)) })
        #expect(rejected { try EncryptedBody(flip(body, 1)) })
        // The other kinds are not a body.
        for kind: UInt8 in [0x03, 0x04, 0x05, 0x07, 0x08, 0x0A] {
            var changed = body
            changed[1] = kind
            #expect(rejected { try EncryptedBody(changed) }, "kind \(kind)")
        }
        // The maximum size: 255 recipients and data of the maximum size.
        var long = body + Data(count: 4780 + 32 * 255 + Format.maximumDataSize - body.count)
        #expect(long.count == 16_790_156)
        #expect(!rejected { try EncryptedBody(long) })
        long.append(0)
        #expect(rejected { try EncryptedBody(long) })

        // Sealed data is a slot of 1715 bytes, then a body.
        #expect(rejected { try SealedMessage(Data()) })
        #expect(rejected { try SealedMessage(slot) })
        #expect(rejected { try SealedMessage(slot.dropLast()) })
        #expect(rejected { try SealedMessage(body) })
        #expect(rejected { try SealedMessage(sealed.dropLast(5)) })
        #expect(rejected { try SealedMessage(Data([0]) + sealed) })
        #expect(rejected { try SealedMessage(body + slot) })
        #expect(rejected { try SealedMessage(body: slot, slot: body) })
        #expect(rejected { try SealedMessage(body: body, slot: slot + Data([0])) })
        #expect(rejected { try SealedMessage(body: body, slot: flip(slot, 1)) })
        #expect(rejected { try SealedMessage(body: body, slot: flip(slot, 66)) })
        // A ciphertext is not sealed data.
        let ciphertext = try PQSeal.encrypt(Data(count: 6000), publicKey: keys.publicKeys.raw)
        #expect(rejected { try SealedMessage(ciphertext) })
        #expect(rejected { try EncryptedMessage(sealed, kind: .ciphertext) })
    }

    @Test func headers() {
        let data = Data([0x01, 0x03, 0xAA])
        #expect(Format.bytes(of: data, kind: .signature) == [0x01, 0x03, 0xAA])
        #expect(Format.bytes(of: data, kind: .ciphertext) == nil)
        #expect(Format.bytes(of: Data([0x02, 0x03, 0xAA]), kind: .signature) == nil)
        #expect(Format.bytes(of: Data([0x01]), kind: .signature) == nil)
        #expect(Format.bytes(of: Data(), kind: .signature) == nil)
        // The offsets of a slice of data do not start at 0.
        let slice = Data([0xFF, 0x01, 0x03, 0xAA]).dropFirst()
        #expect(Format.bytes(of: slice, kind: .signature) == [0x01, 0x03, 0xAA])
    }

    @Test func orderOperations() {
        let one = [UInt8](repeating: 0, count: 31) + [1]
        let zero = [UInt8](repeating: 0, count: 32)
        #expect(P256Order.isZero(zero))
        #expect(!P256Order.isZero(one))
        #expect(P256Order.isLarger(P256Order.order, than: P256Order.halfOrder))
        #expect(!P256Order.isLarger(P256Order.halfOrder, than: P256Order.order))
        #expect(!P256Order.isLarger(one, than: one))

        // order - 1 ends with ...2550.
        var orderMinusOne = P256Order.order
        orderMinusOne[31] = 0x50
        #expect(P256Order.negate(one) == orderMinusOne)
        #expect(P256Order.negate(orderMinusOne) == one)
        // order = 2 * halfOrder + 1. Thus order - halfOrder = halfOrder + 1.
        var halfPlusOne = P256Order.halfOrder
        halfPlusOne[31] += 1
        #expect(P256Order.negate(P256Order.halfOrder) == halfPlusOne)
        #expect(P256Order.negate(halfPlusOne) == P256Order.halfOrder)
        // A value with borrows through all the bytes.
        let high = [UInt8](repeating: 0xFF, count: 4) + [UInt8](repeating: 0, count: 28)
        #expect(P256Order.negate(P256Order.negate(high)) == high)
    }

    @Test func mlkemKeyCheck() throws {
        let key = try MLKEM1024.PrivateKey().publicKey.rawRepresentation
        #expect(PublicKeys.isReduced(mlkemKey: key))
        #expect(!PublicKeys.isReduced(mlkemKey: key.dropLast()))

        // 0x0D01 = 3329 in the first value.
        var bytes = [UInt8](key)
        bytes[0] = 0x01
        bytes[1] = (bytes[1] & 0xF0) | 0x0D
        #expect(!PublicKeys.isReduced(mlkemKey: Data(bytes)))
        // 3328 is the largest permitted value.
        bytes[0] = 0x00
        #expect(PublicKeys.isReduced(mlkemKey: Data(bytes)))
        // The second value of the first three bytes.
        bytes = [UInt8](key)
        bytes[1] |= 0xF0
        bytes[2] = 0xFF
        #expect(!PublicKeys.isReduced(mlkemKey: Data(bytes)))
        // The last value before the seed.
        bytes = [UInt8](key)
        bytes[1535] = 0xFF
        #expect(!PublicKeys.isReduced(mlkemKey: Data(bytes)))
        // The seed has no limit.
        bytes = [UInt8](key)
        for index in 1536..<1568 { bytes[index] = 0xFF }
        #expect(PublicKeys.isReduced(mlkemKey: Data(bytes)))
    }
}
