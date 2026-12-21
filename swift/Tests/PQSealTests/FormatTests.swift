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
        #expect(Format.sealOverhead == 6408)
        #expect(Format.responseSize == 1633)
        #expect(Format.maximumDataSize == 16_777_216)
    }

    @Test func labels() {
        #expect(hex(Format.label(.sign)) == "5051534c0101")
        #expect(hex(Format.label(.sealSign)) == "5051534c0102")
        #expect(hex(Format.label(.encrypt)) == "5051534c0103")
        #expect(hex(Format.label(.sealEncrypt)) == "5051534c0104")
        #expect(hex(Format.u32(0)) == "00000000")
        #expect(hex(Format.u32(4292)) == "000010c4")
        #expect(hex(Format.u32(0x0102_0304)) == "01020304")
    }

    /// The expected values come from an independent calculation in Python
    /// with hashlib and hmac. The Go package has the same test.
    @Test func keyDerivationKnownAnswer() throws {
        let ecdhSecret = Data((0..<32).map { UInt8($0) })
        let mlkemSecret = Data((32..<64).map { UInt8($0) })
        let recipient = Data((0..<4292).map { UInt8($0 % 251) })
        let response = Data((0..<1633).map { UInt8(($0 * 7) % 256) })

        let expected: [(Format.Purpose, String)] = [
            (.encrypt, "70d69b507706e25b0944d64d3103b817a90d8492e13055aef135bea63d5b56463a026096da6b85ad856b3c60"),
            (.sealEncrypt, "b21ebabfb74bb5da5410ee991af43a9eb3a89cf57ca35547650475bf106b604576b7465e49e8f13455449fb6"),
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

    /// The expected value comes from an independent calculation in Python
    /// with hashlib. The Go package has the same test.
    @Test func signedMessageKnownAnswer() {
        let publicKey = Data((0..<4292).map { UInt8($0 % 251) })
        let message = Operations.signedMessage(
            .sign, [Format.sha512(publicKey), Format.sha512(Data("abc".utf8))])
        #expect(
            hex(message) == "5051534c0101"
                // SHA-512 of the public key.
                + "bd8720ee97188329ac3d70fb7ca51f0cebf417c52f226abe3521b26f82d18a8b"
                + "516d64b4b21ff9a15d9c2bb7b1ae757552a956966bc1cbebdfd9cb00de55c676"
                // SHA-512 of the data.
                + "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                + "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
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
        #expect(rejected(ciphertext, .sealed))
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

        // Sealed data contains the fingerprint of the sender and a
        // signature. Thus its minimum size is 6408 bytes, and the library rejects smaller sizes before it uses the
        // private keys.
        var sealedHeader = ciphertext
        sealedHeader[1] = Format.Kind.sealed.rawValue
        let smallest = sealedHeader + Data(count: 6408 - sealedHeader.count)
        #expect(smallest.count == Format.sealOverhead)
        #expect(!rejected(smallest, .sealed))
        #expect(rejected(smallest.dropLast(), .sealed))
        #expect(rejected(sealedHeader, .sealed))
        #expect(rejected(sealedHeader.prefix(1651), .sealed))

        // The maximum sizes. The other bytes have a correct format.
        var long = ciphertext + Data(count: Format.maximumDataSize - 4)
        #expect(long.count == 16_778_867)
        #expect(!rejected(long))
        long.append(0)
        #expect(rejected(long))

        var sealed = [UInt8](ciphertext + Data(count: Format.fingerprintSize + Format.signatureSize + Format.maximumDataSize - 4))
        sealed[1] = Format.Kind.sealed.rawValue
        #expect(sealed.count == 16_783_624)
        #expect(!rejected(Data(sealed), .sealed))
        #expect(rejected(Data(sealed + [0]), .sealed))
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
