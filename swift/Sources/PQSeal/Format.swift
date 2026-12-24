import CryptoKit
import Foundation

/// The byte formats of spec/format.md, version 1.
enum Format {
    static let version: UInt8 = 0x01

    /// The second byte of each format.
    enum Kind: UInt8 {
        case publicKey = 0x01
        case privateKey = 0x02
        case signature = 0x03
        case ciphertext = 0x04
        // The kind 0x05 was the sealed data of the releases before 0.0.3.
        // It is not in use. The kinds 0x07 and 0x08 are reserved for
        // sessions.
        case slot = 0x0A
        case body = 0x0B
    }

    /// The purpose keeps the uses of the keys apart.
    enum Purpose: UInt8 {
        case sign = 0x01
        case encrypt = 0x03
        // The purposes 0x02 and 0x04 were for the sealed data of the
        // releases before 0.0.3. They are not in use. The purposes 0x05 to
        // 0x07 are reserved for sessions.
        case signContext = 0x08
        case sealSign = 0x09
        case slot = 0x0A
        case body = 0x0B
        case commitment = 0x0C
    }

    static let headerSize = 2

    // Sizes of the parts, in bytes.
    static let mldsaPublicKeySize = 2592
    static let mldsaSignatureSize = 4627
    static let mldsaSeedSize = 32
    static let mlkemPublicKeySize = 1568
    static let mlkemCiphertextSize = 1568
    static let mlkemSeedSize = 64
    static let p256PublicKeySize = 65
    static let p256ScalarSize = 32
    static let ecdsaSignatureSize = 64
    static let aeadKeySize = 32
    static let aeadNonceSize = 12
    static let aeadTagSize = 16

    /// The size of the ephemeral public key and the ML-KEM ciphertext.
    static let responseSize = p256PublicKeySize + mlkemCiphertextSize

    // A slot encrypts the salt of the recipient and the secret of the body.
    static let saltSize = 32
    static let bodySecretSize = 32
    static let slotInnerSize = saltSize + bodySecretSize
    static let commitmentSize = 32

    // Sizes of the formats, in bytes.
    static let publicKeySize =
        headerSize + mldsaPublicKeySize + p256PublicKeySize + mlkemPublicKeySize + p256PublicKeySize
    static let privateKeySize =
        headerSize + mldsaSeedSize + p256ScalarSize + mlkemSeedSize + p256ScalarSize
    static let signatureSize = headerSize + mldsaSignatureSize + ecdsaSignatureSize
    static let encryptOverhead = headerSize + responseSize + aeadTagSize
    /// The size of the fingerprint of a public key: its SHA-512 hash.
    static let fingerprintSize = 64
    /// The size of the slot of one recipient.
    static let slotSize = encryptOverhead + slotInnerSize
    /// The size of the parts of a body that do not depend on the data and
    /// on the number of recipients: the header, the fingerprint of the
    /// sender, the signature, the number of recipients, the size of the
    /// data and the tag.
    static let bodyFixedSize = headerSize + fingerprintSize + signatureSize + 1 + 4 + aeadTagSize
    /// The number of bytes that a body for one recipient has more than the
    /// data, with no padding. Each subsequent recipient adds
    /// `commitmentSize` bytes.
    static let bodyOverhead = bodyFixedSize + commitmentSize
    /// The number of bytes that `seal` for one recipient adds to the data,
    /// with no padding: one slot and one body.
    static let sealOverhead = slotSize + bodyOverhead

    /// The maximum number of recipients of sealed data.
    static let maximumRecipients = 255
    /// The maximum size of a context.
    static let maximumContextSize = 255
    /// The maximum size of the data for `encrypt` and `seal`: 16 MiB.
    static let maximumDataSize = 1 << 24

    /// Returns the 6 bytes that start each signed message and each key
    /// derivation.
    static func label(_ purpose: Purpose) -> Data {
        Data([0x50, 0x51, 0x53, 0x4C, version, purpose.rawValue])  // "PQSL"
    }

    static func header(_ kind: Kind) -> Data {
        Data([version, kind.rawValue])
    }

    /// Examines the header and returns all the bytes. The offsets in the
    /// result start at 0.
    static func bytes(of data: Data, kind: Kind) -> [UInt8]? {
        guard data.count >= headerSize else { return nil }
        let bytes = [UInt8](data)
        guard bytes[0] == version, bytes[1] == kind.rawValue else { return nil }
        return bytes
    }

    /// Returns the integer as 4 bytes. The most significant byte is first.
    static func u32(_ value: Int) -> Data {
        Data([UInt8(value >> 24 & 0xFF), UInt8(value >> 16 & 0xFF), UInt8(value >> 8 & 0xFF), UInt8(value & 0xFF)])
    }

    static func sha512(_ data: Data) -> Data {
        Data(SHA512.hash(data: data))
    }
}

/// The order of the P-256 curve and the operations on the value `s` of an
/// ECDSA signature.
enum P256Order {
    static let order: [UInt8] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
    ]
    /// The order divided by 2.
    static let halfOrder: [UInt8] = [
        0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
    ]

    /// Tells if the first value is larger than the second value. The values
    /// have 32 bytes. The most significant byte is first.
    static func isLarger(_ a: [UInt8], than b: [UInt8]) -> Bool {
        for index in 0..<32 where a[index] != b[index] {
            return a[index] > b[index]
        }
        return false
    }

    static func isZero(_ a: [UInt8]) -> Bool {
        a.allSatisfy { $0 == 0 }
    }

    /// Returns the order minus the value.
    static func negate(_ value: [UInt8]) -> [UInt8] {
        var result = [UInt8](repeating: 0, count: 32)
        var borrow = 0
        for index in stride(from: 31, through: 0, by: -1) {
            var difference = Int(order[index]) - Int(value[index]) - borrow
            if difference < 0 {
                difference += 256
                borrow = 1
            } else {
                borrow = 0
            }
            result[index] = UInt8(difference)
        }
        return result
    }
}

/// The four public keys of one owner.
struct PublicKeys: Sendable {
    let mldsa: MLDSA87.PublicKey
    let ecdsa: P256.Signing.PublicKey
    let mlkem: MLKEM1024.PublicKey
    let ecdh: P256.KeyAgreement.PublicKey
    /// The public key bytes.
    let raw: Data
    /// The SHA-512 hash of the public key bytes.
    let hash: Data

    /// Reads a public key. Gives `PQSealError.invalidPublicKey` if the format
    /// is incorrect.
    init(_ data: Data) throws {
        guard let bytes = Format.bytes(of: data, kind: .publicKey), bytes.count == Format.publicKeySize else {
            throw PQSealError.invalidPublicKey
        }
        var offset = Format.headerSize
        func next(_ size: Int) -> Data {
            defer { offset += size }
            return Data(bytes[offset..<(offset + size)])
        }
        let mldsaBytes = next(Format.mldsaPublicKeySize)
        let ecdsaBytes = next(Format.p256PublicKeySize)
        let mlkemBytes = next(Format.mlkemPublicKeySize)
        let ecdhBytes = next(Format.p256PublicKeySize)

        // The format permits only uncompressed points. One key must not do
        // the work of the signature and of the key agreement. A point has
        // only one encoding, thus equal points have equal bytes.
        guard ecdsaBytes.first == 0x04, ecdhBytes.first == 0x04, ecdsaBytes != ecdhBytes,
            PublicKeys.isReduced(mlkemKey: mlkemBytes)
        else {
            throw PQSealError.invalidPublicKey
        }
        do {
            mldsa = try MLDSA87.PublicKey(rawRepresentation: mldsaBytes)
            ecdsa = try P256.Signing.PublicKey(x963Representation: ecdsaBytes)
            mlkem = try MLKEM1024.PublicKey(rawRepresentation: mlkemBytes)
            ecdh = try P256.KeyAgreement.PublicKey(x963Representation: ecdhBytes)
        } catch {
            throw PQSealError.invalidPublicKey
        }
        raw = Data(bytes)
        hash = Format.sha512(raw)
    }

    /// Writes a public key from its four parts.
    static func encode(
        mldsa: MLDSA87.PublicKey, ecdsa: P256.Signing.PublicKey,
        mlkem: MLKEM1024.PublicKey, ecdh: P256.KeyAgreement.PublicKey
    ) -> Data {
        Format.header(.publicKey) + mldsa.rawRepresentation + ecdsa.x963Representation
            + mlkem.rawRepresentation + ecdh.x963Representation
    }

    /// Does the check of FIPS 203, section 7.2: each value in the ML-KEM
    /// encapsulation key must be smaller than 3329.
    ///
    /// The key contains 1024 values of 12 bits, then 32 bytes of seed.
    static func isReduced(mlkemKey: Data) -> Bool {
        let bytes = [UInt8](mlkemKey)
        guard bytes.count == Format.mlkemPublicKeySize else { return false }
        var index = 0
        while index < bytes.count - 32 {
            let first = Int(bytes[index]) | (Int(bytes[index + 1] & 0x0F) << 8)
            let second = (Int(bytes[index + 1]) >> 4) | (Int(bytes[index + 2]) << 4)
            if first >= 3329 || second >= 3329 { return false }
            index += 3
        }
        return true
    }
}

/// The parts of a ciphertext or of a slot.
///
/// The initializer examines the parts that are not secret: the size, the
/// header and the ephemeral public key. It uses no private key. Thus the
/// library can do this check before the system asks the user for approval.
struct EncryptedMessage: Sendable {
    let ephemeral: P256.KeyAgreement.PublicKey
    /// The ephemeral public key, then the ML-KEM ciphertext.
    let response: Data
    let mlkemCiphertext: Data
    let encryptedData: Data
    let tag: Data

    /// Reads a ciphertext or a slot. Gives `PQSealError.invalidCiphertext`
    /// if the format is incorrect.
    init(_ data: Data, kind: Format.Kind) throws {
        // A slot always encrypts a salt and the secret of a body.
        let minimum = kind == .slot ? Format.slotSize : Format.encryptOverhead
        let maximum = kind == .slot ? Format.slotSize : Format.encryptOverhead + Format.maximumDataSize
        // Examine the size first. Then the library does not copy data that
        // is too large.
        guard data.count >= minimum, data.count <= maximum,
            let bytes = Format.bytes(of: data, kind: kind)
        else {
            throw PQSealError.invalidCiphertext
        }
        let ephemeralEnd = Format.headerSize + Format.p256PublicKeySize
        let responseEnd = Format.headerSize + Format.responseSize
        let tagStart = bytes.count - Format.aeadTagSize
        let ephemeralBytes = Data(bytes[Format.headerSize..<ephemeralEnd])
        guard ephemeralBytes.first == 0x04,
            let ephemeral = try? P256.KeyAgreement.PublicKey(x963Representation: ephemeralBytes)
        else {
            throw PQSealError.invalidCiphertext
        }
        self.ephemeral = ephemeral
        response = Data(bytes[Format.headerSize..<responseEnd])
        mlkemCiphertext = Data(bytes[ephemeralEnd..<responseEnd])
        encryptedData = Data(bytes[responseEnd..<tagStart])
        tag = Data(bytes[tagStart...])
    }
}

/// The parts of a body of sealed data.
///
/// The initializer examines the size and the header. It uses no key.
struct EncryptedBody: Sendable {
    let encryptedData: Data
    let tag: Data

    /// Reads a body. Gives `PQSealError.invalidCiphertext` if the format is
    /// incorrect.
    init(_ data: Data) throws {
        // A body without space for a fingerprint, a signature and one
        // recipient is not correct. Examine the size first. Then the
        // library does not copy data that is too large.
        let maximum =
            Format.bodyFixedSize + Format.commitmentSize * Format.maximumRecipients + Format.maximumDataSize
        guard data.count >= Format.bodyOverhead, data.count <= maximum,
            data[data.startIndex] == Format.version,
            data[data.startIndex + 1] == Format.Kind.body.rawValue
        else {
            throw PQSealError.invalidCiphertext
        }
        let tagStart = data.endIndex - Format.aeadTagSize
        encryptedData = Data(data[(data.startIndex + Format.headerSize)..<tagStart])
        tag = Data(data[tagStart...])
    }
}

/// The parts of sealed data for one recipient: the slot of the recipient
/// and the body.
///
/// The initializers examine the parts that are not secret. They use no
/// private key. Thus the library can do this check before the system asks
/// the user for approval.
struct SealedMessage: Sendable {
    let slot: EncryptedMessage
    let body: EncryptedBody

    /// Reads a slot and a body. Gives `PQSealError.invalidCiphertext` if a
    /// format is incorrect.
    init(body: Data, slot: Data) throws {
        self.slot = try EncryptedMessage(slot, kind: .slot)
        self.body = try EncryptedBody(body)
    }

    /// Reads sealed data: a slot, then a body. A slot has a fixed size.
    init(_ sealed: Data) throws {
        try self.init(body: sealed.dropFirst(Format.slotSize), slot: sealed.prefix(Format.slotSize))
    }
}
