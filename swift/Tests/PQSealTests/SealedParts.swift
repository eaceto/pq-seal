import Foundation

@testable import PQSeal

/// The parts of sealed data before the encryption.
///
/// This type is part of the tests. A test changes one part to make sealed
/// data that is not correct, and that only a person with the private keys
/// or with the secret of the body can make.
struct SealedParts {
    let sender: SoftwareKeys
    let recipients: [SoftwareKeys]
    let context: Data

    let secret: [UInt8]
    var salts: [[UInt8]] = []
    var fingerprint: Data
    var signature = Data()
    /// The number of recipients, then the commitments.
    var list: Data
    /// The size of the data, the data and the padding.
    var block: Data

    /// Makes the parts of correct sealed data. A padding of 0 gives no
    /// padding.
    init(
        from sender: SoftwareKeys, _ data: Data, padding: Int = 0, context: Data = Data(),
        for recipients: [SoftwareKeys]
    ) throws {
        self.sender = sender
        self.recipients = recipients
        self.context = context
        secret = try Operations.random(Format.bodySecretSize)
        list = Data([UInt8(recipients.count)])
        for recipient in recipients {
            let salt = try Operations.random(Format.saltSize)
            salts.append(salt)
            list += Operations.commitment(salt: salt, recipientHash: recipient.publicKeys.hash)
        }
        let padded = try Operations.paddedSize(
            of: data.count, recipients: recipients.count, context: context, block: padding)
        block = SealedParts.block(data, padded: padded)
        fingerprint = sender.publicKeys.hash
        try sign()
    }

    /// Returns the size of the data, the data, and zero bytes until the
    /// data and the zero bytes have the padded size.
    static func block(_ data: Data, padded: Int) -> Data {
        Format.u32(data.count) + data + Data(count: max(padded, data.count) - data.count)
    }

    /// Makes the signature again, for the parts as they are now.
    mutating func sign() throws {
        signature = try sender.sign(
            .sealSign,
            Operations.sealParts(senderHash: sender.publicKeys.hash, context: context, list: list, block: block))
    }

    var inner: Data {
        fingerprint + signature + list + block
    }

    /// Encrypts the parts. The result has a correct tag.
    func body() throws -> Data {
        try Operations.encryptBody(inner, secret: secret)
    }

    /// Makes a slot for the recipient with the salt of the position.
    func slot(_ position: Int, for recipient: SoftwareKeys) throws -> Data {
        try recipient.publicKeys.encrypt(.slot, .slot, salts[position] + secret)
    }

    /// Returns the slot of the first recipient, then the body.
    func sealed() throws -> Data {
        try slot(0, for: recipients[0]) + body()
    }

    /// Returns the salt and the secret of a slot.
    static func open(slot: Data, with recipient: some PrivateKeys) throws -> (salt: [UInt8], secret: [UInt8]) {
        let inner = [UInt8](try recipient.decrypt(.slot, .slot, slot))
        return (Array(inner[..<Format.saltSize]), Array(inner[Format.saltSize...]))
    }

    /// Decrypts a body with its secret and returns the encrypted bytes.
    static func inner(ofBody body: Data, secret: [UInt8]) throws -> Data {
        Data(try Operations.decryptBody(EncryptedBody(body), secret: secret))
    }
}
