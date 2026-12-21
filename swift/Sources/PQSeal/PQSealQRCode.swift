import Foundation

/// Changes a public key into the texts of four QR codes, and the texts of
/// four QR codes into a public key.
///
/// A public key has 4292 bytes. This is too large for one QR code. Thus
/// one person shows four QR codes, and a different person reads them, in
/// each sequence. This type makes and reads the texts only. It does not
/// make or read the images.
///
/// A text has only digits, capital letters and the characters of the
/// alphanumeric mode of QR codes. Use that mode, and not the byte mode, to
/// get small images. Each text has 1637 characters.
///
/// The QR codes do not tell who owns the public key. The persons must make
/// sure that the QR codes come from the correct person, for example
/// because one person sees the screen of the other.
public enum PQSealQRCode {
    /// The number of QR codes for one public key.
    public static let count = 4

    private static let prefix = "PQSL1"
    private static let checkSize = 8
    private static let alphabet = [UInt8]("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:".utf8)

    /// Returns the texts of the four QR codes for a public key.
    ///
    /// - Throws: ``PQSealError/invalidPublicKey`` if the public key has an
    ///   incorrect format.
    public static func texts(publicKey: Data) throws -> [String] {
        let check = check(of: try PQSeal.fingerprint(publicKey: publicKey))
        let bytes = [UInt8](publicKey)
        let partSize = bytes.count / count
        return (0..<count).map { index in
            let part = bytes[(index * partSize)..<((index + 1) * partSize)]
            return "\(prefix):\(index + 1):\(count):\(check):\(encode(part))"
        }
    }

    /// Returns the public key from the texts of its four QR codes. The
    /// texts can be in each sequence.
    ///
    /// - Throws: ``PQSealError/invalidPublicKey`` if a text is absent or
    ///   not correct, if the texts are not from the same public key, or if
    ///   the result is not a correct public key.
    public static func publicKey(texts: [String]) throws -> Data {
        guard texts.count == count else {
            throw PQSealError.invalidPublicKey
        }
        var parts = [[UInt8]?](repeating: nil, count: count)
        var check: Substring?
        for text in texts {
            let fields = text.split(separator: ":", maxSplits: 4, omittingEmptySubsequences: false)
            guard fields.count == 5, fields[0] == prefix, fields[2] == "\(count)",
                fields[1].utf8.count == 1, let index = Int(fields[1]), (1...count).contains(index),
                fields[1] == "\(index)", parts[index - 1] == nil,
                fields[3].utf8.count == 2 * checkSize, fields[3] == check ?? fields[3],
                let part = decode(fields[4])
            else {
                throw PQSealError.invalidPublicKey
            }
            check = fields[3]
            parts[index - 1] = part
        }
        let bytes = parts.flatMap { $0 ?? [] }
        guard let check, bytes.count % count == 0, parts.allSatisfy({ $0?.count == bytes.count / count }) else {
            throw PQSealError.invalidPublicKey
        }
        let publicKey = Data(bytes)
        guard self.check(of: try PQSeal.fingerprint(publicKey: publicKey)) == check else {
            throw PQSealError.invalidPublicKey
        }
        return publicKey
    }

    /// The first 8 bytes of the fingerprint, in hexadecimal with capital
    /// letters.
    private static func check(of fingerprint: Data) -> String {
        fingerprint.prefix(checkSize).map { byte in
            let text = String(byte, radix: 16, uppercase: true)
            return byte < 16 ? "0" + text : text
        }.joined()
    }

    /// Writes bytes in Base45 (RFC 9285).
    static func encode(_ data: some Collection<UInt8>) -> String {
        var text: [UInt8] = []
        text.reserveCapacity(data.count / 2 * 3 + 2)
        var iterator = data.makeIterator()
        while let first = iterator.next() {
            if let second = iterator.next() {
                let value = Int(first) << 8 | Int(second)
                text += [alphabet[value % 45], alphabet[value / 45 % 45], alphabet[value / 2025]]
            } else {
                text += [alphabet[Int(first) % 45], alphabet[Int(first) / 45]]
            }
        }
        return String(decoding: text, as: UTF8.self)
    }

    /// Reads Base45 (RFC 9285). The result is `nil` if the text is not
    /// correct.
    static func decode(_ text: some StringProtocol) -> [UInt8]? {
        let characters = [UInt8](text.utf8)
        guard characters.count % 3 != 1 else {
            return nil
        }
        var data: [UInt8] = []
        data.reserveCapacity(characters.count / 3 * 2 + 1)
        var offset = 0
        while offset < characters.count {
            let size = min(3, characters.count - offset)
            var value = 0
            var scale = 1
            for character in characters[offset..<(offset + size)] {
                guard let digit = alphabet.firstIndex(of: character) else {
                    return nil
                }
                value += digit * scale
                scale *= 45
            }
            if size == 3 {
                guard value <= 0xFFFF else { return nil }
                data += [UInt8(value >> 8), UInt8(value & 0xFF)]
            } else {
                guard value <= 0xFF else { return nil }
                data.append(UInt8(value))
            }
            offset += size
        }
        return data
    }
}
