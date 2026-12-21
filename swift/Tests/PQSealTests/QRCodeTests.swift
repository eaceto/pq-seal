import Foundation
import Testing

@testable import PQSeal

/// The test vectors of spec/vectors/qrcode.json. The Go package makes this
/// file.
private struct QRCodeVectors: Decodable {
    struct Valid: Decodable {
        let name: String
        let publicKey: Data
        let texts: [String]
    }
    struct Invalid: Decodable {
        let name: String
        let texts: [String]
    }
    let valid: [Valid]
    let invalid: [Invalid]

    static func load() throws -> QRCodeVectors {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        decoder.dataDecodingStrategy = .base64
        return try decoder.decode(QRCodeVectors.self, from: Data(contentsOf: Vectors.file("qrcode.json")))
    }
}

@Suite("Public key in QR codes")
struct QRCodeTests {
    @Test func vectors() throws {
        let vectors = try QRCodeVectors.load()
        #expect(vectors.valid.count >= 3)
        #expect(vectors.invalid.count >= 17)
        for vector in vectors.valid {
            #expect(try PQSealQRCode.texts(publicKey: vector.publicKey) == vector.texts, "\(vector.name)")
            #expect(try PQSealQRCode.publicKey(texts: vector.texts) == vector.publicKey, "\(vector.name)")
            #expect(try PQSealQRCode.publicKey(texts: vector.texts.reversed()) == vector.publicKey, "\(vector.name)")
        }
        for vector in vectors.invalid {
            #expect(throws: PQSealError.invalidPublicKey, "\(vector.name)") {
                try PQSealQRCode.publicKey(texts: vector.texts)
            }
        }
    }

    @Test func textsOfANewPublicKey() throws {
        let publicKey = try SoftwareKeys().publicKeys.raw
        let texts = try PQSealQRCode.texts(publicKey: publicKey)
        #expect(texts.count == PQSealQRCode.count)
        let permitted = Set("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:")
        for text in texts {
            #expect(text.count == 1637)
            #expect(text.allSatisfy { permitted.contains($0) })
        }
        #expect(try PQSealQRCode.publicKey(texts: [texts[2], texts[0], texts[3], texts[1]]) == publicKey)
        #expect(throws: PQSealError.invalidPublicKey) { try PQSealQRCode.texts(publicKey: publicKey.dropLast()) }
    }

    @Test func base45() {
        // The examples of RFC 9285.
        for (text, encoded) in ["AB": "BB8", "Hello!!": "%69 VD92EX0", "base-45": "UJCLQE7W581", "ietf!": "QED8WEX0"] {
            #expect(PQSealQRCode.encode([UInt8](text.utf8)) == encoded)
            #expect(PQSealQRCode.decode(encoded) == [UInt8](text.utf8))
        }
        for text in ["A", "ABCD", "GGW", ":::", "ab", "::"] {
            #expect(PQSealQRCode.decode(text) == nil)
        }
        #expect(PQSealQRCode.decode("") == [])
    }
}
