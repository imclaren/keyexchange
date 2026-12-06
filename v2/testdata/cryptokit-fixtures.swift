import CryptoKit
import Foundation

// Writes messages that CryptoKit encrypts, for keyexchange's Go tests.
struct Fixture: Codable {
    var suite: String
    var kem: UInt16, kdf: UInt16, aead: UInt16
    var privateKey: String, publicKey: String
    var info: String, aad: String
    var encapsulatedKey: String
    var ciphertexts: [String]
    var plaintexts: [String]
    var exportContext: String
    var exported: String
}

func b64(_ d: Data) -> String { d.base64EncodedString() }

func make<SK: HPKEDiffieHellmanPrivateKeyGeneration>(_ name: String, _ ids: (UInt16, UInt16, UInt16), _ cs: HPKE.Ciphersuite, _ sk: SK, priv: Data, pub: Data) throws -> Fixture {
    let info = Data("keyexchange fixture \(name)".utf8), aad = Data("aad".utf8)
    var s = try HPKE.Sender(recipientKey: sk.publicKey, ciphersuite: cs, info: info)
    let pts = ["first", "second", "third"].map { Data($0.utf8) }
    let cts = try pts.map { try s.seal($0, authenticating: aad) }
    let ex = try s.exportSecret(context: Data("export".utf8), outputByteCount: 32).withUnsafeBytes { Data($0) }
    return Fixture(suite: name, kem: ids.0, kdf: ids.1, aead: ids.2, privateKey: b64(priv), publicKey: b64(pub), info: b64(info), aad: b64(aad), encapsulatedKey: b64(s.encapsulatedKey), ciphertexts: cts.map(b64), plaintexts: pts.map(b64), exportContext: b64(Data("export".utf8)), exported: b64(ex))
}

var out: [Fixture] = []
let p256 = P256.KeyAgreement.PrivateKey()
out.append(try make("P256_SHA256_AES_GCM_256", (0x10, 1, 2), .P256_SHA256_AES_GCM_256, p256, priv: p256.rawRepresentation, pub: p256.publicKey.x963Representation))
let p384 = P384.KeyAgreement.PrivateKey()
out.append(try make("P384_SHA384_AES_GCM_256", (0x11, 2, 2), .P384_SHA384_AES_GCM_256, p384, priv: p384.rawRepresentation, pub: p384.publicKey.x963Representation))
let p521 = P521.KeyAgreement.PrivateKey()
out.append(try make("P521_SHA512_AES_GCM_256", (0x12, 3, 2), .P521_SHA512_AES_GCM_256, p521, priv: p521.rawRepresentation, pub: p521.publicKey.x963Representation))
let x = Curve25519.KeyAgreement.PrivateKey()
out.append(try make("Curve25519_SHA256_ChachaPoly", (0x20, 1, 3), .Curve25519_SHA256_ChachaPoly, x, priv: x.rawRepresentation, pub: x.publicKey.rawRepresentation))

// X-Wing uses the KEM initialisers of HPKE.Sender, which need macOS 26.
let xw = try XWingMLKEM768X25519.PrivateKey.generate()
let info = Data("keyexchange fixture XWingMLKEM768X25519_SHA256_AES_GCM_256".utf8), aad = Data("aad".utf8)
var s = try HPKE.Sender(recipientKey: xw.publicKey, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256, info: info)
let pts = ["first", "second", "third"].map { Data($0.utf8) }
let cts = try pts.map { try s.seal($0, authenticating: aad) }
let ex = try s.exportSecret(context: Data("export".utf8), outputByteCount: 32).withUnsafeBytes { Data($0) }
out.append(Fixture(suite: "XWingMLKEM768X25519_SHA256_AES_GCM_256", kem: 0x647a, kdf: 1, aead: 2, privateKey: b64(xw.seedRepresentation), publicKey: b64(xw.publicKey.rawRepresentation), info: b64(info), aad: b64(aad), encapsulatedKey: b64(s.encapsulatedKey), ciphertexts: cts.map(b64), plaintexts: pts.map(b64), exportContext: b64(Data("export".utf8)), exported: b64(ex)))

let enc = JSONEncoder(); enc.outputFormatting = [.prettyPrinted, .sortedKeys]
FileManager.default.createFile(atPath: CommandLine.arguments[1], contents: try enc.encode(out))
