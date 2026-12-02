import Foundation
import CryptoKit

// HKDF-SHA512 and ChaCha20-Poly1305 wrappers, matching Android ChaChaAead.
enum Crypto {
    static let CLIENT_ENCRYPT: [UInt8] = Array("ClientEncrypt-main".utf8)
    static let SERVER_ENCRYPT: [UInt8] = Array("ServerEncrypt-main".utf8)
    static let PS_ENCRYPT_SALT: [UInt8] = Array("Pair-Setup-Encrypt-Salt".utf8)
    static let PS_ENCRYPT_INFO: [UInt8] = Array("Pair-Setup-Encrypt-Info".utf8)
    // "PS-Msg04" little-endian padded to 12 bytes: 0x0000 0000 "PS-Msg04"
    static let PS_MSG04_NONCE: [UInt8] = [0, 0, 0, 0, 0x50, 0x53, 0x2d, 0x4d, 0x73, 0x67, 0x30, 0x34]

    // HKDF-SHA512 extract+expand to 32 bytes. Salt nil/empty becomes 64 zero bytes (matching Java port).
    static func hkdfSha512(ikm: [UInt8], salt: [UInt8]?, info: [UInt8]) -> [UInt8] {
        let effectiveSalt = (salt?.isEmpty ?? true) ? [UInt8](repeating: 0, count: 64) : salt!
        let key = SymmetricKey(data: ikm)
        let derived = HKDF<SHA512>.deriveKey(
            inputKeyMaterial: key,
            salt: effectiveSalt,
            info: info,
            outputByteCount: 32
        )
        return derived.withUnsafeBytes { Array($0) }
    }

    // ChaCha20-Poly1305 seal. CryptoKit expects a 12-byte nonce.
    // Returns ciphertext || 16-byte tag.
    static func chachaSeal(key: [UInt8], nonce: [UInt8], aad: [UInt8], plaintext: [UInt8]) throws -> [UInt8] {
        let symKey = SymmetricKey(data: key)
        let chachaNonce = try ChaChaPoly.Nonce(data: nonce)
        let sealed = try ChaChaPoly.seal(plaintext, using: symKey, nonce: chachaNonce, authenticating: aad)
        return Array(sealed.ciphertext) + Array(sealed.tag)
    }

    // ChaCha20-Poly1305 open. Expects ciphertext || 16-byte tag.
    static func chachaOpen(key: [UInt8], nonce: [UInt8], aad: [UInt8], ciphertext: [UInt8]) throws -> [UInt8] {
        if ciphertext.count < 16 { throw CryptoError.badInput }
        let symKey = SymmetricKey(data: key)
        let chachaNonce = try ChaChaPoly.Nonce(data: nonce)
        let ct = Array(ciphertext[0..<(ciphertext.count - 16)])
        let tag = Array(ciphertext[(ciphertext.count - 16)..<ciphertext.count])
        let box = try ChaChaPoly.SealedBox(nonce: chachaNonce, ciphertext: ct, tag: tag)
        let out = try ChaChaPoly.open(box, using: symKey, authenticating: aad)
        return Array(out)
    }

    // 12-byte stream nonce increment (little-endian), matching Android.
    static func incrementNonce(_ n: inout [UInt8]) {
        for i in 0..<n.count {
            let v = UInt16(n[i]) &+ 1
            n[i] = UInt8(truncatingIfNeeded: v)
            if (v & 0xff) != 0 { break }
        }
    }
}

enum CryptoError: Error {
    case badInput
}
