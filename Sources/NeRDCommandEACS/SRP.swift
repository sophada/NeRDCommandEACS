import Foundation
import CryptoKit

// SRP-6a client. Faithful port of the Android crypto/SrpClient.java:
//   N  = RFC 5054 3072-bit group
//   g  = 5
//   H  = SHA-512
//   identity = "Pair-Setup"
//
// Returns (A, M1, M2, S_hash) matching the Android KeyPair layout
// where a = A_bytes, b = M1, c = M2, d = S_hash.
enum SRP {
    // RFC 5054 3072-bit prime N, big-endian hex.
    private static let N_HEX =
        "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74" +
        "020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437" +
        "4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed" +
        "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf05" +
        "98da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb" +
        "9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b" +
        "e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf695581718" +
        "3995497cea956ae515d2261898fa051015728e5a8aaac42dad33170d04507a33" +
        "a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7" +
        "abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864" +
        "d87602733ec86a64521f2b18177b200cbbe117577a615d6c770988c0bad946e2" +
        "08e24fa074e5ab3143db5bfce0fd108e4b82d120a93ad2caffffffffffffffff"

    static let identity: [UInt8] = Array("Pair-Setup".utf8)
    static let g_bytes: [UInt8] = [5]

    struct Result {
        let A: [UInt8]      // client public, no leading zero
        let M1: [UInt8]     // client proof
        let M2: [UInt8]     // expected server proof (to verify incoming M4)
        let S_hash: [UInt8] // SHA-512(S)
    }

    static func compute(salt: [UInt8], serverB: [UInt8], pin: String) throws -> Result {
        if salt.isEmpty { throw SRPError.badInput("salt empty") }
        if serverB.isEmpty || serverB.count > 384 { throw SRPError.badInput("B bad len") }

        let N_bytes = Hex.decode(N_HEX)
        let N = BigUInt(bigEndianBytes: N_bytes)
        let g = BigUInt(UInt32(5))
        let B = BigUInt(bigEndianBytes: serverB)
        if B.isZero || !(B < N) { throw SRPError.badInput("B out of range") }

        // a = random(32 bytes) + 3072
        var randBytes = [UInt8](repeating: 0, count: 32)
        let rc = SecRandomCopyBytes(kSecRandomDefault, 32, &randBytes)
        if rc != errSecSuccess { throw SRPError.badInput("rng failed") }
        let a = BigUInt(bigEndianBytes: randBytes) + BigUInt(UInt32(3072))
        let A = g.modPow(a, N)
        if (A % N).isZero { throw SRPError.badInput("A degenerate") }
        let A_bytes = A.toBigEndianBytes()

        // k = SHA-512(N || pad384(g))
        let k = BigUInt(bigEndianBytes: sha512(N_bytes, pad384(g_bytes))) % N
        if k.isZero { throw SRPError.badInput("k == 0") }

        // u = SHA-512(pad384(A) || pad384(B))
        let u = BigUInt(bigEndianBytes: sha512(pad384(A_bytes), pad384(serverB)))
        if u.isZero { throw SRPError.badInput("u == 0") }

        // x = SHA-512(salt || SHA-512(identity || ":" || pin))
        let pinBytes = Array(pin.utf8)
        let inner = sha512(identity, [0x3a], pinBytes)
        let x = BigUInt(bigEndianBytes: sha512(salt, inner))

        // S = ((B - (k * g^x) mod N) mod N) ^ (a + u*x) mod N
        let gxN = g.modPow(x, N)
        let kg = (k * gxN) % N
        let base = ((B + N) - kg) % N // (B - kg) mod N, with +N to stay non-negative
        let exp = a + u * x
        let S = base.modPow(exp, N)
        let S_hash = sha512(S.toBigEndianBytes())

        // xor = SHA-512(N) ^ SHA-512(g)
        let N_hash = sha512(N_bytes)
        let g_hash = sha512(g_bytes)
        var xor = [UInt8](repeating: 0, count: 64)
        for i in 0..<64 { xor[i] = N_hash[i] ^ g_hash[i] }

        // M1 = SHA-512(xor || SHA-512(identity) || salt || A || B || S_hash)
        let M1 = sha512(xor, sha512(identity), salt, A_bytes, serverB, S_hash)
        // M2 = SHA-512(A || M1 || S_hash)
        let M2 = sha512(A_bytes, M1, S_hash)

        return Result(A: A_bytes, M1: M1, M2: M2, S_hash: S_hash)
    }

    private static func pad384(_ b: [UInt8]) -> [UInt8] {
        if b.count == 384 { return b }
        if b.count > 384 { fatalError("overflow pad384") }
        return [UInt8](repeating: 0, count: 384 - b.count) + b
    }

    static func sha512(_ chunks: [UInt8]...) -> [UInt8] {
        var h = SHA512()
        for c in chunks { if !c.isEmpty { h.update(data: c) } }
        return Array(h.finalize())
    }
}

enum SRPError: Error {
    case badInput(String)
}
