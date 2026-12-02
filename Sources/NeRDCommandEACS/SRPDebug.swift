import Foundation
import CryptoKit

// Debug-only variant of SRP.compute that takes a fixed 'a' RNG seed. Used by
// --selftest to validate against the Python reference. The production path goes
// through SRP.compute() which calls SecRandomCopyBytes.
enum SRPDebug {
    static func computeDeterministic(salt: [UInt8], serverB: [UInt8], pin: String, aRand: [UInt8]) -> SRP.Result {
        let N_bytes = Hex.decode(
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
        )
        let N = BigUInt(bigEndianBytes: N_bytes)
        let g = BigUInt(UInt32(5))
        let g_bytes: [UInt8] = [5]
        let identity = SRP.identity
        let B = BigUInt(bigEndianBytes: serverB)
        let a = BigUInt(bigEndianBytes: aRand) + BigUInt(UInt32(3072))
        let A = g.modPow(a, N)
        let A_bytes = A.toBigEndianBytes()

        func pad384(_ b: [UInt8]) -> [UInt8] {
            if b.count == 384 { return b }
            return [UInt8](repeating: 0, count: 384 - b.count) + b
        }

        let k = BigUInt(bigEndianBytes: SRP.sha512(N_bytes, pad384(g_bytes))) % N
        let u = BigUInt(bigEndianBytes: SRP.sha512(pad384(A_bytes), pad384(serverB)))
        let inner = SRP.sha512(identity, [0x3a], Array(pin.utf8))
        let x = BigUInt(bigEndianBytes: SRP.sha512(salt, inner))
        let gxN = g.modPow(x, N)
        let kg = (k * gxN) % N
        let base = ((B + N) - kg) % N
        let exp = a + u * x
        let S = base.modPow(exp, N)
        let S_hash = SRP.sha512(S.toBigEndianBytes())

        let N_hash = SRP.sha512(N_bytes)
        let g_hash = SRP.sha512(g_bytes)
        var xor = [UInt8](repeating: 0, count: 64)
        for i in 0..<64 { xor[i] = N_hash[i] ^ g_hash[i] }
        let M1 = SRP.sha512(xor, SRP.sha512(identity), salt, A_bytes, serverB, S_hash)
        let M2 = SRP.sha512(A_bytes, M1, S_hash)
        return SRP.Result(A: A_bytes, M1: M1, M2: M2, S_hash: S_hash)
    }
}
