import Foundation

// Pure-Swift unsigned big integer. 32-bit limbs, little endian.
// Normalized: no trailing zero limbs; zero is represented as empty array.
//
// Just enough surface area to run SRP-6a with a 3072-bit modulus:
//   - init from big-endian bytes, serialize to big-endian bytes (optionally padded)
//   - compare, add, subtract (unsigned; caller guarantees lhs >= rhs)
//   - multiply (schoolbook, UInt64 intermediate)
//   - divMod (long division with UInt64 quotient estimation)
//   - shift left / right by bit count
//   - modPow (left-to-right binary exponentiation)
struct BigUInt: Equatable, Comparable {
    var limbs: [UInt32]

    init() { self.limbs = [] }

    init(_ v: UInt32) { self.limbs = v == 0 ? [] : [v] }

    init(_ v: UInt64) {
        let lo = UInt32(truncatingIfNeeded: v)
        let hi = UInt32(truncatingIfNeeded: v >> 32)
        if hi != 0 { self.limbs = [lo, hi] }
        else if lo != 0 { self.limbs = [lo] }
        else { self.limbs = [] }
    }

    init(_ limbs: [UInt32]) {
        var l = limbs
        while let last = l.last, last == 0 { l.removeLast() }
        self.limbs = l
    }

    init(bigEndianBytes bytes: [UInt8]) {
        var b = bytes
        while b.first == 0 { b.removeFirst() }
        var l: [UInt32] = []
        var i = b.count
        while i >= 4 {
            let v = (UInt32(b[i - 4]) << 24) | (UInt32(b[i - 3]) << 16)
                  | (UInt32(b[i - 2]) << 8)  |  UInt32(b[i - 1])
            l.append(v)
            i -= 4
        }
        if i > 0 {
            var v: UInt32 = 0
            for k in 0..<i { v = (v << 8) | UInt32(b[k]) }
            l.append(v)
        }
        self.init(l)
    }

    var isZero: Bool { limbs.isEmpty }

    var bitWidth: Int {
        guard let top = limbs.last else { return 0 }
        return (limbs.count - 1) * 32 + (32 - top.leadingZeroBitCount)
    }

    func bit(at i: Int) -> Bool {
        let limb = i / 32
        if limb >= limbs.count { return false }
        return (limbs[limb] >> (i % 32)) & 1 == 1
    }

    func toBigEndianBytes(padTo: Int = 0) -> [UInt8] {
        var out: [UInt8] = []
        // Emit from most significant limb down.
        for i in stride(from: limbs.count - 1, through: 0, by: -1) {
            let v = limbs[i]
            out.append(UInt8(truncatingIfNeeded: v >> 24))
            out.append(UInt8(truncatingIfNeeded: v >> 16))
            out.append(UInt8(truncatingIfNeeded: v >> 8))
            out.append(UInt8(truncatingIfNeeded: v))
        }
        // Strip leading zeros.
        while out.count > 1 && out.first == 0 { out.removeFirst() }
        if out.isEmpty { out = [0] }
        if padTo > 0 && out.count < padTo {
            out = [UInt8](repeating: 0, count: padTo - out.count) + out
        }
        return out
    }

    static func == (a: BigUInt, b: BigUInt) -> Bool { a.limbs == b.limbs }

    static func < (a: BigUInt, b: BigUInt) -> Bool {
        if a.limbs.count != b.limbs.count { return a.limbs.count < b.limbs.count }
        for i in stride(from: a.limbs.count - 1, through: 0, by: -1) {
            if a.limbs[i] != b.limbs[i] { return a.limbs[i] < b.limbs[i] }
        }
        return false
    }

    static func + (a: BigUInt, b: BigUInt) -> BigUInt {
        var out = [UInt32](repeating: 0, count: max(a.limbs.count, b.limbs.count) + 1)
        var carry: UInt64 = 0
        for i in 0..<out.count {
            let av: UInt64 = i < a.limbs.count ? UInt64(a.limbs[i]) : 0
            let bv: UInt64 = i < b.limbs.count ? UInt64(b.limbs[i]) : 0
            let s = av + bv + carry
            out[i] = UInt32(truncatingIfNeeded: s)
            carry = s >> 32
        }
        return BigUInt(out)
    }

    // Precondition: a >= b.
    static func - (a: BigUInt, b: BigUInt) -> BigUInt {
        precondition(!(a < b), "BigUInt subtraction underflow")
        var out = [UInt32](repeating: 0, count: a.limbs.count)
        var borrow: Int64 = 0
        for i in 0..<a.limbs.count {
            let av: Int64 = Int64(a.limbs[i])
            let bv: Int64 = i < b.limbs.count ? Int64(b.limbs[i]) : 0
            var d: Int64 = av - bv - borrow
            if d < 0 { d += Int64(UInt64(1) << 32); borrow = 1 } else { borrow = 0 }
            out[i] = UInt32(truncatingIfNeeded: UInt64(d))
        }
        return BigUInt(out)
    }

    static func * (a: BigUInt, b: BigUInt) -> BigUInt {
        if a.isZero || b.isZero { return BigUInt() }
        var out = [UInt32](repeating: 0, count: a.limbs.count + b.limbs.count)
        for i in 0..<a.limbs.count {
            var carry: UInt64 = 0
            let av = UInt64(a.limbs[i])
            for j in 0..<b.limbs.count {
                let p = av * UInt64(b.limbs[j]) + UInt64(out[i + j]) + carry
                out[i + j] = UInt32(truncatingIfNeeded: p)
                carry = p >> 32
            }
            out[i + b.limbs.count] = UInt32(truncatingIfNeeded: UInt64(out[i + b.limbs.count]) + carry)
        }
        return BigUInt(out)
    }

    // Left shift by bits (any amount).
    static func << (a: BigUInt, bits: Int) -> BigUInt {
        if a.isZero || bits == 0 { return a }
        let wordShift = bits / 32
        let bitShift = bits % 32
        var out = [UInt32](repeating: 0, count: a.limbs.count + wordShift + 1)
        if bitShift == 0 {
            for i in 0..<a.limbs.count { out[i + wordShift] = a.limbs[i] }
        } else {
            var carry: UInt32 = 0
            for i in 0..<a.limbs.count {
                let v = a.limbs[i]
                out[i + wordShift] = (v << bitShift) | carry
                carry = v >> (32 - bitShift)
            }
            out[a.limbs.count + wordShift] = carry
        }
        return BigUInt(out)
    }

    static func >> (a: BigUInt, bits: Int) -> BigUInt {
        if a.isZero || bits == 0 { return a }
        let wordShift = bits / 32
        let bitShift = bits % 32
        if wordShift >= a.limbs.count { return BigUInt() }
        var out = [UInt32](repeating: 0, count: a.limbs.count - wordShift)
        if bitShift == 0 {
            for i in 0..<out.count { out[i] = a.limbs[i + wordShift] }
        } else {
            for i in 0..<out.count {
                let lo = a.limbs[i + wordShift] >> bitShift
                let hiIdx = i + wordShift + 1
                let hi: UInt32 = hiIdx < a.limbs.count ? (a.limbs[hiIdx] << (32 - bitShift)) : 0
                out[i] = lo | hi
            }
        }
        return BigUInt(out)
    }

    // Long division. Returns (quotient, remainder). Divisor must be non-zero.
    func divMod(_ divisor: BigUInt) -> (q: BigUInt, r: BigUInt) {
        precondition(!divisor.isZero, "BigUInt division by zero")
        if self < divisor { return (BigUInt(), self) }
        // Fast path for single-limb divisor.
        if divisor.limbs.count == 1 {
            let d = UInt64(divisor.limbs[0])
            var q = [UInt32](repeating: 0, count: limbs.count)
            var rem: UInt64 = 0
            for i in stride(from: limbs.count - 1, through: 0, by: -1) {
                let cur = (rem << 32) | UInt64(limbs[i])
                q[i] = UInt32(cur / d)
                rem = cur % d
            }
            return (BigUInt(q), BigUInt(UInt32(rem)))
        }
        // Knuth Algorithm D, loosely. Normalize so top limb of divisor has high bit set.
        let n = divisor.limbs.count
        let top = divisor.limbs[n - 1]
        let shift = top.leadingZeroBitCount
        let v = divisor << shift
        var u = self << shift
        // Ensure u has an extra high limb.
        if u.limbs.count == self.limbs.count { u.limbs.append(0) }
        else if u.limbs.count < self.limbs.count + 1 {
            while u.limbs.count < self.limbs.count + 1 { u.limbs.append(0) }
        }
        let m = u.limbs.count - n - 1
        var q = [UInt32](repeating: 0, count: m + 1)
        let base: UInt64 = UInt64(1) << 32
        let vTop = UInt64(v.limbs[n - 1])
        let vSub = UInt64(v.limbs[n - 2])
        for j in stride(from: m, through: 0, by: -1) {
            // Estimate qhat.
            let num = (UInt64(u.limbs[j + n]) << 32) | UInt64(u.limbs[j + n - 1])
            var qhat = num / vTop
            var rhat = num % vTop
            if qhat >= base {
                qhat = base - 1
                rhat = num - qhat * vTop
            }
            while qhat < base && qhat * vSub > (rhat << 32) + UInt64(u.limbs[j + n - 2]) {
                qhat -= 1
                rhat += vTop
                if rhat >= base { break }
            }
            // Multiply and subtract: u[j..j+n] -= qhat * v.
            var borrow: Int64 = 0
            var carry: UInt64 = 0
            for i in 0..<n {
                let prod = qhat * UInt64(v.limbs[i]) + carry
                carry = prod >> 32
                let pLow = UInt32(truncatingIfNeeded: prod)
                let diff = Int64(u.limbs[j + i]) - Int64(pLow) - borrow
                if diff < 0 {
                    u.limbs[j + i] = UInt32(truncatingIfNeeded: UInt64(diff + Int64(base)))
                    borrow = 1
                } else {
                    u.limbs[j + i] = UInt32(truncatingIfNeeded: UInt64(diff))
                    borrow = 0
                }
            }
            let diffTop = Int64(u.limbs[j + n]) - Int64(carry) - borrow
            if diffTop < 0 {
                // Add back v.
                qhat -= 1
                var addCarry: UInt64 = 0
                for i in 0..<n {
                    let sum = UInt64(u.limbs[j + i]) + UInt64(v.limbs[i]) + addCarry
                    u.limbs[j + i] = UInt32(truncatingIfNeeded: sum)
                    addCarry = sum >> 32
                }
                u.limbs[j + n] = UInt32(truncatingIfNeeded: UInt64(diffTop + Int64(base)) + addCarry)
            } else {
                u.limbs[j + n] = UInt32(truncatingIfNeeded: UInt64(diffTop))
            }
            q[j] = UInt32(truncatingIfNeeded: qhat)
        }
        let quotient = BigUInt(q)
        // Remainder is u, then denormalize (right-shift by `shift`).
        let r = BigUInt(u.limbs) >> shift
        return (quotient, r)
    }

    static func / (a: BigUInt, b: BigUInt) -> BigUInt { a.divMod(b).q }
    static func % (a: BigUInt, b: BigUInt) -> BigUInt { a.divMod(b).r }

    // self^exp mod m.
    func modPow(_ exp: BigUInt, _ m: BigUInt) -> BigUInt {
        precondition(!m.isZero, "modPow by zero modulus")
        if m == BigUInt(UInt32(1)) { return BigUInt() }
        var result = BigUInt(UInt32(1))
        var base = self % m
        let bits = exp.bitWidth
        var i = 0
        while i < bits {
            if exp.bit(at: i) {
                result = (result * base) % m
            }
            base = (base * base) % m
            i += 1
        }
        return result
    }
}
