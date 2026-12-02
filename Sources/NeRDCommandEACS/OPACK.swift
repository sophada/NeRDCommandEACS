import Foundation

// OPACK encoder and parser. Faithful port of protocol/OpackSerializer.java + OpackParser.java.
// Supported value types mirror Android: nil, Bool, Int64, Float, Double, String, [UInt8], [Any?], [(key, value)].
// Dictionaries are encoded in insertion order using an ordered-pair list (OPackMap) to match Java LinkedHashMap.

struct OPackMap {
    var pairs: [(Any?, Any?)]
    init(_ pairs: [(Any?, Any?)] = []) { self.pairs = pairs }
    mutating func put(_ k: Any?, _ v: Any?) { pairs.append((k, v)) }
    subscript(_ key: AnyHashable) -> Any? {
        for (k, v) in pairs {
            if let kh = k as? AnyHashable, kh == key { return v }
            // also try numeric-key equivalence (Int64 vs Int)
            if let kn = k as? Int64, let key2 = key as? Int64, kn == key2 { return v }
        }
        return nil
    }
    func contains(key: AnyHashable) -> Bool { return self[key] != nil }
}

enum OPACK {
    // ---- Encoder ----

    static func encode(_ obj: Any?) -> [UInt8] {
        var out: [UInt8] = []
        encode(obj, into: &out)
        return out
    }

    private static func encode(_ obj: Any?, into out: inout [UInt8]) {
        if obj == nil {
            out.append(4); return
        }
        if let b = obj as? Bool {
            out.append(b ? 1 : 2); return
        }
        // Numeric handling. Collapse all ints to Int64.
        if let v = asInt64(obj) {
            encodeInt(v, into: &out); return
        }
        if let f = obj as? Float {
            out.append(53)
            let bits = f.bitPattern
            writeLE(UInt64(bits), 4, into: &out); return
        }
        if let d = obj as? Double {
            out.append(54)
            writeLE(d.bitPattern, 8, into: &out); return
        }
        if let s = obj as? String {
            let bytes = Array(s.utf8)
            let len = bytes.count
            if len <= 32 { out.append(UInt8(len | 64)) }
            else if len <= 255 { out.append(97); out.append(UInt8(len)) }
            else if len <= 65535 { out.append(98); writeLE(UInt64(len), 2, into: &out) }
            else { out.append(99); writeLE(UInt64(len), 4, into: &out) }
            out.append(contentsOf: bytes)
            return
        }
        if let b = obj as? [UInt8] {
            let len = b.count
            if len <= 32 { out.append(UInt8(len + 112)) }
            else if len <= 255 { out.append(145); out.append(UInt8(len)) }
            else if len <= 65535 { out.append(146); writeLE(UInt64(len), 2, into: &out) }
            else { out.append(147); writeLE(UInt64(len), 4, into: &out) }
            out.append(contentsOf: b)
            return
        }
        if let b = obj as? Data {
            encode([UInt8](b), into: &out); return
        }
        if let list = obj as? [Any?] {
            let size = list.count
            if size < 15 {
                out.append(UInt8(size | 208))
                for item in list { encode(item, into: &out) }
            } else {
                out.append(223)
                for item in list { encode(item, into: &out) }
                out.append(3)
            }
            return
        }
        if let map = obj as? OPackMap {
            let size = map.pairs.count
            if size < 15 { out.append(UInt8(size | 224)) }
            else { out.append(239) }
            for (k, v) in map.pairs {
                encode(k, into: &out)
                encode(v, into: &out)
            }
            if size >= 15 { out.append(3) }
            return
        }
        fatalError("OPACK: unsupported type \(type(of: obj as Any))")
    }

    private static func encodeInt(_ v: Int64, into out: inout [UInt8]) {
        if v >= -1 && v <= 39 {
            out.append(UInt8(truncatingIfNeeded: v + 8))
        } else if v >= -128 && v <= 127 {
            out.append(48); out.append(UInt8(truncatingIfNeeded: UInt64(bitPattern: v) & 0xff))
        } else if v >= -32768 && v <= 32767 {
            out.append(49); writeLE(UInt64(bitPattern: v), 2, into: &out)
        } else if v >= -2147483648 && v <= 2147483647 {
            out.append(50); writeLE(UInt64(bitPattern: v), 4, into: &out)
        } else {
            out.append(51); writeLE(UInt64(bitPattern: v), 8, into: &out)
        }
    }

    private static func writeLE(_ v: UInt64, _ bytes: Int, into out: inout [UInt8]) {
        for i in 0..<bytes { out.append(UInt8(truncatingIfNeeded: v >> (i * 8))) }
    }

    private static func asInt64(_ obj: Any?) -> Int64? {
        if let v = obj as? Int64 { return v }
        if let v = obj as? Int    { return Int64(v) }
        if let v = obj as? Int32  { return Int64(v) }
        if let v = obj as? Int16  { return Int64(v) }
        if let v = obj as? Int8   { return Int64(v) }
        if let v = obj as? UInt32 { return Int64(v) }
        if let v = obj as? UInt16 { return Int64(v) }
        if let v = obj as? UInt8  { return Int64(v) }
        return nil
    }

    // ---- Parser ----

    static func parse(_ data: [UInt8]) throws -> Any? {
        var p = Parser(data: data)
        return try p.parseAny()
    }

    struct Parser {
        let data: [UInt8]
        var pos: Int = 0
        var uids: [Any?] = []

        init(data: [UInt8]) { self.data = data }

        mutating func readByte() throws -> UInt8 {
            if pos >= data.count { throw OPACKError.eof }
            let b = data[pos]; pos += 1; return b
        }
        mutating func readBytes(_ n: Int) throws -> [UInt8] {
            if n < 0 || data.count - pos < n { throw OPACKError.eof }
            let s = pos; pos += n
            return Array(data[s..<pos])
        }
        mutating func readUnsigned(_ n: Int) throws -> UInt64 {
            if data.count - pos < n { throw OPACKError.eof }
            var v: UInt64 = 0
            for i in 0..<n { v |= UInt64(data[pos + i]) << (i * 8) }
            pos += n
            return v
        }
        mutating func readSigned(_ n: Int) throws -> Int64 {
            let u = try readUnsigned(n)
            if n < 8 {
                let signBit: UInt64 = UInt64(1) << (n * 8 - 1)
                if u & signBit != 0 {
                    return Int64(bitPattern: u | ~(signBit * 2 - 1))
                }
            }
            return Int64(bitPattern: u)
        }

        mutating func parseAny() throws -> Any? {
            let tag = try readByte()
            if tag == 1 { return true }
            if tag == 2 { return false }
            if tag == 4 { return Optional<Any>.none as Any? }
            if tag >= 7 && tag <= 47 { return Int64(tag) - 8 }
            if tag == 48 { let v = try readSigned(1); uids.append(v); return v }
            if tag == 49 { let v = try readSigned(2); uids.append(v); return v }
            if tag == 50 { let v = try readSigned(4); uids.append(v); return v }
            if tag == 51 { let v = try readSigned(8); uids.append(v); return v }
            if tag == 53 { let v = Float(bitPattern: UInt32(truncatingIfNeeded: try readUnsigned(4))); uids.append(v); return v }
            if tag == 54 { let v = Double(bitPattern: try readUnsigned(8)); uids.append(v); return v }
            if tag >= 64 && tag <= 100 {
                var len: Int
                if tag <= 96 { len = Int(tag) - 64 }
                else if tag == 97 { len = Int(try readUnsigned(1)) }
                else if tag == 98 { len = Int(try readUnsigned(2)) }
                else if tag == 99 { len = Int(try readUnsigned(4)) }
                else { len = Int(try readUnsigned(8)) }
                let bytes = try readBytes(len)
                let s = String(decoding: bytes, as: UTF8.self)
                if !s.isEmpty { uids.append(s) }
                return s
            }
            if tag >= 112 && tag <= 148 {
                var len: Int
                if tag <= 144 { len = Int(tag) - 112 }
                else if tag == 145 { len = Int(try readUnsigned(1)) }
                else if tag == 146 { len = Int(try readUnsigned(2)) }
                else if tag == 147 { len = Int(try readUnsigned(4)) }
                else { len = Int(try readUnsigned(8)) }
                let bytes = try readBytes(len)
                if bytes.count >= 2 { uids.append(bytes) }
                return bytes
            }
            if tag >= 160 && tag <= 196 {
                var idx: Int
                if tag <= 192 { idx = Int(tag) - 160 }
                else if tag == 193 { idx = Int(try readUnsigned(1)) }
                else if tag == 194 { idx = Int(try readUnsigned(2)) }
                else if tag == 195 { idx = Int(try readUnsigned(3)) }
                else { idx = Int(try readUnsigned(4)) }
                if idx < 0 || idx >= uids.count { throw OPACKError.badUidIndex(idx) }
                return uids[idx]
            }
            if tag >= 208 && tag <= 223 {
                var list: [Any?] = []
                if tag < 223 {
                    let count = Int(tag) - 208
                    for _ in 0..<count { list.append(try parseAny()) }
                } else {
                    while pos < data.count && data[pos] != 3 { list.append(try parseAny()) }
                    _ = try readByte()
                }
                return list
            }
            if tag >= 224 && tag <= 239 {
                var map = OPackMap()
                if tag < 239 {
                    let count = Int(tag) - 224
                    for _ in 0..<count {
                        let k = try parseAny()
                        let v = try parseAny()
                        map.put(k, v)
                    }
                } else {
                    while pos < data.count && data[pos] != 3 {
                        let k = try parseAny()
                        let v = try parseAny()
                        map.put(k, v)
                    }
                    _ = try readByte()
                }
                return map
            }
            throw OPACKError.badTag(tag)
        }
    }
}

enum OPACKError: Error {
    case eof
    case badTag(UInt8)
    case badUidIndex(Int)
}
