import Foundation

// Pair-Setup TLV8 writer/reader. Entries longer than 255 bytes get split into
// multiple fragments with the same tag, concatenated by the reader.
enum TLV8 {
    static func write(tag: UInt8, data: [UInt8]) -> [UInt8] {
        if data.isEmpty { return [tag, 0] }
        var out: [UInt8] = []
        var pos = 0
        while pos < data.count {
            let chunk = min(255, data.count - pos)
            out.append(tag)
            out.append(UInt8(chunk))
            out.append(contentsOf: data[pos..<(pos + chunk)])
            pos += chunk
        }
        return out
    }

    // Reassemble: tag -> concatenated bytes.
    static func parse(_ pd: [UInt8]) throws -> [UInt8: [UInt8]] {
        var map: [UInt8: [UInt8]] = [:]
        // Preserve insertion order isn't required; just re-join fragments.
        var pos = 0
        while pos < pd.count {
            if pd.count - pos < 2 { throw TLV8Error.truncated }
            let tag = pd[pos]
            let len = Int(pd[pos + 1])
            pos += 2
            if len > pd.count - pos { throw TLV8Error.truncatedValue }
            var slot = map[tag] ?? []
            slot.append(contentsOf: pd[pos..<(pos + len)])
            map[tag] = slot
            pos += len
        }
        return map
    }
}

enum TLV8Error: Error {
    case truncated
    case truncatedValue
}
