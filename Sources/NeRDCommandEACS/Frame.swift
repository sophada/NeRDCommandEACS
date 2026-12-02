import Foundation

// 4-byte header: type (1 byte), length (24-bit big-endian). Matches Android FrameIO.
enum FrameType: UInt8 {
    case invalid  = 0
    case noOp     = 1
    case psStart  = 2
    case psNext   = 3
    case uOpack   = 4
    case eOpack   = 5
    case pvStart  = 6
    case pvNext   = 7
    case psConfig = 8
}

struct Frame {
    let type: UInt8
    let header: [UInt8]
    let payload: [UInt8]
}

enum FrameIO {
    static func buildHeader(type: UInt8, length: Int) -> [UInt8] {
        precondition(length >= 0 && length <= 0xffffff, "frame length out of range")
        return [
            type,
            UInt8(truncatingIfNeeded: (length >> 16) & 0xff),
            UInt8(truncatingIfNeeded: (length >> 8)  & 0xff),
            UInt8(truncatingIfNeeded:  length        & 0xff)
        ]
    }

    static func typeName(_ t: UInt8) -> String {
        switch t {
        case 0: return "Invalid"
        case 1: return "NoOp"
        case 2: return "PS_Start"
        case 3: return "PS_Next"
        case 4: return "U_OPACK"
        case 5: return "E_OPACK"
        case 6: return "PV_Start"
        case 7: return "PV_Next"
        case 8: return "PS_Config"
        default: return String(format: "0x%02x", t)
        }
    }
}
