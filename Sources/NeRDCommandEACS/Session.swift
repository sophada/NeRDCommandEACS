import Foundation
import CryptoKit

// Linear port of protocol/RecoverySession.java. Drives Pair-Setup (M1..M4),
// derives ChaCha20-Poly1305 stream keys with HKDF-SHA512, exchanges one
// BasicConfig (_bsCf) over an encrypted channel, then submits the single
// NeRDCommandEACS event and waits for the device ack.

final class RecoverySession {
    private let stream: L2CAPStream
    private var xid: Int
    private var streamTxKey: [UInt8] = []
    private var streamRxKey: [UInt8] = []
    private var streamTxNonce: [UInt8] = [UInt8](repeating: 0, count: 12)
    private var streamRxNonce: [UInt8] = [UInt8](repeating: 0, count: 12)
    private var eacsSent = false
    private let writeLock = NSLock()

    init(stream: L2CAPStream) {
        self.stream = stream
        // Random non-zero xid.
        var seed: UInt32 = 0
        _ = withUnsafeMutableBytes(of: &seed) { ptr in
            SecRandomCopyBytes(kSecRandomDefault, 4, ptr.baseAddress!)
        }
        let masked = Int(seed & 0x7FFF_FFFF)
        self.xid = masked == 0 ? 1 : masked
    }

    enum RunResult {
        case success(String)
        case failure(String)
    }

    func run() -> RunResult {
        do {
            // ---- M1 ---- TLV: state=1, method=1, flags=0x10
            var m1 = [UInt8]()
            m1 += TLV8.write(tag: 0, data: [])          // method tag 0, len 0: method = 0 (pairing)
            // Rebuild to exactly match Android layout: tag 0 len 1 val 0, tag 6 len 1 val 1, tag 19 len 1 val 16
            m1 = []
            m1 += [0, 1, 0]       // method = 0
            m1 += [6, 1, 1]       // state  = 1 (M1)
            m1 += [19, 1, 16]     // flags  = 0x10 (pair-setup with authentication)
            TermUI.log("p1 >")
            try sendPairSetup(type: FrameType.psNext.rawValue, tlv: m1)

            // ---- M2 ---- expect salt (tag 2) and server B (tag 3)
            let m2 = try readPairSetupTlv(expectedState: 2)
            guard let salt = m2[2], let serverB = m2[3] else {
                throw ProtoError.proto("p2-err")
            }
            TermUI.log("p2 < target shows 6-digit code")

            // PIN.
            guard let pin = TermUI.promptPin() else {
                return .failure("cancelled")
            }

            TermUI.log("kx")
            let srp = try SRP.compute(salt: salt, serverB: serverB, pin: pin)

            // ---- M3 ---- TLV: state=3, tag 3 = A, tag 4 = M1
            var m3 = [UInt8]()
            m3 += [6, 1, 3]
            m3 += TLV8.write(tag: 3, data: srp.A)
            m3 += TLV8.write(tag: 4, data: srp.M1)
            TermUI.log("p3 >")
            try sendPairSetup(type: FrameType.psNext.rawValue, tlv: m3)

            // ---- M4 ---- expect state=4, server proof tag 4.
            let m4 = try readPairSetupTlv(expectedState: 4)
            guard let serverProof = m4[4] else { throw ProtoError.proto("p4-verify") }
            if !constantTimeEqual(serverProof, srp.M2) { throw ProtoError.proto("p4-verify") }
            TermUI.log("p4 verified")

            // Optional encrypted tag 5 - we decrypt but don't require the payload.
            if let extra = m4[5], extra.count >= 16 {
                let decKey = Crypto.hkdfSha512(
                    ikm: srp.S_hash,
                    salt: Crypto.PS_ENCRYPT_SALT,
                    info: Crypto.PS_ENCRYPT_INFO
                )
                _ = try? Crypto.chachaOpen(key: decKey, nonce: Crypto.PS_MSG04_NONCE, aad: [], ciphertext: extra)
            }

            // Derive stream keys. Android labels:
            //   a = ClientEncrypt-main (used to seal client->server)
            //   b = ServerEncrypt-main (used to open server->client)
            streamTxKey = Crypto.hkdfSha512(ikm: srp.S_hash, salt: nil, info: Crypto.CLIENT_ENCRYPT)
            streamRxKey = Crypto.hkdfSha512(ikm: srp.S_hash, salt: nil, info: Crypto.SERVER_ENCRYPT)
            streamTxNonce = [UInt8](repeating: 0, count: 12)
            streamRxNonce = [UInt8](repeating: 0, count: 12)
            TermUI.log("stream up")

            // ---- BasicConfig (_bsCf) ----
            var caps = OPackMap()
            caps.put("NeRDVersionKey", Int64(2))
            caps.put("NeRDSupportsMessaging", true)
            caps.put("NeRDSupportsOOBMessaging", true)
            let x1 = nextXid()
            var req = OPackMap()
            req.put(Int64(1), Int64(2))
            req.put(Int64(2), caps)
            req.put(Int64(3), "_bsCf")
            req.put(Int64(4), Int64(x1))
            TermUI.log("cfg >")
            try sendEncrypted(req)

            let config = try readBasicConfig(expectedXid: x1)
            TermUI.log("cfg <")
            if !isValidConfig(config) {
                return .failure("target not eligible")
            }

            // ---- NeRDCommandEACS ----
            if eacsSent { throw ProtoError.proto("blocked") }
            eacsSent = true
            var cmd = OPackMap()
            cmd.put("NeRDCommand", "NeRDCommandEACS")
            let x2 = nextXid()
            var evt = OPackMap()
            evt.put(Int64(1), Int64(1))
            evt.put(Int64(2), cmd)
            evt.put(Int64(3), "osrEventID")
            evt.put(Int64(4), Int64(x2))
            TermUI.log("cmd >")
            try sendEncrypted(evt)
            TermUI.log("awaiting ack")

            // Loop until an osrEventID event with a terminal NeRDState lands.
            while true {
                let msg = try readEncryptedMap()
                let msgType = (msg[AnyHashable(Int64(1))] as? Int64) ?? -1
                if msgType == 1 {
                    let name = msg[AnyHashable(Int64(3))] as? String
                    let content = msg[AnyHashable(Int64(2))]
                    if name == "osrEventID", let c = content as? OPackMap {
                        if let state = c["NeRDState"] as? String {
                            if state == "NeRDStateEACSSuccess" {
                                TermUI.log("device ack: ok")
                                Thread.sleep(forTimeInterval: 3.0)
                                return .success("device marked for erase. watch for reboot & wipe.")
                            } else if state == "NeRDStateEACSFailed" {
                                return .failure("device rejected command")
                            } else {
                                return .failure("device returned unexpected state")
                            }
                        }
                    }
                }
                // Non-matching event: continue draining.
            }
        } catch {
            TermUI.err("err")
            let suffix = eacsSent ? " (command already sent - outcome uncertain; do not retry)" : ""
            return .failure("session failed\(suffix)")
        }
    }

    // --- xid ---
    private func nextXid() -> Int {
        let n = (xid &+ 1) & 0x7FFF_FFFF
        xid = n == 0 ? 1 : n
        return xid
    }

    // --- Pair-Setup I/O ---
    private func sendPairSetup(type: UInt8, tlv: [UInt8]) throws {
        var map = OPackMap()
        map.put("_pd", tlv)
        let payload = OPACK.encode(map)
        let header = FrameIO.buildHeader(type: type, length: payload.count)
        writeLock.lock(); defer { writeLock.unlock() }
        try stream.writeAll(header + payload)
    }

    // Reads frames, skipping type==1 (NoOp) and type==8 (PS_Config), returns on type==3 (PS_Next).
    private func readPairSetupTlv(expectedState: Int) throws -> [UInt8: [UInt8]] {
        var frame: Frame
        while true {
            frame = try readFrame()
            if frame.type == 1 || frame.type == 8 { continue }
            break
        }
        if frame.type != 3 { throw ProtoError.proto("p-type") }
        guard let parsed = try OPACK.parse(frame.payload) as? OPackMap else {
            throw ProtoError.proto("p-shape")
        }
        if parsed.contains(key: AnyHashable("_ec")) || parsed.contains(key: AnyHashable("_em")) {
            throw ProtoError.proto("peer err")
        }
        guard let pd = parsed[AnyHashable("_pd")] as? [UInt8] else {
            throw ProtoError.proto("p-miss")
        }
        let tlvMap = try TLV8.parse(pd)
        if let err = tlvMap[7], !err.isEmpty {
            throw ProtoError.proto("p\(expectedState)-err-\(err[0])")
        }
        guard let st = tlvMap[6], st.count == 1, Int(st[0]) == expectedState else {
            throw ProtoError.proto("state-\(expectedState)")
        }
        return tlvMap
    }

    // --- Encrypted stream I/O ---
    private func sendEncrypted(_ map: OPackMap) throws {
        let plaintext = OPACK.encode(map)
        let header = FrameIO.buildHeader(type: FrameType.eOpack.rawValue, length: plaintext.count + 16)
        let ct = try Crypto.chachaSeal(key: streamTxKey, nonce: streamTxNonce, aad: header, plaintext: plaintext)
        Crypto.incrementNonce(&streamTxNonce)
        writeLock.lock(); defer { writeLock.unlock() }
        try stream.writeAll(header + ct)
    }

    private func readEncryptedMap() throws -> OPackMap {
        var frame: Frame
        while true {
            frame = try readFrame()
            if frame.type == FrameType.eOpack.rawValue { break }
        }
        let plaintext = try Crypto.chachaOpen(key: streamRxKey, nonce: streamRxNonce, aad: frame.header, ciphertext: frame.payload)
        Crypto.incrementNonce(&streamRxNonce)
        guard let m = try OPACK.parse(plaintext) as? OPackMap else {
            throw ProtoError.proto("enc-shape")
        }
        return m
    }

    private func readBasicConfig(expectedXid: Int) throws -> [String: Any] {
        while true {
            let msg = try readEncryptedMap()
            let msgType = (msg[AnyHashable(Int64(1))] as? Int64) ?? -1
            if msgType == 3 {
                let rxid = (msg[AnyHashable(Int64(4))] as? Int64) ?? -1
                if rxid == Int64(expectedXid) {
                    if msg.contains(key: AnyHashable("_ec")) || msg.contains(key: AnyHashable("_em")) {
                        throw ProtoError.proto("cfg-err")
                    }
                    guard let content = msg[AnyHashable(Int64(2))] as? OPackMap else {
                        throw ProtoError.proto("cfg-shape")
                    }
                    var out: [String: Any] = [:]
                    for (k, v) in content.pairs {
                        if let ks = k as? String, let vu = v { out[ks] = vu }
                    }
                    return out
                }
            }
        }
    }

    private func isValidConfig(_ c: [String: Any]) -> Bool {
        if (c["NeRDIntent"] as? String) != "NeRDIntentRecoveryMenu" { return false }
        if (c["NeRDSupportsMessaging"] as? Bool) != true { return false }
        if (c["NeRDSupportsOOBMessaging"] as? Bool) != true { return false }
        if (c["NeRDVersionKey"] as? Int64) != Int64(2) { return false }
        if (c["NeRDSupportsEACS"] as? Bool) != false { return false }
        return true
    }

    private func readFrame() throws -> Frame {
        let hdr = try stream.readExact(4)
        let type = hdr[0]
        let len = (Int(hdr[1]) << 16) | (Int(hdr[2]) << 8) | Int(hdr[3])
        let body = len > 0 ? try stream.readExact(len) : []
        return Frame(type: type, header: hdr, payload: body)
    }

    private func constantTimeEqual(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        if a.count != b.count { return false }
        var d: UInt8 = 0
        for i in 0..<a.count { d |= a[i] ^ b[i] }
        return d == 0
    }
}

enum ProtoError: Error {
    case proto(String)
}
