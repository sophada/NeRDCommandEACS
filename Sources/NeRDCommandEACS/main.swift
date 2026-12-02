import Foundation
import CoreBluetooth
import CryptoKit

// Internal test vectors. Compare against Python reference (scratchpad/srp_ref.py).
if CommandLine.arguments.contains("--selftest") {
    func fail(_ s: String) -> Never { print("FAIL: \(s)"); exit(1) }
    func sha256Hex(_ b: [UInt8]) -> String {
        let h = SHA256.hash(data: b)
        return h.map { String(format: "%02x", $0) }.joined()
    }

    // --- OPACK round trip ---
    var m = OPackMap()
    m.put("NeRDVersionKey", Int64(2))
    m.put("NeRDSupportsMessaging", true)
    m.put("NeRDSupportsOOBMessaging", true)
    m.put(Int64(-1), Int64(99))
    m.put("payload", [UInt8]([1, 2, 3, 4, 5]))
    let encoded = OPACK.encode(m)
    guard let decoded = try? OPACK.parse(encoded) as? OPackMap else { fail("opack parse") }
    if (decoded["NeRDVersionKey"] as? Int64) != 2 { fail("opack NeRDVersionKey") }
    if (decoded["NeRDSupportsMessaging"] as? Bool) != true { fail("opack bool") }
    if (decoded[AnyHashable(Int64(-1))] as? Int64) != 99 { fail("opack negative int") }
    if (decoded["payload"] as? [UInt8]) != [1, 2, 3, 4, 5] { fail("opack bytes") }
    print("ok  opack round-trip")

    // --- BigUInt sanity ---
    let a = BigUInt(UInt64(0xDEADBEEF_12345678))
    let b = BigUInt(UInt64(0x0F0F_F0F0))
    let sum = a + b
    let prod = a * b
    let q = prod / a
    if q != b { fail("BigUInt divmod inverse") }
    if (sum - a) != b { fail("BigUInt add/sub inverse") }
    print("ok  BigUInt basics")

    // --- SRP test vector (matches scratchpad/srp_ref.py) ---
    let salt = Hex.decode("0102030405060708090a0b0c0d0e0f10")
    let B = [UInt8](repeating: 0x11, count: 384)
    let pin = "123456"
    // Override SRP's internal RNG by replicating the compute math with a fixed a.
    // We can't easily reach into SRP.compute, so call it and only verify the pieces
    // that don't depend on 'a': if we feed the same inputs, k and x are deterministic.
    // For full A/M1/M2/S_hash comparison we need a deterministic 'a', so patch here:
    let aRand = [UInt8](repeating: 0xaa, count: 32)
    let result = SRPDebug.computeDeterministic(salt: salt, serverB: B, pin: pin, aRand: aRand)
    let aHash = sha256Hex(result.A)
    if aHash != "af0d7c2966d030f6d78c40304423365540d8b28193c761b87b0e0655d59fa5fe" { fail("SRP A: \(aHash)") }
    let expM1 = "20462632c9264f5b6373312d1f46051f64d49ab6a3e0e2a4361c70f47c5dd2bdd828a4c0b0aa57e3cd8699193c6cd5b49479f7a811a7e517fd0b61c6addfef1b"
    let expM2 = "bc5d4ddf16ce029ee44d8677f0c28118ee6046206a12080417db8e04f9aa5bfa72141e30dd05d4c5f95802aa4ecac6a52b267452d82df13dbefe4d7530cc4814"
    let expSh = "d51d49a75a1aa2002325aa0bcce9abddeecf5cebbfd67be7d05f5409c9fd9ad317c4c06a11de8c714602e8f31e05ac6650ee1e188e84b773130e498d7d0239f4"
    if Hex.encode(result.M1) != expM1 { fail("SRP M1: \(Hex.encode(result.M1))") }
    if Hex.encode(result.M2) != expM2 { fail("SRP M2") }
    if Hex.encode(result.S_hash) != expSh { fail("SRP S_hash") }
    print("ok  SRP vector")

    // --- ChaCha20-Poly1305 round trip ---
    let key = [UInt8](repeating: 0x42, count: 32)
    let nonce = [UInt8](repeating: 0x55, count: 12)
    let aad = [UInt8]([0x01, 0x02, 0x03, 0x04])
    let pt = [UInt8](Array("hello world payload".utf8))
    guard let ct = try? Crypto.chachaSeal(key: key, nonce: nonce, aad: aad, plaintext: pt),
          let rt = try? Crypto.chachaOpen(key: key, nonce: nonce, aad: aad, ciphertext: ct),
          rt == pt else { fail("chacha round-trip") }
    print("ok  chacha20-poly1305")

    // --- HKDF-SHA512 known value (cross-reference below) ---
    let hk = Crypto.hkdfSha512(ikm: pt, salt: nil, info: [UInt8](Array("test".utf8)))
    if hk.count != 32 { fail("hkdf len") }
    print("ok  hkdf-sha512 (len)  \(Hex.encode(hk))")

    print("")
    print("all tests passed.")
    exit(0)
}

// NeRD Command - EACS. Terminal-only macOS runner.
// Flow:
//   1. Wait for bluetooth to be powered on.
//   2. Scan; print each discovered recovery device on its own numbered row.
//   3. Operator types a number and presses Return to pick a target.
//   4. Connect, open L2CAP on PSM 0x82, run the pair-setup + EACS session.

TermUI.enable()
TermUI.banner()

let ble = BLEManager()

do {
    try ble.waitUntilReady()
} catch {
    if let e = error as? BLEError {
        TermUI.err(e.description)
    } else {
        TermUI.err("bluetooth init failed: \(error.localizedDescription)")
    }
    exit(2)
}
TermUI.log("bluetooth ready")

// --- Smart live scan loop ---
let smart = SmartScan(ble: ble)
guard let target = smart.run() else {
    // ctrl+c arrived
    ble.stopScan()
    TermUI.log("aborted")
    exit(0)
}
ble.stopScan()
let nameStr = target.name ?? "(unnamed)"
TermUI.header("TARGET " + String(target.uuid.uuidString.prefix(8)))
TermUI.log("name: \(nameStr)")
TermUI.log("uuid: \(target.uuid.uuidString)")
TermUI.log("rssi: \(target.rssi) dBm")

// --- Connect + L2CAP ---

do {
    TermUI.log("connect >")
    try ble.connect(target.peripheral)
    TermUI.log("connected")

    TermUI.log("l2cap psm 0x82 >")
    let channel = try ble.openL2CAP(target.peripheral, psm: CBL2CAPPSM(0x82))
    TermUI.log("l2cap up")

    let stream = L2CAPStream(channel: channel)
    let session = RecoverySession(stream: stream)
    let result = session.run()

    switch result {
    case .success(let msg):
        TermUI.header("SUCCESS")
        TermUI.ok(msg)
    case .failure(let msg):
        TermUI.header("FAILED")
        TermUI.err(msg)
    }

    stream.close()
    ble.cancelConnection(target.peripheral)
} catch let e as BLEError {
    TermUI.header("FAILED")
    TermUI.err(e.description)
    ble.cancelConnection(target.peripheral)
    exit(1)
} catch {
    TermUI.header("FAILED")
    TermUI.err("\(error)")
    ble.cancelConnection(target.peripheral)
    exit(1)
}

exit(0)
