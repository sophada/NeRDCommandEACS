import Foundation
import CoreBluetooth

// Scan for recovery-mode devices (Apple manufacturer data 0x4C 0x00, TLV type 0x0F,
// content[1] == 0x25), let the operator pick one by number, connect, and open an
// L2CAP channel on PSM 130 (0x82). Blocking helpers wrap the async CoreBluetooth
// callbacks so the caller can use a linear flow.

struct ScannedDevice {
    let peripheral: CBPeripheral
    let uuid: UUID
    var name: String?
    var rssi: Int
    var lastSeen: Date
}

enum BLEError: Error, CustomStringConvertible {
    case bluetoothOff
    case unauthorized
    case unsupported
    case timeout(String)
    case connectFailed(String)
    case channelFailed(String)
    case disconnected
    case other(String)

    var description: String {
        switch self {
        case .bluetoothOff:      return "bluetooth off"
        case .unauthorized:      return "bluetooth permission denied"
        case .unsupported:       return "bluetooth not supported"
        case .timeout(let s):    return "timeout: \(s)"
        case .connectFailed(let s): return "connect failed: \(s)"
        case .channelFailed(let s): return "l2cap failed: \(s)"
        case .disconnected:      return "peripheral disconnected"
        case .other(let s):      return s
        }
    }
}

final class BLEManager: NSObject, CBCentralManagerDelegate, CBPeripheralDelegate {
    private let queue = DispatchQueue(label: "com.sophada.nrd-eacs.ble", qos: .userInitiated)
    private var central: CBCentralManager!
    private let stateCond = NSCondition()
    private var state: CBManagerState = .unknown

    private let scanLock = NSLock()
    private var devices: [UUID: ScannedDevice] = [:]
    private var onDeviceFound: ((ScannedDevice) -> Void)?

    private var connectCond = NSCondition()
    private var connectResult: Result<CBPeripheral, Error>?

    private var channelCond = NSCondition()
    private var channelResult: Result<CBL2CAPChannel, Error>?

    private weak var activePeripheral: CBPeripheral?

    override init() {
        super.init()
        central = CBCentralManager(delegate: self, queue: queue, options: [
            CBCentralManagerOptionShowPowerAlertKey: true
        ])
    }

    // Wait until the central is powered on (or we hit a terminal state).
    func waitUntilReady(timeout: TimeInterval = 15) throws {
        stateCond.lock()
        defer { stateCond.unlock() }
        let deadline = Date().addingTimeInterval(timeout)
        while state != .poweredOn {
            switch state {
            case .poweredOff: throw BLEError.bluetoothOff
            case .unauthorized: throw BLEError.unauthorized
            case .unsupported: throw BLEError.unsupported
            default: break
            }
            if !stateCond.wait(until: deadline) {
                throw BLEError.timeout("waiting for bluetooth")
            }
        }
    }

    func startScan(onFound: @escaping (ScannedDevice) -> Void) {
        scanLock.lock()
        devices.removeAll()
        onDeviceFound = onFound
        scanLock.unlock()
        // No service filter; we match via manufacturer data in didDiscover.
        central.scanForPeripherals(withServices: nil, options: [
            CBCentralManagerScanOptionAllowDuplicatesKey: true
        ])
    }

    func stopScan() {
        if central.isScanning { central.stopScan() }
    }

    func snapshot() -> [ScannedDevice] {
        scanLock.lock(); defer { scanLock.unlock() }
        return devices.values.sorted { $0.rssi > $1.rssi }
    }

    // Blocking connect.
    func connect(_ p: CBPeripheral, timeout: TimeInterval = 15) throws {
        p.delegate = self
        activePeripheral = p
        connectCond.lock()
        connectResult = nil
        connectCond.unlock()
        central.connect(p, options: nil)
        connectCond.lock()
        defer { connectCond.unlock() }
        let deadline = Date().addingTimeInterval(timeout)
        while connectResult == nil {
            if !connectCond.wait(until: deadline) {
                central.cancelPeripheralConnection(p)
                throw BLEError.timeout("connecting")
            }
        }
        switch connectResult! {
        case .success: return
        case .failure(let e): throw e
        }
    }

    // Blocking L2CAP channel open.
    func openL2CAP(_ p: CBPeripheral, psm: CBL2CAPPSM, timeout: TimeInterval = 15) throws -> CBL2CAPChannel {
        channelCond.lock()
        channelResult = nil
        channelCond.unlock()
        p.openL2CAPChannel(psm)
        channelCond.lock()
        defer { channelCond.unlock() }
        let deadline = Date().addingTimeInterval(timeout)
        while channelResult == nil {
            if !channelCond.wait(until: deadline) {
                throw BLEError.timeout("opening l2cap")
            }
        }
        switch channelResult! {
        case .success(let c): return c
        case .failure(let e): throw e
        }
    }

    func cancelConnection(_ p: CBPeripheral) {
        central.cancelPeripheralConnection(p)
    }

    // --- CBCentralManagerDelegate ---

    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        stateCond.lock()
        state = central.state
        stateCond.broadcast()
        stateCond.unlock()
    }

    func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral,
                        advertisementData: [String: Any], rssi RSSI: NSNumber) {
        guard let mfg = advertisementData[CBAdvertisementDataManufacturerDataKey] as? Data else { return }
        // Apple company ID: first two bytes 0x4C, 0x00 (little endian).
        if mfg.count < 2 || mfg[0] != 0x4C || mfg[1] != 0x00 { return }
        let bytes = [UInt8](mfg[2...])
        if !matchesRecovery(bytes) { return }

        let uuid = peripheral.identifier
        let advertisedName = advertisementData[CBAdvertisementDataLocalNameKey] as? String
        let name = advertisedName ?? peripheral.name

        scanLock.lock()
        var entry = devices[uuid] ?? ScannedDevice(
            peripheral: peripheral,
            uuid: uuid,
            name: name,
            rssi: RSSI.intValue,
            lastSeen: Date()
        )
        let isNew = devices[uuid] == nil
        entry.rssi = RSSI.intValue
        entry.lastSeen = Date()
        if entry.name == nil { entry.name = name }
        devices[uuid] = entry
        let cb = onDeviceFound
        scanLock.unlock()

        if isNew, let cb = cb { cb(entry) }
    }

    // Apple recovery-mode manufacturer-data TLV sniffer, mirroring the Android code:
    //   while (pos < len):
    //     type = data[pos], len = data[pos+1], data = data[pos+2 .. pos+2+len]
    //     if type == 15 && contentLen >= 3 && data[pos+3] == 37 : recovery
    private func matchesRecovery(_ data: [UInt8]) -> Bool {
        var pos = 0
        while pos < data.count {
            if data.count - pos < 2 { return false }
            let type = data[pos]
            let tlen = Int(data[pos + 1])
            let dstart = pos + 2
            if tlen > data.count - dstart { return false }
            if type == 15 && tlen >= 3 && data[pos + 3] == 37 { return true }
            pos = dstart + tlen
        }
        return false
    }

    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        connectCond.lock()
        connectResult = .success(peripheral)
        connectCond.broadcast()
        connectCond.unlock()
    }

    func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        connectCond.lock()
        connectResult = .failure(BLEError.connectFailed(error?.localizedDescription ?? "unknown"))
        connectCond.broadcast()
        connectCond.unlock()
    }

    func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        channelCond.lock()
        if channelResult == nil {
            channelResult = .failure(BLEError.disconnected)
            channelCond.broadcast()
        }
        channelCond.unlock()
    }

    // --- CBPeripheralDelegate ---

    func peripheral(_ peripheral: CBPeripheral, didOpen channel: CBL2CAPChannel?, error: Error?) {
        channelCond.lock()
        if let c = channel {
            channelResult = .success(c)
        } else {
            channelResult = .failure(BLEError.channelFailed(error?.localizedDescription ?? "nil channel"))
        }
        channelCond.broadcast()
        channelCond.unlock()
    }
}

// Blocking stream wrapper over a CBL2CAPChannel.
final class L2CAPStream: NSObject, StreamDelegate {
    private let input: InputStream
    private let output: OutputStream

    private let lock = NSCondition()
    private var rxBuffer: [UInt8] = []
    private var closed = false
    private var hasSpace = false

    // Dedicated thread hosting a RunLoop so stream delegate callbacks fire.
    private var thread: Thread!
    private let readyCond = NSCondition()
    private var ready = false

    init(channel: CBL2CAPChannel) {
        self.input = channel.inputStream
        self.output = channel.outputStream
        super.init()
        thread = Thread { [weak self] in self?.runLoop() }
        thread.name = "L2CAPStream.runloop"
        thread.start()
        readyCond.lock()
        while !ready { readyCond.wait() }
        readyCond.unlock()
    }

    private func runLoop() {
        input.delegate = self
        output.delegate = self
        input.schedule(in: RunLoop.current, forMode: .default)
        output.schedule(in: RunLoop.current, forMode: .default)
        input.open()
        output.open()

        readyCond.lock()
        ready = true
        readyCond.broadcast()
        readyCond.unlock()

        // Spin until closed.
        while !isClosed() {
            RunLoop.current.run(mode: .default, before: Date(timeIntervalSinceNow: 0.5))
        }
    }

    private func isClosed() -> Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    func readExact(_ n: Int, timeout: TimeInterval = 30) throws -> [UInt8] {
        lock.lock(); defer { lock.unlock() }
        let deadline = Date().addingTimeInterval(timeout)
        while rxBuffer.count < n {
            if closed { throw BLEError.disconnected }
            if !lock.wait(until: deadline) { throw BLEError.timeout("stream read") }
        }
        let out = Array(rxBuffer.prefix(n))
        rxBuffer.removeFirst(n)
        return out
    }

    func writeAll(_ bytes: [UInt8], timeout: TimeInterval = 10) throws {
        var pos = 0
        try bytes.withUnsafeBufferPointer { buf in
            let base = buf.baseAddress!
            let deadline = Date().addingTimeInterval(timeout)
            while pos < bytes.count {
                // OutputStream.write is synchronous with respect to the kernel buffer; it
                // returns -1 only on error. If 0 it's full; wait for hasSpace event.
                let n = self.output.write(base + pos, maxLength: bytes.count - pos)
                if n < 0 {
                    throw BLEError.other("write error: \(self.output.streamError?.localizedDescription ?? "unknown")")
                }
                if n == 0 {
                    self.lock.lock()
                    self.hasSpace = false
                    while !self.hasSpace && !self.closed {
                        if !self.lock.wait(until: deadline) {
                            self.lock.unlock()
                            throw BLEError.timeout("stream write")
                        }
                    }
                    self.lock.unlock()
                } else {
                    pos += n
                }
            }
        }
    }

    func close() {
        lock.lock()
        closed = true
        lock.broadcast()
        lock.unlock()
        input.close()
        output.close()
    }

    // --- StreamDelegate ---

    func stream(_ aStream: Stream, handle eventCode: Stream.Event) {
        if aStream === input {
            switch eventCode {
            case .hasBytesAvailable:
                var buf = [UInt8](repeating: 0, count: 8192)
                let n = input.read(&buf, maxLength: buf.count)
                if n > 0 {
                    lock.lock()
                    rxBuffer.append(contentsOf: buf[0..<n])
                    lock.broadcast()
                    lock.unlock()
                } else if n < 0 {
                    lock.lock(); closed = true; lock.broadcast(); lock.unlock()
                }
            case .endEncountered, .errorOccurred:
                lock.lock(); closed = true; lock.broadcast(); lock.unlock()
            default: break
            }
        } else if aStream === output {
            switch eventCode {
            case .hasSpaceAvailable:
                lock.lock(); hasSpace = true; lock.broadcast(); lock.unlock()
            case .endEncountered, .errorOccurred:
                lock.lock(); closed = true; lock.broadcast(); lock.unlock()
            default: break
            }
        }
    }
}
