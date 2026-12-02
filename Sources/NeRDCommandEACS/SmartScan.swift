import Foundation
import Darwin

// Minimal live-scan UX:
//   > scanning...
//   > [1] found 1A2B3C4D  -45 dBm
//   > [2] found 9F8E7D6C  -58 dBm
//     spinner  select device #: _
//
// When a new device appears we append one line above the status line - that's
// all that ever grows. The status line itself is redrawn in place (spinner tick
// and digits the operator types). ctrl+c is the only way to stop.
final class SmartScan {
    private let ble: BLEManager
    private let uiQueue = DispatchQueue(label: "nrd.smartscan.ui", qos: .userInteractive)
    private var seen: [UUID] = []        // insertion order, numbering stays stable
    private var inputBuffer = ""
    private var spinnerIdx = 0
    private var pickedIndex: Int? = nil
    private var aborted = false
    private let group = DispatchGroup()
    private var timer: DispatchSourceTimer?
    private var stdinSrc: DispatchSourceRead?
    private var savedTerm: termios? = nil

    // Braille spinner frames.
    private let frames: [String] = ["\u{280B}", "\u{2819}", "\u{2839}", "\u{2838}",
                                    "\u{283C}", "\u{2834}", "\u{2826}", "\u{2827}",
                                    "\u{2807}", "\u{280F}"]

    init(ble: BLEManager) { self.ble = ble }

    func run() -> ScannedDevice? {
        installRawTerminal()
        TermUI.log("scanning... (ctrl+c to quit)")
        // Reserve one line for the status.
        print("")
        fflush(stdout)
        ble.startScan { _ in /* we poll via snapshot each tick */ }
        startTicker()
        startStdinReader()

        group.enter()
        group.wait()

        stopTicker()
        stopStdinReader()
        restoreTerminal()
        // Finish the status line so following output starts on a fresh row.
        print("")
        fflush(stdout)

        if aborted { return nil }
        guard let idx = pickedIndex, idx > 0, idx <= seen.count else { return nil }
        let uuid = seen[idx - 1]
        return ble.snapshot().first(where: { $0.uuid == uuid })
    }

    // -- ticker: every 120ms rotate spinner, check for new devices, repaint status --

    private func startTicker() {
        let t = DispatchSource.makeTimerSource(queue: uiQueue)
        t.schedule(deadline: .now(), repeating: .milliseconds(120))
        t.setEventHandler { [weak self] in self?.tick() }
        timer = t
        t.resume()
    }

    private func stopTicker() { timer?.cancel(); timer = nil }

    private func tick() {
        spinnerIdx = (spinnerIdx + 1) % frames.count
        // Pick up any newly discovered devices.
        let all = ble.snapshot()
        var newlyAdded: [ScannedDevice] = []
        for d in all {
            if !seen.contains(d.uuid) {
                seen.append(d.uuid)
                newlyAdded.append(d)
            }
        }
        if !newlyAdded.isEmpty {
            // Erase the status line, print each new device on its own line, redraw status.
            var out = "\r\u{1B}[2K"
            for d in newlyAdded {
                let idx = seen.firstIndex(of: d.uuid)! + 1
                let short = String(d.uuid.uuidString.prefix(8))
                let rssi = String(format: "%-4d dBm", d.rssi)
                out += lime("> [\(idx)] found  \(short)  \(rssi)") + "\n"
            }
            out += statusLine()
            FileHandle.standardOutput.write(out.data(using: .utf8) ?? Data())
        } else {
            // Just repaint status in place.
            let out = "\r\u{1B}[2K" + statusLine()
            FileHandle.standardOutput.write(out.data(using: .utf8) ?? Data())
        }
    }

    private func statusLine() -> String {
        let spin = frames[spinnerIdx]
        return lime("  \(spin)  select device #: \(inputBuffer)_")
    }

    // -- stdin: non-blocking digit reader --

    private func startStdinReader() {
        let s = DispatchSource.makeReadSource(fileDescriptor: FileHandle.standardInput.fileDescriptor, queue: uiQueue)
        s.setEventHandler { [weak self] in self?.readStdin() }
        stdinSrc = s
        s.resume()
    }

    private func stopStdinReader() { stdinSrc?.cancel(); stdinSrc = nil }

    private func readStdin() {
        var buf = [UInt8](repeating: 0, count: 64)
        let n = buf.withUnsafeMutableBufferPointer { ptr in
            read(FileHandle.standardInput.fileDescriptor, ptr.baseAddress, ptr.count)
        }
        if n <= 0 { return }
        for i in 0..<n {
            let c = buf[i]
            if c == 0x03 {  // ctrl+c
                aborted = true
                group.leave()
                return
            }
            if c == 0x0a || c == 0x0d {
                commit()
                continue
            }
            if c == 0x7f || c == 0x08 {
                if !inputBuffer.isEmpty { inputBuffer.removeLast() }
                continue
            }
            if c >= 0x30 && c <= 0x39 {
                if inputBuffer.count < 4 { inputBuffer.append(Character(UnicodeScalar(c))) }
            }
        }
        // Immediate repaint of status with new input.
        let out = "\r\u{1B}[2K" + statusLine()
        FileHandle.standardOutput.write(out.data(using: .utf8) ?? Data())
    }

    private func commit() {
        let s = inputBuffer.trimmingCharacters(in: .whitespacesAndNewlines)
        inputBuffer = ""
        if let n = Int(s), n > 0, n <= seen.count {
            pickedIndex = n
            group.leave()
            return
        }
        // Invalid: just clear and keep scanning.
        let out = "\r\u{1B}[2K" + statusLine()
        FileHandle.standardOutput.write(out.data(using: .utf8) ?? Data())
    }

    // -- helpers --

    private func lime(_ s: String) -> String { TermUI.isTTY ? TermUI.LIME + s + TermUI.RESET : s }

    private func installRawTerminal() {
        var t = termios()
        if tcgetattr(STDIN_FILENO, &t) == 0 {
            savedTerm = t
            t.c_lflag &= ~tcflag_t(ICANON | ECHO)
            withUnsafeMutablePointer(to: &t.c_cc) { ptr in
                ptr.withMemoryRebound(to: cc_t.self, capacity: Int(NCCS)) { arr in
                    arr[Int(VMIN)] = 1
                    arr[Int(VTIME)] = 0
                }
            }
            _ = tcsetattr(STDIN_FILENO, TCSANOW, &t)
        }
        print(TermUI.HIDE_CURSOR, terminator: "")
        fflush(stdout)
    }

    private func restoreTerminal() {
        if var orig = savedTerm { _ = tcsetattr(STDIN_FILENO, TCSANOW, &orig) }
        print(TermUI.SHOW_CURSOR, terminator: "")
        fflush(stdout)
    }
}
