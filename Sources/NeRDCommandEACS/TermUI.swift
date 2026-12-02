import Foundation

// Terminal styling. xx84 brand: lime #A3E635 on black #0B0B0B, mono.
enum TermUI {
    static let isTTY: Bool = isatty(fileno(stdout)) != 0

    // 24-bit SGR colors.
    static let LIME   = "\u{1B}[38;2;163;230;53m"
    static let DIM    = "\u{1B}[38;2;90;130;30m"
    static let BRAND  = "\u{1B}[38;2;71;81;250m"
    static let ERROR  = "\u{1B}[38;2;255;82;82m"
    static let WARN   = "\u{1B}[38;2;255;171;64m"
    static let BOLD   = "\u{1B}[1m"
    static let RESET  = "\u{1B}[0m"
    static let CLEAR  = "\u{1B}[2J\u{1B}[H"
    static let HIDE_CURSOR = "\u{1B}[?25l"
    static let SHOW_CURSOR = "\u{1B}[?25h"

    static func enable() {
        guard isTTY else { return }
        print(CLEAR, terminator: "")
        setbuf(stdout, nil)
    }

    static func color(_ s: String, _ c: String) -> String {
        guard isTTY else { return s }
        return c + s + RESET
    }

    static func banner() {
        let title = "NeRD Command - EACS"
        let sub   = "S-Tool Pro | EACS   v1.0.0"
        let line  = String(repeating: "-", count: 56)
        print(color(line, DIM))
        print(color("  " + title, LIME + BOLD))
        print(color("  " + sub,   DIM))
        print(color(line, DIM))
        print("")
    }

    // Log helpers. Prefix every line with "> " (non em-dash ASCII arrow).
    static func log(_ s: String) {
        print(color("> ", DIM) + color(s, LIME))
    }

    static func dim(_ s: String) {
        print(color("> " + s, DIM))
    }

    static func warn(_ s: String) {
        print(color("> " + s, WARN))
    }

    static func err(_ s: String) {
        print(color("> " + s, ERROR))
    }

    static func ok(_ s: String) {
        print(color("> ", LIME) + color(s, LIME + BOLD))
    }

    static func header(_ s: String) {
        let line = String(repeating: "=", count: max(4, 20 - s.count / 2))
        print("")
        print(color("\(line) \(s) \(line)", LIME + BOLD))
    }

    // Blocking prompt. Returns nil on EOF / blank input.
    static func prompt(_ label: String) -> String? {
        print(color("> ", LIME) + color(label + " ", LIME + BOLD), terminator: "")
        guard let line = readLine() else { return nil }
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    static func promptPin() -> String? {
        print(color("> ", LIME) + color("6-digit code: ", WARN + BOLD), terminator: "")
        guard let line = readLine() else { return nil }
        let pin = line.trimmingCharacters(in: .whitespacesAndNewlines)
        let digits = CharacterSet(charactersIn: "0123456789")
        if pin.count == 6 && pin.unicodeScalars.allSatisfy({ digits.contains($0) }) {
            return pin
        }
        return nil
    }
}
