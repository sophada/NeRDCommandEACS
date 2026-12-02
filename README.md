# NeRD Command - EACS

Terminal-only macOS CLI. Same BLE + SRP-6a + ChaCha20-Poly1305 + OPACK stack
as the Android stpEACS app, ported to pure Swift. No GUI. Lime-on-black
xx84 brand style.

## Build

Requires: Xcode command-line tools (Swift 5.9+). macOS 12+.

```bash
swift build -c release --arch arm64 --arch x86_64
codesign -s - --force --options runtime .build/apple/Products/Release/nrd-eacs
```

Output: `.build/apple/Products/Release/nrd-eacs` (universal binary, x86_64 + arm64).

## Run

```bash
./nrd-eacs
```

Flow:
1. Waits for Bluetooth to be powered on. On first run macOS prompts for
   Bluetooth permission for the hosting terminal (Terminal, iTerm, etc).
2. Scans for recovery-mode devices. Each new device prints as a numbered row:
   ```
   > [1] 1A2B3C4D  (unnamed)  rssi=-42 dBm
   > [2] 9F8E7D6C  (unnamed)  rssi=-55 dBm
   ```
3. Type the row number and press Return to pick a target.
4. Connects, opens L2CAP on PSM 0x82, runs Pair-Setup (M1-M4).
5. Prompts for the 6-digit code shown on the target device.
6. Derives the encrypted stream, sends BasicConfig, submits the single
   NeRDCommandEACS event, waits for the device ack.

Abort at any time with `Ctrl+C`.

### Self-test

```bash
./nrd-eacs --selftest
```

Runs:
- OPACK encode/decode round-trip
- BigUInt add/sub/mul/divmod identities
- SRP-6a 3072-bit vector (compared against the Python reference in
  `scratchpad/srp_ref.py`; byte-for-byte match required)
- ChaCha20-Poly1305 seal/open round-trip
- HKDF-SHA512 length

No BLE is touched. Fast (~100 ms).

## Project layout

```
NeRDCommandEACS/
  Package.swift
  Info.plist                  # NSBluetoothAlwaysUsageDescription, embedded via linker
  Sources/NeRDCommandEACS/
    main.swift                # entry, orchestration, --selftest
    TermUI.swift              # ANSI colors, banner, prompts (lime #A3E635 on black)
    Hex.swift                 # hex encode/decode
    BigUInt.swift             # 32-bit limbs, Knuth-D divmod, binary modPow
    SRP.swift                 # SRP-6a (RFC 5054 3072-bit), identity="Pair-Setup"
    SRPDebug.swift            # deterministic SRP variant for --selftest
    Crypto.swift              # HKDF-SHA512 + ChaCha20-Poly1305 (CryptoKit wrapper)
    OPACK.swift               # encoder + parser (ordered maps)
    TLV8.swift                # Pair-Setup TLV write/parse (255-byte fragments)
    Frame.swift               # 4-byte frame header
    BLE.swift                 # CBCentralManager scan + L2CAP + blocking stream wrapper
    Session.swift             # RecoverySession: M1..M4 + _bsCf + NeRDCommandEACS
```

## Notes

- Bluetooth permission: the first run shows a one-time system prompt. The
  binary is ad-hoc code-signed; TCC remembers the approval per-terminal.
- Integrity check: there is no integrity check on macOS (the Android build's
  Integrity class is meaningful only on Android). Protect the binary with
  file permissions.
- The L2CAP PSM is hardcoded to `0x82` (130). Matches
  `createInsecureL2capChannel(130)` in the Android app.
