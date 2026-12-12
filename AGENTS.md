# AGENTS.md — ios-usb-ncm

Development guide for `ios-usb-ncm`, a standalone MIT-licensed Windows 11 <-> iOS/iPadOS USB 3.2 CDC-NCM setup wizard, CLI, mini DHCP server, and zero-UAC auto-reconnect Windows service.

## 1. Code Structure & Safety

- Keep non-test code in each `.rs` file concise and modular (target `<= 450` lines before `#[cfg(test)]`).
- Start every `.rs` file with a short `//!` docstring describing its role, inputs, outputs, and invariants.
- Place a `// SAFETY:` comment immediately above every `unsafe` block explaining why invariants hold.
- Keep `status` and service-backed `ensure` fast and subprocess-free by using direct Win32 FFI (`iphlpapi.dll`, `advapi32.dll`, `cfgmgr32.dll`). Reserve external Windows tools (`pnputil.exe`, `netsh.exe`, `curl.exe`, `tar.exe`, `powershell.exe`) for rare state-changing transitions.
- Minimize crate dependencies: stick to `std`, `anyhow`, `clap`, `serde`, and `serde_json`.

## 2. License Boundary (100% MIT)

- This repository is strictly **MIT Licensed**.
- Never copy, vendor, or statically link `libusb-win32` (LGPL) source code or binaries (`libusb0.dll`, `libusb0.sys`, `install-filter.exe`) into this repository.
- Always load `libusb0.dll` dynamically at runtime via `LoadLibraryW`, and fetch `libusb-win32-bin-1.4.0.2.zip` externally during `setup` with SHA-256 and Authenticode `libusb0.cat` verification.

## 3. Repository Hygiene

- Never commit RFC 1918 private LAN IP addresses (`10/8`, `172.16/12`, `192.168/16`). Use RFC 6598 (`100.64.99.1/30` <-> `100.64.99.2/30`) for the default point-to-point subnet and RFC 5737 (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) for documentation examples.
- Never commit personal home directory paths or build artifacts. Build with `--target-dir` outside the repository tree when testing locally.

## 4. Verification Commands

```powershell
cargo test --offline --target-dir "$env:TEMP\ios_usb_ncm_target"
cargo build --release --offline --target-dir "$env:TEMP\ios_usb_ncm_target"
& "$env:TEMP\ios_usb_ncm_target\release\ios-usb-ncm.exe" --help
& "$env:TEMP\ios_usb_ncm_target\release\ios-usb-ncm.exe" status --json
```
