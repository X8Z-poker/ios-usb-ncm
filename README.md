# ios-usb-ncm

**Zero-dongle Windows 11 <-> iOS/iPadOS USB 3.2 CDC-NCM setup wizard, CLI, mini DHCP server, and zero-UAC auto-reconnect Windows service.**

[日本語 README](README.ja.md)

`ios-usb-ncm` turns a single USB-C cable between a Windows 11 PC and an iPhone or iPad into a direct, low-latency IPv4 point-to-point link (`100.64.99.1/30` <-> `100.64.99.2/30`) using Windows 11's inbox `UsbNcm.sys` driver—without Ethernet dongles, without Internet Connection Sharing (ICS), and without changing Wi-Fi or LAN internet routing on either side.

## Why This Exists

Windows 11 ships with an inbox USB CDC-NCM driver (`UsbNcm.sys`), and modern iOS/iPadOS devices expose a USB CDC-NCM network interface when switched via Apple's USB mode control request (`0x52`, mode `3`). Getting it to work reliably on Windows 11 requires handling several OS quirks:

1. **Composite driver enumeration**: `usbccgp.sys` needs `EnumeratorClass = 02 00 00` and removal of `AppleLowerFilter` so Windows exposes the CDC-NCM interface (`MI_02`).
2. **PnP restart veto (Event ID 225)**: Store iTunes' `AppleMobileDeviceProcess.exe` holds open handles to the USB device and must be stopped briefly before a PnP restart.
3. **Safe replug recovery**: `OriginalConfigurationValue` must be restored to the safe configuration index (`2`) right after CDC-NCM comes up so the next replug boots cleanly.
4. **Inbox `UsbNcm.sys` TX stalls**: Hardware offload features (`*LsoV2Ipv4/6`, `*IP/TCP/UDPChecksumOffload*`, `*RscIpv4/6`, `*UsoIPv4/6`) stall bulk TCP traffic on Windows 11 `UsbNcm.sys` and must be disabled on the `MI_02` adapter.
5. **No-gateway DHCP**: Point-to-point DHCP (`100.64.99.1/30` -> `100.64.99.2/30`) must strictly omit Option 3 (Router) and Option 6 (DNS) so neither Windows nor iOS/iPadOS tries to route internet traffic over USB.
6. **Zero-speed zombie adapter recovery**: Replugging or waking from sleep can leave `UsbNcm` reporting `Up` with `LinkSpeed = 0 bps`; the service automatically detects and recovers from this state.

## Architecture

- **100% pure Rust single binary** (`std` + `anyhow` + `clap` + `serde` + `serde_json`) with direct Win32 FFI (`iphlpapi.dll`, `advapi32.dll`, `cfgmgr32.dll`, `shell32.dll`).
- **Runtime `libusb0.dll` loading (strict MIT/LGPL boundary)**: `ios-usb-ncm` is MIT-licensed and bundles zero LGPL code or binaries. During `setup`, it downloads `libusb-win32-bin-1.4.0.2.zip`, verifies its SHA-256 hash and Authenticode catalog (`libusb0.cat`), installs the filter scoped strictly to your Apple USB VID/PID, and loads `libusb0.dll` dynamically via `LoadLibraryW`.
- **Zero-UAC on-demand activation & AltStore/iTunes coexistence**: Installing the native `ios-usb-ncm` Windows Service (`LocalSystem`, staged into ACL-hardened `%ProgramData%\ios-usb-ncm\ios-usb-ncm.exe`) defaults to **`on-demand`** mode. It never hijacks USB on boot or plug-in (keeping AltStore, iTunes, and Apple Devices working normally) and automatically deactivates on physical USB unplug. Standard users and external tools can run `ios-usb-ncm ensure --json` to activate CDC-NCM and `ios-usb-ncm release --json` to return immediately to normal Apple USB (`usbmuxd`) with zero UAC prompts (via SDDL-hardened `Global\ios-usb-ncm-{wake,release,pause}` kernel events). Opt-in `--mode auto` is also available for dedicated always-on links.
- **Zero-subprocess status path**: `status --json` uses `GetAdaptersAddresses`, `cfgmgr32`, direct Registry reads, and native `IcmpSendEcho` (`< 5 ms` when the link is up).

## Quick Start

1. **Build from source** (Windows 11, Rust 1.85+ / Edition 2024):
   ```powershell
   cargo build --release
   ```

2. **First-time setup** (run once as Administrator with your iPhone/iPad unlocked and plugged into USB):
   ```powershell
   ios-usb-ncm.exe setup --install-service
   ```
   Or double-click `ios-usb-ncm.exe` with no arguments to launch the interactive console wizard.

3. **Connect / release (zero UAC once the service is installed)**:
   ```powershell
   ios-usb-ncm.exe ensure --json    # activate CDC-NCM on demand
   ios-usb-ncm.exe status
   ios-usb-ncm.exe release --json   # return to normal Apple USB for AltStore / iTunes
   ```
   Once ready, the Windows host is reachable at `100.64.99.1` and the iOS/iPadOS device at `100.64.99.2`.

## CLI Reference

| Command | Admin Required | Description |
|---|---|---|
| `ios-usb-ncm` | No (prompts on admin actions) | Interactive console wizard |
| `ios-usb-ncm setup [--pid HEX] [--libusb-dir PATH] [--install-service] [--mode on-demand\|auto]` | Yes | Download/verify `libusb-win32`, install scoped USB filter, set `EnumeratorClass`, optionally install service |
| `ios-usb-ncm connect [--pid HEX] [--safe-index N] [--ncm-index N] [--dhcp-timeout S] [--json]` | Yes | One-shot mode switch, offload disable, static IP, mini DHCP, and ICMP verify |
| `ios-usb-ncm status [--json]` | No | Fast read-only status inspection (`schema_version = 1`) |
| `ios-usb-ncm ensure [--json] [--timeout S]` | No (when service runs) | Returns immediately if ready, or wakes the service to activate CDC-NCM with zero UAC |
| `ios-usb-ncm release [--timeout S] [--json]` | No (when service runs) | Releases CDC-NCM back to normal Apple USB (`usbmuxd`) for AltStore / iTunes with zero UAC |
| `ios-usb-ncm pause [--json]` | No (when service runs) | Pauses background auto-reconnect without tearing down an active link |
| `ios-usb-ncm resume [--timeout S] [--json]` | No (when service runs) | Clears pause and activates CDC-NCM (zero UAC) |
| `ios-usb-ncm dhcp [--timeout S] [--continuous]` | Yes (UDP 67) | Standalone RFC 2131 no-gateway / no-DNS mini DHCP server |
| `ios-usb-ncm install-service [--bin-path PATH] [--mode on-demand\|auto] [--no-start]` | Yes | Stage binary to `%ProgramData%` and register the Windows Service (default: `on-demand`) |
| `ios-usb-ncm uninstall-service` | Yes | Stop and remove the Windows Service |
| `ios-usb-ncm uninstall [--keep-data]` | Yes | Full rollback to stock Windows + iTunes |

## External Integration Contract (`state.json` & `--json`)

`ios-usb-ncm` atomically writes `%ProgramData%\ios-usb-ncm\state.json` (world-readable, zero secrets) and emits the identical JSON schema from `status --json` and `ensure --json`:

```json
{
  "schema_version": 1,
  "tool_version": "0.1.0",
  "link_state": "ready",
  "host_ip": "100.64.99.1",
  "device_ip": "100.64.99.2",
  "prefix_len": 30,
  "adapter_name": "Ethernet 4",
  "link_speed_bps": 5000000000,
  "offloads_disabled": true,
  "service_installed": true,
  "service_running": true,
  "service_mode": "on-demand",
  "service_active": true,
  "service_paused": false,
  "device": {
    "vid": "05AC",
    "pid": "12AB",
    "instance_id": "USB\\VID_05AC&PID_12AB\\EXAMPLE0001",
    "usb_mode": 3,
    "reachable": true,
    "rtt_ms": 0.45
  },
  "updated_at_unix": 1760000000
}
```

Possible `link_state` values:
- `"ready"` — UsbNcm adapter is up with the configured static IP and ICMP ping succeeds.
- `"degraded_zero_speed"` — Adapter is up, but the device is unreachable, missing the configured IP, or stuck in a 0 bps zombie state.
- `"disconnected"` — No active CDC-NCM link (device unplugged or in standard USB mode).
- `"setup_required"` — Apple USB device detected, but one-time `setup` has not been run yet.

## Troubleshooting

- **Device not detected during `setup`**: Unlock the iPhone/iPad, tap **Trust** if prompted, and verify the USB-C cable supports data (many charging-only cables lack USB data lines).
- **Offline or air-gapped setup**: Place an extracted `libusb-win32-bin-1.4.0.2` directory locally and pass `--libusb-dir <PATH>` to `setup`. Authenticode verification of `bin\libusb0.cat` still runs.
- **Custom subnet**: Edit `%ProgramData%\ios-usb-ncm\config.json` (for example, another RFC 6598 `/30` or test range such as `192.0.2.1/30` <-> `192.0.2.2/30`) and restart the service.

## Clean Uninstall

To revert every registry edit, filter driver, firewall rule, PTP setting, and Windows service back to stock Windows + iTunes:

```powershell
ios-usb-ncm.exe uninstall
```

## License

MIT License — see [LICENSE](LICENSE).

External runtime dependency: `libusb-win32` (LGPL) is **not** included in this repository; it is downloaded from its official release archive with SHA-256 and Authenticode verification during `setup` and loaded dynamically at runtime.
