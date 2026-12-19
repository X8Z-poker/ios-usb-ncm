# ios-usb-ncm

**Experimental Windows 11 <-> iOS/iPadOS USB CDC-NCM setup helper, CLI, mini DHCP responder, and optional Windows service.**

[日本語 README](README.ja.md)

> [!IMPORTANT]
> - **Experimental / AI-written code**: This is an experimental MIT-licensed utility written via AI coding agents. No human code review or security audit has been performed. It is provided **AS IS**, with no support or maintenance guarantee.
> - **Limited test coverage**: Tested only on the maintainer's own Windows 11 + iPad Air M3 environment. Behavior on other Windows builds, USB controllers, or iOS/iPadOS models is unverified.
> - **Privileged system modifications**: `setup`, `connect`, `install-service`, and `uninstall` require Administrator privileges and modify Windows registry entries, install a USB filter driver (`libusb-win32`, downloaded externally), add/remove firewall rules, and register a `LocalSystem` Windows Service. Use at your own risk.

`ios-usb-ncm` is an experimental helper that attempts to establish a direct IPv4 point-to-point link (`100.64.99.1/30` <-> `100.64.99.2/30`) over a USB-C cable between Windows 11 and an iPhone or iPad using Windows 11's built-in `UsbNcm.sys` driver, without a USB-Ethernet adapter or Internet Connection Sharing (ICS).

## Why This Exists

Windows 11 includes a USB CDC-NCM driver (`UsbNcm.sys`), and modern iOS/iPadOS devices expose a CDC-NCM network interface when switched via Apple's USB mode control request (`0x52`, mode `3`). On the maintainer's Windows 11 test machine, getting this link to pass traffic required automating several OS and driver steps:

1. **Composite driver enumeration**: Sets `EnumeratorClass = 02 00 00` on the composite device's software class key and removes `AppleLowerFilter` from `LowerFilters` so Windows exposes the CDC-NCM interface (`MI_02`).
2. **PnP restart handle conflict (Event ID 225)**: Stops `AppleMobileDeviceProcess.exe` before restarting the USB composite device (`pnputil /restart-device`) because open handles can block the PnP restart.
3. **Safe replug configuration**: Sets `OriginalConfigurationValue` back to the safe configuration index (default `2`) after CDC-NCM comes up so subsequent replugs do not stay pinned to the NCM index.
4. **`UsbNcm.sys` offload settings**: Disables hardware offload properties (`*LsoV2Ipv4/6`, `*IPChecksumOffloadIPv4`, `*TCP/UDPChecksumOffloadIPv4/6`, `*RscIpv4/6`, `*UsoIPv4/6`) on the `MI_02` adapter; leaving them enabled stalled bulk TCP transfers on the test machine.
5. **No-gateway / no-DNS mini DHCP**: Responds on `100.64.99.1/30` -> `100.64.99.2/30` while omitting Option 3 (Router) and Option 6 (DNS) so the USB link does not advertise a default gateway or DNS server over existing Wi-Fi or Ethernet internet routing.
6. **Zero-speed adapter state**: Replugging or waking from sleep can leave `UsbNcm` reporting `Up` with `LinkSpeed = 0 bps`; `connect` and the service attempt to recover by restarting the adapter or re-running the mode switch.

## Architecture

- **Single Rust binary**: Uses `std`, `anyhow`, `clap`, `serde`, and `serde_json`, calling Win32 APIs (`iphlpapi.dll`, `advapi32.dll`, `cfgmgr32.dll`, `shell32.dll`) directly for status and signaling, and invoking standard Windows tools (`pnputil.exe`, `netsh.exe`, `powershell.exe`, `curl.exe`, `tar.exe`, `icacls.exe`, `taskkill.exe`) for state-changing operations.
- **Runtime `libusb0.dll` loading (MIT/LGPL separation)**: `ios-usb-ncm` is MIT-licensed and does not bundle LGPL code or binaries. During `setup`, it downloads `libusb-win32-bin-1.4.0.2.zip` (or uses a local directory via `--libusb-dir`), verifies its SHA-256 digest and Authenticode catalog (`libusb0.cat`), installs the filter scoped to the detected Apple USB hardware ID, and loads `libusb0.dll` dynamically via `LoadLibraryW` after SHA-256 verification.
- **On-demand service mode and non-elevated signaling**: When installed, the `ios-usb-ncm` Windows Service (`LocalSystem`, binary staged into ACL-hardened `%ProgramData%\ios-usb-ncm\ios-usb-ncm.exe`) defaults to **`on-demand`** mode. It does not initiate USB mode switching on boot or cable plug-in (leaving normal AltStore / iTunes / Apple Devices usage untouched until activated) and clears its active session state when the USB device is physically unplugged. Standard users can run `ios-usb-ncm ensure --json` or `ios-usb-ncm release --json` without a UAC prompt via SDDL-restricted `Global\ios-usb-ncm-{wake,release,pause}` kernel events. Opt-in `--mode auto` is also available.
  - **Known `release` limitation**: Running `ios-usb-ncm release` stops the CDC-NCM session and restores configuration state, **but control does NOT automatically return to iTunes / Apple Devices / AltStore (`usbmuxd`) — you must physically unplug and replug the USB cable for iTunes / AltStore to recognize the device again.**
- **Subprocess-free status inspection**: `status --json` uses `GetAdaptersAddresses`, `cfgmgr32`, direct Registry reads, and `IcmpSendEcho` without spawning subprocesses.

## Known Limitations

- **`release` does not restore iTunes / AltStore without unplugging the cable**: Running `ios-usb-ncm release` (directly or through the service) stops the CDC-NCM session, restores `OriginalConfigurationValue` to `safe_config_index` (default `2`), restarts the PnP node, and attempts to start `Apple Mobile Device Service` if installed. However, **control does NOT automatically return to iTunes / Apple Devices / AltStore (`usbmuxd`) — you must physically unplug and replug the USB cable for iTunes / AltStore to recognize the device again.**
- **Single test environment**: Only tested on the maintainer's Windows 11 + iPad Air M3 machine. Other Windows versions, USB host controllers, iPhones, and iPads are untested and may behave differently or fail.
- **No human review or support**: Written via AI coding agents without human code review or security audit; provided AS IS.
- **Apple PTP (`MI_00`) disablement**: With default `disable_ptp = true` in `config.json`, `connect` disables Apple PTP (`MI_00`, WPD class) instances when bringing up CDC-NCM. `uninstall` attempts to re-enable disabled Apple PTP nodes.

## Quick Start

1. **Build from source** (Windows 11, Rust 1.85+ / Edition 2024):
   ```powershell
   cargo build --release
   ```

2. **First-time setup** (run once as Administrator with your iPhone/iPad unlocked and plugged into USB):
   ```powershell
   ios-usb-ncm.exe setup --install-service
   ```
   Or run `ios-usb-ncm.exe` with no arguments to open the interactive console menu.

3. **Connect / release (no UAC prompt when the service is running)**:
   ```powershell
   ios-usb-ncm.exe ensure --json    # activate CDC-NCM on demand
   ios-usb-ncm.exe status
   ios-usb-ncm.exe release --json   # stop CDC-NCM and restore configuration state
   ```
   When connected, the Windows host is configured at `100.64.99.1` and the iOS/iPadOS device at `100.64.99.2`.

   > **Note on `release`**: Running `ios-usb-ncm release` stops the CDC-NCM session and restores configuration state, **but control does NOT automatically return to iTunes / Apple Devices / AltStore (`usbmuxd`) — you must physically unplug and replug the USB cable for iTunes / AltStore to recognize the device again.**

## CLI Reference

| Command | Admin Required | Description |
|---|---|---|
| `ios-usb-ncm` | No (prompts on admin actions) | Interactive console menu |
| `ios-usb-ncm setup [--pid HEX] [--libusb-dir PATH] [--install-service] [--mode on-demand\|auto]` | Yes | Download/verify `libusb-win32`, install scoped USB filter, set `EnumeratorClass`, optionally install service |
| `ios-usb-ncm connect [--pid HEX] [--safe-index N] [--ncm-index N] [--dhcp-timeout S] [--json]` | Yes | One-shot mode switch, offload disable, static IP, mini DHCP, and ICMP verify |
| `ios-usb-ncm status [--json]` | No | Read-only status inspection (`schema_version = 1`, no subprocesses) |
| `ios-usb-ncm ensure [--json] [--timeout S]` | No (when service runs) | Returns if ready, or signals the running service to activate CDC-NCM without UAC |
| `ios-usb-ncm release [--timeout S] [--json]` | No (when service runs) | Stops CDC-NCM and restores configuration state without UAC when the service runs; **you must still physically unplug and replug the USB cable for iTunes / AltStore (`usbmuxd`) to recognize the device again** |
| `ios-usb-ncm pause [--json]` | No (when service runs) | Pauses background reconnect attempts without tearing down an active link |
| `ios-usb-ncm resume [--timeout S] [--json]` | No (when service runs) | Clears pause and signals CDC-NCM activation (no UAC when service runs) |
| `ios-usb-ncm dhcp [--timeout S] [--continuous]` | Yes (UDP 67) | Standalone RFC 2131 no-gateway / no-DNS mini DHCP responder |
| `ios-usb-ncm install-service [--bin-path PATH] [--mode on-demand\|auto] [--no-start]` | Yes | Stage binary to `%ProgramData%` and register the Windows Service (default: `on-demand`) |
| `ios-usb-ncm uninstall-service` | Yes | Stop and remove the Windows Service |
| `ios-usb-ncm uninstall [--keep-data]` | Yes | Attempts to revert registry, filter driver, firewall, PTP, and service changes |

## External Integration Contract (`state.json` & `--json`)

`ios-usb-ncm` atomically writes `%ProgramData%\ios-usb-ncm\state.json` (world-readable, no secrets) and emits the same `schema_version = 1` JSON schema from `status --json`, `connect --json`, `ensure --json`, `release --json`, `pause --json`, and `resume --json`:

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
- `"degraded_zero_speed"` — Adapter is up, but the device is unreachable, missing the configured IP, or stuck in a 0 bps state.
- `"disconnected"` — No active CDC-NCM link (device unplugged or in standard USB mode).
- `"setup_required"` — Apple USB device detected, but one-time `setup` has not been completed.

## Troubleshooting

- **Device not detected during `setup`**: Unlock the iPhone/iPad, tap **Trust** if prompted, and verify the USB-C cable supports data (charging-only cables lack USB data lines).
- **Offline or air-gapped setup**: Place an extracted `libusb-win32-bin-1.4.0.2` directory locally and pass `--libusb-dir <PATH>` to `setup`. Authenticode verification of `bin\libusb0.cat` still runs.
- **Custom subnet**: Edit `%ProgramData%\ios-usb-ncm\config.json` (for example, another RFC 6598 `/30` or RFC 5737 test range such as `192.0.2.1/30` <-> `192.0.2.2/30`) and restart the service.

## Uninstall

To attempt to revert the registry edits, filter driver, firewall rule, PTP disable state, and Windows service created by `ios-usb-ncm` (while preserving `libusb0` if unrelated non-Apple devices use it):

```powershell
ios-usb-ncm.exe uninstall
```

## License

MIT License — see [LICENSE](LICENSE).

External runtime dependency: `libusb-win32` (LGPL) is **not** included in this repository; it is downloaded from its official release archive with SHA-256 and Authenticode verification during `setup` and loaded dynamically at runtime.
