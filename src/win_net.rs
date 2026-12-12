//! Zero-subprocess Windows IPv4 adapter enumeration, offload checks, and NCM network config.
//!
//! Inputs: `iphlpapi.dll` (`GetAdaptersAddresses`), Registry class keys, and IPv4 targets.
//! Outputs: `NetAdapterInfo`, offload status, and adapter configuration actions.
//! Invariants: read-only status checks use zero subprocesses; PowerShell passes dynamic arguments
//! strictly via environment variables (zero string interpolation injection).

pub use crate::win_icmp::{PingResult, icmp_ping};

use crate::config::{FW_RULE_NAME, prefix_to_mask_u32};
use crate::win_reg::{HKEY_LOCAL_MACHINE, RegKey};
use crate::win_sys::{from_wide_ptr, run_hidden_cmd, run_hidden_cmd_env};
use anyhow::{Context, Result, bail};
use std::ffi::{CStr, c_char, c_void};
use std::net::Ipv4Addr;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const AF_INET: u32 = 2;
const GAA_FLAG_INCLUDE_PREFIX: u32 = 0x0010;
const ERROR_SUCCESS: u32 = 0;
const ERROR_BUFFER_OVERFLOW: u32 = 111;
const ERROR_NO_DATA: u32 = 232;

pub const IF_OPER_STATUS_UP: u32 = 1;
pub const IP_DAD_STATE_PREFERRED: i32 = 4;

const NET_CLASS_REG: &str =
    r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";

/// Broken `UsbNcm.sys` offloads that cause TCP TX stalls under bulk transfers on Windows 11.
pub const USBNCM_OFFLOAD_KEYWORDS: &[&str] = &[
    "*LsoV2Ipv4",
    "*LsoV2Ipv6",
    "*IPChecksumOffloadIPv4",
    "*TCPChecksumOffloadIPv4",
    "*TCPChecksumOffloadIPv6",
    "*UDPChecksumOffloadIPv4",
    "*UDPChecksumOffloadIPv6",
    "*RscIpv4",
    "*RscIpv6",
    "*UsoIPv4",
    "*UsoIPv6",
];

#[repr(C)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

#[repr(C)]
struct SocketAddress {
    lp_sockaddr: *const SockAddrIn,
    i_sockaddr_length: i32,
}

#[repr(C)]
struct IpAdapterUnicastAddressLh {
    length: u32,
    flags: u32,
    next: *const IpAdapterUnicastAddressLh,
    address: SocketAddress,
    prefix_origin: i32,
    suffix_origin: i32,
    dad_state: i32,
    valid_lifetime: u32,
    preferred_lifetime: u32,
    lease_lifetime: u32,
    on_link_prefix_length: u8,
}

/// Prefix of `IP_ADAPTER_ADDRESSES_LH` matching Windows SDK `IPTypes.h` up to link speed fields.
#[repr(C)]
struct IpAdapterAddressesLh {
    length: u32,
    if_index: u32,
    next: *const IpAdapterAddressesLh,
    adapter_name: *const c_char,
    first_unicast_address: *const IpAdapterUnicastAddressLh,
    first_anycast_address: *const c_void,
    first_multicast_address: *const c_void,
    first_dns_server_address: *const c_void,
    dns_suffix: *const u16,
    description: *const u16,
    friendly_name: *const u16,
    physical_address: [u8; 8],
    physical_address_length: u32,
    flags: u32,
    mtu: u32,
    if_type: u32,
    oper_status: u32,
    ipv6_if_index: u32,
    zone_indices: [u32; 16],
    first_prefix: *const c_void,
    transmit_link_speed: u64,
    receive_link_speed: u64,
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetAdaptersAddresses(
        family: u32,
        flags: u32,
        reserved: *mut c_void,
        adapter_addresses: *mut c_void,
        size_pointer: *mut u32,
    ) -> u32;
}

#[derive(Debug, Clone)]
pub struct Ipv4AddrEntry {
    pub addr: Ipv4Addr,
    pub dad_state: i32,
}

#[derive(Debug, Clone)]
pub struct NetAdapterInfo {
    pub friendly_name: String,
    pub pnp_instance_id: Option<String>,
    pub class_reg_subkey: Option<String>,
    pub if_index: u32,
    pub oper_status: u32,
    pub transmit_link_speed: Option<u64>,
    pub receive_link_speed: Option<u64>,
    pub ipv4_addrs: Vec<Ipv4AddrEntry>,
}

impl NetAdapterInfo {
    pub fn is_up(&self) -> bool {
        self.oper_status == IF_OPER_STATUS_UP
    }

    pub fn effective_link_speed(&self) -> Option<u64> {
        self.transmit_link_speed.or(self.receive_link_speed)
    }

    pub fn has_preferred_ip(&self, ip: Ipv4Addr) -> bool {
        self.ipv4_addrs
            .iter()
            .any(|a| a.addr == ip && a.dad_state == IP_DAD_STATE_PREFERRED)
    }

    pub fn has_ip(&self, ip: Ipv4Addr) -> bool {
        self.ipv4_addrs.iter().any(|a| a.addr == ip)
    }
}

fn lookup_net_class_info(guid: &str) -> (Option<String>, Option<String>) {
    let Ok(root) = RegKey::open_ro(HKEY_LOCAL_MACHINE, NET_CLASS_REG) else {
        return (None, None);
    };
    for sub in root.enum_subkeys() {
        if sub.len() != 4 || !sub.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let path = format!(r"{NET_CLASS_REG}\{sub}");
        let Ok(key) = RegKey::open_ro(HKEY_LOCAL_MACHINE, &path) else {
            continue;
        };
        if key
            .get_string("NetCfgInstanceId")
            .is_some_and(|id| id.eq_ignore_ascii_case(guid))
        {
            return (key.get_string("DeviceInstanceID"), Some(path));
        }
    }
    (None, None)
}

/// Enumerates all IPv4 network adapters via `GetAdaptersAddresses` (zero subprocesses).
pub fn list_ipv4_adapters() -> Result<Vec<NetAdapterInfo>> {
    let mut size: u32 = 32 * 1024;
    // Use `Vec<u64>` to guarantee 8-byte alignment for `IpAdapterAddressesLh`.
    let mut buf = vec![0u64; (size as usize).div_ceil(8)];
    let mut succeeded = false;

    for _ in 0..3 {
        // SAFETY: `buf` is 8-byte aligned and provides `size` writable bytes; `GetAdaptersAddresses` updates `size`.
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_INET,
                GAA_FLAG_INCLUDE_PREFIX,
                ptr::null_mut(),
                buf.as_mut_ptr().cast::<c_void>(),
                &mut size,
            )
        };
        if rc == ERROR_NO_DATA {
            return Ok(Vec::new());
        }
        if rc == ERROR_BUFFER_OVERFLOW {
            buf.resize((size as usize).div_ceil(8), 0);
            continue;
        }
        if rc != ERROR_SUCCESS {
            bail!("GetAdaptersAddresses failed (Win32 error {rc})");
        }
        succeeded = true;
        break;
    }
    if !succeeded {
        bail!("GetAdaptersAddresses exhausted buffer retries (needed {size} bytes)");
    }
    if (size as usize) < std::mem::size_of::<IpAdapterAddressesLh>() {
        return Ok(Vec::new());
    }

    let mut adapters = Vec::new();
    let mut cur = buf.as_ptr().cast::<IpAdapterAddressesLh>();
    while !cur.is_null() {
        // SAFETY: `cur` walks the 8-byte aligned linked list populated inside `buf`.
        let node = unsafe { &*cur };
        let guid = if node.adapter_name.is_null() {
            String::new()
        } else {
            // SAFETY: `adapter_name` is a NUL-terminated ASCII GUID string inside `buf`.
            unsafe { CStr::from_ptr(node.adapter_name) }.to_string_lossy().into_owned()
        };
        // SAFETY: `friendly_name` is a NUL-terminated UTF-16 string inside `buf`.
        let friendly_name = unsafe { from_wide_ptr(node.friendly_name) };
        let (pnp_instance_id, class_reg_subkey) = lookup_net_class_info(&guid);

        let mut ipv4_addrs = Vec::new();
        let mut uni = node.first_unicast_address;
        while !uni.is_null() {
            // SAFETY: `uni` walks the unicast list inside `buf`.
            let u = unsafe { &*uni };
            if !u.address.lp_sockaddr.is_null()
                && u.address.i_sockaddr_length >= std::mem::size_of::<SockAddrIn>() as i32
            {
                // SAFETY: Checked length >= `size_of::<SockAddrIn>()`.
                let sa = unsafe { &*u.address.lp_sockaddr };
                if u32::from(sa.sin_family) == AF_INET {
                    ipv4_addrs.push(Ipv4AddrEntry {
                        addr: Ipv4Addr::from(sa.sin_addr),
                        dad_state: u.dad_state,
                    });
                }
            }
            uni = u.next;
        }

        let norm = |v: u64| if v == u64::MAX { None } else { Some(v) };
        adapters.push(NetAdapterInfo {
            friendly_name,
            pnp_instance_id,
            class_reg_subkey,
            if_index: node.if_index,
            oper_status: node.oper_status,
            transmit_link_speed: norm(node.transmit_link_speed),
            receive_link_speed: norm(node.receive_link_speed),
            ipv4_addrs,
        });
        cur = node.next;
    }
    Ok(adapters)
}

/// Finds the Apple CDC-NCM (`VID_05AC` + `MI_02`) UsbNcm adapter.
pub fn find_apple_ncm_adapter(vid: u16, pid_filter: Option<u16>) -> Result<Option<NetAdapterInfo>> {
    let vid_tag = format!("VID_{vid:04X}");
    let pid_tag = pid_filter.map(|p| format!("PID_{p:04X}"));
    let mut candidate: Option<NetAdapterInfo> = None;
    for a in list_ipv4_adapters()? {
        let pnp = a.pnp_instance_id.as_deref().unwrap_or_default().to_ascii_uppercase();
        if !pnp.contains(&vid_tag) || !pnp.contains("MI_02") {
            continue;
        }
        if pid_tag.as_ref().is_some_and(|pt| !pnp.contains(pt)) {
            continue;
        }
        if a.is_up() {
            return Ok(Some(a));
        }
        if candidate.is_none() {
            candidate = Some(a);
        }
    }
    Ok(candidate)
}

/// Checks via Registry whether all present `USBNCM_OFFLOAD_KEYWORDS` on this adapter are set to `"0"`.
pub fn check_offloads_disabled(adapter: &NetAdapterInfo) -> Option<bool> {
    let key = RegKey::open_ro(HKEY_LOCAL_MACHINE, adapter.class_reg_subkey.as_deref()?).ok()?;
    let mut saw_any = false;
    for &kw in USBNCM_OFFLOAD_KEYWORDS {
        if let Some(val) = key.get_string(kw) {
            saw_any = true;
            if val.trim() != "0" {
                return Some(false);
            }
        }
    }
    Some(saw_any)
}

/// Applies static IPv4 (`gateway=none`) using `netsh` with numeric `ifIndex` (locale-independent).
pub fn configure_static_ip(if_index: u32, host_ip: Ipv4Addr, prefix_len: u8) -> Result<()> {
    let mask = Ipv4Addr::from(prefix_to_mask_u32(prefix_len));
    let (idx_arg, addr_arg, mask_arg) = (
        format!("name={if_index}"),
        format!("address={host_ip}"),
        format!("mask={mask}"),
    );
    let out = run_hidden_cmd(
        "netsh.exe",
        &[
            "interface", "ipv4", "set", "address", &idx_arg,
            "source=static", &addr_arg, &mask_arg, "gateway=none",
        ],
    )?;
    if !out.status.success() {
        bail!("netsh set address failed on ifIndex {if_index}: {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(())
}

/// Batches offload disabling, optional interface-scoped UDP 67 firewall rule, and adapter restart.
/// Passes dynamic values strictly via environment variables (immune to PowerShell quoting injection).
pub fn apply_offloads_fw_and_restart(friendly_name: &str, enable_dhcp_fw: bool, restart: bool) -> Result<()> {
    let kws_env = USBNCM_OFFLOAD_KEYWORDS.join(",");
    let script = concat!(
        "$ErrorActionPreference='Stop'; ",
        "$n=$env:IOS_USB_NCM_IFACE; $fw=$env:IOS_USB_NCM_FW; ",
        "foreach ($kw in ($env:IOS_USB_NCM_KWS -split ',')) { ",
        "  try { Set-NetAdapterAdvancedProperty -Name $n -RegistryKeyword $kw -RegistryValue 0 -NoRestart -ErrorAction Stop } catch {} ",
        "}; ",
        "if ($env:IOS_USB_NCM_ADD_FW -eq '1') { ",
        "  Remove-NetFirewallRule -DisplayName $fw -ErrorAction SilentlyContinue; ",
        "  New-NetFirewallRule -DisplayName $fw -Direction Inbound -Protocol UDP -LocalPort 67 -InterfaceAlias $n -Action Allow | Out-Null ",
        "}; ",
        "if ($env:IOS_USB_NCM_RESTART -eq '1') { Restart-NetAdapter -Name $n -Confirm:$false }"
    );
    let out = run_hidden_cmd_env(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", script],
        &[
            ("IOS_USB_NCM_IFACE", friendly_name),
            ("IOS_USB_NCM_FW", FW_RULE_NAME),
            ("IOS_USB_NCM_KWS", &kws_env),
            ("IOS_USB_NCM_ADD_FW", if enable_dhcp_fw { "1" } else { "0" }),
            ("IOS_USB_NCM_RESTART", if restart { "1" } else { "0" }),
        ],
    )?;
    if !out.status.success() {
        bail!("adapter offload/firewall/restart step failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(())
}

pub fn set_temp_dhcp_fw_rule(friendly_name: &str) -> Result<()> {
    let script = concat!(
        "Remove-NetFirewallRule -DisplayName $env:IOS_USB_NCM_FW -ErrorAction SilentlyContinue; ",
        "New-NetFirewallRule -DisplayName $env:IOS_USB_NCM_FW -Direction Inbound -Protocol UDP ",
        "-LocalPort 67 -InterfaceAlias $env:IOS_USB_NCM_IFACE -Action Allow | Out-Null"
    );
    let out = run_hidden_cmd_env(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", script],
        &[("IOS_USB_NCM_IFACE", friendly_name), ("IOS_USB_NCM_FW", FW_RULE_NAME)],
    )?;
    if !out.status.success() {
        bail!("failed to add temporary UDP 67 firewall rule: {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(())
}

pub fn remove_temp_dhcp_fw_rule() {
    let script = "Remove-NetFirewallRule -DisplayName $env:IOS_USB_NCM_FW -ErrorAction SilentlyContinue";
    let _ = run_hidden_cmd_env(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", script],
        &[("IOS_USB_NCM_FW", FW_RULE_NAME)],
    );
}

pub fn wait_for_dad_preferred(
    if_index: u32,
    host_ip: Ipv4Addr,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> Result<bool> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            bail!("DAD wait cancelled");
        }
        let adapters = list_ipv4_adapters().context("failed to poll adapter DAD state")?;
        if adapters.into_iter().any(|a| a.if_index == if_index && a.has_preferred_ip(host_ip)) {
            return Ok(true);
        }
        thread::sleep(Duration::from_millis(250));
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_adapters_addresses_returns_adapters_without_subprocesses() {
        let list = list_ipv4_adapters().expect("GetAdaptersAddresses should succeed");
        assert!(!list.is_empty(), "expected at least one IPv4 adapter on host");
    }
}
