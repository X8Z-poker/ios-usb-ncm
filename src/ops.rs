//! Core link orchestration for `connect`, read-only `status`, and zero-UAC `ensure`.
//!
//! Inputs: `Config`, `ConnectOptions`, `EnsureOptions`, and optional service stop flag.
//! Outputs: `LinkStatus` snapshots (persisted to `%ProgramData%` only by elevated callers / service).
//! Invariants: `run_status` is strictly read-only and zero-subprocess; `OriginalConfigurationValue`
//! is always restored to the safe index via RAII drop guard.

use crate::config::{Config, SERVICE_NAME, TOOL_VERSION, load_config, state_path};
use crate::dhcp::{DhcpConfig, serve_once};
use crate::libusb0::{LibUsb0, MODE_CDC_NCM};
use crate::ops_setup::is_device_setup_done;
use crate::scm;
use crate::state::{
    DeviceStatus, LinkState, LinkStatus, SCHEMA_VERSION, now_unix_secs, read_state,
    write_state_atomic,
};
use crate::win_net::{
    PingResult, apply_offloads_fw_and_restart, check_offloads_disabled, configure_static_ip,
    find_apple_ncm_adapter, icmp_ping, remove_temp_dhcp_fw_rule, wait_for_dad_preferred,
};
use crate::win_pnp::{
    find_apple_ptp_instances, find_apple_usb_devices, pnp_device_status, pnputil_disable,
    pnputil_restart, stop_apple_mobile_device_process,
};
use crate::win_reg::{HKEY_LOCAL_MACHINE, RegKey};
use crate::win_sys::{is_elevated, signal_wake_event};
use anyhow::{Result, anyhow, bail};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct ConnectOptions {
    pub pid: Option<u16>,
    pub safe_index: Option<u32>,
    pub ncm_index: Option<u32>,
    pub dhcp_timeout_secs: u64,
    pub keep_fw_rule_for_service: bool,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            pid: None,
            safe_index: None,
            ncm_index: None,
            dhcp_timeout_secs: 25,
            keep_fw_rule_for_service: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct EnsureOptions {
    pub timeout_secs: u64,
}

struct SafeConfigGuard {
    instance_id: String,
    safe_idx: u32,
    armed: bool,
}

impl Drop for SafeConfigGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = set_usb_cfg(&self.instance_id, self.safe_idx, 0);
        }
    }
}

struct TempFwGuard {
    armed: bool,
}

impl Drop for TempFwGuard {
    fn drop(&mut self) {
        if self.armed {
            remove_temp_dhcp_fw_rule();
        }
    }
}

pub fn set_usb_cfg(instance_id: &str, orig: u32, alt: u32) -> Result<()> {
    let subkey = format!(r"SYSTEM\CurrentControlSet\Enum\{instance_id}\Device Parameters");
    let key = RegKey::create_rw(HKEY_LOCAL_MACHINE, &subkey)?;
    key.set_dword("OriginalConfigurationValue", orig)?;
    key.set_dword("AltConfigurationValue", alt)?;
    Ok(())
}

pub fn wait_pnp_ok(instance_id: &str, timeout: Duration, cancel: Option<&AtomicBool>) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return false;
        }
        let (present, ok, _) = pnp_device_status(instance_id);
        if present && ok {
            return true;
        }
        thread::sleep(Duration::from_millis(500));
    }
    false
}

fn disable_apple_ptp(vid: u16, pid: Option<u16>) {
    for (inst, ok, _) in find_apple_ptp_instances(vid, pid, true) {
        if ok {
            let _ = pnputil_disable(&inst);
        }
    }
}

/// Switches the connected iOS/iPadOS device into USB CDC-NCM mode, disables broken offloads,
/// configures static IPv4, leases `device_ip` via mini DHCP, and verifies ICMP reachability.
pub fn run_connect(opts: &ConnectOptions, cancel: Option<&AtomicBool>) -> Result<LinkStatus> {
    if !is_elevated() {
        bail!("`connect` requires Administrator privileges.");
    }
    let mut cfg = load_config()?;
    if let Some(pid) = opts.pid {
        cfg.pid = Some(pid);
    }
    if let Some(safe_idx) = opts.safe_index {
        cfg.safe_config_index = safe_idx;
    }
    if let Some(ncm_idx) = opts.ncm_index {
        cfg.ncm_config_index = ncm_idx;
    }
    cfg.validate()?;

    let host_ip = cfg.host_ipv4()?;
    let device_ip = cfg.device_ipv4()?;
    let devices = find_apple_usb_devices(cfg.vid, cfg.pid, true);
    let dev = devices
        .first()
        .ok_or_else(|| anyhow!("No connected Apple USB device (VID_{:04X}) found.", cfg.vid))?;

    let mut adapter = find_apple_ncm_adapter(cfg.vid, Some(dev.pid))?;
    let needs_mode_switch = match &adapter {
        Some(a) if a.is_up() && a.effective_link_speed().unwrap_or(0) > 0 => false,
        Some(a) if a.is_up() => {
            if a.has_ip(host_ip) && icmp_ping(device_ip, 2, 400).reachable {
                false
            } else {
                let _ = apply_offloads_fw_and_restart(&a.friendly_name, false, true);
                thread::sleep(Duration::from_secs(3));
                adapter = find_apple_ncm_adapter(cfg.vid, Some(dev.pid))?;
                !adapter.as_ref().is_some_and(|x| {
                    x.is_up()
                        && (x.effective_link_speed().unwrap_or(0) > 0
                            || (x.has_ip(host_ip) && icmp_ping(device_ip, 2, 400).reachable))
                })
            }
        }
        _ => true,
    };

    if needs_mode_switch {
        stop_apple_mobile_device_process();
        thread::sleep(Duration::from_millis(400));
        set_usb_cfg(&dev.instance_id, cfg.safe_config_index, 0)?;
        pnputil_restart(&dev.instance_id)?;
        let _ = wait_pnp_ok(&dev.instance_id, Duration::from_secs(25), cancel);
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            bail!("connect cancelled");
        }
        thread::sleep(Duration::from_secs(2));
        if cfg.disable_ptp {
            disable_apple_ptp(cfg.vid, Some(dev.pid));
        }

        let libusb = LibUsb0::load(None)?;
        let mut dev_info = None;
        for _ in 0..12 {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                bail!("connect cancelled");
            }
            if let Ok((info, _mode)) = libusb.get_apple_mode(dev.vid, Some(dev.pid)) {
                dev_info = Some(info);
                break;
            }
            thread::sleep(Duration::from_secs(1));
        }
        let dev_info = dev_info.ok_or_else(|| {
            anyhow!("Device not reachable through libusb0 filter. Run `ios-usb-ncm setup` first.")
        })?;

        let ncm_idx = dev_info
            .find_ncm_config()
            .map(|(idx, _)| idx)
            .unwrap_or(cfg.ncm_config_index);

        let mut cfg_guard = SafeConfigGuard {
            instance_id: dev.instance_id.clone(),
            safe_idx: cfg.safe_config_index,
            armed: true,
        };
        set_usb_cfg(&dev.instance_id, ncm_idx, cfg.safe_config_index)?;
        libusb.set_apple_mode(dev.vid, Some(dev.pid), MODE_CDC_NCM)?;

        adapter = None;
        for _ in 0..30 {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                bail!("connect cancelled");
            }
            if let Ok(Some(a)) = find_apple_ncm_adapter(cfg.vid, Some(dev.pid))
                && a.is_up()
            {
                adapter = Some(a);
                break;
            }
            thread::sleep(Duration::from_secs(1));
        }
        let _ = adapter
            .as_ref()
            .ok_or_else(|| anyhow!("MI_02 UsbNcm adapter did not come Up after SET_MODE 3"))?;
        if cfg.disable_ptp {
            disable_apple_ptp(cfg.vid, Some(dev.pid));
        }
        set_usb_cfg(&dev.instance_id, cfg.safe_config_index, 0)?;
        cfg_guard.armed = false;
    }

    let adapter = adapter.ok_or_else(|| anyhow!("MI_02 UsbNcm adapter unavailable"))?;
    let mut fw_guard = TempFwGuard {
        armed: !opts.keep_fw_rule_for_service,
    };

    configure_static_ip(adapter.if_index, host_ip, cfg.prefix_len)?;
    apply_offloads_fw_and_restart(&adapter.friendly_name, true, true)?;
    let _ = wait_for_dad_preferred(adapter.if_index, host_ip, Duration::from_secs(8), cancel)?;

    let dhcp_cfg = DhcpConfig::from_app_config(&cfg)?;
    let _ = serve_once(&dhcp_cfg, Duration::from_secs(opts.dhcp_timeout_secs), cancel);
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        fw_guard.armed = true;
        drop(fw_guard);
        bail!("connect cancelled");
    }

    if opts.keep_fw_rule_for_service {
        fw_guard.armed = false;
    }
    drop(fw_guard);

    let _ = icmp_ping(device_ip, 3, 1000);
    let st = run_status_with_service_flags(&cfg, Some(true), Some(false));
    let _ = write_state_atomic(&state_path(), &st);
    Ok(st)
}

/// Strictly read-only, zero-subprocess inspection of USB, adapter, offloads, ICMP, and SCM status.
pub fn run_status(cfg: &Config) -> LinkStatus {
    run_status_with_service_flags(cfg, None, None)
}

/// Read-only status builder with optional authoritative service session flags (`active`, `paused`).
pub fn run_status_with_service_flags(
    cfg: &Config,
    service_active_override: Option<bool>,
    service_paused_override: Option<bool>,
) -> LinkStatus {
    let devices = find_apple_usb_devices(cfg.vid, cfg.pid, true);
    let dev = devices.first();
    let pid_hint = dev.map(|d| d.pid).or(cfg.pid);
    let adapter = find_apple_ncm_adapter(cfg.vid, pid_hint).ok().flatten();
    let svc = scm::query_service_status(SERVICE_NAME);

    let host_ip = cfg.host_ipv4().ok();
    let device_ip = cfg.device_ipv4().ok();

    let (adapter_name, link_speed_bps, offloads_disabled, is_up, has_host_ip) = match &adapter {
        Some(a) => (
            Some(a.friendly_name.clone()),
            a.effective_link_speed(),
            check_offloads_disabled(a),
            a.is_up(),
            host_ip.is_some_and(|ip| a.has_ip(ip)),
        ),
        None => (None, None, None, false, false),
    };

    let ping = if is_up && has_host_ip {
        device_ip
            .map(|ip| icmp_ping(ip, 2, 500))
            .unwrap_or(PingResult { reachable: false, rtt_ms: None })
    } else {
        PingResult { reachable: false, rtt_ms: None }
    };

    let link_state = if is_up && has_host_ip && ping.reachable {
        LinkState::Ready
    } else if is_up {
        LinkState::DegradedZeroSpeed
    } else if let Some(d) = dev {
        if is_device_setup_done(d) {
            LinkState::Disconnected
        } else {
            LinkState::SetupRequired
        }
    } else {
        LinkState::Disconnected
    };

    let (service_active, service_paused) = if !svc.running {
        (false, false)
    } else {
        let persisted = if service_active_override.is_none() || service_paused_override.is_none() {
            read_state(&state_path())
        } else {
            None
        };
        let active = service_active_override
            .or_else(|| persisted.as_ref().map(|s| s.service_active))
            .unwrap_or(link_state == LinkState::Ready);
        let paused = service_paused_override
            .or_else(|| persisted.as_ref().map(|s| s.service_paused))
            .unwrap_or(false);
        (active, paused)
    };

    LinkStatus {
        schema_version: SCHEMA_VERSION,
        tool_version: TOOL_VERSION.to_string(),
        link_state,
        host_ip: cfg.host_ip.clone(),
        device_ip: cfg.device_ip.clone(),
        prefix_len: cfg.prefix_len,
        adapter_name,
        link_speed_bps,
        offloads_disabled,
        service_installed: svc.installed,
        service_running: svc.running,
        service_mode: cfg.service_mode,
        service_active,
        service_paused,
        device: DeviceStatus {
            vid: dev.map(|d| format!("{:04X}", d.vid)),
            pid: dev.map(|d| format!("{:04X}", d.pid)),
            instance_id: dev.map(|d| d.instance_id.clone()),
            usb_mode: if is_up { Some(3) } else { None },
            reachable: ping.reachable,
            rtt_ms: ping.rtt_ms,
        },
        updated_at_unix: now_unix_secs(),
    }
}

/// Ensures the link is ready: <5 ms fast path if already up (and service unpaused/active),
/// zero-UAC wake event if service runs.
pub fn run_ensure(opts: &EnsureOptions) -> Result<LinkStatus> {
    let cfg = load_config()?;
    let st = run_status(&cfg);
    if st.link_state == LinkState::Ready
        && st.device.reachable
        && (!st.service_running || (st.service_active && !st.service_paused))
    {
        return Ok(st);
    }

    if st.service_running {
        if !signal_wake_event()? {
            bail!("Service reports running, but wake event was not found.");
        }
        let deadline = Instant::now() + Duration::from_secs(opts.timeout_secs);
        while Instant::now() < deadline {
            thread::sleep(Duration::from_millis(400));
            let cur = run_status(&cfg);
            if cur.link_state == LinkState::Ready
                && cur.device.reachable
                && cur.service_active
                && !cur.service_paused
            {
                return Ok(cur);
            }
        }
        let final_st = run_status(&cfg);
        bail!(
            "Timed out after {}s waiting for service to bring link ready (state={}, active={}, paused={})",
            opts.timeout_secs,
            final_st.link_state.as_str(),
            final_st.service_active,
            final_st.service_paused
        );
    }

    if is_elevated() {
        let cur = run_connect(&ConnectOptions::default(), None)?;
        if cur.link_state == LinkState::Ready {
            return Ok(cur);
        }
        bail!(
            "Connect finished but link state is '{}' (device reachable: {})",
            cur.link_state.as_str(),
            cur.device.reachable
        );
    }

    bail!(
        "Link is '{}', and the `{SERVICE_NAME}` auto-reconnect service is not running. \
         Run `ios-usb-ncm install-service` once as Administrator for zero-UAC reconnect, \
         or run `ios-usb-ncm connect` as Administrator.",
        st.link_state.as_str()
    )
}
