//! Native `cfgmgr32.dll` PnP device discovery, offline phantom inspection, and `pnputil` helpers.
//!
//! Inputs: USB VID/PID filters and PnP instance IDs.
//! Outputs: present/offline Apple USB and PTP nodes, non-Apple `libusb0` usage checks, and PnP actions.
//! Invariants: read-only enumeration uses zero subprocesses; phantom mode detects offline disabled PTP.

use crate::config::PREFERRED_IPAD_PID;
use crate::win_reg::{HKEY_LOCAL_MACHINE, RegKey};
use crate::win_sys::{run_hidden_cmd, to_wide_null};
use anyhow::{Result, bail};

const CM_LOCATE_DEVNODE_NORMAL: u32 = 0x0000_0000;
const CM_LOCATE_DEVNODE_PHANTOM: u32 = 0x0000_0001;
const DN_STARTED: u32 = 0x0000_0008;
pub const CM_PROB_DISABLED: u32 = 22;
const CONFIGFLAG_DISABLED: u32 = 0x0000_0001;

#[link(name = "cfgmgr32")]
unsafe extern "system" {
    fn CM_Locate_DevNodeW(pdn_dev_inst: *mut u32, p_device_id: *const u16, ul_flags: u32) -> u32;
    fn CM_Get_DevNode_Status(
        pul_status: *mut u32,
        pul_problem_number: *mut u32,
        dn_dev_inst: u32,
        ul_flags: u32,
    ) -> u32;
}

/// Checks PnP presence and status via `cfgmgr32.dll` (`< 0.1 ms`, zero subprocesses).
pub fn pnp_device_status(instance_id: &str) -> (bool, bool, u32) {
    pnp_device_status_with_flags(instance_id, false)
}

/// Queries a PnP node, optionally including offline phantom nodes (`CM_LOCATE_DEVNODE_PHANTOM`).
pub fn pnp_device_status_with_flags(instance_id: &str, include_phantom: bool) -> (bool, bool, u32) {
    let wide = to_wide_null(instance_id);
    let mut dev_inst = 0u32;
    let flags = if include_phantom {
        CM_LOCATE_DEVNODE_PHANTOM
    } else {
        CM_LOCATE_DEVNODE_NORMAL
    };
    // SAFETY: `wide` is NUL-terminated UTF-16 and `dev_inst` is a valid out-pointer.
    if unsafe { CM_Locate_DevNodeW(&mut dev_inst, wide.as_ptr(), flags) } != 0 {
        return (false, false, 0);
    }
    let mut status = 0u32;
    let mut problem = 0u32;
    // SAFETY: `dev_inst` was returned by `CM_Locate_DevNodeW`.
    if unsafe { CM_Get_DevNode_Status(&mut status, &mut problem, dev_inst, 0) } != 0 {
        return (true, false, 0);
    }
    (true, (status & DN_STARTED) != 0 && problem == 0, problem)
}

#[derive(Debug, Clone)]
pub struct AppleUsbDevice {
    pub vid: u16,
    pub pid: u16,
    pub hw_id: String,
    pub instance_id: String,
}

/// Enumerates composite Apple USB devices (`USB\VID_05AC&PID_XXXX\<serial>`) via Registry + `cfgmgr32`.
pub fn find_apple_usb_devices(
    vid: u16,
    pid_filter: Option<u16>,
    present_only: bool,
) -> Vec<AppleUsbDevice> {
    let prefix = format!("VID_{vid:04X}&PID_");
    let Ok(usb_root) = RegKey::open_ro(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Enum\USB")
    else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for hw in usb_root.enum_subkeys() {
        let upper = hw.to_ascii_uppercase();
        if !upper.starts_with(&prefix) || upper.contains("&MI_") {
            continue;
        }
        let Some(pid_hex) = upper[prefix.len()..].split('&').next() else {
            continue;
        };
        let Ok(pid) = u16::from_str_radix(pid_hex, 16) else {
            continue;
        };
        if pid_filter.is_some_and(|w| pid != w) {
            continue;
        }
        let Ok(hw_key) = RegKey::open_ro(
            HKEY_LOCAL_MACHINE,
            &format!(r"SYSTEM\CurrentControlSet\Enum\USB\{hw}"),
        ) else {
            continue;
        };
        for inst in hw_key.enum_subkeys() {
            if inst.contains('&') {
                continue;
            }
            let instance_id = format!(r"USB\{hw}\{inst}");
            let (present, _, _) = pnp_device_status(&instance_id);
            if present_only && !present {
                continue;
            }
            found.push(AppleUsbDevice {
                vid,
                pid,
                hw_id: format!(r"USB\VID_{vid:04X}&PID_{pid:04X}"),
                instance_id,
            });
        }
    }
    found.sort_by_key(|d| (d.pid != PREFERRED_IPAD_PID, d.pid, d.instance_id.clone()));
    found
}

/// Finds Apple PTP (`MI_00`, WPD class) child PnP instance IDs.
/// When `present_only == false`, also detects offline disabled devices via `CM_LOCATE_DEVNODE_PHANTOM`
/// and the `ConfigFlags` registry bit (`CONFIGFLAG_DISABLED`).
pub fn find_apple_ptp_instances(
    vid: u16,
    pid_filter: Option<u16>,
    present_only: bool,
) -> Vec<(String, bool, bool)> {
    let prefix = format!("VID_{vid:04X}&PID_");
    let Ok(usb_root) = RegKey::open_ro(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Enum\USB")
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for hw in usb_root.enum_subkeys() {
        let upper = hw.to_ascii_uppercase();
        if !upper.starts_with(&prefix) || !upper.contains("MI_00") {
            continue;
        }
        if let Some(w) = pid_filter
            && !upper.contains(&format!("PID_{w:04X}"))
        {
            continue;
        }
        let hw_sub = format!(r"SYSTEM\CurrentControlSet\Enum\USB\{hw}");
        let Ok(hw_key) = RegKey::open_ro(HKEY_LOCAL_MACHINE, &hw_sub) else {
            continue;
        };
        for inst in hw_key.enum_subkeys() {
            let Ok(inst_key) = RegKey::open_ro(HKEY_LOCAL_MACHINE, &format!(r"{hw_sub}\{inst}"))
            else {
                continue;
            };
            if !inst_key
                .get_string("Class")
                .unwrap_or_default()
                .eq_ignore_ascii_case("WPD")
            {
                continue;
            }
            let instance_id = format!(r"USB\{hw}\{inst}");
            let (found, ok, problem) = pnp_device_status_with_flags(&instance_id, !present_only);
            if present_only && !found {
                continue;
            }
            let reg_disabled = inst_key
                .get_dword("ConfigFlags")
                .is_some_and(|f| (f & CONFIGFLAG_DISABLED) != 0);
            let is_disabled = problem == CM_PROB_DISABLED || reg_disabled;
            out.push((instance_id, ok, is_disabled));
        }
    }
    out
}

/// Returns true if any non-Apple USB device under `HKLM\SYSTEM\CurrentControlSet\Enum\USB`
/// references `libusb0` in its `UpperFilters`, so `uninstall` avoids breaking unrelated devices.
pub fn any_non_apple_uses_libusb0(apple_vid: u16) -> bool {
    let apple_prefix = format!("VID_{apple_vid:04X}&");
    let Ok(usb_root) = RegKey::open_ro(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Enum\USB")
    else {
        return false;
    };
    for hw in usb_root.enum_subkeys() {
        if hw.to_ascii_uppercase().starts_with(&apple_prefix) {
            continue;
        }
        let hw_sub = format!(r"SYSTEM\CurrentControlSet\Enum\USB\{hw}");
        let Ok(hw_key) = RegKey::open_ro(HKEY_LOCAL_MACHINE, &hw_sub) else {
            continue;
        };
        for inst in hw_key.enum_subkeys() {
            let Ok(inst_key) = RegKey::open_ro(HKEY_LOCAL_MACHINE, &format!(r"{hw_sub}\{inst}"))
            else {
                continue;
            };
            if inst_key
                .get_multi_sz("UpperFilters")
                .is_some_and(|v| v.iter().any(|s| s.eq_ignore_ascii_case("libusb0")))
            {
                return true;
            }
        }
    }
    false
}

pub fn stop_apple_mobile_device_process() {
    let _ = run_hidden_cmd("taskkill.exe", &["/F", "/IM", "AppleMobileDeviceProcess.exe"]);
}

pub fn pnputil_restart(instance_id: &str) -> Result<()> {
    let out = run_hidden_cmd("pnputil.exe", &["/restart-device", instance_id])?;
    if !out.status.success() {
        bail!(
            "pnputil /restart-device {instance_id} failed: {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

pub fn pnputil_disable(instance_id: &str) -> Result<()> {
    let _ = run_hidden_cmd("pnputil.exe", &["/disable-device", instance_id])?;
    Ok(())
}

pub fn pnputil_enable(instance_id: &str) -> Result<()> {
    let _ = run_hidden_cmd("pnputil.exe", &["/enable-device", instance_id])?;
    Ok(())
}
