//! One-time `setup` (libusb-win32 download/verify + scoped filter + DACL hardening) and `uninstall`.
//!
//! Inputs: `SetupOptions`, optional `--libusb-dir`, and Apple USB device presence.
//! Outputs: verified `%ProgramData%\ios-usb-ncm\libusb0.dll`, hardened ACLs, or full scoped rollback.
//! Invariants: `libusb-win32` archive + all 3 extracted binaries are SHA-256 and Authenticode verified;
//! zero LGPL files are bundled in the repository; `uninstall` never disrupts non-Apple `libusb0` devices.

use crate::config::{
    LIBUSB_ZIP_ROOT_DIR, LIBUSB_ZIP_SHA256, LIBUSB_ZIP_URL, ServiceMode, data_dir,
    expected_libusb_hashes, libusb_arch_dir, libusb_dir, libusb_dll_path, load_config,
    save_config, state_path,
};
use crate::ops::{run_status, set_usb_cfg, wait_pnp_ok};
use crate::scm;
use crate::sha256::sha256_file;
use crate::state::{LinkStatus, write_state_atomic};
use crate::win_net::remove_temp_dhcp_fw_rule;
use crate::win_pnp::{
    AppleUsbDevice, any_non_apple_uses_libusb0, find_apple_ptp_instances, find_apple_usb_devices,
    pnputil_enable, pnputil_restart, stop_apple_mobile_device_process,
};
use crate::win_reg::{HKEY_LOCAL_MACHINE, RegKey, service_key_exists};
use crate::win_sys::{harden_data_dir_dacl, is_elevated, run_hidden_cmd, run_hidden_cmd_env};
use anyhow::{Context, Result, anyhow, bail};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone, Default)]
pub struct SetupOptions {
    pub pid: Option<u16>,
    pub libusb_source_dir: Option<PathBuf>,
    pub install_service: bool,
    pub service_mode: Option<ServiceMode>,
}

struct TempCleanupGuard {
    zip_path: PathBuf,
    ext_dir: PathBuf,
}

impl Drop for TempCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.zip_path);
        let _ = fs::remove_dir_all(&self.ext_dir);
    }
}

/// Checks whether a connected Apple USB device has `libusb0` filter + `EnumeratorClass = 02 00 00`.
pub fn is_device_setup_done(dev: &AppleUsbDevice) -> bool {
    if !service_key_exists("libusb0") {
        return false;
    }
    let enum_sub = format!(r"SYSTEM\CurrentControlSet\Enum\{}", dev.instance_id);
    let Ok(enum_key) = RegKey::open_ro(HKEY_LOCAL_MACHINE, &enum_sub) else {
        return false;
    };
    let has_filter = enum_key
        .get_multi_sz("UpperFilters")
        .is_some_and(|list| list.iter().any(|f| f.eq_ignore_ascii_case("libusb0")));
    if !has_filter {
        return false;
    }
    let Some(drv) = enum_key.get_string("Driver") else {
        return false;
    };
    let sw_sub = format!(r"SYSTEM\CurrentControlSet\Control\Class\{drv}");
    RegKey::open_ro(HKEY_LOCAL_MACHINE, &sw_sub)
        .ok()
        .and_then(|k| k.get_binary("EnumeratorClass"))
        .is_some_and(|b| b.as_slice() == [0x02, 0x00, 0x00])
}

fn verify_libusb_catalog(tools_dir: &Path) -> Result<()> {
    let cat = tools_dir.join("bin").join("libusb0.cat");
    if !cat.is_file() {
        bail!("libusb0.cat not found at {}", cat.display());
    }
    let cat_str = cat.to_string_lossy().into_owned();
    let out = run_hidden_cmd_env(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-AuthenticodeSignature -LiteralPath $env:IOS_USB_NCM_CAT).Status",
        ],
        &[("IOS_USB_NCM_CAT", &cat_str)],
    )?;
    let status = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if status != "Valid" {
        bail!(
            "Authenticode signature verification failed for {} (status: '{status}')",
            cat.display()
        );
    }
    Ok(())
}

fn verify_libusb_binaries(tools_dir: &Path) -> Result<()> {
    let arch_dir = tools_dir.join("bin").join(libusb_arch_dir());
    let hashes = expected_libusb_hashes();
    for (name, expected) in [
        ("libusb0.dll", hashes.dll_sha256),
        ("libusb0.sys", hashes.sys_sha256),
        ("install-filter.exe", hashes.install_filter_sha256),
    ] {
        let p = arch_dir.join(name);
        if !p.is_file() {
            bail!("missing expected libusb-win32 binary: {}", p.display());
        }
        let actual = sha256_file(&p)?;
        if actual != expected {
            bail!(
                "SHA-256 mismatch for {}: expected {expected}, got {actual}",
                p.display()
            );
        }
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let dst_path = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path)?;
        } else {
            fs::copy(entry.path(), dst_path)?;
        }
    }
    Ok(())
}

fn stage_verified_libusb_from_dir(src_dir: &Path, dst_dir: &Path) -> Result<()> {
    verify_libusb_catalog(src_dir)?;
    verify_libusb_binaries(src_dir)?;

    let arch = libusb_arch_dir();
    let dst_bin = dst_dir.join("bin");
    let dst_arch = dst_bin.join(arch);
    fs::create_dir_all(&dst_arch)?;
    fs::copy(src_dir.join("bin").join("libusb0.cat"), dst_bin.join("libusb0.cat"))
        .context("failed to stage libusb0.cat into hardened ProgramData")?;
    for name in ["libusb0.dll", "libusb0.sys", "install-filter.exe"] {
        fs::copy(src_dir.join("bin").join(arch).join(name), dst_arch.join(name))
            .with_context(|| format!("failed to stage {name} into hardened ProgramData"))?;
    }
    Ok(())
}

fn ensure_libusb_tools(custom_dir: Option<&Path>) -> Result<PathBuf> {
    let arch = libusb_arch_dir();
    let target_dir = libusb_dir();
    if let Some(dir) = custom_dir {
        stage_verified_libusb_from_dir(dir, &target_dir)?;
    } else if verify_libusb_binaries(&target_dir).is_err() {
        let pid = std::process::id();
        let tmp_dir = std::env::temp_dir();
        let guard = TempCleanupGuard {
            zip_path: tmp_dir.join(format!("libusb-win32-1.4.0.2-{pid}.zip")),
            ext_dir: tmp_dir.join(format!("libusb-win32-extract-{pid}")),
        };
        if guard.ext_dir.exists() {
            let _ = fs::remove_dir_all(&guard.ext_dir);
        }
        fs::create_dir_all(&guard.ext_dir)?;

        let zip_str = guard.zip_path.to_string_lossy().into_owned();
        let out = run_hidden_cmd(
            "curl.exe",
            &["-fsSL", "--retry", "2", "-o", &zip_str, LIBUSB_ZIP_URL],
        )?;
        if !out.status.success() {
            bail!(
                "failed to download libusb-win32 archive: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        let actual_sha = sha256_file(&guard.zip_path)?;
        if actual_sha != LIBUSB_ZIP_SHA256 {
            bail!("libusb-win32 SHA-256 mismatch: expected {LIBUSB_ZIP_SHA256}, got {actual_sha}");
        }

        let ext_str = guard.ext_dir.to_string_lossy().into_owned();
        let tar_out = run_hidden_cmd("tar.exe", &["-xf", &zip_str, "-C", &ext_str])?;
        if !tar_out.status.success() {
            bail!("tar.exe failed to extract libusb-win32 archive");
        }

        let extracted_root = guard.ext_dir.join(LIBUSB_ZIP_ROOT_DIR);
        verify_libusb_binaries(&extracted_root)?;
        if target_dir.exists() {
            let _ = fs::remove_dir_all(&target_dir);
        }
        if fs::rename(&extracted_root, &target_dir).is_err() {
            copy_dir_recursive(&extracted_root, &target_dir)?;
        }
    }

    // Re-verify strictly inside the hardened `%ProgramData%\ios-usb-ncm\libusb-win32` directory
    // before executing `install-filter.exe` or copying `libusb0.{dll,sys}` (zero TOCTOU).
    verify_libusb_catalog(&target_dir)?;
    verify_libusb_binaries(&target_dir)?;
    let dst_dll = libusb_dll_path();
    fs::copy(target_dir.join("bin").join(arch).join("libusb0.dll"), &dst_dll)
        .context("failed to copy libusb0.dll to ProgramData")?;
    Ok(target_dir)
}

/// Performs one-time elevated setup scoped strictly to the detected Apple USB device.
pub fn run_setup(opts: &SetupOptions) -> Result<LinkStatus> {
    if !is_elevated() {
        bail!("`setup` requires Administrator privileges.");
    }
    harden_data_dir_dacl(&data_dir())?;

    let mut cfg = load_config()?;
    let pid_filter = opts.pid.or(cfg.pid);
    let tools_dir = ensure_libusb_tools(opts.libusb_source_dir.as_deref())?;
    let arch = libusb_arch_dir();

    let devices = find_apple_usb_devices(cfg.vid, pid_filter, true);
    let dev = devices.first().ok_or_else(|| {
        anyhow!(
            "No connected Apple USB device (VID_{:04X}) found. Connect your iPhone/iPad via USB and unlock it.",
            cfg.vid
        )
    })?;

    stop_apple_mobile_device_process();
    thread::sleep(Duration::from_millis(400));

    let enum_sub = format!(r"SYSTEM\CurrentControlSet\Enum\{}", dev.instance_id);
    let needs_filter = !service_key_exists("libusb0")
        || !RegKey::open_ro(HKEY_LOCAL_MACHINE, &enum_sub)
            .ok()
            .and_then(|k| k.get_multi_sz("UpperFilters"))
            .is_some_and(|v| v.iter().any(|s| s.eq_ignore_ascii_case("libusb0")));

    if needs_filter {
        let exe = tools_dir.join("bin").join(arch).join("install-filter.exe");
        let dev_arg = format!("--device={}", dev.hw_id);
        let out = run_hidden_cmd(&exe.to_string_lossy(), &["install", &dev_arg])?;
        if !out.status.success() {
            bail!(
                "install-filter.exe failed for {}: {}",
                dev.hw_id,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    let sysroot = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let sys_dst = sysroot.join("System32").join("drivers").join("libusb0.sys");
    if !sys_dst.is_file() || !scm::query_service_status("libusb0").running {
        fs::copy(tools_dir.join("bin").join(arch).join("libusb0.sys"), &sys_dst)
            .context("failed to copy libusb0.sys into System32\\drivers")?;
        let _ = scm::start_named_service("libusb0");
    }

    let enum_key = RegKey::open_rw(HKEY_LOCAL_MACHINE, &enum_sub)?;
    let drv = enum_key
        .get_string("Driver")
        .ok_or_else(|| anyhow!("Driver registry value missing on {enum_sub}; cannot set EnumeratorClass"))?;
    let sw_sub = format!(r"SYSTEM\CurrentControlSet\Control\Class\{drv}");
    RegKey::open_rw(HKEY_LOCAL_MACHINE, &sw_sub)?
        .set_binary("EnumeratorClass", &[0x02, 0x00, 0x00])?;

    if let Some(lf) = enum_key.get_multi_sz("LowerFilters")
        && lf.iter().any(|s| s.eq_ignore_ascii_case("AppleLowerFilter"))
    {
        let rest: Vec<String> = lf
            .into_iter()
            .filter(|s| !s.eq_ignore_ascii_case("AppleLowerFilter"))
            .collect();
        if rest.is_empty() {
            enum_key.delete_value("LowerFilters")?;
        } else {
            enum_key.set_multi_sz("LowerFilters", &rest)?;
        }
    }

    set_usb_cfg(&dev.instance_id, cfg.safe_config_index, 0)?;
    pnputil_restart(&dev.instance_id)?;
    let _ = wait_pnp_ok(&dev.instance_id, Duration::from_secs(25), None);

    cfg.pid = Some(dev.pid);
    if let Some(mode) = opts.service_mode {
        cfg.service_mode = mode;
    }
    save_config(&cfg)?;
    harden_data_dir_dacl(&data_dir())?;

    if opts.install_service {
        scm::install_service(None, opts.service_mode, true)?;
    }
    let st = run_status(&cfg);
    let _ = write_state_atomic(&state_path(), &st);
    Ok(st)
}

/// Cleanly reverts Apple USB CDC-NCM changes back to stock Windows + iTunes without disturbing
/// any unrelated non-Apple USB devices that also rely on `libusb0`.
pub fn run_uninstall(keep_data: bool) -> Result<()> {
    if !is_elevated() {
        bail!("`uninstall` requires Administrator privileges.");
    }
    let cfg = load_config().unwrap_or_default();

    let _ = scm::uninstall_service();
    remove_temp_dhcp_fw_rule();
    stop_apple_mobile_device_process();

    let has_apple_lower = service_key_exists("AppleLowerFilter");
    let apple_devs = find_apple_usb_devices(cfg.vid, None, false);
    let mut apple_hw_ids = BTreeSet::new();

    for dev in &apple_devs {
        apple_hw_ids.insert(dev.hw_id.clone());
        let enum_sub = format!(r"SYSTEM\CurrentControlSet\Enum\{}", dev.instance_id);
        if let Ok(key) = RegKey::open_rw(HKEY_LOCAL_MACHINE, &enum_sub) {
            if let Some(uf) = key.get_multi_sz("UpperFilters")
                && uf.iter().any(|s| s.eq_ignore_ascii_case("libusb0"))
            {
                let rest: Vec<String> = uf
                    .into_iter()
                    .filter(|s| !s.eq_ignore_ascii_case("libusb0"))
                    .collect();
                if rest.is_empty() {
                    let _ = key.delete_value("UpperFilters");
                } else {
                    let _ = key.set_multi_sz("UpperFilters", &rest);
                }
            }
            if has_apple_lower {
                let mut lf = key.get_multi_sz("LowerFilters").unwrap_or_default();
                if !lf.iter().any(|s| s.eq_ignore_ascii_case("AppleLowerFilter")) {
                    lf.push("AppleLowerFilter".to_string());
                    let _ = key.set_multi_sz("LowerFilters", &lf);
                }
            }
            if let Some(drv) = key.get_string("Driver")
                && let Ok(sw) = RegKey::open_rw(
                    HKEY_LOCAL_MACHINE,
                    &format!(r"SYSTEM\CurrentControlSet\Control\Class\{drv}"),
                )
            {
                let _ = sw.delete_value("EnumeratorClass");
            }
        }
        if let Ok(dp) = RegKey::open_rw(HKEY_LOCAL_MACHINE, &format!(r"{enum_sub}\Device Parameters")) {
            let _ = dp.set_dword("OriginalConfigurationValue", cfg.safe_config_index);
            let _ = dp.delete_value("AltConfigurationValue");
        }
    }

    // Re-enable disabled Apple PTP (MI_00) nodes even if the device is currently unplugged.
    for (inst, _ok, is_disabled) in find_apple_ptp_instances(cfg.vid, None, false) {
        if is_disabled {
            let _ = pnputil_enable(&inst);
        }
    }

    let install_filter = libusb_dir()
        .join("bin")
        .join(libusb_arch_dir())
        .join("install-filter.exe");
    if install_filter.is_file() && verify_libusb_binaries(&libusb_dir()).is_ok() {
        for hw_id in &apple_hw_ids {
            let dev_arg = format!("--device={hw_id}");
            let _ = run_hidden_cmd(&install_filter.to_string_lossy(), &["uninstall", &dev_arg]);
        }
    }

    // Only tear down the shared `libusb0` kernel service if no other non-Apple USB device uses it.
    if !any_non_apple_uses_libusb0(cfg.vid) {
        let _ = scm::stop_named_service("libusb0");
        let _ = scm::delete_named_service("libusb0");
        let sysroot = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let _ = fs::remove_file(sysroot.join("System32").join("drivers").join("libusb0.sys"));
    }

    for dev in find_apple_usb_devices(cfg.vid, None, true) {
        let _ = pnputil_restart(&dev.instance_id);
    }

    if !keep_data {
        let dir = data_dir();
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
    }
    Ok(())
}
