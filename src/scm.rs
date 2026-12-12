//! Windows Service Control Manager (SCM) FFI (`advapi32.dll`) for install/start/stop/query.
//!
//! Inputs: service names and optional executable path for registering `ios-usb-ncm`.
//! Outputs: `ServiceState` (read-only safe for non-elevated callers) and SCM lifecycle actions.
//! Invariants: all SCM and service handles are wrapped in RAII `ScHandle`; every `unsafe` block is annotated.

use crate::config::{
    SERVICE_DESCRIPTION, SERVICE_DISPLAY_NAME, SERVICE_NAME, ServiceMode, data_dir, load_config,
    save_config,
};
use crate::win_sys::{harden_data_dir_dacl, is_elevated, to_wide_null};
use anyhow::{Context, Result, bail};
use std::ffi::c_void;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::thread;
use std::time::Duration;

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

const SC_MANAGER_CONNECT: u32 = 0x0001;
const SC_MANAGER_ALL_ACCESS: u32 = 0x000F_003F;
const SERVICE_QUERY_STATUS: u32 = 0x0004;
const SERVICE_START: u32 = 0x0010;
const SERVICE_STOP: u32 = 0x0020;
const SERVICE_ALL_ACCESS: u32 = 0x000F_01FF;
const DELETE: u32 = 0x0001_0000;

pub const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
const SERVICE_AUTO_START: u32 = 0x0000_0002;
const SERVICE_ERROR_NORMAL: u32 = 0x0000_0001;
const SERVICE_CONFIG_DESCRIPTION: u32 = 1;

pub const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
pub const SERVICE_STOPPED: u32 = 0x0000_0001;
pub const SERVICE_RUNNING: u32 = 0x0000_0004;
const SC_STATUS_PROCESS_INFO: u32 = 0;
const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
const ERROR_SERVICE_EXISTS: u32 = 1073;

#[repr(C)]
pub struct ServiceStatus {
    pub dw_service_type: u32,
    pub dw_current_state: u32,
    pub dw_controls_accepted: u32,
    pub dw_win32_exit_code: u32,
    pub dw_service_specific_exit_code: u32,
    pub dw_check_point: u32,
    pub dw_wait_hint: u32,
}

#[repr(C)]
struct ServiceStatusProcess {
    dw_service_type: u32,
    dw_current_state: u32,
    dw_controls_accepted: u32,
    dw_win32_exit_code: u32,
    dw_service_specific_exit_code: u32,
    dw_check_point: u32,
    dw_wait_hint: u32,
    dw_process_id: u32,
    dw_service_flags: u32,
}

#[repr(C)]
struct ServiceDescriptionW {
    lp_description: *const u16,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> u32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenSCManagerW(lp_machine: *const u16, lp_db: *const u16, dw_desired_access: u32) -> *mut c_void;
    fn OpenServiceW(h_scm: *mut c_void, lp_name: *const u16, dw_desired_access: u32) -> *mut c_void;
    fn CreateServiceW(
        h_scm: *mut c_void,
        lp_name: *const u16,
        lp_display: *const u16,
        dw_desired_access: u32,
        dw_service_type: u32,
        dw_start_type: u32,
        dw_error_control: u32,
        lp_binary_path: *const u16,
        lp_load_order: *const u16,
        lpdw_tag_id: *mut u32,
        lp_deps: *const u16,
        lp_start_name: *const u16,
        lp_password: *const u16,
    ) -> *mut c_void;
    fn ChangeServiceConfig2W(h_svc: *mut c_void, dw_info_level: u32, lp_info: *const c_void) -> i32;
    fn DeleteService(h_svc: *mut c_void) -> i32;
    fn StartServiceW(h_svc: *mut c_void, dw_num_args: u32, lp_args: *const *const u16) -> i32;
    fn ControlService(h_svc: *mut c_void, dw_control: u32, lp_status: *mut ServiceStatus) -> i32;
    fn QueryServiceStatusEx(
        h_svc: *mut c_void,
        info_level: u32,
        lp_buffer: *mut u8,
        cb_buf_size: u32,
        pcb_bytes_needed: *mut u32,
    ) -> i32;
    fn CloseServiceHandle(h_sc_object: *mut c_void) -> i32;
}

struct ScHandle(*mut c_void);

impl Drop for ScHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a valid SCM or service handle closed once on Drop.
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ServiceState {
    pub installed: bool,
    pub running: bool,
    pub current_state: u32,
}

/// Queries service installation and running status (safe for non-elevated callers).
pub fn query_service_status(name: &str) -> ServiceState {
    // SAFETY: Connecting to local SCM with `SC_MANAGER_CONNECT` requires no elevation.
    let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return ServiceState::default();
    }
    let scm = ScHandle(scm);
    let name_w = to_wide_null(name);
    // SAFETY: `scm.0` is open and `name_w` is NUL-terminated UTF-16.
    let svc = unsafe { OpenServiceW(scm.0, name_w.as_ptr(), SERVICE_QUERY_STATUS) };
    if svc.is_null() {
        return ServiceState::default();
    }
    let svc = ScHandle(svc);
    let mut ssp = ServiceStatusProcess {
        dw_service_type: 0,
        dw_current_state: 0,
        dw_controls_accepted: 0,
        dw_win32_exit_code: 0,
        dw_service_specific_exit_code: 0,
        dw_check_point: 0,
        dw_wait_hint: 0,
        dw_process_id: 0,
        dw_service_flags: 0,
    };
    let mut needed = 0u32;
    // SAFETY: `ssp` is sized accurately as `size_of::<ServiceStatusProcess>()`.
    let ok = unsafe {
        QueryServiceStatusEx(
            svc.0,
            SC_STATUS_PROCESS_INFO,
            (&mut ssp as *mut ServiceStatusProcess).cast::<u8>(),
            std::mem::size_of::<ServiceStatusProcess>() as u32,
            &mut needed,
        )
    };
    ServiceState {
        installed: true,
        running: ok != 0 && ssp.dw_current_state == SERVICE_RUNNING,
        current_state: if ok != 0 { ssp.dw_current_state } else { 0 },
    }
}

pub fn start_named_service(name: &str) -> Result<()> {
    // SAFETY: Opening local SCM for start action.
    let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        bail!("OpenSCManagerW failed");
    }
    let scm = ScHandle(scm);
    let name_w = to_wide_null(name);
    // SAFETY: `scm.0` is open and `name_w` is NUL-terminated UTF-16.
    let svc = unsafe { OpenServiceW(scm.0, name_w.as_ptr(), SERVICE_START | SERVICE_QUERY_STATUS) };
    if svc.is_null() {
        bail!("OpenServiceW({name}) failed");
    }
    let svc = ScHandle(svc);
    // SAFETY: `svc.0` was opened with `SERVICE_START`.
    if unsafe { StartServiceW(svc.0, 0, ptr::null()) } == 0 {
        // SAFETY: `GetLastError` has no preconditions.
        let err = unsafe { GetLastError() };
        if err != ERROR_SERVICE_ALREADY_RUNNING {
            bail!("StartServiceW({name}) failed (Win32 error {err})");
        }
    }
    Ok(())
}

pub fn stop_named_service(name: &str) -> Result<()> {
    // SAFETY: Opening local SCM for stop action.
    let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return Ok(());
    }
    let scm = ScHandle(scm);
    let name_w = to_wide_null(name);
    // SAFETY: `scm.0` is open and `name_w` is NUL-terminated UTF-16.
    let svc = unsafe { OpenServiceW(scm.0, name_w.as_ptr(), SERVICE_STOP | SERVICE_QUERY_STATUS) };
    if svc.is_null() {
        return Ok(());
    }
    let svc = ScHandle(svc);
    let mut st = ServiceStatus {
        dw_service_type: 0,
        dw_current_state: 0,
        dw_controls_accepted: 0,
        dw_win32_exit_code: 0,
        dw_service_specific_exit_code: 0,
        dw_check_point: 0,
        dw_wait_hint: 0,
    };
    // SAFETY: `svc.0` was opened with `SERVICE_STOP`.
    unsafe {
        let _ = ControlService(svc.0, SERVICE_CONTROL_STOP, &mut st);
    }
    for _ in 0..40 {
        let cur = query_service_status(name);
        if !cur.installed || cur.current_state == SERVICE_STOPPED {
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}

pub fn delete_named_service(name: &str) -> Result<()> {
    // SAFETY: Opening local SCM with full access for service removal.
    let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ALL_ACCESS) };
    if scm.is_null() {
        bail!("OpenSCManagerW(ALL_ACCESS) failed");
    }
    let scm = ScHandle(scm);
    let name_w = to_wide_null(name);
    // SAFETY: `scm.0` is open and `name_w` is NUL-terminated UTF-16.
    let svc = unsafe { OpenServiceW(scm.0, name_w.as_ptr(), DELETE) };
    if svc.is_null() {
        return Ok(());
    }
    let svc = ScHandle(svc);
    // SAFETY: `svc.0` was opened with `DELETE`.
    if unsafe { DeleteService(svc.0) } == 0 {
        // SAFETY: `GetLastError` has no preconditions.
        let err = unsafe { GetLastError() };
        bail!("DeleteService({name}) failed (Win32 error {err})");
    }
    Ok(())
}

fn validate_explicit_service_binary(path: &Path) -> Result<PathBuf> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("service binary not found: {}", path.display()))?;
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        bail!(
            "refusing to register reparse point as LocalSystem service binary: {}",
            path.display()
        );
    }
    if !meta.is_file() {
        bail!("service binary path is not a regular file: {}", path.display());
    }
    Ok(path.to_path_buf())
}

fn stage_service_binary(bin_path: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = bin_path {
        return validate_explicit_service_binary(p);
    }
    let dir = data_dir();
    harden_data_dir_dacl(&dir)?;
    // Stop any running instance so the staged executable is not locked during upgrade.
    let _ = stop_named_service(SERVICE_NAME);

    let src = std::env::current_exe().context("failed to resolve current executable")?;
    let dst = dir.join("ios-usb-ncm.exe");
    let same_file = matches!(
        (fs::canonicalize(&src), fs::canonicalize(&dst)),
        (Ok(a), Ok(b)) if a == b
    );
    if !same_file {
        if let Ok(meta) = fs::symlink_metadata(&dst)
            && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            bail!("refusing to overwrite reparse point at {}", dst.display());
        }
        fs::copy(&src, &dst).with_context(|| {
            format!(
                "failed to stage service binary from {} to {}",
                src.display(),
                dst.display()
            )
        })?;
        harden_data_dir_dacl(&dir)?;
    }
    Ok(dst)
}

/// Installs (or refreshes) the auto-start `ios-usb-ncm` Windows Service under `LocalSystem`.
pub fn install_service(
    bin_path: Option<&Path>,
    service_mode: Option<ServiceMode>,
    start_now: bool,
) -> Result<()> {
    if !is_elevated() {
        bail!("`install-service` requires Administrator privileges.");
    }
    if let Some(mode) = service_mode {
        harden_data_dir_dacl(&data_dir())?;
        let mut cfg = load_config().unwrap_or_default();
        cfg.service_mode = mode;
        save_config(&cfg)?;
    }
    let exe = stage_service_binary(bin_path)?;
    let cmdline = format!("\"{}\" service-run", exe.display());

    // SAFETY: Elevated process opening local SCM.
    let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ALL_ACCESS) };
    if scm.is_null() {
        bail!("OpenSCManagerW failed");
    }
    let scm = ScHandle(scm);
    let name_w = to_wide_null(SERVICE_NAME);
    let display_w = to_wide_null(SERVICE_DISPLAY_NAME);
    let cmd_w = to_wide_null(&cmdline);
    let desc_w = to_wide_null(SERVICE_DESCRIPTION);

    let create_once = |scm_h: *mut c_void| {
        // SAFETY: All wide string buffers remain live for the duration of `CreateServiceW`.
        unsafe {
            CreateServiceW(
                scm_h,
                name_w.as_ptr(),
                display_w.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                cmd_w.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
            )
        }
    };

    let mut svc_raw = create_once(scm.0);
    if svc_raw.is_null() {
        // SAFETY: `GetLastError` has no preconditions.
        let err = unsafe { GetLastError() };
        if err == ERROR_SERVICE_EXISTS {
            let _ = stop_named_service(SERVICE_NAME);
            let _ = delete_named_service(SERVICE_NAME);
            thread::sleep(Duration::from_millis(400));
            svc_raw = create_once(scm.0);
        }
        if svc_raw.is_null() {
            // SAFETY: `GetLastError` has no preconditions.
            let err2 = unsafe { GetLastError() };
            bail!("CreateServiceW({SERVICE_NAME}) failed (Win32 error {err2})");
        }
    }
    let svc = ScHandle(svc_raw);
    let desc = ServiceDescriptionW { lp_description: desc_w.as_ptr() };
    // SAFETY: `desc` points to `desc_w` which remains valid through `ChangeServiceConfig2W`.
    unsafe {
        let _ = ChangeServiceConfig2W(
            svc.0,
            SERVICE_CONFIG_DESCRIPTION,
            (&desc as *const ServiceDescriptionW).cast::<c_void>(),
        );
    }
    drop(svc);
    drop(scm);

    if start_now {
        start_named_service(SERVICE_NAME)?;
    }
    Ok(())
}

/// Stops and removes the `ios-usb-ncm` Windows Service.
pub fn uninstall_service() -> Result<()> {
    if !is_elevated() {
        bail!("`uninstall-service` requires Administrator privileges.");
    }
    let _ = stop_named_service(SERVICE_NAME);
    delete_named_service(SERVICE_NAME)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_service_binary_rejects_directory_or_missing() {
        assert!(validate_explicit_service_binary(&std::env::temp_dir()).is_err());
        let missing = std::env::temp_dir().join("ios-usb-ncm-definitely-missing.exe");
        assert!(validate_explicit_service_binary(&missing).is_err());
    }
}
