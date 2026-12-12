//! Win32 elevation, cross-session wake events, DACL hardening, and hidden subprocess execution.
//!
//! Inputs: UTF-8 strings, SDDL policies, data directory paths, and environment variables.
//! Outputs: UAC elevation, restricted named wake events, hardened `%ProgramData%` ACLs, and safe waits.
//! Invariants: all kernel handles use RAII `WinHandle`; every `unsafe` block is `// SAFETY:` annotated.

pub use crate::win_acl::harden_data_dir_dacl;

use crate::config::{PAUSE_EVENT_NAME, RELEASE_EVENT_NAME, WAKE_EVENT_NAME};
use anyhow::{Context, Result, bail};
use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::process::{Command, Output};
use std::ptr;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const SDDL_REVISION_1: u32 = 1;
const EVENT_MODIFY_STATE: u32 = 0x0002;
const INFINITE: u32 = 0xFFFF_FFFF;
pub const WAIT_OBJECT_0: u32 = 0;
const MAXIMUM_WAIT_OBJECTS: usize = 64;

const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
const SW_SHOWNORMAL: i32 = 1;
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Allows Authenticated Users to signal (`EVENT_MODIFY_STATE | SYNCHRONIZE`), while restricting
/// full control to Administrators and LocalSystem.
pub const WAKE_EVENT_SDDL: &str = "D:(A;;0x00100002;;;AU)(A;;GA;;;BA)(A;;GA;;;SY)";

#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: i32,
}

#[repr(C)]
struct ShellExecuteInfoW {
    cb_size: u32,
    f_mask: u32,
    hwnd: *mut c_void,
    lp_verb: *const u16,
    lp_file: *const u16,
    lp_parameters: *const u16,
    lp_directory: *const u16,
    n_show: i32,
    h_inst_app: *mut c_void,
    lp_id_list: *mut c_void,
    lp_class: *const u16,
    hkey_class: *mut c_void,
    dw_hot_key: u32,
    h_icon_or_monitor: *mut c_void,
    h_process: *mut c_void,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CloseHandle(h_object: *mut c_void) -> i32;
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn GetLastError() -> u32;
    fn CreateEventW(
        attrs: *const SecurityAttributes,
        b_manual_reset: i32,
        b_initial_state: i32,
        lp_name: *const u16,
    ) -> *mut c_void;
    fn OpenEventW(dw_desired_access: u32, b_inherit_handle: i32, lp_name: *const u16) -> *mut c_void;
    fn SetEvent(h_event: *mut c_void) -> i32;
    fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
    fn WaitForMultipleObjects(
        n_count: u32,
        lp_handles: *const *mut c_void,
        b_wait_all: i32,
        dw_milliseconds: u32,
    ) -> u32;
    fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_sd: *const u16,
        revision: u32,
        security_descriptor: *mut *mut c_void,
        security_descriptor_size: *mut u32,
    ) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn IsUserAnAdmin() -> i32;
    fn ShellExecuteExW(p_exec_info: *mut ShellExecuteInfoW) -> i32;
}

/// Converts a Rust string to a NUL-terminated UTF-16 buffer for Win32 `*W` APIs.
pub fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Decodes a NUL-terminated UTF-16 pointer into a Rust `String`.
pub unsafe fn from_wide_ptr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: Caller guarantees `ptr` points to a valid NUL-terminated UTF-16 string.
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

/// Returns true if the current process token belongs to the Administrators group.
pub fn is_elevated() -> bool {
    // SAFETY: `IsUserAnAdmin` takes no parameters and queries the current process token.
    unsafe { IsUserAnAdmin() != 0 }
}

/// Re-launches the current executable with UAC (`runas`) and waits for its exit code.
pub fn relaunch_elevated(args: &[String]) -> Result<i32> {
    let exe = std::env::current_exe().context("failed to locate current executable")?;
    let verb = to_wide_null("runas");
    let file = to_wide_null(&exe.to_string_lossy());
    let joined = args
        .iter()
        .map(|a| {
            if a.contains(' ') || a.is_empty() {
                format!("\"{}\"", a.replace('"', "\\\""))
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    let params = to_wide_null(&joined);

    let mut info = ShellExecuteInfoW {
        cb_size: std::mem::size_of::<ShellExecuteInfoW>() as u32,
        f_mask: SEE_MASK_NOCLOSEPROCESS,
        hwnd: ptr::null_mut(),
        lp_verb: verb.as_ptr(),
        lp_file: file.as_ptr(),
        lp_parameters: params.as_ptr(),
        lp_directory: ptr::null(),
        n_show: SW_SHOWNORMAL,
        h_inst_app: ptr::null_mut(),
        lp_id_list: ptr::null_mut(),
        lp_class: ptr::null(),
        hkey_class: ptr::null_mut(),
        dw_hot_key: 0,
        h_icon_or_monitor: ptr::null_mut(),
        h_process: ptr::null_mut(),
    };

    // SAFETY: All pointers in `info` reference live stack buffers for the duration of the call.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        // SAFETY: `GetLastError` has no preconditions.
        let err = unsafe { GetLastError() };
        bail!("UAC elevation cancelled or failed (Win32 error {err})");
    }
    if info.h_process.is_null() {
        return Ok(0);
    }
    let proc_handle = WinHandle(info.h_process);
    // SAFETY: `proc_handle.0` is a valid process handle from `ShellExecuteExW`.
    unsafe {
        WaitForSingleObject(proc_handle.0, INFINITE);
        let mut code = 0u32;
        GetExitCodeProcess(proc_handle.0, &mut code);
        Ok(code as i32)
    }
}

/// RAII wrapper around a Win32 `HANDLE`.
pub struct WinHandle(pub *mut c_void);

// SAFETY: Win32 kernel event/process handles are process-wide and safe to send across threads.
unsafe impl Send for WinHandle {}
// SAFETY: Win32 event handles are thread-safe kernel synchronization objects.
unsafe impl Sync for WinHandle {}

impl Drop for WinHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a valid owned handle closed once on Drop.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

pub fn create_manual_event() -> Result<WinHandle> {
    // SAFETY: Creating an unnamed manual-reset event requires no external pointers.
    let h = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if h.is_null() {
        bail!("CreateEventW (manual) failed");
    }
    Ok(WinHandle(h))
}

/// Creates an auto-reset named kernel event under `Global\` with restricted SDDL so
/// non-elevated users can signal (`EVENT_MODIFY_STATE`) the LocalSystem service without UAC.
pub fn create_named_control_event(name: &str) -> Result<WinHandle> {
    let sddl_w = to_wide_null(WAKE_EVENT_SDDL);
    let name_w = to_wide_null(name);
    let mut sd: *mut c_void = ptr::null_mut();

    // SAFETY: `sddl_w` is NUL-terminated UTF-16; `sd` receives a `LocalAlloc` buffer freed below.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        // SAFETY: `GetLastError` has no preconditions.
        let err = unsafe { GetLastError() };
        bail!("ConvertStringSecurityDescriptorToSecurityDescriptorW failed (Win32 error {err})");
    }

    let sa = SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: sd,
        b_inherit_handle: 0,
    };
    // SAFETY: `sa` and `name_w` remain valid through `CreateEventW`; capture `GetLastError`
    // BEFORE calling `LocalFree` so `LocalFree` cannot clobber the error code.
    let (h, create_err) = unsafe {
        let ev = CreateEventW(&sa, 0, 0, name_w.as_ptr());
        let err = if ev.is_null() { GetLastError() } else { 0 };
        let _ = LocalFree(sd);
        (ev, err)
    };
    if h.is_null() {
        bail!("CreateEventW({name}) failed (Win32 error {create_err})");
    }
    Ok(WinHandle(h))
}

/// Signals a named control event without elevation. Returns `Ok(false)` if absent.
pub fn signal_named_control_event(name: &str) -> Result<bool> {
    let name_w = to_wide_null(name);
    // SAFETY: `name_w` is NUL-terminated UTF-16.
    let h = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, name_w.as_ptr()) };
    if h.is_null() {
        // SAFETY: `GetLastError` has no preconditions.
        let err = unsafe { GetLastError() };
        if err == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        bail!("OpenEventW({name}) failed (Win32 error {err})");
    }
    let handle = WinHandle(h);
    // SAFETY: `handle.0` was opened with `EVENT_MODIFY_STATE`.
    if unsafe { SetEvent(handle.0) } == 0 {
        // SAFETY: `GetLastError` has no preconditions.
        let err = unsafe { GetLastError() };
        bail!("SetEvent({name}) failed (Win32 error {err})");
    }
    Ok(true)
}

pub fn create_wake_event() -> Result<WinHandle> {
    create_named_control_event(WAKE_EVENT_NAME)
}

pub fn create_release_event() -> Result<WinHandle> {
    create_named_control_event(RELEASE_EVENT_NAME)
}

pub fn create_pause_event() -> Result<WinHandle> {
    create_named_control_event(PAUSE_EVENT_NAME)
}

pub fn signal_wake_event() -> Result<bool> {
    signal_named_control_event(WAKE_EVENT_NAME)
}

pub fn signal_release_event() -> Result<bool> {
    signal_named_control_event(RELEASE_EVENT_NAME)
}

pub fn signal_pause_event() -> Result<bool> {
    signal_named_control_event(PAUSE_EVENT_NAME)
}

pub fn set_event(handle: &WinHandle) {
    // SAFETY: `handle.0` is an owned valid event handle.
    unsafe {
        let _ = SetEvent(handle.0);
    }
}

/// Safe wrapper around `WaitForMultipleObjects` accepting `&[&WinHandle]`.
pub fn wait_for_any(handles: &[&WinHandle], timeout_ms: u32) -> Result<u32> {
    if handles.is_empty() || handles.len() > MAXIMUM_WAIT_OBJECTS {
        bail!("wait_for_any requires 1..={MAXIMUM_WAIT_OBJECTS} handles (got {})", handles.len());
    }
    let mut raw = [ptr::null_mut(); MAXIMUM_WAIT_OBJECTS];
    for (slot, h) in raw.iter_mut().zip(handles.iter()) {
        *slot = h.0;
    }
    // SAFETY: All `handles.len()` raw handles are borrowed live `WinHandle`s for this call.
    Ok(unsafe { WaitForMultipleObjects(handles.len() as u32, raw.as_ptr(), 0, timeout_ms) })
}

pub fn run_hidden_cmd(program: &str, args: &[&str]) -> Result<Output> {
    run_hidden_cmd_env(program, args, &[])
}

pub fn run_hidden_cmd_env(program: &str, args: &[&str], envs: &[(&str, &str)]) -> Result<Output> {
    let mut cmd = Command::new(program);
    cmd.args(args).creation_flags(CREATE_NO_WINDOW);
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output()
        .with_context(|| format!("failed to execute {program}"))
}
