//! Atomic Win32 NTFS DACL hardening (`SetNamedSecurityInfoW`) for `%ProgramData%\ios-usb-ncm`.
//!
//! Inputs: directory `Path` under `%ProgramData%`.
//! Outputs: locked directory owned by Administrators with protected DACL (`SYSTEM:F`, `Admins:F`, `Users:RX`).
//! Invariants: never follows reparse points/junctions; locks `dir` itself atomically before inspecting
//! or resetting any descendants so pre-existing explicit user ACEs cannot survive.

use crate::win_sys::{run_hidden_cmd, to_wide_null};
use anyhow::{Context, Result, bail};
use std::ffi::c_void;
use std::fs;
use std::io::ErrorKind;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::ptr;

const ERROR_SUCCESS: u32 = 0;
const SDDL_REVISION_1: u32 = 1;
const SE_FILE_OBJECT: u32 = 1;
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// Protected DACL for `%ProgramData%\ios-usb-ncm`: SYSTEM full, Administrators full, Users read/exec.
const DATA_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)";

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn GetLastError() -> u32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_sd: *const u16,
        revision: u32,
        security_descriptor: *mut *mut c_void,
        security_descriptor_size: *mut u32,
    ) -> i32;
    fn GetSecurityDescriptorDacl(
        p_security_descriptor: *const c_void,
        lpb_dacl_present: *mut i32,
        p_dacl: *mut *mut c_void,
        lpb_dacl_defaulted: *mut i32,
    ) -> i32;
    fn SetNamedSecurityInfoW(
        p_object_name: *const u16,
        object_type: u32,
        security_info: u32,
        psid_owner: *mut c_void,
        psid_group: *mut c_void,
        p_dacl: *mut c_void,
        p_sacl: *mut c_void,
    ) -> u32;
}

fn assert_real_dir_no_reparse(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir)
        .with_context(|| format!("failed to inspect {}", dir.display()))?;
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        bail!("refusing to use reparse point / junction at {}", dir.display());
    }
    if !meta.is_dir() {
        bail!("expected directory at {}, found non-directory", dir.display());
    }
    Ok(())
}

fn assert_no_reparse_descendants(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("failed to read {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("failed to inspect {}", path.display()))?;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            bail!("refusing to harden reparse point descendant at {}", path.display());
        }
        if meta.is_dir() {
            assert_no_reparse_descendants(&path)?;
        }
    }
    Ok(())
}

fn apply_protected_dacl_atomic(dir: &Path) -> Result<()> {
    let sddl_w = to_wide_null(DATA_DIR_SDDL);
    let path_w = to_wide_null(&dir.to_string_lossy());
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
        bail!("failed to build protected DACL from SDDL (Win32 error {err})");
    }

    let mut dacl_present = 0i32;
    let mut dacl_ptr: *mut c_void = ptr::null_mut();
    let mut dacl_defaulted = 0i32;
    // SAFETY: `sd` stays valid until `LocalFree`; `SetNamedSecurityInfoW` atomically replaces `dir`'s DACL.
    let (dacl_ok, set_rc) = unsafe {
        let g = GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl_ptr, &mut dacl_defaulted);
        let rc = if g != 0 && dacl_present != 0 && !dacl_ptr.is_null() {
            SetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl_ptr,
                ptr::null_mut(),
            )
        } else {
            1
        };
        let _ = LocalFree(sd);
        (g != 0 && dacl_present != 0 && !dacl_ptr.is_null(), rc)
    };
    if !dacl_ok || set_rc != ERROR_SUCCESS {
        bail!(
            "SetNamedSecurityInfoW failed on {} (Win32 error {set_rc})",
            dir.display()
        );
    }
    Ok(())
}

/// Hardens `%ProgramData%\ios-usb-ncm` against unprivileged writes / DLL hijacking:
/// 1) Rejects reparse points or non-directories without following links.
/// 2) Locks `dir` itself first (owner = Administrators, atomic protected DACL wiping all explicit ACEs).
/// 3) Scans all descendants for reparse points, then resets descendant ownership/ACLs to inherit strictly from `dir`.
pub fn harden_data_dir_dacl(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(_) => assert_real_dir_no_reparse(dir)?,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(dir)
                .with_context(|| format!("failed to create {}", dir.display()))?;
            assert_real_dir_no_reparse(dir)?;
        }
        Err(e) => return Err(e).with_context(|| format!("failed to inspect {}", dir.display())),
    }

    let dir_str = dir.to_string_lossy().into_owned();
    let own = run_hidden_cmd("icacls.exe", &[&dir_str, "/setowner", "*S-1-5-32-544", "/L"])?;
    if !own.status.success() {
        let fb = run_hidden_cmd("takeown.exe", &["/F", &dir_str, "/A"])?;
        if !fb.status.success() {
            bail!(
                "failed to set Administrators owner on {}: {} {}",
                dir.display(),
                String::from_utf8_lossy(&own.stderr),
                String::from_utf8_lossy(&fb.stderr)
            );
        }
    }

    // Atomically wipe all pre-existing explicit/inherited ACEs on `dir` itself first.
    apply_protected_dacl_atomic(dir)?;

    // With `dir` locked against unprivileged mutation, verify zero reparse-point descendants
    // and reset every direct child tree so no stale explicit user ACEs survive.
    assert_no_reparse_descendants(dir)?;
    for entry in fs::read_dir(dir).with_context(|| format!("failed to read {}", dir.display()))? {
        let child_str = entry?.path().to_string_lossy().into_owned();
        let _ = run_hidden_cmd(
            "icacls.exe",
            &[&child_str, "/setowner", "*S-1-5-32-544", "/T", "/C", "/L"],
        );
        let rst = run_hidden_cmd("icacls.exe", &[&child_str, "/reset", "/T", "/C", "/L"])?;
        if !rst.status.success() {
            bail!(
                "icacls /reset failed on descendant {child_str}: {}",
                String::from_utf8_lossy(&rst.stderr)
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harden_data_dir_rejects_non_directory_file() {
        let file = std::env::temp_dir().join(format!("ios-usb-ncm-notdir-{}", std::process::id()));
        fs::write(&file, b"x").unwrap();
        let res = harden_data_dir_dacl(&file);
        let _ = fs::remove_file(&file);
        assert!(res.is_err(), "harden_data_dir_dacl must reject a regular file");
    }
}
