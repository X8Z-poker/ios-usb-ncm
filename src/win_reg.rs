//! Direct Win32 Registry FFI (`advapi32.dll`) with RAII `RegKey` handles and `REG_MULTI_SZ` codecs.
//!
//! Inputs: root HKEYs, subkey paths, and typed values (`DWORD`, `SZ`, `MULTI_SZ`, `BINARY`).
//! Outputs: zero-subprocess registry reads/writes and clean error context.
//! Invariants: every opened `HKEY` is closed on `Drop`; every `unsafe` block is `// SAFETY:` annotated.

use crate::win_sys::to_wide_null;
use anyhow::{Result, bail};
use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::ptr;

pub const HKEY_LOCAL_MACHINE: usize = 0x8000_0002u32 as i32 as isize as usize;
const KEY_READ: u32 = 0x0002_0019;
const KEY_SET_VALUE: u32 = 0x0000_0002;
const KEY_CREATE_SUB_KEY: u32 = 0x0000_0004;
const KEY_READ_WRITE: u32 = KEY_READ | KEY_SET_VALUE | KEY_CREATE_SUB_KEY;

const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;
const REG_MULTI_SZ: u32 = 7;

const ERROR_SUCCESS: u32 = 0;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_MORE_DATA: u32 = 234;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        hkey: usize,
        sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut usize,
    ) -> u32;
    fn RegCreateKeyExW(
        hkey: usize,
        sub_key: *const u16,
        reserved: u32,
        lp_class: *const u16,
        dw_options: u32,
        sam_desired: u32,
        lp_security_attributes: *const c_void,
        phk_result: *mut usize,
        lpdw_disposition: *mut u32,
    ) -> u32;
    fn RegQueryValueExW(
        hkey: usize,
        value_name: *const u16,
        reserved: *mut u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> u32;
    fn RegSetValueExW(
        hkey: usize,
        value_name: *const u16,
        reserved: u32,
        dw_type: u32,
        lp_data: *const u8,
        cb_data: u32,
    ) -> u32;
    fn RegDeleteValueW(hkey: usize, value_name: *const u16) -> u32;
    fn RegEnumKeyExW(
        hkey: usize,
        dw_index: u32,
        lp_name: *mut u16,
        lpcch_name: *mut u32,
        lp_reserved: *mut u32,
        lp_class: *mut u16,
        lpcch_class: *mut u32,
        lpft_last_write_time: *mut c_void,
    ) -> u32;
    fn RegCloseKey(hkey: usize) -> u32;
}

/// RAII Win32 Registry key handle.
pub struct RegKey {
    hkey: usize,
}

impl Drop for RegKey {
    fn drop(&mut self) {
        if self.hkey != 0 {
            // SAFETY: `self.hkey` is a valid opened HKEY closed once on Drop.
            unsafe {
                let _ = RegCloseKey(self.hkey);
            }
        }
    }
}

impl RegKey {
    pub fn open_ro(root: usize, subkey: &str) -> Result<Self> {
        let wide = to_wide_null(subkey);
        let mut hkey = 0usize;
        // SAFETY: `wide` is NUL-terminated UTF-16 and `hkey` is a valid out-pointer.
        let rc = unsafe { RegOpenKeyExW(root, wide.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc != ERROR_SUCCESS {
            bail!("RegOpenKeyExW(RO, {subkey}) failed (Win32 error {rc})");
        }
        Ok(Self { hkey })
    }

    pub fn open_rw(root: usize, subkey: &str) -> Result<Self> {
        let wide = to_wide_null(subkey);
        let mut hkey = 0usize;
        // SAFETY: `wide` is NUL-terminated UTF-16 and `hkey` is a valid out-pointer.
        let rc = unsafe { RegOpenKeyExW(root, wide.as_ptr(), 0, KEY_READ_WRITE, &mut hkey) };
        if rc != ERROR_SUCCESS {
            bail!("RegOpenKeyExW(RW, {subkey}) failed (Win32 error {rc})");
        }
        Ok(Self { hkey })
    }

    pub fn create_rw(root: usize, subkey: &str) -> Result<Self> {
        let wide = to_wide_null(subkey);
        let mut hkey = 0usize;
        // SAFETY: `wide` is NUL-terminated UTF-16 and `hkey` is a valid out-pointer.
        let rc = unsafe {
            RegCreateKeyExW(
                root,
                wide.as_ptr(),
                0,
                ptr::null(),
                0,
                KEY_READ_WRITE,
                ptr::null(),
                &mut hkey,
                ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            bail!("RegCreateKeyExW({subkey}) failed (Win32 error {rc})");
        }
        Ok(Self { hkey })
    }

    fn query_raw(&self, name: &str) -> Option<(u32, Vec<u8>)> {
        let wide = to_wide_null(name);
        let mut ty = 0u32;
        let mut len = 0u32;
        // SAFETY: NULL data buffer queries required byte length for `name`.
        let rc = unsafe {
            RegQueryValueExW(
                self.hkey,
                wide.as_ptr(),
                ptr::null_mut(),
                &mut ty,
                ptr::null_mut(),
                &mut len,
            )
        };
        if rc != ERROR_SUCCESS && rc != ERROR_MORE_DATA {
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        // SAFETY: `buf` has capacity `len` bytes to receive the value payload.
        let rc2 = unsafe {
            RegQueryValueExW(
                self.hkey,
                wide.as_ptr(),
                ptr::null_mut(),
                &mut ty,
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        if rc2 != ERROR_SUCCESS {
            return None;
        }
        buf.truncate(len as usize);
        Some((ty, buf))
    }

    pub fn get_dword(&self, name: &str) -> Option<u32> {
        let (ty, buf) = self.query_raw(name)?;
        if ty != REG_DWORD || buf.len() < 4 {
            return None;
        }
        Some(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]))
    }

    pub fn set_dword(&self, name: &str, value: u32) -> Result<()> {
        let wide = to_wide_null(name);
        let bytes = value.to_le_bytes();
        // SAFETY: `bytes` is 4 bytes matching `REG_DWORD`.
        let rc = unsafe {
            RegSetValueExW(
                self.hkey,
                wide.as_ptr(),
                0,
                REG_DWORD,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        if rc != ERROR_SUCCESS {
            bail!("RegSetValueExW(DWORD, {name}) failed (Win32 error {rc})");
        }
        Ok(())
    }

    pub fn get_string(&self, name: &str) -> Option<String> {
        let (ty, buf) = self.query_raw(name)?;
        if ty != REG_SZ && ty != REG_EXPAND_SZ {
            return None;
        }
        let words: Vec<u16> = buf
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let end = words.iter().position(|&w| w == 0).unwrap_or(words.len());
        Some(String::from_utf16_lossy(&words[..end]))
    }

    pub fn get_multi_sz(&self, name: &str) -> Option<Vec<String>> {
        let (ty, buf) = self.query_raw(name)?;
        if ty != REG_MULTI_SZ {
            return None;
        }
        Some(decode_multi_sz(&buf))
    }

    pub fn set_multi_sz(&self, name: &str, values: &[String]) -> Result<()> {
        let wide = to_wide_null(name);
        let encoded = encode_multi_sz(values);
        // SAFETY: `encoded` is a valid double-NUL-terminated UTF-16 byte buffer.
        let rc = unsafe {
            RegSetValueExW(
                self.hkey,
                wide.as_ptr(),
                0,
                REG_MULTI_SZ,
                encoded.as_ptr(),
                encoded.len() as u32,
            )
        };
        if rc != ERROR_SUCCESS {
            bail!("RegSetValueExW(MULTI_SZ, {name}) failed (Win32 error {rc})");
        }
        Ok(())
    }

    pub fn get_binary(&self, name: &str) -> Option<Vec<u8>> {
        let (ty, buf) = self.query_raw(name)?;
        if ty != REG_BINARY {
            return None;
        }
        Some(buf)
    }

    pub fn set_binary(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let wide = to_wide_null(name);
        // SAFETY: `bytes` points to `bytes.len()` initialized bytes.
        let rc = unsafe {
            RegSetValueExW(
                self.hkey,
                wide.as_ptr(),
                0,
                REG_BINARY,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        if rc != ERROR_SUCCESS {
            bail!("RegSetValueExW(BINARY, {name}) failed (Win32 error {rc})");
        }
        Ok(())
    }

    pub fn delete_value(&self, name: &str) -> Result<()> {
        let wide = to_wide_null(name);
        // SAFETY: `wide` is NUL-terminated UTF-16.
        let rc = unsafe { RegDeleteValueW(self.hkey, wide.as_ptr()) };
        if rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND {
            bail!("RegDeleteValueW({name}) failed (Win32 error {rc})");
        }
        Ok(())
    }

    pub fn enum_subkeys(&self) -> Vec<String> {
        let mut result = Vec::new();
        let mut idx = 0u32;
        let mut buf = [0u16; 260];
        loop {
            let mut len = buf.len() as u32;
            // SAFETY: `buf` receives up to `len` UTF-16 code units.
            let rc = unsafe {
                RegEnumKeyExW(
                    self.hkey,
                    idx,
                    buf.as_mut_ptr(),
                    &mut len,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if rc != ERROR_SUCCESS {
                break;
            }
            result.push(String::from_utf16_lossy(&buf[..len as usize]));
            idx += 1;
        }
        result
    }
}

pub fn encode_multi_sz(items: &[String]) -> Vec<u8> {
    let mut words = Vec::new();
    for item in items {
        if !item.is_empty() {
            words.extend(OsStr::new(item).encode_wide());
            words.push(0);
        }
    }
    words.push(0);
    if words.len() == 1 {
        words.push(0);
    }
    let mut bytes = Vec::with_capacity(words.len() * 2);
    for w in words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    bytes
}

pub fn decode_multi_sz(raw: &[u8]) -> Vec<String> {
    let words: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let mut out = Vec::new();
    let mut start = 0usize;
    for (i, &w) in words.iter().enumerate() {
        if w == 0 {
            if i > start {
                out.push(String::from_utf16_lossy(&words[start..i]));
            }
            start = i + 1;
        }
    }
    out
}

pub fn service_key_exists(name: &str) -> bool {
    RegKey::open_ro(HKEY_LOCAL_MACHINE, &format!(r"SYSTEM\CurrentControlSet\Services\{name}")).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_sz_round_trip() {
        let items = vec!["libusb0".to_string(), "OtherFilter".to_string()];
        let encoded = encode_multi_sz(&items);
        assert_eq!(decode_multi_sz(&encoded), items);
        assert!(decode_multi_sz(&encode_multi_sz(&[])).is_empty());
    }

    #[test]
    fn can_open_hklm_usb_enum_read_only() {
        let key = RegKey::open_ro(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Enum\USB");
        assert!(key.is_ok(), "read-only HKLM USB enum key must open without elevation");
    }
}
