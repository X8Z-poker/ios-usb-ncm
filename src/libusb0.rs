//! Dynamic runtime loader (`LoadLibraryW`) and control-transfer wrapper for `libusb0.dll`.
//!
//! Inputs: path to `libusb0.dll` (verified against pinned SHA-256 before `LoadLibraryW`).
//! Outputs: USB device/config descriptor inspection and Apple vendor mode requests (`0x45`, `0x52`).
//! Invariants: structs match the exact 1-byte-packed `libusb-win32 1.4.0.2` Windows ABI
//! (`lusb0_usb.h`), all packed reads use `ptr::read_unaligned`, and untrusted DLLs are never loaded.

use crate::config::{
    PREFERRED_IPAD_PID, expected_libusb_hashes, libusb_arch_dir, libusb_dir, libusb_dll_path,
};
use crate::sha256::sha256_file;
use crate::win_sys::to_wide_null;
use anyhow::{Context, Result, anyhow, bail};
use std::ffi::{CStr, c_char, c_int, c_void};
use std::path::{Path, PathBuf};
use std::ptr;

pub const REQ_TYPE_VENDOR_IN: i32 = 0xC0;
pub const REQ_GET_MODE: i32 = 0x45;
pub const REQ_SET_MODE: i32 = 0x52;
pub const MODE_CDC_NCM: u16 = 3;

const CDC_CLASS_COMM: u8 = 0x02;
const CDC_SUBCLASS_NCM: u8 = 0x0D;
const LIBUSB_PATH_MAX: usize = 512;

type Hmodule = *mut c_void;
type Farproc = *const c_void;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> Hmodule;
    fn GetProcAddress(h_module: Hmodule, lp_proc_name: *const c_char) -> Farproc;
    fn FreeLibrary(h_lib_module: Hmodule) -> i32;
    fn GetLastError() -> u32;
}

/// 1-byte-packed ABI matching `libusb-win32` `struct usb_endpoint_descriptor`.
#[repr(C, packed(1))]
#[derive(Copy, Clone)]
pub struct UsbEndpointDescriptor {
    pub b_length: u8,
    pub b_descriptor_type: u8,
    pub b_endpoint_address: u8,
    pub bm_attributes: u8,
    pub w_max_packet_size: u16,
    pub b_interval: u8,
    pub b_refresh: u8,
    pub b_synch_address: u8,
    pub extra: *mut u8,
    pub extralen: i32,
}

/// 1-byte-packed ABI matching `libusb-win32` `struct usb_interface_descriptor`.
#[repr(C, packed(1))]
#[derive(Copy, Clone)]
pub struct UsbInterfaceDescriptor {
    pub b_length: u8,
    pub b_descriptor_type: u8,
    pub b_interface_number: u8,
    pub b_alternate_setting: u8,
    pub b_num_endpoints: u8,
    pub b_interface_class: u8,
    pub b_interface_sub_class: u8,
    pub b_interface_protocol: u8,
    pub i_interface: u8,
    pub endpoint: *mut UsbEndpointDescriptor,
    pub extra: *mut u8,
    pub extralen: i32,
}

/// 1-byte-packed ABI matching `libusb-win32` `struct usb_interface`.
#[repr(C, packed(1))]
#[derive(Copy, Clone)]
pub struct UsbInterface {
    pub altsetting: *mut UsbInterfaceDescriptor,
    pub num_altsetting: i32,
}

/// 1-byte-packed ABI matching `libusb-win32` `struct usb_config_descriptor`.
#[repr(C, packed(1))]
#[derive(Copy, Clone)]
pub struct UsbConfigDescriptor {
    pub b_length: u8,
    pub b_descriptor_type: u8,
    pub w_total_length: u16,
    pub b_num_interfaces: u8,
    pub b_configuration_value: u8,
    pub i_configuration: u8,
    pub bm_attributes: u8,
    pub b_max_power: u8,
    pub interface: *mut UsbInterface,
    pub extra: *mut u8,
    pub extralen: i32,
}

/// 1-byte-packed ABI matching `libusb-win32` `struct usb_device_descriptor`.
#[repr(C, packed(1))]
#[derive(Copy, Clone)]
pub struct UsbDeviceDescriptor {
    pub b_length: u8,
    pub b_descriptor_type: u8,
    pub bcd_usb: u16,
    pub b_device_class: u8,
    pub b_device_sub_class: u8,
    pub b_device_protocol: u8,
    pub b_max_packet_size0: u8,
    pub id_vendor: u16,
    pub id_product: u16,
    pub bcd_device: u16,
    pub i_manufacturer: u8,
    pub i_product: u8,
    pub i_serial_number: u8,
    pub b_num_configurations: u8,
}

/// 1-byte-packed ABI matching `libusb-win32` `struct usb_device`.
#[repr(C, packed(1))]
#[derive(Copy, Clone)]
pub struct UsbDevice {
    pub next: *mut UsbDevice,
    pub prev: *mut UsbDevice,
    pub filename: [u8; LIBUSB_PATH_MAX],
    pub bus: *mut UsbBus,
    pub descriptor: UsbDeviceDescriptor,
    pub config: *mut UsbConfigDescriptor,
    pub dev: *mut c_void,
    pub devnum: u8,
    pub num_children: u8,
    pub children: *mut *mut UsbDevice,
}

/// 1-byte-packed ABI matching `libusb-win32` `struct usb_bus`.
#[repr(C, packed(1))]
#[derive(Copy, Clone)]
pub struct UsbBus {
    pub next: *mut UsbBus,
    pub prev: *mut UsbBus,
    pub dirname: [u8; LIBUSB_PATH_MAX],
    pub devices: *mut UsbDevice,
    pub location: u32,
    pub root_dev: *mut UsbDevice,
}

type FnUsbInit = unsafe extern "C" fn();
type FnUsbFind = unsafe extern "C" fn() -> c_int;
type FnUsbGetBusses = unsafe extern "C" fn() -> *mut UsbBus;
type FnUsbOpen = unsafe extern "C" fn(*mut UsbDevice) -> *mut c_void;
type FnUsbClose = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnUsbControlMsg = unsafe extern "C" fn(
    *mut c_void, c_int, c_int, c_int, c_int, *mut c_char, c_int, c_int,
) -> c_int;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbInterfaceInfo {
    pub class: u8,
    pub subclass: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbConfigInfo {
    pub index: u32,
    pub config_value: u8,
    pub interfaces: Vec<UsbInterfaceInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbDeviceInfo {
    pub vid: u16,
    pub pid: u16,
    pub configs: Vec<UsbConfigInfo>,
}

impl UsbDeviceInfo {
    /// Returns `(cfg_idx, bConfigurationValue)` for the first CDC-NCM (`cls=0x02, sub=0x0D`) config.
    pub fn find_ncm_config(&self) -> Option<(u32, u8)> {
        self.configs
            .iter()
            .find(|c| c.interfaces.iter().any(|i| i.class == CDC_CLASS_COMM && i.subclass == CDC_SUBCLASS_NCM))
            .map(|c| (c.index, c.config_value))
    }
}

/// Dynamically loaded `libusb0.dll` handle with RAII `FreeLibrary`.
pub struct LibUsb0 {
    module: Hmodule,
    usb_init: FnUsbInit,
    usb_find_busses: FnUsbFind,
    usb_find_devices: FnUsbFind,
    usb_get_busses: FnUsbGetBusses,
    usb_open: FnUsbOpen,
    usb_close: FnUsbClose,
    usb_control_msg: FnUsbControlMsg,
}

impl Drop for LibUsb0 {
    fn drop(&mut self) {
        if !self.module.is_null() {
            // SAFETY: `self.module` was returned by `LoadLibraryW` and is freed once.
            unsafe {
                let _ = FreeLibrary(self.module);
            }
        }
    }
}

unsafe fn load_sym<T>(module: Hmodule, name: &'static CStr) -> Result<T> {
    // SAFETY: `module` is a valid loaded DLL handle and `name` is a NUL-terminated ASCII symbol.
    let ptr = unsafe { GetProcAddress(module, name.as_ptr()) };
    if ptr.is_null() {
        bail!("symbol {} not found in libusb0.dll", name.to_string_lossy());
    }
    // SAFETY: Caller supplies the exact C ABI function pointer type exported by `libusb0.dll`.
    Ok(unsafe { std::mem::transmute_copy(&ptr) })
}

/// Resolves trusted candidate paths for `libusb0.dll` inside ACL-hardened `%ProgramData%\ios-usb-ncm`.
pub fn candidate_dll_paths(custom: Option<&Path>) -> Vec<PathBuf> {
    let mut list = Vec::new();
    if let Some(p) = custom {
        list.push(p.to_path_buf());
    }
    list.push(libusb_dll_path());
    list.push(libusb_dir().join("bin").join(libusb_arch_dir()).join("libusb0.dll"));
    list
}

/// Verifies `path` against the pinned SHA-256 digest of `libusb-win32 1.4.0.2` `libusb0.dll`.
pub fn verify_libusb_dll_hash(path: &Path) -> Result<()> {
    let expected = expected_libusb_hashes().dll_sha256;
    let actual = sha256_file(path)?;
    if actual != expected {
        bail!(
            "refusing to load unverified libusb0.dll at {}: SHA-256 mismatch (expected {expected}, got {actual})",
            path.display()
        );
    }
    Ok(())
}

impl LibUsb0 {
    /// Verifies `libusb0.dll` SHA-256, loads it via `LoadLibraryW`, and calls `usb_init`.
    pub fn load(custom_dll: Option<&Path>) -> Result<Self> {
        let candidates = candidate_dll_paths(custom_dll);
        let dll_path = candidates.iter().find(|p| p.is_file()).cloned().ok_or_else(|| {
            let searched = candidates.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", ");
            anyhow!("libusb0.dll not found (searched {searched}). Run `ios-usb-ncm setup` first.")
        })?;

        verify_libusb_dll_hash(&dll_path)?;

        let wide = to_wide_null(&dll_path.to_string_lossy());
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 path verified by SHA-256 above.
        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        if module.is_null() {
            // SAFETY: `GetLastError` has no preconditions.
            let err = unsafe { GetLastError() };
            bail!("LoadLibraryW failed for {} (Win32 error {err})", dll_path.display());
        }

        let init_res = (|| -> Result<Self> {
            // SAFETY: `module` is valid and symbols match `libusb0.dll` exports.
            let loaded = unsafe {
                Self {
                    module,
                    usb_init: load_sym(module, c"usb_init")?,
                    usb_find_busses: load_sym(module, c"usb_find_busses")?,
                    usb_find_devices: load_sym(module, c"usb_find_devices")?,
                    usb_get_busses: load_sym(module, c"usb_get_busses")?,
                    usb_open: load_sym(module, c"usb_open")?,
                    usb_close: load_sym(module, c"usb_close")?,
                    usb_control_msg: load_sym(module, c"usb_control_msg")?,
                }
            };
            // SAFETY: `usb_init` is idempotent and required before enumeration.
            unsafe { (loaded.usb_init)() };
            Ok(loaded)
        })();
        if init_res.is_err() {
            // SAFETY: `module` was loaded above and not yet owned by `Self`.
            unsafe {
                let _ = FreeLibrary(module);
            }
        }
        init_res
    }

    fn scan_matching_device(&self, vid: u16, pid: Option<u16>) -> Option<(*mut UsbDevice, UsbDeviceInfo)> {
        // SAFETY: libusb bus/device pointers remain valid until the next rescan.
        unsafe {
            (self.usb_find_busses)();
            (self.usb_find_devices)();
            let mut bus_ptr = (self.usb_get_busses)();
            let mut fallback: Option<(*mut UsbDevice, UsbDeviceInfo)> = None;
            while !bus_ptr.is_null() {
                let bus = ptr::read_unaligned(bus_ptr);
                let mut dev_ptr = bus.devices;
                while !dev_ptr.is_null() {
                    let dev = ptr::read_unaligned(dev_ptr);
                    let (d_vid, d_pid) = (dev.descriptor.id_vendor, dev.descriptor.id_product);
                    if d_vid == vid {
                        let info = read_device_info(&dev);
                        if pid.is_some_and(|w| d_pid == w) || (pid.is_none() && d_pid == PREFERRED_IPAD_PID) {
                            return Some((dev_ptr, info));
                        }
                        if pid.is_none() && fallback.is_none() {
                            fallback = Some((dev_ptr, info));
                        }
                    }
                    dev_ptr = dev.next;
                }
                bus_ptr = bus.next;
            }
            fallback
        }
    }

    pub fn get_apple_mode(&self, vid: u16, pid: Option<u16>) -> Result<(UsbDeviceInfo, [u8; 4])> {
        let (dev_ptr, info) = self
            .scan_matching_device(vid, pid)
            .with_context(|| format!("Apple USB device (VID {vid:04X}) not visible via libusb0"))?;
        // SAFETY: `dev_ptr` comes from the immediately preceding libusb scan.
        let handle = unsafe { (self.usb_open)(dev_ptr) };
        if handle.is_null() {
            bail!("usb_open failed for {:04X}:{:04X}", info.vid, info.pid);
        }
        let mut buf = [0u8; 4];
        // SAFETY: `handle` is open and `buf` has 4 writable bytes matching `size = 4`.
        let rc = unsafe {
            let r = (self.usb_control_msg)(
                handle, REQ_TYPE_VENDOR_IN, REQ_GET_MODE, 0, 0, buf.as_mut_ptr().cast::<c_char>(), 4, 1500,
            );
            let _ = (self.usb_close)(handle);
            r
        };
        if rc < 1 {
            bail!("GET_MODE (0x45) control transfer failed (rc={rc})");
        }
        Ok((info, buf))
    }

    pub fn set_apple_mode(&self, vid: u16, pid: Option<u16>, mode: u16) -> Result<u8> {
        let (dev_ptr, info) = self
            .scan_matching_device(vid, pid)
            .with_context(|| format!("Apple USB device (VID {vid:04X}) not visible via libusb0"))?;
        // SAFETY: `dev_ptr` comes from the immediately preceding libusb scan.
        let handle = unsafe { (self.usb_open)(dev_ptr) };
        if handle.is_null() {
            bail!("usb_open failed for {:04X}:{:04X}", info.vid, info.pid);
        }
        let mut resp = [0xffu8; 1];
        // SAFETY: `handle` is open and `resp` has 1 writable byte matching `size = 1`.
        let rc = unsafe {
            let r = (self.usb_control_msg)(
                handle, REQ_TYPE_VENDOR_IN, REQ_SET_MODE, 0, i32::from(mode), resp.as_mut_ptr().cast::<c_char>(), 1, 2500,
            );
            let _ = (self.usb_close)(handle);
            r
        };
        if rc != 1 {
            bail!("SET_MODE ({mode}) transfer failed (rc={rc})");
        }
        if resp[0] != 0 {
            bail!("device rejected SET_MODE ({mode}) with status byte {}", resp[0]);
        }
        Ok(resp[0])
    }
}

unsafe fn read_device_info(dev: &UsbDevice) -> UsbDeviceInfo {
    let desc = dev.descriptor;
    let mut configs = Vec::new();
    let cfg_base = dev.config;
    if !cfg_base.is_null() {
        for c_idx in 0..usize::from(desc.b_num_configurations) {
            // SAFETY: `cfg_base` points to `b_num_configurations` contiguous `UsbConfigDescriptor`s.
            let cfg = unsafe { ptr::read_unaligned(cfg_base.add(c_idx)) };
            let mut interfaces = Vec::new();
            let iface_base = cfg.interface;
            if !iface_base.is_null() {
                for i_idx in 0..usize::from(cfg.b_num_interfaces) {
                    // SAFETY: `iface_base` points to `b_num_interfaces` contiguous `UsbInterface`s.
                    let iface = unsafe { ptr::read_unaligned(iface_base.add(i_idx)) };
                    let alt_base = iface.altsetting;
                    if !alt_base.is_null() {
                        for a_idx in 0..(iface.num_altsetting.max(0) as usize) {
                            // SAFETY: `alt_base` points to `num_altsetting` descriptors.
                            let alt = unsafe { ptr::read_unaligned(alt_base.add(a_idx)) };
                            interfaces.push(UsbInterfaceInfo {
                                class: alt.b_interface_class,
                                subclass: alt.b_interface_sub_class,
                            });
                        }
                    }
                }
            }
            configs.push(UsbConfigInfo {
                index: c_idx as u32,
                config_value: cfg.b_configuration_value,
                interfaces,
            });
        }
    }
    UsbDeviceInfo { vid: desc.id_vendor, pid: desc.id_product, configs }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn libusb_win32_x64_abi_sizes_and_offsets_match() {
        assert_eq!(size_of::<UsbEndpointDescriptor>(), 21);
        assert_eq!(offset_of!(UsbEndpointDescriptor, extra), 9);
        assert_eq!(offset_of!(UsbEndpointDescriptor, extralen), 17);
        assert_eq!(size_of::<UsbInterfaceDescriptor>(), 29);
        assert_eq!(offset_of!(UsbInterfaceDescriptor, endpoint), 9);
        assert_eq!(offset_of!(UsbInterfaceDescriptor, extralen), 25);
        assert_eq!(size_of::<UsbInterface>(), 12);
        assert_eq!(offset_of!(UsbInterface, num_altsetting), 8);
        assert_eq!(size_of::<UsbConfigDescriptor>(), 29);
        assert_eq!(offset_of!(UsbConfigDescriptor, b_configuration_value), 5);
        assert_eq!(offset_of!(UsbConfigDescriptor, interface), 9);
        assert_eq!(size_of::<UsbDeviceDescriptor>(), 18);
        assert_eq!(offset_of!(UsbDeviceDescriptor, id_vendor), 8);
        assert_eq!(offset_of!(UsbDeviceDescriptor, id_product), 10);
        assert_eq!(offset_of!(UsbDeviceDescriptor, b_num_configurations), 17);
        assert_eq!(size_of::<UsbDevice>(), 580);
        assert_eq!(offset_of!(UsbDevice, filename), 16);
        assert_eq!(offset_of!(UsbDevice, bus), 528);
        assert_eq!(offset_of!(UsbDevice, descriptor), 536);
        assert_eq!(offset_of!(UsbDevice, config), 554);
        assert_eq!(offset_of!(UsbDevice, dev), 562);
        assert_eq!(offset_of!(UsbDevice, children), 572);
        assert_eq!(size_of::<UsbBus>(), 548);
        assert_eq!(offset_of!(UsbBus, devices), 528);
        assert_eq!(offset_of!(UsbBus, location), 536);
        assert_eq!(offset_of!(UsbBus, root_dev), 540);
    }

    #[test]
    fn detects_cdc_ncm_configuration_index() {
        let info = UsbDeviceInfo {
            vid: 0x05AC,
            pid: 0x12AB,
            configs: vec![
                UsbConfigInfo {
                    index: 2,
                    config_value: 3,
                    interfaces: vec![UsbInterfaceInfo { class: 0x06, subclass: 0x01 }],
                },
                UsbConfigInfo {
                    index: 4,
                    config_value: 5,
                    interfaces: vec![UsbInterfaceInfo { class: 0x02, subclass: 0x0D }],
                },
            ],
        };
        assert_eq!(info.find_ncm_config(), Some((4, 5)));
    }

    #[test]
    fn rejects_unverified_libusb_dll() {
        let fake = std::env::temp_dir().join(format!("fake-libusb0-{}.dll", std::process::id()));
        std::fs::write(&fake, b"not a valid libusb0.dll").unwrap();
        let res = verify_libusb_dll_hash(&fake);
        let _ = std::fs::remove_file(&fake);
        assert!(res.is_err(), "tampered libusb0.dll must be rejected before LoadLibraryW");
    }
}
