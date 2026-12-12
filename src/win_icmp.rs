//! Native Win32 ICMP Echo (`iphlpapi.dll::IcmpSendEcho`) with sub-millisecond RTT timing.
//!
//! Inputs: destination `Ipv4Addr`, probe count, and per-probe timeout in milliseconds.
//! Outputs: `PingResult { reachable, rtt_ms }` with zero subprocesses.
//! Invariants: `IcmpCreateFile` handle is always closed via `IcmpCloseHandle`; reply reads use `read_unaligned`.

use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::ptr;
use std::time::Instant;

const IP_SUCCESS: u32 = 0;
const INVALID_HANDLE_VALUE: *mut c_void = !0usize as *mut c_void;

#[repr(C)]
struct IpOptionInformation {
    ttl: u8,
    tos: u8,
    flags: u8,
    options_size: u8,
    options_data: *mut u8,
}

#[repr(C)]
struct IcmpEchoReply {
    address: u32,
    status: u32,
    round_trip_time: u32,
    data_size: u16,
    reserved: u16,
    data: *mut c_void,
    options: IpOptionInformation,
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn IcmpCreateFile() -> *mut c_void;
    fn IcmpCloseHandle(icmp_handle: *mut c_void) -> i32;
    fn IcmpSendEcho(
        icmp_handle: *mut c_void,
        destination_address: u32,
        request_data: *const u8,
        request_size: u16,
        request_options: *const c_void,
        reply_buffer: *mut u8,
        reply_size: u32,
        timeout: u32,
    ) -> u32;
}

#[derive(Debug, Clone, Copy)]
pub struct PingResult {
    pub reachable: bool,
    pub rtt_ms: Option<f64>,
}

/// Sends `count` native Win32 ICMP Echo probes via `iphlpapi.dll` (zero subprocesses, sub-ms RTT).
pub fn icmp_ping(dest: Ipv4Addr, count: u32, timeout_ms: u32) -> PingResult {
    // SAFETY: `IcmpCreateFile` takes no parameters and returns a handle closed via `IcmpCloseHandle`.
    let handle = unsafe { IcmpCreateFile() };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return PingResult { reachable: false, rtt_ms: None };
    }

    let payload = b"ios-usb-ncm-ping";
    let dest_u32 = u32::from_ne_bytes(dest.octets());
    let mut reply_buf = vec![0u8; std::mem::size_of::<IcmpEchoReply>() + payload.len() + 64];
    let mut best_ms: Option<f64> = None;

    for _ in 0..count.max(1) {
        let t0 = Instant::now();
        // SAFETY: `handle` is open; `payload` and `reply_buf` are valid buffers with matching lengths.
        let replies = unsafe {
            IcmpSendEcho(
                handle,
                dest_u32,
                payload.as_ptr(),
                payload.len() as u16,
                ptr::null(),
                reply_buf.as_mut_ptr(),
                reply_buf.len() as u32,
                timeout_ms,
            )
        };
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        if replies > 0 {
            // SAFETY: `reply_buf` is larger than `IcmpEchoReply`; `read_unaligned` avoids alignment UB.
            let rep = unsafe { ptr::read_unaligned(reply_buf.as_ptr().cast::<IcmpEchoReply>()) };
            if rep.status == IP_SUCCESS {
                let rtt = (elapsed_ms * 100.0).round() / 100.0;
                best_ms = Some(best_ms.map_or(rtt, |prev| prev.min(rtt)));
            }
        }
    }

    // SAFETY: `handle` was returned by `IcmpCreateFile` and is closed once.
    unsafe {
        let _ = IcmpCloseHandle(handle);
    }
    PingResult { reachable: best_ms.is_some(), rtt_ms: best_ms }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_icmp_ping_loopback_succeeds() {
        let res = icmp_ping(Ipv4Addr::LOCALHOST, 2, 1000);
        assert!(res.reachable, "native IcmpSendEcho to 127.0.0.1 must succeed");
        assert!(res.rtt_ms.is_some_and(|ms| ms < 100.0));
    }
}
