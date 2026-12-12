//! Native Windows Service runtime (`service-run`) with on-demand default and zero-UAC control.
//!
//! Inputs: SCM lifecycle (`STOP`/`SHUTDOWN`), `Global\ios-usb-ncm-{wake,release,pause}`, and `Config`.
//! Outputs: zero-UAC CDC-NCM activation, clean AltStore/iTunes release, and continuous DHCP renewals.
//! Invariants: `on-demand` never hijacks USB on boot/plug-in and auto-deactivates on physical unplug;
//! stop-event lifetime is protected by `Mutex<Option<Arc<WinHandle>>>` (zero use-after-close).

use crate::config::{SERVICE_NAME, ServiceMode, data_dir, load_config, state_path};
use crate::dhcp::{DhcpConfig, serve_loop};
use crate::ops::{ConnectOptions, run_connect, run_status_with_service_flags};
use crate::ops_control::run_release;
use crate::ops_setup::is_device_setup_done;
use crate::scm::{
    SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS,
    ServiceStatus,
};
use crate::state::{LinkState, write_state_atomic};
use crate::win_net::{remove_temp_dhcp_fw_rule, set_temp_dhcp_fw_rule};
use crate::win_pnp::find_apple_usb_devices;
use crate::win_sys::{
    WAIT_OBJECT_0, WinHandle, create_manual_event, create_pause_event, create_release_event,
    create_wake_event, harden_data_dir_dacl, set_event, to_wide_null, wait_for_any,
};
use anyhow::{Result, bail};
use std::ffi::c_void;
use std::ptr;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const SERVICE_CONTROL_INTERROGATE: u32 = 0x0000_0004;
const SERVICE_CONTROL_SHUTDOWN: u32 = 0x0000_0005;

const SERVICE_START_PENDING: u32 = 0x0000_0002;
const SERVICE_STOP_PENDING: u32 = 0x0000_0003;

const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;
const NO_ERROR: u32 = 0;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;

static SVC_STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);
static SVC_STOP_EVENT: Mutex<Option<Arc<WinHandle>>> = Mutex::new(None);
static SVC_STOP_FLAG: AtomicBool = AtomicBool::new(false);
static SVC_CHECK_POINT: AtomicU32 = AtomicU32::new(0);

type SvcMainProc = unsafe extern "system" fn(u32, *mut *mut u16);
type HandlerExProc = unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32;

#[repr(C)]
struct ServiceTableEntryW {
    lp_service_name: *const u16,
    lp_service_proc: Option<SvcMainProc>,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> u32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn StartServiceCtrlDispatcherW(lp_table: *const ServiceTableEntryW) -> i32;
    fn RegisterServiceCtrlHandlerExW(
        lp_service_name: *const u16,
        lp_handler_proc: HandlerExProc,
        lp_context: *mut c_void,
    ) -> *mut c_void;
    fn SetServiceStatus(h_status: *mut c_void, lp_status: *const ServiceStatus) -> i32;
}

/// Entry point for the hidden `service-run` subcommand launched by Windows SCM.
pub fn run_service_dispatcher() -> Result<()> {
    let name_w = to_wide_null(SERVICE_NAME);
    let table = [
        ServiceTableEntryW {
            lp_service_name: name_w.as_ptr(),
            lp_service_proc: Some(service_main),
        },
        ServiceTableEntryW {
            lp_service_name: ptr::null(),
            lp_service_proc: None,
        },
    ];
    // SAFETY: `table` is NULL-terminated and `name_w` lives until the dispatcher returns.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        // SAFETY: `GetLastError` has no preconditions.
        let err = unsafe { GetLastError() };
        bail!("StartServiceCtrlDispatcherW failed (Win32 error {err}; must be launched by SCM)");
    }
    Ok(())
}

fn report_state(state: u32, exit_code: u32, wait_hint: u32) {
    let h = SVC_STATUS_HANDLE.load(Ordering::Acquire) as *mut c_void;
    if h.is_null() {
        return;
    }
    let accepted = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    } else {
        0
    };
    let check_point = if state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING {
        SVC_CHECK_POINT.fetch_add(1, Ordering::Relaxed) + 1
    } else {
        SVC_CHECK_POINT.store(0, Ordering::Relaxed);
        0
    };
    let status = ServiceStatus {
        dw_service_type: SERVICE_WIN32_OWN_PROCESS,
        dw_current_state: state,
        dw_controls_accepted: accepted,
        dw_win32_exit_code: exit_code,
        dw_service_specific_exit_code: 0,
        dw_check_point: check_point,
        dw_wait_hint: wait_hint,
    };
    // SAFETY: `h` was returned by `RegisterServiceCtrlHandlerExW`.
    unsafe {
        let _ = SetServiceStatus(h, &status);
    }
}

unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            report_state(SERVICE_STOP_PENDING, NO_ERROR, 5000);
            SVC_STOP_FLAG.store(true, Ordering::SeqCst);
            if let Ok(guard) = SVC_STOP_EVENT.lock()
                && let Some(ev) = guard.as_ref()
            {
                set_event(ev);
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

struct BackgroundDhcp {
    cancel: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl BackgroundDhcp {
    fn start(cfg: DhcpConfig, adapter_name: &str, fw_already_set: bool) -> Self {
        if !fw_already_set {
            let _ = set_temp_dhcp_fw_rule(adapter_name);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancel);
        let handle = thread::spawn(move || {
            let _ = serve_loop(&cfg, &flag);
        });
        Self {
            cancel,
            handle: Some(handle),
        }
    }

    fn is_finished(&self) -> bool {
        self.handle.as_ref().is_none_or(JoinHandle::is_finished)
    }

    fn stop(mut self) {
        self.cancel.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        remove_temp_dhcp_fw_rule();
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name_w = to_wide_null(SERVICE_NAME);
    // SAFETY: `name_w` is NUL-terminated UTF-16 and `service_ctrl_handler` matches `HandlerExProc`.
    let status_h = unsafe {
        RegisterServiceCtrlHandlerExW(name_w.as_ptr(), service_ctrl_handler, ptr::null_mut())
    };
    if status_h.is_null() {
        return;
    }
    SVC_STATUS_HANDLE.store(status_h as usize, Ordering::Release);
    SVC_STOP_FLAG.store(false, Ordering::SeqCst);
    report_state(SERVICE_START_PENDING, NO_ERROR, 3000);

    let _ = harden_data_dir_dacl(&data_dir());

    let Ok(stop_ev) = create_manual_event().map(Arc::new) else {
        report_state(SERVICE_STOPPED, 1, 0);
        return;
    };
    let (Ok(wake_ev), Ok(release_ev), Ok(pause_ev)) = (
        create_wake_event(),
        create_release_event(),
        create_pause_event(),
    ) else {
        report_state(SERVICE_STOPPED, 1, 0);
        return;
    };
    if let Ok(mut slot) = SVC_STOP_EVENT.lock() {
        *slot = Some(Arc::clone(&stop_ev));
    }
    report_state(SERVICE_RUNNING, NO_ERROR, 0);

    service_watchdog_loop(&stop_ev, &wake_ev, &release_ev, &pause_ev);

    report_state(SERVICE_STOP_PENDING, NO_ERROR, 3000);
    if let Ok(mut slot) = SVC_STOP_EVENT.lock() {
        let _ = slot.take();
    }
    drop(stop_ev);
    remove_temp_dhcp_fw_rule();
    report_state(SERVICE_STOPPED, NO_ERROR, 0);
}

fn service_watchdog_loop(
    stop_ev: &WinHandle,
    wake_ev: &WinHandle,
    release_ev: &WinHandle,
    pause_ev: &WinHandle,
) {
    const BACKOFF_SECS: &[u64] = &[2, 5, 15, 30, 60];
    let init_cfg = load_config().unwrap_or_default();
    let mut active = init_cfg.service_mode == ServiceMode::Auto;
    let mut paused = false;
    let mut was_ready = false;
    let mut backoff_idx = 0usize;
    let mut next_attempt = Instant::now();
    let mut last_instance: Option<String> = None;
    let mut bg_dhcp: Option<BackgroundDhcp> = None;
    let mut woken = false;
    let mut skip_next_state_write = false;

    while !SVC_STOP_FLAG.load(Ordering::SeqCst) {
        let cfg = load_config().unwrap_or_default();
        let present = find_apple_usb_devices(cfg.vid, cfg.pid, true);

        // Anti-hijack rule in OnDemand mode: physical USB unplug automatically releases the
        // session so plugging back in later for AltStore/iTunes never hijacks USB unexpectedly.
        if cfg.service_mode == ServiceMode::OnDemand && active && present.is_empty() {
            active = false;
            was_ready = false;
            if let Some(bg) = bg_dhcp.take() {
                bg.stop();
            }
        }

        let mut status = run_status_with_service_flags(&cfg, Some(active), Some(paused));
        // Rapid unplug+replug between 5s ticks drops MI_02 back to Disconnected while `present` is non-empty.
        if cfg.service_mode == ServiceMode::OnDemand
            && active
            && was_ready
            && !woken
            && status.link_state == LinkState::Disconnected
        {
            active = false;
            was_ready = false;
            if let Some(bg) = bg_dhcp.take() {
                bg.stop();
            }
            status.service_active = false;
        }
        if !skip_next_state_write {
            let _ = write_state_atomic(&state_path(), &status);
        }
        skip_next_state_write = false;

        if status.device.instance_id != last_instance {
            last_instance = status.device.instance_id.clone();
            backoff_idx = 0;
            next_attempt = Instant::now();
        }

        if bg_dhcp.as_ref().is_some_and(BackgroundDhcp::is_finished)
            && let Some(dead) = bg_dhcp.take()
        {
            dead.stop();
        }

        let allow_connect = !paused && (active || cfg.service_mode == ServiceMode::Auto);
        let wait_ms = match status.link_state {
            LinkState::Ready => {
                backoff_idx = 0;
                if active {
                    was_ready = true;
                }
                if allow_connect
                    && bg_dhcp.is_none()
                    && let (Ok(dcfg), Some(aname)) =
                        (DhcpConfig::from_app_config(&cfg), status.adapter_name.as_deref())
                {
                    bg_dhcp = Some(BackgroundDhcp::start(dcfg, aname, false));
                }
                5000
            }
            LinkState::DegradedZeroSpeed | LinkState::Disconnected => {
                let ready_for_connect =
                    allow_connect && present.first().is_some_and(is_device_setup_done);
                if ready_for_connect && (woken || Instant::now() >= next_attempt) {
                    if let Some(bg) = bg_dhcp.take() {
                        bg.stop();
                    }
                    let opts = ConnectOptions {
                        keep_fw_rule_for_service: true,
                        ..ConnectOptions::default()
                    };
                    match run_connect(&opts, Some(&SVC_STOP_FLAG)) {
                        Ok(new_st) if new_st.link_state == LinkState::Ready => {
                            active = true;
                            paused = false;
                            was_ready = true;
                            backoff_idx = 0;
                            skip_next_state_write = true;
                            if let (Ok(dcfg), Some(aname)) = (
                                DhcpConfig::from_app_config(&cfg),
                                new_st.adapter_name.as_deref(),
                            ) {
                                bg_dhcp = Some(BackgroundDhcp::start(dcfg, aname, true));
                            }
                        }
                        _ => {
                            remove_temp_dhcp_fw_rule();
                            let secs = BACKOFF_SECS[backoff_idx.min(BACKOFF_SECS.len() - 1)];
                            backoff_idx = (backoff_idx + 1).min(BACKOFF_SECS.len() - 1);
                            next_attempt = Instant::now() + Duration::from_secs(secs);
                        }
                    }
                    1000
                } else {
                    if !ready_for_connect
                        && let Some(bg) = bg_dhcp.take()
                    {
                        bg.stop();
                    }
                    2000
                }
            }
            LinkState::SetupRequired => {
                if let Some(bg) = bg_dhcp.take() {
                    bg.stop();
                }
                5000
            }
        };

        woken = false;
        match wait_for_any(&[stop_ev, wake_ev, release_ev, pause_ev], wait_ms) {
            Ok(rc) if rc == WAIT_OBJECT_0 => break,
            Ok(rc) if rc == WAIT_OBJECT_0 + 1 => {
                // `ensure` / `resume`: activate session and clear pause.
                active = true;
                paused = false;
                was_ready = false;
                woken = true;
                backoff_idx = 0;
                next_attempt = Instant::now();
            }
            Ok(rc) if rc == WAIT_OBJECT_0 + 2 => {
                // `release`: stop DHCP, pause auto-reconnect, and restore standard Apple USB mode.
                if let Some(bg) = bg_dhcp.take() {
                    bg.stop();
                }
                active = false;
                paused = true;
                was_ready = false;
                let latest_cfg = load_config().unwrap_or_default();
                let _ = run_release(&latest_cfg, Some(&SVC_STOP_FLAG), true);
                skip_next_state_write = true;
            }
            Ok(rc) if rc == WAIT_OBJECT_0 + 3 => {
                // `pause`: stop DHCP and prevent auto-reconnect without forcing USB reset.
                if let Some(bg) = bg_dhcp.take() {
                    bg.stop();
                }
                active = false;
                paused = true;
                was_ready = false;
            }
            _ => {}
        }
    }

    if let Some(bg) = bg_dhcp.take() {
        bg.stop();
    }
}
