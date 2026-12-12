//! Zero-UAC session control (`release`, `pause`, `resume`) for clean AltStore / iTunes coexistence.
//!
//! Inputs: `Config`, timeout durations, and optional cancellation flags.
//! Outputs: standard Apple USB (`usbmuxd`) restoration and updated `LinkStatus` snapshots.
//! Invariants: non-elevated callers signal `Global\ios-usb-ncm-{release,pause,wake}` with zero UAC;
//! elevated/service `run_release` always restores `OriginalConfigurationValue = safe_config_index`.

use crate::config::{Config, SERVICE_NAME, load_config, state_path};
use crate::ops::{
    EnsureOptions, run_ensure, run_status, run_status_with_service_flags, set_usb_cfg, wait_pnp_ok,
};
use crate::scm;
use crate::state::{LinkState, LinkStatus, read_state, write_state_atomic};
use crate::win_net::{find_apple_ncm_adapter, remove_temp_dhcp_fw_rule};
use crate::win_pnp::{
    find_apple_usb_devices, pnputil_restart, stop_apple_mobile_device_process,
};
use crate::win_sys::{is_elevated, signal_pause_event, signal_release_event};
use anyhow::{Result, bail};
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const APPLE_MOBILE_DEVICE_SERVICE: &str = "Apple Mobile Device Service";

/// Elevated / service-side release back to standard Apple USB (`usbmuxd`) mode for AltStore / iTunes.
pub fn run_release(
    cfg: &Config,
    cancel: Option<&AtomicBool>,
    mark_paused: bool,
) -> Result<LinkStatus> {
    if !is_elevated() {
        bail!(
            "`release` requires Administrator privileges when the `{SERVICE_NAME}` service is not running."
        );
    }

    remove_temp_dhcp_fw_rule();

    let devices = find_apple_usb_devices(cfg.vid, cfg.pid, true);
    if !devices.is_empty() {
        // Stop Store iTunes helper briefly before PnP restart to avoid Event ID 225 veto.
        stop_apple_mobile_device_process();
        thread::sleep(Duration::from_millis(400));
    }
    for dev in &devices {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            bail!("release cancelled");
        }
        set_usb_cfg(&dev.instance_id, cfg.safe_config_index, 0)?;
        let _ = pnputil_restart(&dev.instance_id);
        let _ = wait_pnp_ok(&dev.instance_id, Duration::from_secs(15), cancel);
    }

    // Wait up to 15s for the MI_02 CDC-NCM adapter to disappear so standard usbmuxd is ready.
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            break;
        }
        let ncm = find_apple_ncm_adapter(cfg.vid, cfg.pid).ok().flatten();
        if ncm.is_none() || !ncm.as_ref().is_some_and(|a| a.is_up()) {
            break;
        }
        thread::sleep(Duration::from_millis(400));
    }

    // Best-effort restart of classic Apple Mobile Device Service if installed and stopped.
    let amds = scm::query_service_status(APPLE_MOBILE_DEVICE_SERVICE);
    if amds.installed && !amds.running {
        let _ = scm::start_named_service(APPLE_MOBILE_DEVICE_SERVICE);
    }

    let st = run_status_with_service_flags(cfg, Some(false), Some(mark_paused));
    let _ = write_state_atomic(&state_path(), &st);
    Ok(st)
}

/// Releases CDC-NCM back to normal Apple USB (`usbmuxd`) mode: idempotent when already released,
/// zero-UAC via service when running, or direct elevated execution otherwise.
pub fn run_release_cmd(timeout_secs: u64) -> Result<LinkStatus> {
    let cfg = load_config()?;
    let st = run_status(&cfg);

    // Idempotent fast path: already cleanly released & paused -> never disturb an active AltStore/iTunes session.
    if st.service_running
        && !st.service_active
        && st.service_paused
        && st.link_state == LinkState::Disconnected
        && st.adapter_name.is_none()
    {
        return Ok(st);
    }

    if st.service_running {
        let st_path = state_path();
        let before_mtime = fs::metadata(&st_path).and_then(|m| m.modified()).ok();
        if !signal_release_event()? {
            bail!("Service reports running, but release control event was not found.");
        }
        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        while Instant::now() < deadline {
            thread::sleep(Duration::from_millis(300));
            let after_mtime = fs::metadata(&st_path).and_then(|m| m.modified()).ok();
            let updated = after_mtime.is_some() && after_mtime != before_mtime;
            if updated
                && let Some(persisted) = read_state(&st_path)
                && !persisted.service_active
                && persisted.service_paused
                && persisted.link_state != LinkState::Ready
                && persisted.adapter_name.is_none()
            {
                return Ok(run_status(&cfg));
            }
        }
        let final_st = run_status(&cfg);
        bail!(
            "Timed out after {timeout_secs}s waiting for service to finish releasing CDC-NCM (state={}, adapter={:?})",
            final_st.link_state.as_str(),
            final_st.adapter_name
        );
    }

    if is_elevated() {
        return run_release(&cfg, None, false);
    }

    bail!(
        "The `{SERVICE_NAME}` service is not running. Run `ios-usb-ncm release` as Administrator, \
         or install the service once via `ios-usb-ncm install-service` for zero-UAC release."
    )
}

/// Signals `Global\ios-usb-ncm-pause` (zero UAC) so the service stops auto-reconnecting
/// without tearing down an active link immediately.
pub fn run_pause_cmd() -> Result<LinkStatus> {
    let cfg = load_config()?;
    let st = run_status(&cfg);
    if !st.service_running {
        bail!("The `{SERVICE_NAME}` service is not running (nothing to pause).");
    }
    if st.service_paused && !st.service_active {
        return Ok(st);
    }
    if !signal_pause_event()? {
        bail!("Service reports running, but pause control event was not found.");
    }
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(150));
        let cur = run_status(&cfg);
        if cur.service_paused {
            return Ok(cur);
        }
    }
    bail!("Timed out after 15s waiting for `{SERVICE_NAME}` service to acknowledge pause.")
}

/// Clears pause and activates CDC-NCM via zero-UAC `Global\ios-usb-ncm-wake` (same as `ensure`).
pub fn run_resume_cmd(timeout_secs: u64) -> Result<LinkStatus> {
    run_ensure(&EnsureOptions { timeout_secs })
}
