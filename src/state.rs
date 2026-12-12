//! External integration contract (`schema_version = 1`) for `state.json` and `--json` output.
//!
//! Inputs: runtime link, adapter, ICMP, USB, and Windows service inspection results.
//! Outputs: atomic `%ProgramData%\ios-usb-ncm\state.json` (world-readable, zero secrets)
//! and deterministic JSON emitted by `status --json`, `ensure --json`, `release --json`, etc.

use crate::config::{ServiceMode, write_file_atomic};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const SCHEMA_VERSION: u32 = 1;

/// High-level state machine value consumed by external tools and scripts.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LinkState {
    Ready,
    DegradedZeroSpeed,
    Disconnected,
    SetupRequired,
}

impl LinkState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::DegradedZeroSpeed => "degraded_zero_speed",
            Self::Disconnected => "disconnected",
            Self::SetupRequired => "setup_required",
        }
    }
}

/// USB device identity and ICMP reachability snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct DeviceStatus {
    pub vid: Option<String>,
    pub pid: Option<String>,
    pub instance_id: Option<String>,
    pub usb_mode: Option<u8>,
    pub reachable: bool,
    pub rtt_ms: Option<f64>,
}

/// Versioned external status contract (`schema_version = 1`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LinkStatus {
    pub schema_version: u32,
    pub tool_version: String,
    pub link_state: LinkState,
    pub host_ip: String,
    pub device_ip: String,
    pub prefix_len: u8,
    pub adapter_name: Option<String>,
    pub link_speed_bps: Option<u64>,
    pub offloads_disabled: Option<bool>,
    pub service_installed: bool,
    pub service_running: bool,
    #[serde(default)]
    pub service_mode: ServiceMode,
    #[serde(default)]
    pub service_active: bool,
    #[serde(default)]
    pub service_paused: bool,
    pub device: DeviceStatus,
    pub updated_at_unix: u64,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Atomically persists `state.json` via a temp file + retrying replace rename.
pub fn write_state_atomic(path: &Path, status: &LinkStatus) -> Result<()> {
    let body = serde_json::to_string_pretty(status).context("failed to serialize LinkStatus")?;
    write_file_atomic(path, body.as_bytes())
}

/// Best-effort read of `%ProgramData%\ios-usb-ncm\state.json`.
pub fn read_state(path: &Path) -> Option<LinkStatus> {
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_state_serializes_as_snake_case() {
        assert_eq!(serde_json::to_string(&LinkState::Ready).unwrap(), "\"ready\"");
        assert_eq!(
            serde_json::to_string(&LinkState::DegradedZeroSpeed).unwrap(),
            "\"degraded_zero_speed\""
        );
        assert_eq!(
            serde_json::to_string(&LinkState::Disconnected).unwrap(),
            "\"disconnected\""
        );
        assert_eq!(
            serde_json::to_string(&LinkState::SetupRequired).unwrap(),
            "\"setup_required\""
        );
    }

    #[test]
    fn state_v1_json_round_trip() {
        let status = LinkStatus {
            schema_version: SCHEMA_VERSION,
            tool_version: "0.1.0".to_string(),
            link_state: LinkState::Ready,
            host_ip: "100.64.99.1".to_string(),
            device_ip: "100.64.99.2".to_string(),
            prefix_len: 30,
            adapter_name: Some("Ethernet 4".to_string()),
            link_speed_bps: Some(5_000_000_000),
            offloads_disabled: Some(true),
            service_installed: true,
            service_running: true,
            service_mode: ServiceMode::OnDemand,
            service_active: true,
            service_paused: false,
            device: DeviceStatus {
                vid: Some("05AC".to_string()),
                pid: Some("12AB".to_string()),
                instance_id: Some(r"USB\VID_05AC&PID_12AB\TESTSERIAL".to_string()),
                usb_mode: Some(3),
                reachable: true,
                rtt_ms: Some(0.42),
            },
            updated_at_unix: 1_760_000_000,
        };
        let text = serde_json::to_string_pretty(&status).unwrap();
        let parsed: LinkStatus = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed, status);
        assert_eq!(parsed.schema_version, 1);
    }
}
