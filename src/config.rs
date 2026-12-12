//! Persistent configuration, default RFC 6598 subnet, pinned libusb-win32 hashes, and paths.
//!
//! Inputs: `%ProgramData%\ios-usb-ncm\config.json` (optional) and CLI overrides.
//! Outputs: validated `Config`, IPv4 subnet math helpers, atomic file write helper, and pinned hashes.
//! Invariants: defaults use RFC 6598 `100.64.99.1/30` <-> `100.64.99.2/30` and never touch RFC 1918.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SERVICE_NAME: &str = "ios-usb-ncm";
pub const SERVICE_DISPLAY_NAME: &str = "iOS/iPadOS USB CDC-NCM Auto-Reconnect";
pub const SERVICE_DESCRIPTION: &str =
    "Maintains a Windows 11 <-> iOS/iPadOS USB CDC-NCM point-to-point IPv4 link and mini DHCP.";
pub const WAKE_EVENT_NAME: &str = "Global\\ios-usb-ncm-wake";
pub const RELEASE_EVENT_NAME: &str = "Global\\ios-usb-ncm-release";
pub const PAUSE_EVENT_NAME: &str = "Global\\ios-usb-ncm-pause";
pub const FW_RULE_NAME: &str = "ios-usb-ncm-temp-dhcp";

pub const APPLE_VID: u16 = 0x05AC;
pub const PREFERRED_IPAD_PID: u16 = 0x12AB;

pub const DEFAULT_HOST_IP: &str = "100.64.99.1";
pub const DEFAULT_DEVICE_IP: &str = "100.64.99.2";
pub const DEFAULT_PREFIX_LEN: u8 = 30;
pub const DEFAULT_SAFE_CONFIG_INDEX: u32 = 2;
pub const DEFAULT_NCM_CONFIG_INDEX: u32 = 4;
pub const DEFAULT_LEASE_SECS: u32 = 86_400;

pub const LIBUSB_ZIP_URL: &str =
    "https://github.com/mcuee/libusb-win32/releases/download/release_1.4.0.2/libusb-win32-bin-1.4.0.2.zip";
pub const LIBUSB_ZIP_SHA256: &str =
    "00004c92cdb99be36e17fb2377165eb97e63b48ba895bfc04a642ea9c3e26d94";
pub const LIBUSB_ZIP_ROOT_DIR: &str = "libusb-win32-bin-1.4.0.2";

/// Pinned SHA-256 digests for binaries extracted from `libusb-win32-bin-1.4.0.2.zip`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LibusbHashes {
    pub dll_sha256: &'static str,
    pub sys_sha256: &'static str,
    pub install_filter_sha256: &'static str,
}

pub const LIBUSB_HASHES_AMD64: LibusbHashes = LibusbHashes {
    dll_sha256: "0cd18719d5701e9cc642fc93a83f13830931d6f29f664fedbdf212bcb7c349bd",
    sys_sha256: "cda0070fe4f7c5de5d3bb06fa6d7e29e6f6740c0f2fa319fb5c1af235d78d616",
    install_filter_sha256: "95f4f575639b9a4bf4f8a2f2ee226720cf87fb962aa33b6327ef0c704b63a3c4",
};

pub const LIBUSB_HASHES_ARM64: LibusbHashes = LibusbHashes {
    dll_sha256: "8b85274c64261d7affbc897a15ccfe78ee35b682a4595f870980e17667aac7d1",
    sys_sha256: "d9d279b943aa71bd4933b9791afa53c4d5751829d4e78c12b3a4632839a9e60c",
    install_filter_sha256: "56dcc6d31efa89dcbcf071525689a81a22c8fbe176db9d9f83a884d32fecd9ef",
};

/// Returns the architecture folder name used inside `libusb-win32-bin-1.4.0.2.zip`.
pub fn libusb_arch_dir() -> &'static str {
    if cfg!(target_arch = "aarch64") { "arm64" } else { "amd64" }
}

/// Returns the pinned SHA-256 digests for the current target architecture.
pub fn expected_libusb_hashes() -> LibusbHashes {
    if cfg!(target_arch = "aarch64") {
        LIBUSB_HASHES_ARM64
    } else {
        LIBUSB_HASHES_AMD64
    }
}

/// Background service activation mode.
/// `OnDemand` (default) avoids hijacking USB when using AltStore / iTunes / Apple Devices.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceMode {
    #[default]
    OnDemand,
    Auto,
}

impl ServiceMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OnDemand => "on-demand",
            Self::Auto => "auto",
        }
    }
}

/// Persistent configuration stored in `%ProgramData%\ios-usb-ncm\config.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Config {
    pub host_ip: String,
    pub device_ip: String,
    pub prefix_len: u8,
    pub vid: u16,
    pub pid: Option<u16>,
    pub safe_config_index: u32,
    pub ncm_config_index: u32,
    pub lease_secs: u32,
    pub disable_ptp: bool,
    pub service_mode: ServiceMode,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            host_ip: DEFAULT_HOST_IP.to_string(),
            device_ip: DEFAULT_DEVICE_IP.to_string(),
            prefix_len: DEFAULT_PREFIX_LEN,
            vid: APPLE_VID,
            pid: None,
            safe_config_index: DEFAULT_SAFE_CONFIG_INDEX,
            ncm_config_index: DEFAULT_NCM_CONFIG_INDEX,
            lease_secs: DEFAULT_LEASE_SECS,
            disable_ptp: true,
            service_mode: ServiceMode::OnDemand,
        }
    }
}

impl Config {
    pub fn host_ipv4(&self) -> Result<Ipv4Addr> {
        self.host_ip
            .parse::<Ipv4Addr>()
            .with_context(|| format!("invalid host_ip: {}", self.host_ip))
    }

    pub fn device_ipv4(&self) -> Result<Ipv4Addr> {
        self.device_ip
            .parse::<Ipv4Addr>()
            .with_context(|| format!("invalid device_ip: {}", self.device_ip))
    }

    pub fn validate(&self) -> Result<()> {
        if self.prefix_len == 0 || self.prefix_len > 30 {
            bail!("prefix_len must be between 1 and 30 (got {})", self.prefix_len);
        }
        let host = self.host_ipv4()?;
        let device = self.device_ipv4()?;
        if host == device {
            bail!("host_ip and device_ip must be distinct ({host})");
        }
        let mask = prefix_to_mask_u32(self.prefix_len);
        let host_net = u32::from(host) & mask;
        let dev_net = u32::from(device) & mask;
        if host_net != dev_net {
            bail!("host_ip ({host}) and device_ip ({device}) must share the same /{} subnet", self.prefix_len);
        }
        let bcast = host_net | !mask;
        for (label, ip) in [("host_ip", host), ("device_ip", device)] {
            let v = u32::from(ip);
            if v == host_net || v == bcast {
                bail!("{label} ({ip}) cannot be the network or broadcast address");
            }
        }
        if self.lease_secs < 60 {
            bail!("lease_secs must be at least 60 (got {})", self.lease_secs);
        }
        Ok(())
    }

    pub fn subnet_mask(&self) -> Result<Ipv4Addr> {
        self.validate()?;
        Ok(Ipv4Addr::from(prefix_to_mask_u32(self.prefix_len)))
    }

    pub fn broadcast_ip(&self) -> Result<Ipv4Addr> {
        self.validate()?;
        let host = u32::from(self.host_ipv4()?);
        let mask = prefix_to_mask_u32(self.prefix_len);
        Ok(Ipv4Addr::from((host & mask) | !mask))
    }
}

pub fn prefix_to_mask_u32(prefix_len: u8) -> u32 {
    if prefix_len == 0 { 0 } else if prefix_len >= 32 { u32::MAX } else { !0u32 << (32 - prefix_len) }
}

pub fn data_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("ios-usb-ncm")
}

pub fn config_path() -> PathBuf { data_dir().join("config.json") }
pub fn state_path() -> PathBuf { data_dir().join("state.json") }
pub fn libusb_dir() -> PathBuf { data_dir().join("libusb-win32") }
pub fn libusb_dll_path() -> PathBuf { data_dir().join("libusb0.dll") }

/// Atomically writes `bytes` to `path` with transient sharing-violation retries and temp cleanup.
pub fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory: {}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    fs::write(&tmp, bytes)
        .with_context(|| format!("failed to write temp file: {}", tmp.display()))?;

    let mut last_err = None;
    for attempt in 0..5 {
        match fs::rename(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(err) => {
                let transient = err.kind() == ErrorKind::PermissionDenied
                    || matches!(err.raw_os_error(), Some(5) | Some(32));
                last_err = Some(err);
                if transient && attempt < 4 {
                    thread::sleep(Duration::from_millis(15));
                    continue;
                }
                break;
            }
        }
    }
    let _ = fs::remove_file(&tmp);
    Err(last_err.unwrap()).with_context(|| format!("failed to replace file: {}", path.display()))
}

pub fn load_config_from(path: &Path) -> Result<Config> {
    if !path.exists() {
        return Ok(Config::default());
    }
    let text = fs::read_to_string(path)
        .with_context(|| format!("failed to read config: {}", path.display()))?;
    let cfg: Config = serde_json::from_str(&text)
        .with_context(|| format!("failed to parse config JSON: {}", path.display()))?;
    cfg.validate()?;
    Ok(cfg)
}

pub fn load_config() -> Result<Config> {
    load_config_from(&config_path())
}

pub fn save_config_to(path: &Path, cfg: &Config) -> Result<()> {
    cfg.validate()?;
    let body = serde_json::to_string_pretty(cfg).context("failed to serialize config")?;
    write_file_atomic(path, body.as_bytes())
}

pub fn save_config(cfg: &Config) -> Result<()> {
    save_config_to(&config_path(), cfg)
}

pub fn parse_hex_u16(input: &str) -> Result<u16> {
    let trimmed = input.trim().trim_start_matches("0x").trim_start_matches("0X");
    u16::from_str_radix(trimmed, 16)
        .with_context(|| format!("expected 4-digit hex USB ID, got '{input}'"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_rfc6598_slash_30() {
        let cfg = Config::default();
        cfg.validate().unwrap();
        assert_eq!(cfg.host_ipv4().unwrap(), Ipv4Addr::new(100, 64, 99, 1));
        assert_eq!(cfg.device_ipv4().unwrap(), Ipv4Addr::new(100, 64, 99, 2));
        assert_eq!(cfg.subnet_mask().unwrap(), Ipv4Addr::new(255, 255, 255, 252));
        assert_eq!(cfg.broadcast_ip().unwrap(), Ipv4Addr::new(100, 64, 99, 3));
        assert_eq!(cfg.vid, 0x05AC);
        assert_eq!(cfg.safe_config_index, 2);
        assert_eq!(cfg.ncm_config_index, 4);
    }

    #[test]
    fn rejects_invalid_subnet_configs() {
        let mut bad_same = Config::default();
        bad_same.device_ip = bad_same.host_ip.clone();
        assert!(bad_same.validate().is_err());

        let mut bad_net = Config::default();
        bad_net.device_ip = "100.64.99.3".to_string();
        assert!(bad_net.validate().is_err());

        let mut bad_other_sub = Config::default();
        bad_other_sub.device_ip = "100.64.99.5".to_string();
        assert!(bad_other_sub.validate().is_err());
    }

    #[test]
    fn pinned_libusb_hashes_are_64_hex_chars() {
        for h in [LIBUSB_HASHES_AMD64, LIBUSB_HASHES_ARM64] {
            for digest in [h.dll_sha256, h.sys_sha256, h.install_filter_sha256] {
                assert_eq!(digest.len(), 64);
                assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
            }
        }
        assert_eq!(expected_libusb_hashes().dll_sha256.len(), 64);
    }

    #[test]
    fn atomic_write_replaces_and_leaves_no_tmp_file() {
        let dir = std::env::temp_dir().join(format!("ios-usb-ncm-test-{}", std::process::id()));
        let target = dir.join("config.json");
        let tmp = target.with_extension(format!("json.tmp.{}", std::process::id()));
        write_file_atomic(&target, b"{\"ok\":1}").unwrap();
        write_file_atomic(&target, b"{\"ok\":2}").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"ok\":2}");
        assert!(!tmp.exists(), "temp file must not remain after atomic replace");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn service_mode_serde_and_default() {
        assert_eq!(serde_json::to_string(&ServiceMode::OnDemand).unwrap(), "\"on-demand\"");
        assert_eq!(serde_json::to_string(&ServiceMode::Auto).unwrap(), "\"auto\"");
        assert_eq!(
            serde_json::from_str::<ServiceMode>("\"on-demand\"").unwrap(),
            ServiceMode::OnDemand
        );
        assert_eq!(
            serde_json::from_str::<ServiceMode>("\"auto\"").unwrap(),
            ServiceMode::Auto
        );
        // Missing `service_mode` field in legacy config.json defaults to OnDemand.
        let legacy: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy.service_mode, ServiceMode::OnDemand);
    }

    #[test]
    fn json_round_trip_and_hex_parse() {
        let mut cfg = Config::default();
        cfg.pid = Some(0x12AB);
        let json = serde_json::to_string(&cfg).unwrap();
        let back: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(cfg, back);
        assert_eq!(parse_hex_u16("0x12ab").unwrap(), 0x12AB);
        assert_eq!(parse_hex_u16("12AB").unwrap(), 0x12AB);
        assert!(parse_hex_u16("zzzz").is_err());
    }
}
