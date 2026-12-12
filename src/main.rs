//! CLI entry point and subcommand dispatcher for `ios-usb-ncm`.
//!
//! Inputs: CLI arguments parsed via `clap` (or interactive wizard when run without arguments).
//! Outputs: human-readable status, machine-readable JSON (`schema_version = 1`), and process exit codes.
//! Invariants: read-only `status` and service-backed `ensure`/`release`/`pause`/`resume` require zero UAC.

mod config;
mod dhcp;
mod libusb0;
mod ops;
mod ops_control;
mod ops_setup;
mod scm;
mod service;
mod sha256;
mod state;
mod win_acl;
mod win_icmp;
mod win_net;
mod win_pnp;
mod win_reg;
mod win_sys;
mod wizard;

use anyhow::Result;
use clap::{Parser, Subcommand};
use config::{ServiceMode, load_config, parse_hex_u16};
use dhcp::{DhcpConfig, serve_loop, serve_once};
use ops::{ConnectOptions, EnsureOptions, run_connect, run_ensure, run_status};
use ops_control::{run_pause_cmd, run_release_cmd, run_resume_cmd};
use ops_setup::{SetupOptions, run_setup, run_uninstall};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use wizard::{print_status_human, run_wizard};

#[derive(Debug, Parser)]
#[command(
    name = "ios-usb-ncm",
    version,
    about = "Zero-dongle Windows 11 <-> iOS/iPadOS USB 3.2 CDC-NCM setup wizard, mini DHCP, and on-demand service"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// One-time elevated setup: download/verify libusb-win32, install scoped filter, configure EnumeratorClass.
    Setup {
        /// Target Apple USB Product ID in hex (e.g. 12AB). Auto-detected if omitted.
        #[arg(long, value_parser = parse_hex_u16)]
        pid: Option<u16>,
        /// Reuse a local extracted libusb-win32-bin-1.4.0.2 directory instead of downloading.
        #[arg(long)]
        libusb_dir: Option<PathBuf>,
        /// Also install and start the zero-UAC Windows service.
        #[arg(long)]
        install_service: bool,
        /// Service activation mode saved into config.json (default: on-demand).
        #[arg(long, value_enum, default_value_t = ServiceMode::OnDemand)]
        mode: ServiceMode,
    },
    /// Elevated one-shot connect: switch USB mode to CDC-NCM, disable broken offloads, assign IP, run mini DHCP.
    Connect {
        /// Target Apple USB Product ID in hex (e.g. 12AB).
        #[arg(long, value_parser = parse_hex_u16)]
        pid: Option<u16>,
        /// Safe USB configuration index restored for subsequent replugs (default: 2).
        #[arg(long)]
        safe_index: Option<u32>,
        /// CDC-NCM USB configuration index fallback if not yet advertised in descriptors (default: 4).
        #[arg(long)]
        ncm_index: Option<u32>,
        /// Mini DHCP wait timeout in seconds (default: 25).
        #[arg(long, default_value_t = 25)]
        dhcp_timeout: u64,
        /// Emit machine-readable JSON status.
        #[arg(long)]
        json: bool,
    },
    /// Read-only status check (zero subprocesses, non-elevated).
    Status {
        /// Emit machine-readable JSON (`schema_version = 1`).
        #[arg(long)]
        json: bool,
    },
    /// Ensure the USB CDC-NCM link is ready (zero-UAC via background service when running).
    Ensure {
        /// Emit machine-readable JSON (`schema_version = 1`).
        #[arg(long)]
        json: bool,
        /// Maximum seconds to wait for the background service to bring the link ready.
        #[arg(long, default_value_t = 35)]
        timeout: u64,
    },
    /// Release CDC-NCM back to normal Apple USB (`usbmuxd`) for AltStore / iTunes (zero-UAC when service runs).
    Release {
        /// Maximum seconds to wait for normal Apple USB mode to settle.
        #[arg(long, default_value_t = 25)]
        timeout: u64,
        /// Emit machine-readable JSON (`schema_version = 1`).
        #[arg(long)]
        json: bool,
    },
    /// Pause the background service without tearing down an active link (zero-UAC).
    Pause {
        /// Emit machine-readable JSON (`schema_version = 1`).
        #[arg(long)]
        json: bool,
    },
    /// Resume the background service and ensure CDC-NCM is active (zero-UAC).
    Resume {
        /// Maximum seconds to wait for the link to become ready.
        #[arg(long, default_value_t = 35)]
        timeout: u64,
        /// Emit machine-readable JSON (`schema_version = 1`).
        #[arg(long)]
        json: bool,
    },
    /// Run the standalone point-to-point mini DHCP server (no Router / no DNS options).
    Dhcp {
        /// One-shot timeout in seconds (ignored with --continuous).
        #[arg(long, default_value_t = 30)]
        timeout: u64,
        /// Run continuously until interrupted.
        #[arg(long)]
        continuous: bool,
    },
    /// Install the `ios-usb-ncm` Windows Service (LocalSystem) for zero-UAC ensure/release.
    InstallService {
        /// Optional explicit path to ios-usb-ncm.exe registered with SCM.
        #[arg(long)]
        bin_path: Option<PathBuf>,
        /// Service activation mode saved into config.json (default: on-demand).
        #[arg(long, value_enum, default_value_t = ServiceMode::OnDemand)]
        mode: ServiceMode,
        /// Install without starting immediately.
        #[arg(long)]
        no_start: bool,
    },
    /// Stop and remove the `ios-usb-ncm` Windows Service.
    UninstallService,
    /// Internal SCM service entry point.
    #[command(hide = true)]
    ServiceRun,
    /// Revert all registry, filter driver, firewall, PTP, and service changes to stock Windows + iTunes.
    Uninstall {
        /// Keep `%ProgramData%\ios-usb-ncm` configuration and downloaded tools.
        #[arg(long)]
        keep_data: bool,
    },
}

fn emit_status(st: &state::LinkStatus, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(st)?);
    } else {
        print_status_human(st);
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        None => run_wizard(),
        Some(Commands::Setup {
            pid,
            libusb_dir,
            install_service,
            mode,
        }) => {
            let st = run_setup(&SetupOptions {
                pid,
                libusb_source_dir: libusb_dir,
                install_service,
                service_mode: Some(mode),
            })?;
            emit_status(&st, false)
        }
        Some(Commands::Connect {
            pid,
            safe_index,
            ncm_index,
            dhcp_timeout,
            json,
        }) => {
            let st = run_connect(
                &ConnectOptions {
                    pid,
                    safe_index,
                    ncm_index,
                    dhcp_timeout_secs: dhcp_timeout,
                    keep_fw_rule_for_service: false,
                },
                None,
            )?;
            emit_status(&st, json)
        }
        Some(Commands::Status { json }) => {
            let cfg = load_config()?;
            emit_status(&run_status(&cfg), json)
        }
        Some(Commands::Ensure { json, timeout }) => {
            let st = run_ensure(&EnsureOptions { timeout_secs: timeout })?;
            emit_status(&st, json)
        }
        Some(Commands::Release { timeout, json }) => {
            let st = run_release_cmd(timeout)?;
            emit_status(&st, json)
        }
        Some(Commands::Pause { json }) => {
            let st = run_pause_cmd()?;
            emit_status(&st, json)
        }
        Some(Commands::Resume { timeout, json }) => {
            let st = run_resume_cmd(timeout)?;
            emit_status(&st, json)
        }
        Some(Commands::Dhcp { timeout, continuous }) => {
            let cfg = load_config()?;
            let dcfg = DhcpConfig::from_app_config(&cfg)?;
            if continuous {
                serve_loop(&dcfg, &AtomicBool::new(false))?;
            } else {
                let res = serve_once(&dcfg, Duration::from_secs(timeout), None)?;
                println!(
                    "[OK] Leased {} to {} (offers={}, acks={})",
                    dcfg.client_ip, res.client_mac, res.offers_sent, res.acks_sent
                );
            }
            Ok(())
        }
        Some(Commands::InstallService {
            bin_path,
            mode,
            no_start,
        }) => {
            scm::install_service(bin_path.as_deref(), Some(mode), !no_start)?;
            println!(
                "[OK] Service `{}` installed (mode={}).",
                config::SERVICE_NAME,
                mode.as_str()
            );
            Ok(())
        }
        Some(Commands::UninstallService) => {
            scm::uninstall_service()?;
            println!("[OK] Service `{}` removed.", config::SERVICE_NAME);
            Ok(())
        }
        Some(Commands::ServiceRun) => service::run_service_dispatcher(),
        Some(Commands::Uninstall { keep_data }) => {
            run_uninstall(keep_data)?;
            println!("[OK] Reverted all USB CDC-NCM changes cleanly.");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_subcommands() {
        let c = Cli::try_parse_from(["ios-usb-ncm", "status", "--json"]).unwrap();
        assert!(matches!(c.command, Some(Commands::Status { json: true })));

        let c = Cli::try_parse_from(["ios-usb-ncm", "ensure", "--json", "--timeout", "15"]).unwrap();
        assert!(matches!(
            c.command,
            Some(Commands::Ensure { json: true, timeout: 15 })
        ));

        let c = Cli::try_parse_from(["ios-usb-ncm", "release", "--timeout", "20", "--json"]).unwrap();
        assert!(matches!(
            c.command,
            Some(Commands::Release { timeout: 20, json: true })
        ));

        let c = Cli::try_parse_from(["ios-usb-ncm", "pause", "--json"]).unwrap();
        assert!(matches!(c.command, Some(Commands::Pause { json: true })));

        let c = Cli::try_parse_from(["ios-usb-ncm", "resume", "--timeout", "30", "--json"]).unwrap();
        assert!(matches!(
            c.command,
            Some(Commands::Resume { timeout: 30, json: true })
        ));

        let c = Cli::try_parse_from([
            "ios-usb-ncm", "setup", "--pid", "12AB", "--install-service", "--mode", "auto",
        ])
        .unwrap();
        assert!(matches!(
            c.command,
            Some(Commands::Setup {
                pid: Some(0x12AB),
                install_service: true,
                mode: ServiceMode::Auto,
                ..
            })
        ));

        let c = Cli::try_parse_from(["ios-usb-ncm", "install-service"]).unwrap();
        assert!(matches!(
            c.command,
            Some(Commands::InstallService {
                mode: ServiceMode::OnDemand,
                no_start: false,
                ..
            })
        ));

        let c = Cli::try_parse_from([
            "ios-usb-ncm", "connect", "--safe-index", "2", "--ncm-index", "4", "--dhcp-timeout", "20",
        ])
        .unwrap();
        assert!(matches!(
            c.command,
            Some(Commands::Connect {
                safe_index: Some(2),
                ncm_index: Some(4),
                dhcp_timeout: 20,
                ..
            })
        ));

        let c = Cli::try_parse_from(["ios-usb-ncm", "uninstall", "--keep-data"]).unwrap();
        assert!(matches!(c.command, Some(Commands::Uninstall { keep_data: true })));
    }
}
