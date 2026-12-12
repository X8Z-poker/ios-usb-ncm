//! Interactive console setup wizard launched when `ios-usb-ncm` is run with no subcommand.
//!
//! Inputs: user menu choices on stdin and current `LinkStatus`.
//! Outputs: elevated or zero-UAC invocation of core operations with clear status summaries.
//! Invariants: prefers zero-UAC service paths (`ensure`/`release`) whenever the service is running.

use crate::config::{ServiceMode, TOOL_VERSION, load_config};
use crate::ops::{EnsureOptions, run_ensure, run_status};
use crate::ops_control::run_release_cmd;
use crate::ops_setup::{SetupOptions, run_setup, run_uninstall};
use crate::scm::install_service;
use crate::state::LinkStatus;
use crate::win_sys::{is_elevated, relaunch_elevated};
use anyhow::Result;
use std::io::{self, Write};

/// Prints a clean human-readable summary of `LinkStatus`.
pub fn print_status_human(st: &LinkStatus) {
    println!("ios-usb-ncm v{}", st.tool_version);
    println!("  Link state       : {}", st.link_state.as_str());
    println!(
        "  Subnet           : {} <-> {} (/{})",
        st.host_ip, st.device_ip, st.prefix_len
    );
    if let Some(ref name) = st.adapter_name {
        let speed = match st.link_speed_bps {
            Some(bps) if bps >= 1_000_000_000 => format!("{:.1} Gbps", bps as f64 / 1e9),
            Some(bps) if bps >= 1_000_000 => format!("{:.0} Mbps", bps as f64 / 1e6),
            Some(bps) => format!("{bps} bps"),
            None => "unknown".to_string(),
        };
        println!("  Adapter          : {name} ({speed})");
    } else {
        println!("  Adapter          : not present");
    }
    if let Some(off) = st.offloads_disabled {
        println!("  Offloads off     : {}", if off { "yes" } else { "no" });
    }
    println!(
        "  Service          : installed={}, running={}, mode={}, active={}, paused={}",
        st.service_installed,
        st.service_running,
        st.service_mode.as_str(),
        st.service_active,
        st.service_paused
    );
    if let (Some(vid), Some(pid)) = (&st.device.vid, &st.device.pid) {
        let rtt = st
            .device
            .rtt_ms
            .map(|ms| format!("{ms:.2} ms"))
            .unwrap_or_else(|| "n/a".to_string());
        println!(
            "  USB device       : VID_{vid}&PID_{pid} (reachable={}, rtt={rtt})",
            st.device.reachable
        );
    } else {
        println!("  USB device       : none detected");
    }
}

fn run_or_elevate<F>(cli_args: &[&str], action: F) -> Result<()>
where
    F: FnOnce() -> Result<()>,
{
    if is_elevated() {
        action()
    } else {
        println!("Administrator privileges required; requesting UAC elevation...");
        let args: Vec<String> = cli_args.iter().map(|s| (*s).to_string()).collect();
        let code = relaunch_elevated(&args)?;
        if code != 0 {
            println!("Elevated command exited with code {code}.");
        }
        Ok(())
    }
}

/// Runs the interactive console menu.
pub fn run_wizard() -> Result<()> {
    println!("============================================================");
    println!(" ios-usb-ncm v{TOOL_VERSION}  (Windows 11 <-> iOS/iPadOS USB CDC-NCM)");
    println!("============================================================");
    println!(
        " Running as: {}",
        if is_elevated() { "Administrator" } else { "Standard user" }
    );

    loop {
        println!();
        let cfg = load_config().unwrap_or_default();
        let st = run_status(&cfg);
        print_status_human(&st);
        println!();
        println!("  [1] Setup (first time, default on-demand service)");
        println!("  [2] Connect / Ensure CDC-NCM (0 UAC if service running)");
        println!("  [3] Release to normal USB / AltStore / iTunes (0 UAC if service running)");
        println!("  [4] Status & Diagnostics");
        println!("  [5] Install / Configure Service (on-demand / auto)");
        println!("  [6] Uninstall & Restore Windows Defaults");
        println!("  [0] Exit");
        print!("\nSelect option [0-6]: ");
        io::stdout().flush()?;

        let mut line = String::new();
        if io::stdin().read_line(&mut line)? == 0 {
            break;
        }
        match line.trim() {
            "1" => {
                if let Err(e) = run_or_elevate(&["setup", "--install-service", "--mode", "on-demand"], || {
                    let s = run_setup(&SetupOptions {
                        install_service: true,
                        service_mode: Some(ServiceMode::OnDemand),
                        ..SetupOptions::default()
                    })?;
                    print_status_human(&s);
                    Ok(())
                }) {
                    eprintln!("[ERROR] {e:#}");
                }
            }
            "2" => {
                let res = if st.service_running || is_elevated() {
                    run_ensure(&EnsureOptions { timeout_secs: 35 }).map(|s| print_status_human(&s))
                } else {
                    run_or_elevate(&["connect"], || Ok(()))
                };
                if let Err(e) = res {
                    eprintln!("[ERROR] {e:#}");
                }
            }
            "3" => {
                let res = if st.service_running || is_elevated() {
                    run_release_cmd(25).map(|s| print_status_human(&s))
                } else {
                    run_or_elevate(&["release"], || Ok(()))
                };
                if let Err(e) = res {
                    eprintln!("[ERROR] {e:#}");
                }
            }
            "4" => {}
            "5" => {
                print!("Service mode [1=on-demand (default, AltStore-friendly), 2=auto]: ");
                io::stdout().flush()?;
                let mut mline = String::new();
                let _ = io::stdin().read_line(&mut mline);
                let mode = if mline.trim() == "2" || mline.trim().eq_ignore_ascii_case("auto") {
                    ServiceMode::Auto
                } else {
                    ServiceMode::OnDemand
                };
                let mode_str = mode.as_str();
                if let Err(e) = run_or_elevate(&["install-service", "--mode", mode_str], || {
                    install_service(None, Some(mode), true)?;
                    println!("[OK] Service installed and started (mode={mode_str}).");
                    Ok(())
                }) {
                    eprintln!("[ERROR] {e:#}");
                }
            }
            "6" => {
                if let Err(e) = run_or_elevate(&["uninstall"], || {
                    run_uninstall(false)?;
                    println!("[OK] Reverted all USB CDC-NCM changes cleanly.");
                    Ok(())
                }) {
                    eprintln!("[ERROR] {e:#}");
                }
            }
            "0" | "q" | "Q" => break,
            other => println!("Unknown selection: {other}"),
        }
    }
    Ok(())
}
