//! Pure-Rust RFC 2131 point-to-point mini DHCP responder for USB CDC-NCM.
//!
//! Inputs: `DhcpConfig` (server IP, client IP, subnet mask, broadcast IP, lease duration).
//! Outputs: DHCP OFFER/ACK replies (broadcast on initial lease, unicast on RFC 2131 T1 renewal).
//! Invariants: strictly omits Option 3 (Router) and Option 6 (DNS) so neither Windows
//! nor iOS/iPadOS internet routing is disturbed.

use crate::config::Config;
use anyhow::{Context, Result, bail};
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

pub const DHCP_SERVER_PORT: u16 = 67;
pub const DHCP_CLIENT_PORT: u16 = 68;
pub const MAGIC_COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];

pub const DHCP_DISCOVER: u8 = 1;
pub const DHCP_OFFER: u8 = 2;
pub const DHCP_REQUEST: u8 = 3;
pub const DHCP_ACK: u8 = 5;

const OPT_SUBNET_MASK: u8 = 1;
const OPT_BROADCAST_ADDR: u8 = 28;
const OPT_LEASE_TIME: u8 = 51;
const OPT_MSG_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_END: u8 = 255;

/// Immutable point-to-point lease parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DhcpConfig {
    pub server_ip: Ipv4Addr,
    pub client_ip: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub broadcast_ip: Ipv4Addr,
    pub lease_secs: u32,
}

impl DhcpConfig {
    pub fn from_app_config(cfg: &Config) -> Result<Self> {
        cfg.validate()?;
        Ok(Self {
            server_ip: cfg.host_ipv4()?,
            client_ip: cfg.device_ipv4()?,
            subnet_mask: cfg.subnet_mask()?,
            broadcast_ip: cfg.broadcast_ip()?,
            lease_secs: cfg.lease_secs,
        })
    }
}

/// Decoded DHCP response ready to transmit.
#[derive(Debug, Clone)]
pub struct DhcpResponse {
    pub reply_type: u8,
    pub client_mac: String,
    pub dst: SocketAddrV4,
    pub payload: Vec<u8>,
}

/// Result of a one-shot lease exchange.
#[derive(Debug, Clone)]
pub struct DhcpLeaseResult {
    pub client_mac: String,
    pub offers_sent: u32,
    pub acks_sent: u32,
}

/// Parses RFC 2131 TLV DHCP options starting after the 4-byte magic cookie.
pub fn parse_options(data: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut opts = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let code = data[i];
        if code == 0 {
            i += 1;
            continue;
        }
        if code == OPT_END {
            break;
        }
        if i + 1 >= data.len() {
            break;
        }
        let len = data[i + 1] as usize;
        let end = i + 2 + len;
        if end > data.len() {
            break;
        }
        opts.push((code, data[i + 2..end].to_vec()));
        i = end;
    }
    opts
}

pub fn find_option(opts: &[(u8, Vec<u8>)], code: u8) -> Option<&[u8]> {
    opts.iter().find(|(c, _)| *c == code).map(|(_, v)| v.as_slice())
}

/// Builds a DHCP OFFER (`msg_type = 2`) or ACK (`msg_type = 5`) packet without Option 3 or 6.
pub fn build_reply(req: &[u8], cfg: &DhcpConfig, msg_type: u8) -> Option<Vec<u8>> {
    if req.len() < 240 || req[0] != 1 || req[236..240] != MAGIC_COOKIE {
        return None;
    }

    let mut pkt = vec![0u8; 236];
    pkt[0] = 2; // BOOTREPLY
    pkt[1] = 1; // Ethernet
    pkt[2] = 6; // MAC length
    pkt[3] = 0; // hops
    pkt[4..8].copy_from_slice(&req[4..8]); // xid
    pkt[10..12].copy_from_slice(&req[10..12]); // flags
    // RFC 2131: echo ciaddr on RENEWING/REBINDING requests so T1 unicast renewals validate cleanly.
    if msg_type == DHCP_ACK {
        pkt[12..16].copy_from_slice(&req[12..16]);
    }
    pkt[16..20].copy_from_slice(&cfg.client_ip.octets()); // yiaddr
    pkt[20..24].copy_from_slice(&cfg.server_ip.octets()); // siaddr
    pkt[28..44].copy_from_slice(&req[28..44]); // chaddr

    pkt.extend_from_slice(&MAGIC_COOKIE);
    pkt.extend_from_slice(&[OPT_MSG_TYPE, 1, msg_type]);
    pkt.extend_from_slice(&[OPT_SERVER_ID, 4]);
    pkt.extend_from_slice(&cfg.server_ip.octets());
    pkt.extend_from_slice(&[OPT_LEASE_TIME, 4]);
    pkt.extend_from_slice(&cfg.lease_secs.to_be_bytes());
    pkt.extend_from_slice(&[OPT_SUBNET_MASK, 4]);
    pkt.extend_from_slice(&cfg.subnet_mask.octets());
    pkt.extend_from_slice(&[OPT_BROADCAST_ADDR, 4]);
    pkt.extend_from_slice(&cfg.broadcast_ip.octets());
    // Intentionally omit Option 3 (Router) and Option 6 (DNS).
    pkt.push(OPT_END);

    if pkt.len() < 300 {
        pkt.resize(300, 0);
    }
    Some(pkt)
}

/// Decodes a client DHCP packet and determines reply payload + destination (broadcast or T1 unicast).
pub fn handle_packet(req: &[u8], cfg: &DhcpConfig) -> Option<DhcpResponse> {
    if req.len() < 240 || req[0] != 1 || req[236..240] != MAGIC_COOKIE {
        return None;
    }
    let opts = parse_options(&req[240..]);
    let msg_type = *find_option(&opts, OPT_MSG_TYPE)?.first()?;
    let reply_type = match msg_type {
        DHCP_DISCOVER => DHCP_OFFER,
        DHCP_REQUEST => DHCP_ACK,
        _ => return None,
    };
    let client_mac = format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        req[28], req[29], req[30], req[31], req[32], req[33]
    );
    let flags = u16::from_be_bytes([req[10], req[11]]);
    let ciaddr = Ipv4Addr::new(req[12], req[13], req[14], req[15]);
    let giaddr = Ipv4Addr::new(req[24], req[25], req[26], req[27]);

    // RFC 2131 Section 4.1: unicast ACK only to the expected client_ip on T1 renewal.
    let dst_ip = if reply_type == DHCP_ACK
        && ciaddr == cfg.client_ip
        && giaddr.is_unspecified()
        && (flags & 0x8000) == 0
    {
        ciaddr
    } else {
        Ipv4Addr::BROADCAST
    };

    let payload = build_reply(req, cfg, reply_type)?;
    Some(DhcpResponse {
        reply_type,
        client_mac,
        dst: SocketAddrV4::new(dst_ip, DHCP_CLIENT_PORT),
        payload,
    })
}

/// Binds UDP port 67 on `server_ip`, retrying while Windows finishes IPv4 DAD.
pub fn bind_dhcp_socket(
    server_ip: Ipv4Addr,
    retries: usize,
    retry_delay: Duration,
    cancel: Option<&AtomicBool>,
) -> Result<UdpSocket> {
    let addr = SocketAddrV4::new(server_ip, DHCP_SERVER_PORT);
    let mut last_err = None;
    for attempt in 0..retries.max(1) {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            bail!("DHCP bind cancelled");
        }
        match UdpSocket::bind(addr) {
            Ok(sock) => {
                sock.set_broadcast(true)
                    .context("failed to enable SO_BROADCAST on DHCP socket")?;
                sock.set_read_timeout(Some(Duration::from_millis(500)))
                    .context("failed to configure DHCP socket read timeout")?;
                return Ok(sock);
            }
            Err(err) => {
                last_err = Some(err);
                if attempt + 1 < retries {
                    thread::sleep(retry_delay);
                }
            }
        }
    }
    Err(last_err.unwrap())
        .with_context(|| format!("failed to bind mini DHCP socket on {addr} after {retries} tries"))
}

/// Runs the mini DHCP responder until one client REQUEST is ACKed (plus a 1.5s linger) or timeout.
pub fn serve_once(
    cfg: &DhcpConfig,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> Result<DhcpLeaseResult> {
    let sock = bind_dhcp_socket(cfg.server_ip, 20, Duration::from_millis(500), cancel)?;
    let deadline = Instant::now() + timeout;
    let mut acked_at: Option<Instant> = None;
    let mut last_mac = String::new();
    let mut offers_sent = 0u32;
    let mut acks_sent = 0u32;
    let mut buf = [0u8; 2048];

    while Instant::now() < deadline {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            bail!("mini DHCP cancelled");
        }
        if let Some(t) = acked_at
            && t.elapsed() >= Duration::from_millis(1500)
        {
            return Ok(DhcpLeaseResult {
                client_mac: last_mac,
                offers_sent,
                acks_sent,
            });
        }

        match sock.recv_from(&mut buf) {
            Ok((n, _src)) => {
                if let Some(resp) = handle_packet(&buf[..n], cfg) {
                    let _ = sock.send_to(&resp.payload, resp.dst);
                    last_mac = resp.client_mac;
                    if resp.reply_type == DHCP_OFFER {
                        offers_sent += 1;
                    } else if resp.reply_type == DHCP_ACK {
                        acks_sent += 1;
                        acked_at = Some(Instant::now());
                    }
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(_) => thread::sleep(Duration::from_millis(200)),
        }
    }

    if acks_sent > 0 {
        return Ok(DhcpLeaseResult {
            client_mac: last_mac,
            offers_sent,
            acks_sent,
        });
    }
    bail!(
        "mini DHCP timed out after {}s waiting for client REQUEST on {}",
        timeout.as_secs(),
        cfg.server_ip
    )
}

/// Continuously serves DHCP DISCOVER/REQUEST (including T1 renewals) until `cancel` is set.
pub fn serve_loop(cfg: &DhcpConfig, cancel: &AtomicBool) -> Result<()> {
    let sock = bind_dhcp_socket(cfg.server_ip, 10, Duration::from_millis(500), Some(cancel))?;
    let mut buf = [0u8; 2048];

    while !cancel.load(Ordering::Relaxed) {
        match sock.recv_from(&mut buf) {
            Ok((n, _src)) => {
                if let Some(resp) = handle_packet(&buf[..n], cfg) {
                    let _ = sock.send_to(&resp.payload, resp.dst);
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(_) => thread::sleep(Duration::from_millis(250)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cfg() -> DhcpConfig {
        DhcpConfig::from_app_config(&Config::default()).unwrap()
    }

    fn make_request(msg_type: u8, xid: [u8; 4], mac: [u8; 6], flags: u16, ciaddr: [u8; 4]) -> Vec<u8> {
        let mut pkt = vec![0u8; 236];
        pkt[0] = 1; // BOOTREQUEST
        pkt[1] = 1;
        pkt[2] = 6;
        pkt[4..8].copy_from_slice(&xid);
        pkt[10..12].copy_from_slice(&flags.to_be_bytes());
        pkt[12..16].copy_from_slice(&ciaddr);
        pkt[28..34].copy_from_slice(&mac);
        pkt.extend_from_slice(&MAGIC_COOKIE);
        pkt.extend_from_slice(&[OPT_MSG_TYPE, 1, msg_type, OPT_END]);
        pkt
    }

    #[test]
    fn discover_produces_offer_without_router_or_dns() {
        let cfg = sample_cfg();
        let req = make_request(
            DHCP_DISCOVER,
            [0x12, 0x34, 0x56, 0x78],
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            0x8000,
            [0, 0, 0, 0],
        );
        let resp = handle_packet(&req, &cfg).unwrap();
        assert_eq!(resp.reply_type, DHCP_OFFER);
        assert_eq!(resp.client_mac, "aa:bb:cc:dd:ee:ff");
        assert_eq!(resp.dst, SocketAddrV4::new(Ipv4Addr::BROADCAST, 68));
        assert!(resp.payload.len() >= 300);
        assert_eq!(resp.payload[0], 2);
        assert_eq!(&resp.payload[16..20], &[100, 64, 99, 2]);
        assert_eq!(&resp.payload[20..24], &[100, 64, 99, 1]);

        let opts = parse_options(&resp.payload[240..]);
        assert_eq!(find_option(&opts, OPT_MSG_TYPE), Some(&[DHCP_OFFER][..]));
        assert_eq!(find_option(&opts, OPT_SERVER_ID), Some(&[100, 64, 99, 1][..]));
        assert_eq!(find_option(&opts, OPT_SUBNET_MASK), Some(&[255, 255, 255, 252][..]));
        assert_eq!(find_option(&opts, OPT_BROADCAST_ADDR), Some(&[100, 64, 99, 3][..]));
        assert_eq!(find_option(&opts, 3), None, "Option 3 Router must be absent");
        assert_eq!(find_option(&opts, 6), None, "Option 6 DNS must be absent");
    }

    #[test]
    fn request_t1_renewal_unicasts_ack_and_echoes_ciaddr() {
        let cfg = sample_cfg();
        let req = make_request(
            DHCP_REQUEST,
            [0xde, 0xad, 0xbe, 0xef],
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            0x0000, // unicast flag
            [100, 64, 99, 2],
        );
        let resp = handle_packet(&req, &cfg).unwrap();
        assert_eq!(resp.reply_type, DHCP_ACK);
        assert_eq!(resp.dst, SocketAddrV4::new(Ipv4Addr::new(100, 64, 99, 2), 68));
        assert_eq!(&resp.payload[12..16], &[100, 64, 99, 2]);
        let opts = parse_options(&resp.payload[240..]);
        assert_eq!(find_option(&opts, OPT_MSG_TYPE), Some(&[DHCP_ACK][..]));
        assert_eq!(find_option(&opts, 3), None);
        assert_eq!(find_option(&opts, 6), None);
    }

    #[test]
    fn request_with_unrelated_ciaddr_falls_back_to_broadcast() {
        let cfg = sample_cfg();
        let req = make_request(
            DHCP_REQUEST,
            [0xaa, 0xbb, 0xcc, 0xdd],
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            0x0000,
            [192, 0, 2, 50], // RFC 5737 unrelated address
        );
        let resp = handle_packet(&req, &cfg).unwrap();
        assert_eq!(resp.reply_type, DHCP_ACK);
        assert_eq!(resp.dst, SocketAddrV4::new(Ipv4Addr::BROADCAST, 68));
    }

    #[test]
    fn ignores_malformed_short_or_bootreply_packets() {
        let cfg = sample_cfg();
        assert!(handle_packet(&[1, 2, 3], &cfg).is_none());

        let mut bad_magic = make_request(DHCP_DISCOVER, [1, 2, 3, 4], [0; 6], 0, [0; 4]);
        bad_magic[236] = 0x00;
        assert!(handle_packet(&bad_magic, &cfg).is_none());

        let mut bootreply = make_request(DHCP_DISCOVER, [1, 2, 3, 4], [0; 6], 0, [0; 4]);
        bootreply[0] = 2;
        assert!(handle_packet(&bootreply, &cfg).is_none());

        let decline = make_request(4, [1, 2, 3, 4], [0; 6], 0, [0; 4]);
        assert!(handle_packet(&decline, &cfg).is_none());
    }
}
