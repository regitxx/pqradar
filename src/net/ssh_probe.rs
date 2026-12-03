use std::io::{BufRead, BufReader, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::model::{NetworkProbeResult, Severity};

/// Probe a live SSH-2.0 server over raw TCP and parse `SSH_MSG_KEXINIT` (RFC 4253)
/// to check for NIST FIPS 203 `mlkem768x25519-sha256` and hybrid `sntrup761x25519-sha512`.
pub fn probe_ssh_endpoint(host: &str, port: u16, timeout_secs: u64) -> NetworkProbeResult {
    let start = Instant::now();
    let timeout = Duration::from_secs(timeout_secs.max(1));
    evaluate_ssh_probe(host, port, start, run_ssh_probe(host, port, timeout))
}

/// Evaluate parsed SSH handshake output (testable independently of TCP sockets).
pub fn evaluate_ssh_probe(
    host: &str,
    port: u16,
    start: Instant,
    outcome: Result<(String, Vec<String>, Vec<String>), String>,
) -> NetworkProbeResult {
    match outcome {
        Ok((banner, kex_algs, host_key_algs)) => {
            let latency_ms = start.elapsed().as_millis();
            let has_mlkem = kex_algs.iter().any(|k| k.contains("mlkem768x25519"));
            let has_sntrup = kex_algs.iter().any(|k| k.contains("sntrup761x25519"));
            let preferred = kex_algs.first().cloned();

            let (status, pqc_protected, severity, diagnosis, recommendation) = if has_mlkem {
                (
                    "hybrid_pqc_standard",
                    true,
                    Severity::Info,
                    format!(
                        "SSH server advertises NIST FIPS 203 hybrid key exchange `mlkem768x25519-sha256` (banner: {banner}). Protected against Harvest-Now-Decrypt-Later."
                    ),
                    "Keep OpenSSH 9.9+ updated and prioritize mlkem768x25519-sha256 first in KexAlgorithms.".to_string(),
                )
            } else if has_sntrup {
                (
                    "hybrid_pqc_sntrup",
                    true,
                    Severity::Low,
                    format!(
                        "SSH server supports hybrid NTRU Prime `sntrup761x25519-sha512`, protecting confidentiality against HNDL, but lacks NIST FIPS 203 `mlkem768x25519-sha256` (banner: {banner})."
                    ),
                    "Upgrade to OpenSSH 9.9+ to also support NIST-standardized `mlkem768x25519-sha256`.".to_string(),
                )
            } else {
                (
                    "classical_only",
                    false,
                    Severity::Critical,
                    format!(
                        "HNDL VULNERABLE: SSH server only advertises classical KEX ({}) with no post-quantum hybrid key exchange (banner: {banner}).",
                        kex_algs.join(", ")
                    ),
                    "Upgrade to OpenSSH 9.9+ and configure `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256` in /etc/ssh/sshd_config.".to_string(),
                )
            };

            NetworkProbeResult {
                protocol: "ssh".to_string(),
                host: host.to_string(),
                port,
                latency_ms,
                status: status.to_string(),
                pqc_protected,
                negotiated_version: Some("SSH-2.0".to_string()),
                negotiated_group_or_kex: preferred,
                negotiated_group_codepoint: None,
                offered_kex_algorithms: kex_algs,
                host_key_algorithms: host_key_algs,
                server_banner: Some(banner),
                middlebox_drop_detected: false,
                severity,
                diagnosis,
                recommendation,
                cert_metadata: None,
                cert_chain_length: None,
            }
        }
        Err(err) => NetworkProbeResult {
            protocol: "ssh".to_string(),
            host: host.to_string(),
            port,
            latency_ms: start.elapsed().as_millis(),
            status: "connection_failed".to_string(),
            pqc_protected: false,
            negotiated_version: None,
            negotiated_group_or_kex: None,
            negotiated_group_codepoint: None,
            offered_kex_algorithms: Vec::new(),
            host_key_algorithms: Vec::new(),
            server_banner: None,
            middlebox_drop_detected: false,
            severity: Severity::High,
            diagnosis: format!("SSH probe failed: {err}"),
            recommendation: "Verify SSH host/port reachability and firewall policies.".to_string(),
            cert_metadata: None,
            cert_chain_length: None,
        },
    }
}

fn run_ssh_probe(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<(String, Vec<String>, Vec<String>), String> {
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed: {e}"))?
        .next()
        .ok_or_else(|| "No address resolved".to_string())?;

    let stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("TCP connect failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut writer = stream
        .try_clone()
        .map_err(|e| format!("Stream clone failed: {e}"))?;
    let mut reader = BufReader::new(stream);
    exchange_ssh_banner_and_kexinit(&mut reader, &mut writer)
}

/// Perform the RFC 4253 SSH-2.0 banner + `SSH_MSG_KEXINIT` binary wire exchange over any `BufRead` + `Write`.
pub fn exchange_ssh_banner_and_kexinit<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
) -> Result<(String, Vec<String>, Vec<String>), String> {

    // Read server banner lines until SSH-2.0-...
    let mut banner = String::new();
    for _ in 0..16 {
        banner.clear();
        let n = reader
            .read_line(&mut banner)
            .map_err(|e| format!("Failed reading SSH banner: {e}"))?;
        if n == 0 {
            return Err("EOF before SSH banner".to_string());
        }
        if banner.starts_with("SSH-") {
            break;
        }
    }
    let banner = banner.trim().to_string();
    if !banner.starts_with("SSH-") {
        return Err(format!("Invalid SSH banner: {banner}"));
    }

    // Send our client identification string
    writer
        .write_all(b"SSH-2.0-pqradar_0.1\r\n")
        .map_err(|e| format!("Failed writing client SSH banner: {e}"))?;
    let _ = writer.flush();

    // Read binary SSH packet: uint32 packet_length, byte padding_length, byte[n1] payload, byte[n2] padding
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|e| format!("Failed reading SSH KEXINIT length: {e}"))?;
    let packet_len = u32::from_be_bytes(len_buf) as usize;
    if packet_len < 2 || packet_len > 65_536 {
        return Err(format!("Invalid SSH packet length: {packet_len}"));
    }
    let mut pkt = vec![0u8; packet_len];
    reader
        .read_exact(&mut pkt)
        .map_err(|e| format!("Truncated SSH KEXINIT packet: {e}"))?;

    let pad_len = pkt[0] as usize;
    if 1 + pad_len >= pkt.len() {
        return Err("Invalid SSH padding length".to_string());
    }
    let payload = &pkt[1..pkt.len() - pad_len];
    let (kex, host_keys) = parse_ssh_kexinit_payload(payload)?;
    Ok((banner, kex, host_keys))
}

/// Parse RFC 4253 `SSH_MSG_KEXINIT` payload (msg_type 20 + 16-byte cookie + name-lists).
pub fn parse_ssh_kexinit_payload(payload: &[u8]) -> Result<(Vec<String>, Vec<String>), String> {
    if payload.len() < 17 || payload[0] != 20 {
        return Err(format!(
            "Expected SSH_MSG_KEXINIT (20), got {}",
            payload.first().copied().unwrap_or(0)
        ));
    }
    let mut cur = 17usize; // skip type(1) + cookie(16)
    let kex = read_name_list(payload, &mut cur)?;
    let host_keys = read_name_list(payload, &mut cur)?;
    Ok((kex, host_keys))
}

fn read_name_list(buf: &[u8], cur: &mut usize) -> Result<Vec<String>, String> {
    if *cur + 4 > buf.len() {
        return Err("Truncated SSH name-list length".to_string());
    }
    let len = u32::from_be_bytes([buf[*cur], buf[*cur + 1], buf[*cur + 2], buf[*cur + 3]]) as usize;
    *cur += 4;
    if *cur + len > buf.len() {
        return Err("Truncated SSH name-list payload".to_string());
    }
    let s = std::str::from_utf8(&buf[*cur..*cur + len])
        .map_err(|_| "Invalid UTF-8 in SSH name-list".to_string())?;
    *cur += len;
    if s.is_empty() {
        return Ok(Vec::new());
    }
    Ok(s.split(',').map(|item| item.trim().to_string()).collect())
}
