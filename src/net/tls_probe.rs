use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::model::{NetworkProbeResult, Severity, TlsPqcStatus};
use crate::net::tls_cert::fetch_live_tls_certificate;

pub const GROUP_X25519: u16 = 0x001D;
pub const GROUP_SECP256R1: u16 = 0x0017;
pub const GROUP_SECP384R1: u16 = 0x0018;
pub const GROUP_SECP256R1_MLKEM768: u16 = 0x11EB;
pub const GROUP_X25519_MLKEM768: u16 = 0x11EC;
pub const GROUP_SECP384R1_MLKEM1024: u16 = 0x11ED;
pub const GROUP_X25519_KYBER768_DRAFT00: u16 = 0x6399;

/// RFC 8446 Section 4.1.3 special SHA-256("HelloRetryRequest") random sentinel.
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Debug, Clone)]
pub struct ParsedServerHello {
    pub negotiated_version: u16,
    pub cipher_suite: u16,
    pub selected_group: Option<u16>,
    pub is_hello_retry_request: bool,
}

/// Probe a live TLS endpoint over raw TCP sockets (zero OpenSSL dependency!)
/// Tests NIST FIPS 203 `X25519MLKEM768` (0x11EC), legacy draft Kyber (0x6399),
/// classical fallback, middlebox fragmentation drops (>1.2 KB ClientHello),
/// AND inspects the live server's X.509 certificate chain via TLS 1.3/1.2.
pub fn probe_tls_endpoint(host: &str, port: u16, timeout_secs: u64) -> NetworkProbeResult {
    let timeout = Duration::from_secs(timeout_secs.max(1));
    let mut res = probe_tls_with_transport(host, port, |client_hello| {
        send_and_parse_hello(host, port, client_hello, timeout)
    });

    if res.status != "connection_failed" {
        if let Some((cert_meta, chain_len)) = fetch_live_tls_certificate(host, port, timeout) {
            if cert_meta.expires_after_2030 {
                res.diagnosis.push_str(&format!(
                    " Live certificate ({}) expires >= 2030 ({}), past the NIST IR 8547 deprecation cutoff.",
                    cert_meta.public_key_algorithm,
                    cert_meta.not_after.as_deref().unwrap_or("unknown")
                ));
            }
            res.cert_metadata = Some(cert_meta);
            res.cert_chain_length = Some(chain_len);
        }
    }

    res
}

/// Core TLS 1.3 PQC & middlebox drop probing state machine parameterized over transport exchange.
/// Enables deterministic in-memory wire testing in addition to live TCP probing.
pub fn probe_tls_with_transport<F>(host: &str, port: u16, mut exchange: F) -> NetworkProbeResult
where
    F: FnMut(&[u8]) -> Result<ParsedServerHello, String>,
{
    let start = Instant::now();

    // Step 1: Send FIPS 203 hybrid PQC ClientHello (X25519MLKEM768 0x11EC + X25519 fallback)
    let pqc_hello = build_client_hello(host, true, false);
    match exchange(&pqc_hello) {
        Ok(sh) => {
            let latency_ms = start.elapsed().as_millis();
            if let Some(group) = sh.selected_group {
                if matches!(
                    group,
                    GROUP_X25519_MLKEM768 | GROUP_SECP256R1_MLKEM768 | GROUP_SECP384R1_MLKEM1024
                ) {
                    let gname = group_name(group);
                    return NetworkProbeResult {
                        protocol: "tls".to_string(),
                        host: host.to_string(),
                        port,
                        latency_ms,
                        status: status_str(TlsPqcStatus::HybridPqcStandard).to_string(),
                        pqc_protected: true,
                        negotiated_version: Some(tls_version_name(sh.negotiated_version).to_string()),
                        negotiated_group_or_kex: Some(gname.to_string()),
                        negotiated_group_codepoint: Some(format!("0x{group:04X}")),
                        offered_kex_algorithms: vec![
                            "X25519MLKEM768 (0x11EC)".into(),
                            "SecP256r1MLKEM768 (0x11EB)".into(),
                            "SecP384r1MLKEM1024 (0x11ED)".into(),
                            "X25519 (0x001D)".into(),
                        ],
                        host_key_algorithms: Vec::new(),
                        server_banner: None,
                        middlebox_drop_detected: false,
                        severity: Severity::Info,
                        diagnosis: format!(
                            "Endpoint negotiated standardized NIST FIPS 203 hybrid key exchange `{gname}` (0x{group:04X}) over {}. Protected against Harvest-Now-Decrypt-Later confidentiality attacks.",
                            tls_version_name(sh.negotiated_version)
                        ),
                        recommendation: "Keep TLS 1.3 + X25519MLKEM768 active; next milestone is migrating X.509 server authentication certificates to ML-DSA when CA/browser ecosystems finalize PQ certs.".to_string(),
                        cert_metadata: None,
                        cert_chain_length: None,
                    };
                }
            }

            // If TLS 1.3 classical fallback occurred, also check whether server only supports legacy draft Kyber (0x6399)
            if sh.negotiated_version == 0x0304 {
                let draft_hello = build_client_hello(host, false, true);
                if let Ok(sh_draft) = exchange(&draft_hello) {
                    if sh_draft.selected_group == Some(GROUP_X25519_KYBER768_DRAFT00) {
                        return NetworkProbeResult {
                            protocol: "tls".to_string(),
                            host: host.to_string(),
                            port,
                            latency_ms: start.elapsed().as_millis(),
                            status: status_str(TlsPqcStatus::HybridPqcDraftOnly).to_string(),
                            pqc_protected: false,
                            negotiated_version: Some("TLS 1.3".to_string()),
                            negotiated_group_or_kex: Some("X25519Kyber768Draft00".to_string()),
                            negotiated_group_codepoint: Some("0x6399".to_string()),
                            offered_kex_algorithms: vec!["X25519Kyber768Draft00 (0x6399)".into()],
                            host_key_algorithms: Vec::new(),
                            server_banner: None,
                            middlebox_drop_detected: false,
                            severity: Severity::Medium,
                            diagnosis: "Server negotiated deprecated draft `X25519Kyber768Draft00` (0x6399) and did NOT negotiate finalized FIPS 203 `X25519MLKEM768` (0x11EC). Modern clients are dropping draft 0x6399.".to_string(),
                            recommendation: "Upgrade TLS stack (OpenSSL 3.5+, Go 1.24+, BoringSSL, or updated Nginx/Envoy) to enable standardized X25519MLKEM768 (0x11EC / RFC 10024).".to_string(),
                            cert_metadata: None,
                            cert_chain_length: None,
                        };
                    }
                }

                let grp = sh.selected_group.map(group_name).unwrap_or("Unknown-Classical");
                let cp = sh.selected_group.map(|g| format!("0x{g:04X}"));
                return NetworkProbeResult {
                    protocol: "tls".to_string(),
                    host: host.to_string(),
                    port,
                    latency_ms: start.elapsed().as_millis(),
                    status: status_str(TlsPqcStatus::ClassicalOnly).to_string(),
                    pqc_protected: false,
                    negotiated_version: Some("TLS 1.3".to_string()),
                    negotiated_group_or_kex: Some(grp.to_string()),
                    negotiated_group_codepoint: cp,
                    offered_kex_algorithms: vec!["X25519MLKEM768 (0x11EC) [REJECTED/IGNORED]".into(), format!("{grp} [SELECTED]")],
                    host_key_algorithms: Vec::new(),
                    server_banner: None,
                    middlebox_drop_detected: false,
                    severity: Severity::Critical,
                    diagnosis: format!(
                        "HNDL VULNERABLE: Server ignored X25519MLKEM768 (0x11EC) and fell back to classical `{grp}`. Recorded TLS traffic can be decrypted retroactively."
                    ),
                    recommendation: "Enable hybrid ML-KEM key exchange immediately: OpenSSL 3.5+ (`Groups = X25519MLKEM768:X25519`), Go 1.24+ (enabled by default), or place behind a PQC-capable TLS edge proxy.".to_string(),
                    cert_metadata: None,
                    cert_chain_length: None,
                };
            }

            // Legacy TLS <= 1.2
            NetworkProbeResult {
                protocol: "tls".to_string(),
                host: host.to_string(),
                port,
                latency_ms,
                status: status_str(TlsPqcStatus::LegacyTls).to_string(),
                pqc_protected: false,
                negotiated_version: Some(tls_version_name(sh.negotiated_version).to_string()),
                negotiated_group_or_kex: sh.selected_group.map(|g| group_name(g).to_string()),
                negotiated_group_codepoint: sh.selected_group.map(|g| format!("0x{g:04X}")),
                offered_kex_algorithms: Vec::new(),
                host_key_algorithms: Vec::new(),
                server_banner: None,
                middlebox_drop_detected: false,
                severity: Severity::Critical,
                diagnosis: format!(
                    "Server negotiated legacy {} (cipher 0x{:04X}), which cannot support standardized NIST FIPS 203 ML-KEM hybrid key exchange.",
                    tls_version_name(sh.negotiated_version),
                    sh.cipher_suite
                ),
                recommendation: "Enable TLS 1.3 with X25519MLKEM768 and disable legacy TLS versions.".to_string(),
                cert_metadata: None,
                cert_chain_length: None,
            }
        }
        Err(pqc_err) => {
            // Step 2: Middlebox Drop Test — send compact classical-only ClientHello (~220 bytes)
            let classical_hello = build_client_hello(host, false, false);
            if let Ok(sh_classic) = exchange(&classical_hello) {
                return NetworkProbeResult {
                    protocol: "tls".to_string(),
                    host: host.to_string(),
                    port,
                    latency_ms: start.elapsed().as_millis(),
                    status: status_str(TlsPqcStatus::MiddleboxPqcDrop).to_string(),
                    pqc_protected: false,
                    negotiated_version: Some(tls_version_name(sh_classic.negotiated_version).to_string()),
                    negotiated_group_or_kex: sh_classic.selected_group.map(|g| group_name(g).to_string()),
                    negotiated_group_codepoint: sh_classic.selected_group.map(|g| format!("0x{g:04X}")),
                    offered_kex_algorithms: vec![
                        "X25519MLKEM768 ~1.4KB ClientHello [DROPPED/RESET]".into(),
                        "Classical X25519 ~220B ClientHello [SUCCEEDED]".into(),
                    ],
                    host_key_algorithms: Vec::new(),
                    server_banner: None,
                    middlebox_drop_detected: true,
                    severity: Severity::Critical,
                    diagnosis: format!(
                        "MIDDLEBOX PQC INTERFERENCE DETECTED: Large (~1.4 KB) PQC ClientHello failed ({pqc_err}), whereas a compact classical ClientHello succeeded! A firewall, load balancer, IDS, or TLS proxy is dropping multi-packet ML-KEM ClientHello frames."
                    ),
                    recommendation: "Audit network middleboxes/firewalls/WAFs on path for TLS ClientHello reassembly & MTU handling (>1500 byte ClientHello) before rolling out PQC.".to_string(),
                    cert_metadata: None,
                    cert_chain_length: None,
                };
            }

            NetworkProbeResult {
                protocol: "tls".to_string(),
                host: host.to_string(),
                port,
                latency_ms: start.elapsed().as_millis(),
                status: status_str(TlsPqcStatus::ConnectionFailed).to_string(),
                pqc_protected: false,
                negotiated_version: None,
                negotiated_group_or_kex: None,
                negotiated_group_codepoint: None,
                offered_kex_algorithms: Vec::new(),
                host_key_algorithms: Vec::new(),
                server_banner: None,
                middlebox_drop_detected: false,
                severity: Severity::High,
                diagnosis: format!("TLS connection/handshake failed: {pqc_err}"),
                recommendation: "Verify host reachability, port, firewall rules, and DNS resolution.".to_string(),
                cert_metadata: None,
                cert_chain_length: None,
            }
        }
    }
}

/// Build a spec-compliant RFC 8446 + RFC 10024 TLS 1.3 ClientHello record.
/// Generates mathematically valid FIPS 203 ML-KEM-768 encapsulation key coefficients (< 3329)
/// paired with Curve25519 basepoint (u = 9) so strict servers (OpenSSL 3.5, Go 1.24, BoringSSL) accept it.
pub fn build_client_hello(host: &str, offer_mlkem: bool, offer_kyber_draft: bool) -> Vec<u8> {
    let mut body = Vec::with_capacity(1600);

    // legacy_version = TLS 1.2 (0x0303) per RFC 8446
    body.extend_from_slice(&[0x03, 0x03]);
    // 32-byte client random
    let mut random = [0x42u8; 32];
    for (i, b) in random.iter_mut().enumerate() {
        *b = ((i as u8).wrapping_mul(37)).wrapping_add(0x11);
    }
    body.extend_from_slice(&random);
    // legacy_session_id (32 bytes for middlebox compatibility mode)
    body.push(32);
    body.extend_from_slice(&[0xA5u8; 32]);

    // cipher_suites (TLS 1.3 + TLS 1.2 fallback suites)
    let ciphers: &[u16] = &[
        0x1301, // TLS_AES_128_GCM_SHA256
        0x1302, // TLS_AES_256_GCM_SHA384
        0x1303, // TLS_CHACHA20_POLY1305_SHA256
        0xC02F, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xC02B, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    ];
    push_u16(&mut body, (ciphers.len() * 2) as u16);
    for &cs in ciphers {
        push_u16(&mut body, cs);
    }

    // legacy_compression_methods = [0]
    body.extend_from_slice(&[0x01, 0x00]);

    // Extensions
    let mut exts = Vec::with_capacity(1400);

    // 1. SNI (server_name, 0x0000) — skip if raw IP address
    if !host.is_empty() && host.parse::<std::net::IpAddr>().is_err() {
        let mut sni_data = Vec::new();
        let host_bytes = host.as_bytes();
        push_u16(&mut sni_data, (host_bytes.len() + 3) as u16);
        sni_data.push(0x00); // host_name
        push_u16(&mut sni_data, host_bytes.len() as u16);
        sni_data.extend_from_slice(host_bytes);
        push_ext(&mut exts, 0x0000, &sni_data);
    }

    // 2. supported_versions (0x002B): TLS 1.3 (0x0304), TLS 1.2 (0x0303)
    push_ext(&mut exts, 0x002B, &[0x04, 0x03, 0x04, 0x03, 0x03]);

    // 3. psk_key_exchange_modes (0x002D): psk_dhe_ke (1)
    push_ext(&mut exts, 0x002D, &[0x01, 0x01]);

    // 4. signature_algorithms (0x000D)
    let sig_algs: &[u16] = &[
        0x0403, // ecdsa_secp256r1_sha256
        0x0804, // rsa_pss_rsae_sha256
        0x0401, // rsa_pkcs1_sha256
        0x0503, // ecdsa_secp384r1_sha384
        0x0805, // rsa_pss_rsae_sha384
        0x0807, // ed25519
    ];
    let mut sig_buf = Vec::new();
    push_u16(&mut sig_buf, (sig_algs.len() * 2) as u16);
    for &sa in sig_algs {
        push_u16(&mut sig_buf, sa);
    }
    push_ext(&mut exts, 0x000D, &sig_buf);

    // 5. supported_groups (0x000A)
    let mut groups: Vec<u16> = Vec::new();
    if offer_mlkem {
        groups.push(GROUP_X25519_MLKEM768);
        groups.push(GROUP_SECP256R1_MLKEM768);
        groups.push(GROUP_SECP384R1_MLKEM1024);
    }
    if offer_kyber_draft {
        groups.push(GROUP_X25519_KYBER768_DRAFT00);
    }
    groups.push(GROUP_X25519);
    groups.push(GROUP_SECP256R1);
    groups.push(GROUP_SECP384R1);

    let mut grp_buf = Vec::new();
    push_u16(&mut grp_buf, (groups.len() * 2) as u16);
    for g in groups {
        push_u16(&mut grp_buf, g);
    }
    push_ext(&mut exts, 0x000A, &grp_buf);

    // 6. key_share (0x0033)
    let mut ks_entries = Vec::new();
    let x25519_pub = valid_x25519_pubkey();

    if offer_mlkem {
        // X25519MLKEM768 (0x11EC): 1184-byte valid FIPS 203 ML-KEM-768 ek || 32-byte X25519 pubkey = 1216 bytes
        let mut hybrid = valid_mlkem768_ek();
        hybrid.extend_from_slice(&x25519_pub);
        push_u16(&mut ks_entries, GROUP_X25519_MLKEM768);
        push_u16(&mut ks_entries, hybrid.len() as u16);
        ks_entries.extend_from_slice(&hybrid);
    } else if offer_kyber_draft {
        // X25519Kyber768Draft00 (0x6399): 32-byte X25519 || 1184-byte Kyber768 ek = 1216 bytes
        let mut hybrid = x25519_pub.to_vec();
        hybrid.extend_from_slice(&valid_mlkem768_ek());
        push_u16(&mut ks_entries, GROUP_X25519_KYBER768_DRAFT00);
        push_u16(&mut ks_entries, hybrid.len() as u16);
        ks_entries.extend_from_slice(&hybrid);
    }

    // Classical X25519 fallback key share
    push_u16(&mut ks_entries, GROUP_X25519);
    push_u16(&mut ks_entries, x25519_pub.len() as u16);
    ks_entries.extend_from_slice(&x25519_pub);

    let mut ks_ext = Vec::with_capacity(ks_entries.len() + 2);
    push_u16(&mut ks_ext, ks_entries.len() as u16);
    ks_ext.extend_from_slice(&ks_entries);
    push_ext(&mut exts, 0x0033, &ks_ext);

    push_u16(&mut body, exts.len() as u16);
    body.extend_from_slice(&exts);

    // Wrap in Handshake header (type 0x01 = ClientHello, 3-byte length)
    let mut hs = Vec::with_capacity(body.len() + 4);
    hs.push(0x01);
    hs.push(((body.len() >> 16) & 0xff) as u8);
    hs.push(((body.len() >> 8) & 0xff) as u8);
    hs.push((body.len() & 0xff) as u8);
    hs.extend_from_slice(&body);

    // Wrap in TLS Plaintext Record (content_type 0x16 = Handshake, legacy_record_version 0x0301)
    let mut rec = Vec::with_capacity(hs.len() + 5);
    rec.push(0x16);
    rec.extend_from_slice(&[0x03, 0x01]);
    push_u16(&mut rec, hs.len() as u16);
    rec.extend_from_slice(&hs);
    rec
}

/// Generate a mathematically valid 1184-byte FIPS 203 ML-KEM-768 encapsulation key:
/// 384*3 = 1152 bytes of packed 12-bit polynomial coefficients all strictly < 3329 (q),
/// followed by 32 bytes public matrix seed `rho`.
pub fn valid_mlkem768_ek() -> Vec<u8> {
    let mut ek = Vec::with_capacity(1184);
    let mut state: u32 = 0x1357_9BDF;
    // 768 coefficients = 384 pairs, each pair encodes into 3 bytes = 1152 bytes
    for _ in 0..384 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let c0 = ((state >> 16) % 3329) as u16;
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let c1 = ((state >> 16) % 3329) as u16;
        ek.push((c0 & 0xFF) as u8);
        ek.push((((c0 >> 8) & 0x0F) | ((c1 & 0x0F) << 4)) as u8);
        ek.push(((c1 >> 4) & 0xFF) as u8);
    }
    // 32-byte seed rho
    for i in 0..32u8 {
        ek.push(i.wrapping_mul(7).wrapping_add(0x31));
    }
    debug_assert_eq!(ek.len(), 1184);
    ek
}

/// Standard Curve25519 generator basepoint (u = 9, little-endian) — valid, non-small-order X25519 key share.
fn valid_x25519_pubkey() -> [u8; 32] {
    let mut k = [0u8; 32];
    k[0] = 9;
    k
}

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.push((v >> 8) as u8);
    buf.push((v & 0xFF) as u8);
}

fn push_ext(buf: &mut Vec<u8>, ext_type: u16, data: &[u8]) {
    push_u16(buf, ext_type);
    push_u16(buf, data.len() as u16);
    buf.extend_from_slice(data);
}

fn send_and_parse_hello(
    host: &str,
    port: u16,
    client_hello: &[u8],
    timeout: Duration,
) -> Result<ParsedServerHello, String> {
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {host}:{port}: {e}"))?
        .next()
        .ok_or_else(|| format!("No socket address resolved for {host}:{port}"))?;

    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("TCP connect failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    stream
        .write_all(client_hello)
        .map_err(|e| format!("Failed to write ClientHello: {e}"))?;
    let _ = stream.flush();

    // Read TLS record header (5 bytes)
    let mut hdr = [0u8; 5];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| format!("Failed reading TLS ServerHello record header: {e}"))?;

    let rec_type = hdr[0];
    let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;

    if rec_type == 0x15 {
        let mut alert = vec![0u8; rec_len.min(16)];
        let _ = stream.read_exact(&mut alert);
        let desc = alert.get(1).copied().unwrap_or(0);
        return Err(format!("TLS Alert received from server (description={desc})"));
    }
    if rec_type != 0x16 {
        return Err(format!(
            "Unexpected TLS record content type 0x{rec_type:02X}"
        ));
    }
    if rec_len > 16384 + 256 {
        return Err(format!("Oversized TLS record ({rec_len} bytes)"));
    }

    let mut payload = vec![0u8; rec_len];
    stream
        .read_exact(&mut payload)
        .map_err(|e| format!("Truncated TLS ServerHello record: {e}"))?;

    parse_server_hello_handshake(&payload)
}

/// Parse a TLS Handshake payload containing a `ServerHello` (type 0x02).
pub fn parse_server_hello_handshake(payload: &[u8]) -> Result<ParsedServerHello, String> {
    if payload.len() < 4 || payload[0] != 0x02 {
        return Err("TLS record did not begin with ServerHello (0x02)".to_string());
    }
    let hs_len = ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
    let end = (4 + hs_len).min(payload.len());
    let body = &payload[4..end];

    if body.len() < 38 {
        return Err("Truncated ServerHello body".to_string());
    }

    let legacy_version = u16::from_be_bytes([body[0], body[1]]);
    let server_random = &body[2..34];
    let is_hrr = server_random == HRR_RANDOM;

    let sid_len = body[34] as usize;
    let mut cur = 35 + sid_len;
    if cur + 3 > body.len() {
        return Err("Truncated ServerHello after session_id".to_string());
    }

    let cipher_suite = u16::from_be_bytes([body[cur], body[cur + 1]]);
    cur += 2;
    let _compression = body[cur];
    cur += 1;

    let mut negotiated_version = legacy_version;
    let mut selected_group = None;

    if cur + 2 <= body.len() {
        let exts_len = u16::from_be_bytes([body[cur], body[cur + 1]]) as usize;
        cur += 2;
        let exts_end = (cur + exts_len).min(body.len());

        while cur + 4 <= exts_end {
            let ext_type = u16::from_be_bytes([body[cur], body[cur + 1]]);
            let ext_len = u16::from_be_bytes([body[cur + 2], body[cur + 3]]) as usize;
            cur += 4;
            if cur + ext_len > exts_end {
                break;
            }
            let ext_data = &body[cur..cur + ext_len];
            match ext_type {
                0x002B if ext_data.len() >= 2 => {
                    // supported_versions
                    negotiated_version = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                }
                0x0033 if ext_data.len() >= 2 => {
                    // key_share (selected group is always first 2 bytes in ServerHello & HRR)
                    selected_group = Some(u16::from_be_bytes([ext_data[0], ext_data[1]]));
                }
                _ => {}
            }
            cur += ext_len;
        }
    }

    Ok(ParsedServerHello {
        negotiated_version,
        cipher_suite,
        selected_group,
        is_hello_retry_request: is_hrr,
    })
}

pub fn group_name(codepoint: u16) -> &'static str {
    match codepoint {
        GROUP_X25519_MLKEM768 => "X25519MLKEM768",
        GROUP_SECP256R1_MLKEM768 => "SecP256r1MLKEM768",
        GROUP_SECP384R1_MLKEM1024 => "SecP384r1MLKEM1024",
        GROUP_X25519_KYBER768_DRAFT00 => "X25519Kyber768Draft00",
        GROUP_X25519 => "X25519",
        GROUP_SECP256R1 => "secp256r1 (P-256)",
        GROUP_SECP384R1 => "secp384r1 (P-384)",
        0x0019 => "secp521r1 (P-521)",
        0x001E => "X448",
        _ => "Unknown-Group",
    }
}

fn tls_version_name(ver: u16) -> &'static str {
    match ver {
        0x0304 => "TLS 1.3",
        0x0303 => "TLS 1.2",
        0x0302 => "TLS 1.1",
        0x0301 => "TLS 1.0",
        _ => "TLS (Unknown)",
    }
}

fn status_str(st: TlsPqcStatus) -> &'static str {
    match st {
        TlsPqcStatus::HybridPqcStandard => "hybrid_pqc_standard",
        TlsPqcStatus::HybridPqcDraftOnly => "hybrid_pqc_draft_only",
        TlsPqcStatus::ClassicalOnly => "classical_only",
        TlsPqcStatus::MiddleboxPqcDrop => "middlebox_pqc_drop",
        TlsPqcStatus::LegacyTls => "legacy_tls",
        TlsPqcStatus::ConnectionFailed => "connection_failed",
    }
}
