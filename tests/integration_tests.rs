use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

use pqradar::mcp::handle_mcp_request_line;
use pqradar::model::{Mandate, QuantumImpact, ScanConfig, Severity};
use pqradar::net::ssh_probe::{evaluate_ssh_probe, exchange_ssh_banner_and_kexinit};
use pqradar::net::tls_probe::{
    GROUP_X25519, GROUP_X25519_KYBER768_DRAFT00, GROUP_X25519_MLKEM768, build_client_hello,
    parse_server_hello_handshake, probe_tls_with_transport, valid_mlkem768_ek,
};
use pqradar::output::cbom::render_cyclonedx_cbom;
use pqradar::output::html::render_html_dashboard;
use pqradar::output::sarif::render_sarif;
use pqradar::parsers::lexer::SourceLang;
use pqradar::scanners::code::scan_source_file;
use pqradar::scanners::run_scan;

fn unique_temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pqradar_test_{name}_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_ast_zero_false_positives_in_comments_and_logs() {
    let py_clean = r#"
# RSA-2048 ECDSA secp256k1 MD5 SHA-1 Diffie-Hellman
"""
Documentation discussing rsa.generate_private_key(2048), ecrecover, and hashlib.md5().
None of this is executed code!
"""
def healthcheck():
    print("Checking RSA-2048, ECDSA, and MD5 support")
    return "ok"
"#;
    let findings = scan_source_file("clean.py", py_clean, SourceLang::Python, false);
    assert!(
        findings.is_empty(),
        "Expected 0 findings on comments/logs, got: {findings:?}"
    );

    let ts_clean = r#"
// rsa.generateKeyPairSync('rsa', { modulusLength: 2048 })
/* Multi-line comment:
   ecrecover(hash, v, r, s)
   KeyPairGenerator.getInstance("RSA")
*/
export function ping() {
  console.log("Validating RSA / ECDSA / secp256k1 policy");
  return true;
}
"#;
    let ts_findings = scan_source_file("clean.ts", ts_clean, SourceLang::TypeScript, false);
    assert!(
        ts_findings.is_empty(),
        "Expected 0 findings on TS comments/logs, got: {ts_findings:?}"
    );
}

#[test]
fn test_ast_import_alias_resolution_and_key_size_extraction() {
    let py = r#"
from cryptography.hazmat.primitives.asymmetric import rsa as stealth_rsa

def boot():
    return stealth_rsa.generate_private_key(public_exponent=65537, key_size=2048)
"#;
    let findings = scan_source_file("boot.py", py, SourceLang::Python, false);
    let rsa_call = findings
        .iter()
        .find(|f| f.rule_id == "PQR-CODE-RSA")
        .expect("Expected aliased RSA call detection");
    assert_eq!(rsa_call.algorithm, "RSA");
    assert_eq!(rsa_call.key_bits, Some(2048));
    assert_eq!(rsa_call.impact, QuantumImpact::ShorBreakable);
    assert_eq!(rsa_call.severity, Severity::Critical);

    let ts = r#"
import { generateKeyPairSync as makeKey } from 'node:crypto';
export const kp = makeKey('rsa', { modulusLength: 4096 });
"#;
    let ts_findings = scan_source_file("keys.ts", ts, SourceLang::TypeScript, false);
    let ts_rsa = ts_findings
        .iter()
        .find(|f| f.rule_id == "PQR-CODE-KEYGEN-RSA")
        .expect("Expected aliased JS generateKeyPairSync RSA detection");
    assert_eq!(ts_rsa.key_bits, Some(4096));
}

#[test]
fn test_rust_cfg_test_scope_downgrade() {
    let rs = r#"
use k256::ecdsa::SigningKey;

pub fn prod_sign() {
    let _k = k256::ecdsa::SigningKey::random(&mut rng);
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_only_key() {
        let _k = k256::ecdsa::SigningKey::random(&mut rng);
    }
}
"#;
    let findings = scan_source_file("src/signer.rs", rs, SourceLang::Rust, false);
    let prod = findings
        .iter()
        .find(|f| f.line == Some(5))
        .expect("Expected production k256 finding on line 5");
    assert!(!prod.in_test_code);
    assert_eq!(prod.severity, Severity::Critical);

    let test_f = findings
        .iter()
        .find(|f| f.line == Some(12))
        .expect("Expected test-scoped k256 finding on line 12");
    assert!(test_f.in_test_code);
    assert_eq!(test_f.severity, Severity::Low);
}

#[test]
fn test_real_openssl_x509_certificates_and_keys() {
    let dir = unique_temp_dir("openssl_certs");
    let rsa_key = dir.join("rsa2048.key");
    let rsa_crt = dir.join("rsa2048.crt");
    let ec_key = dir.join("ec_p256.key");
    let ec_crt = dir.join("ec_p256.crt");

    // Generate real RSA-2048 self-signed X.509 cert expiring in 2000 days (past 2030!)
    let st1 = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            rsa_key.to_str().unwrap(),
            "-out",
            rsa_crt.to_str().unwrap(),
            "-days",
            "2000",
            "-subj",
            "/CN=pqradar-rsa.example.com/O=PQRadarTest",
        ])
        .output()
        .expect("openssl must be installed");
    assert!(
        st1.status.success(),
        "openssl rsa req failed: {}",
        String::from_utf8_lossy(&st1.stderr)
    );

    // Generate real ECDSA P-256 self-signed cert
    let st2 = Command::new("openssl")
        .args([
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            ec_key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(st2.status.success());

    let st3 = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-new",
            "-key",
            ec_key.to_str().unwrap(),
            "-out",
            ec_crt.to_str().unwrap(),
            "-days",
            "365",
            "-subj",
            "/CN=pqradar-ec.example.com",
        ])
        .output()
        .unwrap();
    assert!(st3.status.success());

    let cfg = ScanConfig {
        target: dir.to_string_lossy().to_string(),
        ..ScanConfig::default()
    };
    let report = run_scan(&cfg).unwrap();

    let rsa_cert_finding = report
        .findings
        .iter()
        .find(|f| f.file_path.ends_with("rsa2048.crt"))
        .expect("Expected parsed RSA X.509 certificate finding");
    assert_eq!(rsa_cert_finding.algorithm, "RSA");
    assert_eq!(rsa_cert_finding.key_bits, Some(2048));
    let cm = rsa_cert_finding.cert_metadata.as_ref().unwrap();
    assert!(cm.subject.contains("pqradar-rsa.example.com"));
    assert!(cm.expires_after_2030, "2000-day cert from 2026 must expire >= 2030");
    assert_eq!(rsa_cert_finding.severity, Severity::Critical);

    let ec_cert_finding = report
        .findings
        .iter()
        .find(|f| f.file_path.ends_with("ec_p256.crt"))
        .expect("Expected parsed ECDSA X.509 certificate finding");
    assert_eq!(ec_cert_finding.algorithm, "ECDSA");
    assert_eq!(ec_cert_finding.key_bits, Some(256));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_real_openssh_keys_parsing() {
    let dir = unique_temp_dir("openssh_keys");
    let rsa_priv = dir.join("id_rsa");
    let ed_priv = dir.join("id_ed25519");

    let st1 = Command::new("ssh-keygen")
        .args([
            "-t",
            "rsa",
            "-b",
            "3072",
            "-N",
            "",
            "-C",
            "deploy@pqradar",
            "-f",
            rsa_priv.to_str().unwrap(),
        ])
        .output()
        .expect("ssh-keygen must be installed");
    assert!(st1.status.success());

    let st2 = Command::new("ssh-keygen")
        .args([
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "ops@pqradar",
            "-f",
            ed_priv.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(st2.status.success());

    let report = run_scan(&ScanConfig {
        target: dir.to_string_lossy().to_string(),
        ..ScanConfig::default()
    })
    .unwrap();

    let rsa_pub_f = report
        .findings
        .iter()
        .find(|f| f.file_path == "id_rsa.pub")
        .expect("Expected id_rsa.pub finding");
    assert_eq!(rsa_pub_f.algorithm, "RSA");
    assert_eq!(rsa_pub_f.key_bits, Some(3072));

    let rsa_priv_f = report
        .findings
        .iter()
        .find(|f| f.file_path == "id_rsa")
        .expect("Expected id_rsa OPENSSH PRIVATE KEY finding");
    assert_eq!(rsa_priv_f.algorithm, "RSA");
    assert_eq!(rsa_priv_f.key_bits, Some(3072));

    let ed_pub_f = report
        .findings
        .iter()
        .find(|f| f.file_path == "id_ed25519.pub")
        .expect("Expected id_ed25519.pub finding");
    assert_eq!(ed_pub_f.algorithm, "Ed25519");
    assert_eq!(ed_pub_f.key_bits, Some(256));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_fips203_mlkem768_encapsulation_key_coefficient_bounds() {
    let ek = valid_mlkem768_ek();
    assert_eq!(ek.len(), 1184);
    // Verify EVERY 12-bit polynomial coefficient in the first 1152 bytes is strictly < q = 3329
    for chunk in ek[..1152].chunks_exact(3) {
        let c0 = (chunk[0] as u16) | (((chunk[1] & 0x0F) as u16) << 8);
        let c1 = ((chunk[1] >> 4) as u16) | ((chunk[2] as u16) << 4);
        assert!(c0 < 3329, "Invalid FIPS 203 ML-KEM coefficient c0={c0}");
        assert!(c1 < 3329, "Invalid FIPS 203 ML-KEM coefficient c1={c1}");
    }
    let ch = build_client_hello("example.com", true, false);
    assert!(ch.len() > 1300, "ML-KEM-768 ClientHello should exceed 1.3 KB");
}

/// Build a valid TLS 1.3 ServerHello record selecting `selected_group`.
fn mock_tls13_server_hello(selected_group: u16) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&[0x55u8; 32]); // server random
    body.push(32); // session_id len
    body.extend_from_slice(&[0xA5u8; 32]); // echoed session_id
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(0x00); // compression

    // Extensions: supported_versions (0x002B -> 0x0304) + key_share (0x0033 -> group + dummy share)
    let mut exts = Vec::new();
    exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]);
    let ks_payload_len: u16 = 32;
    exts.extend_from_slice(&[0x00, 0x33]);
    let ext_len = 4 + ks_payload_len;
    exts.push((ext_len >> 8) as u8);
    exts.push((ext_len & 0xff) as u8);
    exts.push((selected_group >> 8) as u8);
    exts.push((selected_group & 0xff) as u8);
    exts.push((ks_payload_len >> 8) as u8);
    exts.push((ks_payload_len & 0xff) as u8);
    exts.extend_from_slice(&vec![0x77u8; ks_payload_len as usize]);

    body.push((exts.len() >> 8) as u8);
    body.push((exts.len() & 0xff) as u8);
    body.extend_from_slice(&exts);

    let mut hs = vec![
        0x02,
        ((body.len() >> 16) & 0xff) as u8,
        ((body.len() >> 8) & 0xff) as u8,
        (body.len() & 0xff) as u8,
    ];
    hs.extend_from_slice(&body);

    let mut rec = vec![
        0x16,
        0x03,
        0x03,
        ((hs.len() >> 8) & 0xff) as u8,
        (hs.len() & 0xff) as u8,
    ];
    rec.extend_from_slice(&hs);
    rec
}

#[test]
fn test_raw_tls_prober_mlkem_draft_classical_and_middlebox_drop() {
    // 1. Server negotiating FIPS 203 X25519MLKEM768 (0x11EC)
    {
        let res = probe_tls_with_transport("mock-pqc.example", 443, |client_hello| {
            assert!(client_hello.len() > 1300, "Must send >1.3KB ML-KEM ClientHello");
            assert_eq!(client_hello[0], 0x16); // Handshake record
            let sh_rec = mock_tls13_server_hello(GROUP_X25519_MLKEM768);
            parse_server_hello_handshake(&sh_rec[5..])
        });
        assert_eq!(res.status, "hybrid_pqc_standard");
        assert!(res.pqc_protected);
        assert_eq!(res.negotiated_group_or_kex.as_deref(), Some("X25519MLKEM768"));
        assert_eq!(res.negotiated_group_codepoint.as_deref(), Some("0x11EC"));
    }

    // 2. Server only supporting deprecated Draft Kyber (0x6399)
    {
        let mut attempt = 0usize;
        let res = probe_tls_with_transport("mock-draft.example", 443, |_client_hello| {
            attempt += 1;
            let grp = if attempt == 1 {
                GROUP_X25519
            } else {
                GROUP_X25519_KYBER768_DRAFT00
            };
            let sh_rec = mock_tls13_server_hello(grp);
            parse_server_hello_handshake(&sh_rec[5..])
        });
        assert_eq!(attempt, 2);
        assert_eq!(res.status, "hybrid_pqc_draft_only");
        assert!(!res.pqc_protected);
        assert_eq!(res.negotiated_group_codepoint.as_deref(), Some("0x6399"));
    }

    // 3. Classical-only server (HNDL vulnerable!)
    {
        let res = probe_tls_with_transport("mock-classical.example", 443, |_client_hello| {
            let sh_rec = mock_tls13_server_hello(GROUP_X25519);
            parse_server_hello_handshake(&sh_rec[5..])
        });
        assert_eq!(res.status, "classical_only");
        assert!(!res.pqc_protected);
        assert_eq!(res.severity, Severity::Critical);
    }

    // 4. Broken Middlebox that drops >512B ClientHello but allows compact classical ClientHello!
    {
        let res = probe_tls_with_transport("mock-middlebox.example", 443, |client_hello| {
            if client_hello.len() > 512 {
                Err("connection reset by middlebox".to_string())
            } else {
                let sh_rec = mock_tls13_server_hello(GROUP_X25519);
                parse_server_hello_handshake(&sh_rec[5..])
            }
        });
        assert_eq!(res.status, "middlebox_pqc_drop");
        assert!(res.middlebox_drop_detected);
        assert_eq!(res.severity, Severity::Critical);
    }
}

fn mock_ssh_kexinit_packet(kex: &str, host_keys: &str) -> Vec<u8> {
    let mut payload = vec![20u8]; // SSH_MSG_KEXINIT
    payload.extend_from_slice(&[0x11u8; 16]); // cookie
    for nl in [kex, host_keys] {
        let len = nl.len() as u32;
        payload.extend_from_slice(&len.to_be_bytes());
        payload.extend_from_slice(nl.as_bytes());
    }
    let pad_len = 8usize;
    let pkt_len = (1 + payload.len() + pad_len) as u32;
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&pkt_len.to_be_bytes());
    pkt.push(pad_len as u8);
    pkt.extend_from_slice(&payload);
    pkt.extend_from_slice(&vec![0u8; pad_len]);
    pkt
}

#[test]
fn test_raw_ssh_prober_pqc_and_classical() {
    // 1. OpenSSH 9.9 with FIPS 203 mlkem768x25519-sha256
    {
        let mut wire = b"SSH-2.0-OpenSSH_9.9\r\n".to_vec();
        wire.extend_from_slice(&mock_ssh_kexinit_packet(
            "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
            "ssh-ed25519,rsa-sha2-512",
        ));
        let mut reader = Cursor::new(wire);
        let mut written = Vec::new();
        let outcome = exchange_ssh_banner_and_kexinit(&mut reader, &mut written);
        assert!(String::from_utf8_lossy(&written).starts_with("SSH-2.0-pqradar"));
        let res = evaluate_ssh_probe("mock-ssh-pqc.example", 22, Instant::now(), outcome);
        assert_eq!(res.status, "hybrid_pqc_standard");
        assert!(res.pqc_protected);
        assert_eq!(res.server_banner.as_deref(), Some("SSH-2.0-OpenSSH_9.9"));
    }

    // 2. Classical-only SSH server
    {
        let mut wire = b"SSH-2.0-OpenSSH_8.4\r\n".to_vec();
        wire.extend_from_slice(&mock_ssh_kexinit_packet(
            "curve25519-sha256,ecdh-sha2-nistp256",
            "ssh-rsa,ssh-ed25519",
        ));
        let mut reader = Cursor::new(wire);
        let mut written = Vec::new();
        let outcome = exchange_ssh_banner_and_kexinit(&mut reader, &mut written);
        let res = evaluate_ssh_probe("mock-ssh-old.example", 22, Instant::now(), outcome);
        assert_eq!(res.status, "classical_only");
        assert!(!res.pqc_protected);
        assert_eq!(res.severity, Severity::Critical);
    }
}

#[test]
fn test_cli_binary_formats_and_ci_exit_codes() {
    let bin = env!("CARGO_BIN_EXE_pqradar");
    let sample = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/sample_polyglot_app");
    let out_dir = unique_temp_dir("cli_outputs");

    let cbom_path = out_dir.join("cbom.json");
    let sarif_path = out_dir.join("results.sarif");
    let html_path = out_dir.join("dashboard.html");

    // Verify --fail-on critical exits with code 2 while still writing valid CBOM
    let st_cbom = Command::new(bin)
        .args([
            "scan",
            sample.to_str().unwrap(),
            "--format",
            "cbom",
            "--fail-on",
            "critical",
            "-o",
            cbom_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(st_cbom.status.code(), Some(2));
    let cbom_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&cbom_path).unwrap()).unwrap();
    assert_eq!(cbom_val["bomFormat"], "CycloneDX");
    assert_eq!(cbom_val["specVersion"], "1.6");

    // Verify SARIF output
    let st_sarif = Command::new(bin)
        .args([
            "scan",
            sample.to_str().unwrap(),
            "--format",
            "sarif",
            "-o",
            sarif_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(st_sarif.status.success());
    let sarif_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&sarif_path).unwrap()).unwrap();
    assert_eq!(sarif_val["version"], "2.1.0");

    // Verify HTML dashboard output
    let st_html = Command::new(bin)
        .args([
            "scan",
            sample.to_str().unwrap(),
            "--format",
            "html",
            "-o",
            html_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(st_html.status.success());
    let html_text = fs::read_to_string(&html_path).unwrap();
    assert!(html_text.contains("PQC Radar"));
    assert!(html_text.contains("Interactive Mosca"));

    let _ = fs::remove_dir_all(&out_dir);
}

#[test]
fn test_polyglot_scan_cbom_sarif_html_and_mcp() {
    let sample = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/sample_polyglot_app");
    let cfg = ScanConfig {
        target: sample.to_string_lossy().to_string(),
        mandate: Mandate::All,
        ..ScanConfig::default()
    };
    let report = run_scan(&cfg).unwrap();

    assert!(report.files_scanned >= 10);
    assert!(report.summary.shor_breakable_count >= 10);
    assert!(report.summary.classically_broken_count >= 1);
    assert!(report.summary.web3_exposed_count >= 2);
    assert!(report.summary.lattice_safe_count >= 1);
    assert!(report.summary.hash_or_symmetric_safe_count >= 1);
    assert!(report.summary.mosca.overdue);
    assert!(!report.migration_plan.is_empty());

    // CycloneDX 1.6 CBOM validation
    let cbom = render_cyclonedx_cbom(&report);
    assert_eq!(cbom["bomFormat"], "CycloneDX");
    assert_eq!(cbom["specVersion"], "1.6");
    assert!(cbom["serialNumber"].as_str().unwrap().starts_with("urn:uuid:"));
    let components = cbom["components"].as_array().unwrap();
    assert_eq!(components.len(), report.findings.len());
    assert!(components.iter().all(|c| c["type"] == "cryptographic-asset"));

    // SARIF 2.1.0 validation
    let sarif = render_sarif(&report);
    assert_eq!(sarif["version"], "2.1.0");
    let sarif_results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(!sarif_results.is_empty());

    // Interactive HTML Dashboard validation
    let html = render_html_dashboard(&report);
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("Mosca"));
    assert!(html.contains("downloadCbom()"));

    // MCP JSON-RPC 2.0 server validation
    let init_resp = handle_mcp_request_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .unwrap();
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "pqradar");

    let list_resp = handle_mcp_request_line(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
    )
    .unwrap();
    assert_eq!(list_resp["result"]["tools"].as_array().unwrap().len(), 4);

    let call_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "generate_cbom",
            "arguments": {
                "path": sample.to_string_lossy()
            }
        }
    });
    let call_resp = handle_mcp_request_line(&call_req.to_string()).unwrap();
    let cbom_text = call_resp["result"]["content"][0]["text"].as_str().unwrap();
    let cbom_parsed: serde_json::Value = serde_json::from_str(cbom_text).unwrap();
    assert_eq!(cbom_parsed["specVersion"], "1.6");
}
