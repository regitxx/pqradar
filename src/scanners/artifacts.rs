use std::path::Path;

use crate::catalog::lookup_algo;
use crate::model::{Finding, PrimitiveKind, ScanLayer, Severity};
use crate::parsers::jwk::parse_jwk_json;
use crate::parsers::openssh::parse_openssh_keys;
use crate::parsers::x509::{extract_pem_blocks, parse_pem_block, parse_x509_der};
use crate::util::finding_id;

/// Scan cryptographic key/certificate/JWK/OpenSSH artifacts (binary DER or text PEM/OpenSSH/JWK).
pub fn scan_artifact_file(
    rel_path: &str,
    path: &Path,
    bytes: &[u8],
    text_opt: Option<&str>,
    in_test: bool,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    // 1. Raw binary DER X.509 certificates (.der / .cer / .crt starting with ASN.1 SEQUENCE 0x30)
    if matches!(ext.as_str(), "der" | "cer" | "crt") && bytes.first() == Some(&0x30) {
        if let Some(parsed) = parse_x509_der(bytes, None) {
            findings.push(cert_or_key_to_finding(
                "PQR-CERT-DER",
                rel_path,
                parsed,
                PrimitiveKind::Certificate,
                in_test,
            ));
            return findings;
        }
    }

    let Some(text) = text_opt else {
        return findings;
    };

    // 2. PEM blocks (X.509 certs, CSRs, PKCS#8, PKCS#1, SEC1 EC keys — anywhere in PEM/config/YAML files)
    if text.contains("-----BEGIN ") {
        for block in extract_pem_blocks(text) {
            if let Some(parsed) = parse_pem_block(&block) {
                let prim = if parsed.cert_metadata.is_some() {
                    PrimitiveKind::Certificate
                } else {
                    PrimitiveKind::KeyMaterial
                };
                findings.push(cert_or_key_to_finding(
                    if parsed.cert_metadata.is_some() {
                        "PQR-CERT-PEM"
                    } else {
                        "PQR-KEY-PEM"
                    },
                    rel_path,
                    parsed,
                    prim,
                    in_test,
                ));
            }
        }
    }

    // 3. OpenSSH public/private keys (.pub, authorized_keys, id_*, or files with OPENSSH PRIVATE KEY)
    let maybe_ssh = ext == "pub"
        || fname.contains("authorized_keys")
        || fname.starts_with("id_")
        || text.contains("-----BEGIN OPENSSH PRIVATE KEY-----")
        || text.contains("ssh-rsa ")
        || text.contains("ssh-ed25519 ")
        || text.contains("ecdsa-sha2-nistp");
    if maybe_ssh {
        for key in parse_openssh_keys(text) {
            let spec = lookup_algo(&key.algorithm);
            let mut severity = spec.default_severity;
            if in_test && severity > Severity::Low {
                severity = Severity::Low;
            }
            let kind_str = if key.is_private {
                "OpenSSH private key"
            } else {
                "OpenSSH public key"
            };
            findings.push(Finding {
                id: finding_id("PQR-SSH-KEY", rel_path, Some(key.line), spec.canonical_name),
                rule_id: "PQR-SSH-KEY".to_string(),
                algorithm: spec.canonical_name.to_string(),
                oid: spec.oid.map(|s| s.to_string()),
                key_bits: key.key_bits,
                primitive: PrimitiveKind::KeyMaterial,
                layer: ScanLayer::CertificateOrKey,
                impact: spec.impact,
                severity,
                nist_quantum_security_level: spec.nist_quantum_security_level,
                file_path: rel_path.to_string(),
                line: Some(key.line),
                column: Some(1),
                language: Some("openssh".to_string()),
                symbol_or_context: format!(
                    "{kind_str} ({}{}{})",
                    key.key_type_wire,
                    key.key_bits.map(|b| format!(", {b}-bit")).unwrap_or_default(),
                    key.comment
                        .as_deref()
                        .map(|c| format!(", {c}"))
                        .unwrap_or_default()
                ),
                code_snippet: None,
                in_test_code: in_test,
                hndl_exposed: false,
                nist_ir_8547_status: spec.nist_ir_8547_status.to_string(),
                cnsa_2_0_status: spec.cnsa_2_0_status.to_string(),
                recommended_replacement:
                    "Enable OpenSSH 9.9+ mlkem768x25519-sha256 KEX; track NIST PQ host/user cert standards"
                        .to_string(),
                hash_fallback_option: spec.hash_fallback_option.to_string(),
                migration_hint: spec.migration_hint.to_string(),
                cert_metadata: None,
            });
        }
    }

    // 4. JWK / JWKS JSON files
    if matches!(ext.as_str(), "jwk" | "jwks" | "json")
        && (fname.contains("jwk") || text.contains("\"kty\""))
    {
        for jwk in parse_jwk_json(text) {
            let spec = lookup_algo(&jwk.algorithm);
            let mut severity = spec.default_severity;
            if in_test && severity > Severity::Low {
                severity = Severity::Low;
            }
            findings.push(Finding {
                id: finding_id("PQR-JWK", rel_path, Some(1), spec.canonical_name),
                rule_id: "PQR-JWK".to_string(),
                algorithm: spec.canonical_name.to_string(),
                oid: spec.oid.map(|s| s.to_string()),
                key_bits: jwk.key_bits,
                primitive: PrimitiveKind::KeyMaterial,
                layer: ScanLayer::CertificateOrKey,
                impact: spec.impact,
                severity,
                nist_quantum_security_level: spec.nist_quantum_security_level,
                file_path: rel_path.to_string(),
                line: Some(1),
                column: Some(1),
                language: Some("jwk".to_string()),
                symbol_or_context: jwk.detail,
                code_snippet: None,
                in_test_code: in_test,
                hndl_exposed: spec.impact.is_shor_or_broken() && !in_test,
                nist_ir_8547_status: spec.nist_ir_8547_status.to_string(),
                cnsa_2_0_status: spec.cnsa_2_0_status.to_string(),
                recommended_replacement:
                    "Adopt COSE/JOSE Post-Quantum AKP keys (ML-DSA-65/87, SLH-DSA) with short-lived token rotation"
                        .to_string(),
                hash_fallback_option: spec.hash_fallback_option.to_string(),
                migration_hint: spec.migration_hint.to_string(),
                cert_metadata: None,
            });
        }
    }

    findings
}

fn cert_or_key_to_finding(
    rule_id: &str,
    rel_path: &str,
    parsed: crate::parsers::x509::ParsedKeyOrCert,
    primitive: PrimitiveKind,
    in_test: bool,
) -> Finding {
    let spec = lookup_algo(&parsed.algorithm);
    let mut severity = spec.default_severity;
    // Escalate certificates expiring in/after 2030 (past NIST IR 8547 deprecation cliff!)
    if let Some(ref cm) = parsed.cert_metadata {
        if cm.expires_after_2030 && spec.impact.is_shor_or_broken() {
            severity = Severity::Critical;
        }
    }
    if in_test && severity > Severity::Low {
        severity = Severity::Low;
    }

    Finding {
        id: finding_id(rule_id, rel_path, parsed.line, spec.canonical_name),
        rule_id: rule_id.to_string(),
        algorithm: spec.canonical_name.to_string(),
        oid: parsed.oid.or_else(|| spec.oid.map(|s| s.to_string())),
        key_bits: parsed.key_bits,
        primitive,
        layer: ScanLayer::CertificateOrKey,
        impact: spec.impact,
        severity,
        nist_quantum_security_level: spec.nist_quantum_security_level,
        file_path: rel_path.to_string(),
        line: parsed.line,
        column: Some(1),
        language: Some("x509/pem".to_string()),
        symbol_or_context: parsed.detail,
        code_snippet: None,
        in_test_code: in_test,
        hndl_exposed: !in_test && spec.impact.is_shor_or_broken(),
        nist_ir_8547_status: spec.nist_ir_8547_status.to_string(),
        cnsa_2_0_status: spec.cnsa_2_0_status.to_string(),
        recommended_replacement: spec.recommended_replacement.to_string(),
        hash_fallback_option: spec.hash_fallback_option.to_string(),
        migration_hint: spec.migration_hint.to_string(),
        cert_metadata: parsed.cert_metadata,
    }
}
