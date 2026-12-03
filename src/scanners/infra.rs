use std::path::Path;

use crate::catalog::lookup_algo;
use crate::model::{Finding, PrimitiveKind, ScanLayer, Severity};
use crate::util::finding_id;

/// Scan infrastructure & configuration files:
/// Nginx, HAProxy, Envoy, OpenSSH (`sshd_config` / `ssh_config`), Terraform (`.tf`), and Kubernetes YAML.
pub fn scan_infra_file(rel_path: &str, path: &Path, text: &str, in_test: bool) -> Vec<Finding> {
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let mut out = Vec::new();

    if fname.contains("nginx") || ext == "conf" && (text.contains("ssl_protocols") || text.contains("ssl_ciphers") || text.contains("ssl_ecdh_curve")) {
        scan_nginx(rel_path, text, in_test, &mut out);
    }

    if fname.contains("sshd_config") || fname.contains("ssh_config") || (ext == "conf" && text.contains("KexAlgorithms")) {
        scan_ssh_config(rel_path, text, in_test, &mut out);
    }

    if ext == "tf" || ext == "tfvars" {
        scan_terraform(rel_path, text, in_test, &mut out);
    }

    if matches!(ext.as_str(), "yaml" | "yml") {
        scan_k8s_or_envoy_yaml(rel_path, text, in_test, &mut out);
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn emit_infra(
    rule_id: &str,
    algo_key: &str,
    prim: PrimitiveKind,
    rel_path: &str,
    line: usize,
    lang: &str,
    context: String,
    snippet: &str,
    in_test: bool,
    hndl: bool,
) -> Finding {
    let spec = lookup_algo(algo_key);
    let mut severity = spec.default_severity;
    if in_test && severity > Severity::Low {
        severity = Severity::Low;
    }
    Finding {
        id: finding_id(rule_id, rel_path, Some(line), spec.canonical_name),
        rule_id: rule_id.to_string(),
        algorithm: spec.canonical_name.to_string(),
        oid: spec.oid.map(|s| s.to_string()),
        key_bits: None,
        primitive: prim,
        layer: ScanLayer::Infrastructure,
        impact: spec.impact,
        severity,
        nist_quantum_security_level: spec.nist_quantum_security_level,
        file_path: rel_path.to_string(),
        line: Some(line),
        column: Some(1),
        language: Some(lang.to_string()),
        symbol_or_context: context,
        code_snippet: Some(snippet.trim().chars().take(160).collect()),
        in_test_code: in_test,
        hndl_exposed: hndl && !in_test,
        nist_ir_8547_status: spec.nist_ir_8547_status.to_string(),
        cnsa_2_0_status: spec.cnsa_2_0_status.to_string(),
        recommended_replacement: spec.recommended_replacement.to_string(),
        hash_fallback_option: spec.hash_fallback_option.to_string(),
        migration_hint: spec.migration_hint.to_string(),
        cert_metadata: None,
    }
}

fn scan_nginx(rel_path: &str, text: &str, in_test: bool, out: &mut Vec<Finding>) {
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line_no = idx + 1;
        let lower = line.to_ascii_lowercase();

        if lower.starts_with("ssl_protocols") {
            if lower.contains("tlsv1 ") || lower.contains("tlsv1;") || lower.contains("tlsv1.0") {
                out.push(emit_infra(
                    "PQR-INFRA-NGINX-TLS10",
                    "TLS1.0",
                    PrimitiveKind::Protocol,
                    rel_path,
                    line_no,
                    "nginx",
                    "Nginx enables broken TLSv1.0".to_string(),
                    line,
                    in_test,
                    true,
                ));
            }
            if lower.contains("tlsv1.1") {
                out.push(emit_infra(
                    "PQR-INFRA-NGINX-TLS11",
                    "TLS1.1",
                    PrimitiveKind::Protocol,
                    rel_path,
                    line_no,
                    "nginx",
                    "Nginx enables broken TLSv1.1".to_string(),
                    line,
                    in_test,
                    true,
                ));
            }
            if lower.contains("tlsv1.2") && !lower.contains("tlsv1.3") {
                out.push(emit_infra(
                    "PQR-INFRA-NGINX-TLS12",
                    "TLS1.2",
                    PrimitiveKind::Protocol,
                    rel_path,
                    line_no,
                    "nginx",
                    "Nginx restricts TLS to 1.2 without TLS 1.3 (blocks X25519MLKEM768)".to_string(),
                    line,
                    in_test,
                    true,
                ));
            }
        }

        if lower.starts_with("ssl_ecdh_curve") || lower.starts_with("ssl_conf_command groups") {
            if lower.contains("x25519mlkem768") || lower.contains("secp384r1mlkem1024") {
                out.push(emit_infra(
                    "PQR-INFRA-NGINX-PQC",
                    "X25519MLKEM768",
                    PrimitiveKind::Kem,
                    rel_path,
                    line_no,
                    "nginx",
                    "Nginx enables NIST FIPS 203 hybrid PQC key exchange".to_string(),
                    line,
                    in_test,
                    false,
                ));
            } else if lower.contains("kyber") {
                out.push(emit_infra(
                    "PQR-INFRA-NGINX-KYBER-DRAFT",
                    "KYBER-DRAFT",
                    PrimitiveKind::Kem,
                    rel_path,
                    line_no,
                    "nginx",
                    "Nginx uses pre-standard Kyber draft group — upgrade to X25519MLKEM768".to_string(),
                    line,
                    in_test,
                    false,
                ));
            } else {
                out.push(emit_infra(
                    "PQR-INFRA-NGINX-CLASSICAL-CURVE",
                    "X25519",
                    PrimitiveKind::KeyAgree,
                    rel_path,
                    line_no,
                    "nginx",
                    "Nginx TLS groups restricted to classical ECDH curves (HNDL vulnerable)".to_string(),
                    line,
                    in_test,
                    true,
                ));
            }
        }
    }
}

fn scan_ssh_config(rel_path: &str, text: &str, in_test: bool, out: &mut Vec<Finding>) {
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line_no = idx + 1;
        let lower = line.to_ascii_lowercase();

        if lower.starts_with("kexalgorithms") {
            if lower.contains("mlkem768x25519-sha256") {
                out.push(emit_infra(
                    "PQR-INFRA-SSH-PQC",
                    "MLKEM768X25519-SHA256",
                    PrimitiveKind::Kem,
                    rel_path,
                    line_no,
                    "openssh-config",
                    "OpenSSH KexAlgorithms includes NIST FIPS 203 mlkem768x25519-sha256".to_string(),
                    line,
                    in_test,
                    false,
                ));
            } else if lower.contains("sntrup761x25519") {
                out.push(emit_infra(
                    "PQR-INFRA-SSH-SNTRUP",
                    "ML-KEM-768",
                    PrimitiveKind::Kem,
                    rel_path,
                    line_no,
                    "openssh-config",
                    "OpenSSH KexAlgorithms includes hybrid sntrup761x25519 (also add mlkem768x25519-sha256 for FIPS 203)".to_string(),
                    line,
                    in_test,
                    false,
                ));
            } else {
                out.push(emit_infra(
                    "PQR-INFRA-SSH-CLASSICAL-KEX",
                    "X25519",
                    PrimitiveKind::KeyAgree,
                    rel_path,
                    line_no,
                    "openssh-config",
                    "OpenSSH KexAlgorithms omits post-quantum hybrid KEX (add mlkem768x25519-sha256)".to_string(),
                    line,
                    in_test,
                    true,
                ));
            }
        }

        if lower.starts_with("hostkeyalgorithms") && lower.contains("ssh-rsa") {
            out.push(emit_infra(
                "PQR-INFRA-SSH-SHA1-RSA",
                "SHA-1",
                PrimitiveKind::Signature,
                rel_path,
                line_no,
                "openssh-config",
                "OpenSSH allows legacy ssh-rsa (SHA-1) host key algorithm".to_string(),
                line,
                in_test,
                false,
            ));
        }
    }
}

fn scan_terraform(rel_path: &str, text: &str, in_test: bool, out: &mut Vec<Finding>) {
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let line_no = idx + 1;
        let upper = line.to_ascii_uppercase();

        if upper.contains("CUSTOMER_MASTER_KEY_SPEC") || upper.contains("KEY_SPEC") || upper.contains("KEY_ALGORITHM") {
            if upper.contains("RSA_2048") || upper.contains("RSA_3072") || upper.contains("RSA_4096") {
                out.push(emit_infra(
                    "PQR-INFRA-TF-KMS-RSA",
                    "RSA",
                    PrimitiveKind::KeyMaterial,
                    rel_path,
                    line_no,
                    "terraform",
                    "Cloud KMS / ACM asymmetric RSA key spec provisioned in Terraform".to_string(),
                    line,
                    in_test,
                    true,
                ));
            } else if upper.contains("ECC_SECG_P256K1") {
                out.push(emit_infra(
                    "PQR-INFRA-TF-KMS-SECP256K1",
                    "secp256k1",
                    PrimitiveKind::KeyMaterial,
                    rel_path,
                    line_no,
                    "terraform",
                    "Cloud KMS secp256k1 key provisioned in Terraform (Web3/Shor-vulnerable)".to_string(),
                    line,
                    in_test,
                    false,
                ));
            } else if upper.contains("ECC_NIST_P256") || upper.contains("ECC_NIST_P384") || upper.contains("ECC_NIST_P521") || upper.contains("EC_PRIME256V1") {
                out.push(emit_infra(
                    "PQR-INFRA-TF-KMS-EC",
                    "ECDSA",
                    PrimitiveKind::KeyMaterial,
                    rel_path,
                    line_no,
                    "terraform",
                    "Cloud KMS / ACM classical ECC key spec provisioned in Terraform".to_string(),
                    line,
                    in_test,
                    false,
                ));
            } else if upper.contains("ML_DSA") {
                out.push(emit_infra(
                    "PQR-INFRA-TF-KMS-MLDSA",
                    "ML-DSA-65",
                    PrimitiveKind::Signature,
                    rel_path,
                    line_no,
                    "terraform",
                    "Cloud KMS NIST ML-DSA post-quantum key provisioned in Terraform".to_string(),
                    line,
                    in_test,
                    false,
                ));
            }
        }

        if upper.contains("SSL_POLICY") && (upper.contains("TLS12") || upper.contains("TLS-1-2") || upper.contains("2016-08")) {
            out.push(emit_infra(
                "PQR-INFRA-TF-TLS-POLICY",
                "TLS1.2",
                PrimitiveKind::Protocol,
                rel_path,
                line_no,
                "terraform",
                "Load balancer TLS policy pinned to pre-PQC TLS 1.2 profile (use PQ-enabled TLS 1.3 policy)".to_string(),
                line,
                in_test,
                true,
            ));
        }
    }
}

fn scan_k8s_or_envoy_yaml(rel_path: &str, text: &str, in_test: bool, out: &mut Vec<Finding>) {
    let is_cert_manager = text.contains("cert-manager.io") || text.contains("kind: Certificate");
    let is_envoy = text.contains("ecdh_curves") || text.contains("tls_minimum_protocol_version");

    if !is_cert_manager && !is_envoy {
        return;
    }

    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line_no = idx + 1;
        let lower = line.to_ascii_lowercase();

        if is_cert_manager && lower.starts_with("algorithm:") {
            let val = lower.trim_start_matches("algorithm:").trim().trim_matches('"').trim_matches('\'');
            match val {
                "rsa" => out.push(emit_infra(
                    "PQR-INFRA-K8S-CERT-RSA",
                    "RSA",
                    PrimitiveKind::Certificate,
                    rel_path,
                    line_no,
                    "kubernetes",
                    "cert-manager Certificate requests classical RSA private key".to_string(),
                    line,
                    in_test,
                    true,
                )),
                "ecdsa" => out.push(emit_infra(
                    "PQR-INFRA-K8S-CERT-ECDSA",
                    "ECDSA",
                    PrimitiveKind::Certificate,
                    rel_path,
                    line_no,
                    "kubernetes",
                    "cert-manager Certificate requests classical ECDSA private key".to_string(),
                    line,
                    in_test,
                    false,
                )),
                "ed25519" => out.push(emit_infra(
                    "PQR-INFRA-K8S-CERT-ED25519",
                    "Ed25519",
                    PrimitiveKind::Certificate,
                    rel_path,
                    line_no,
                    "kubernetes",
                    "cert-manager Certificate requests classical Ed25519 private key".to_string(),
                    line,
                    in_test,
                    false,
                )),
                _ => {}
            }
        }

        if is_envoy && lower.contains("tls_minimum_protocol_version") && (lower.contains("tlsv1_0") || lower.contains("tlsv1_1") || lower.contains("tlsv1_2")) {
            let algo = if lower.contains("tlsv1_0") {
                "TLS1.0"
            } else if lower.contains("tlsv1_1") {
                "TLS1.1"
            } else {
                "TLS1.2"
            };
            out.push(emit_infra(
                "PQR-INFRA-ENVOY-TLS",
                algo,
                PrimitiveKind::Protocol,
                rel_path,
                line_no,
                "envoy",
                "Envoy minimum TLS version allows pre-PQC classical handshake".to_string(),
                line,
                in_test,
                true,
            ));
        }
    }
}
