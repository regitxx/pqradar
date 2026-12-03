use std::path::Path;

use crate::catalog::lookup_algo;
use crate::model::{Finding, PrimitiveKind, QuantumImpact, ScanLayer, Severity};
use crate::util::finding_id;

struct DepRule {
    pkg: &'static str,
    algo: &'static str,
    note: &'static str,
    is_web3: bool,
}

const RUST_DEPS: &[DepRule] = &[
    DepRule { pkg: "rsa", algo: "RSA", note: "Classical RSA crate (Shor-vulnerable)", is_web3: false },
    DepRule { pkg: "k256", algo: "secp256k1", note: "secp256k1 elliptic curve crate (Web3/Bitcoin/Ethereum)", is_web3: true },
    DepRule { pkg: "secp256k1", algo: "secp256k1", note: "libsecp256k1 bindings (Shor-vulnerable)", is_web3: true },
    DepRule { pkg: "p256", algo: "ECDSA-P256", note: "NIST P-256 ECDSA/ECDH crate", is_web3: false },
    DepRule { pkg: "p384", algo: "ECDSA-P384", note: "NIST P-384 ECDSA/ECDH crate", is_web3: false },
    DepRule { pkg: "ed25519-dalek", algo: "Ed25519", note: "Ed25519 signature crate (Shor-vulnerable)", is_web3: false },
    DepRule { pkg: "x25519-dalek", algo: "X25519", note: "X25519 key agreement crate (HNDL risk without ML-KEM hybrid)", is_web3: false },
    DepRule { pkg: "blst", algo: "BLS12-381", note: "BLS12-381 pairing crate (Shor-vulnerable)", is_web3: true },
    DepRule { pkg: "ark-groth16", algo: "GROTH16", note: "Pairing-based Groth16 SNARK crate", is_web3: true },
    DepRule { pkg: "c-kzg", algo: "KZG", note: "KZG polynomial commitment crate (Shor-vulnerable)", is_web3: true },
    DepRule { pkg: "jsonwebtoken", algo: "RSA", note: "JWT crate (verify algorithms — avoid RS256/ES256 long-term)", is_web3: false },
    DepRule { pkg: "ml-kem", algo: "ML-KEM-768", note: "NIST FIPS 203 ML-KEM RustCrypto crate", is_web3: false },
    DepRule { pkg: "ml-dsa", algo: "ML-DSA-65", note: "NIST FIPS 204 ML-DSA RustCrypto crate", is_web3: false },
    DepRule { pkg: "slh-dsa", algo: "SLH-DSA", note: "NIST FIPS 205 hash-based SLH-DSA crate", is_web3: false },
    DepRule { pkg: "pqcrypto-mlkem", algo: "ML-KEM-768", note: "PQClean ML-KEM crate", is_web3: false },
    DepRule { pkg: "pqcrypto-mldsa", algo: "ML-DSA-65", note: "PQClean ML-DSA crate", is_web3: false },
    DepRule { pkg: "pqcrypto-sphincsplus", algo: "SLH-DSA", note: "PQClean SPHINCS+/SLH-DSA crate", is_web3: false },
    DepRule { pkg: "pqcrypto-falcon", algo: "FALCON", note: "PQClean Falcon (FN-DSA) crate", is_web3: false },
    DepRule { pkg: "aws-lc-rs", algo: "ML-KEM-768", note: "AWS-LC Rust crypto provider (supports X25519MLKEM768 with rustls)", is_web3: false },
];

const JS_DEPS: &[DepRule] = &[
    DepRule { pkg: "node-rsa", algo: "RSA", note: "Legacy RSA library (unmaintained & Shor-vulnerable)", is_web3: false },
    DepRule { pkg: "jsonwebtoken", algo: "RSA", note: "JWT library (RS256/ES256 vulnerable to Shor's algorithm)", is_web3: false },
    DepRule { pkg: "elliptic", algo: "ECDSA", note: "Legacy elliptic curve JS library", is_web3: false },
    DepRule { pkg: "secp256k1", algo: "secp256k1", note: "secp256k1 curve library", is_web3: true },
    DepRule { pkg: "@noble/secp256k1", algo: "secp256k1", note: "secp256k1 curve library", is_web3: true },
    DepRule { pkg: "@noble/curves", algo: "ECDSA", note: "Classical elliptic curves package", is_web3: true },
    DepRule { pkg: "@noble/ed25519", algo: "Ed25519", note: "Ed25519 signatures package", is_web3: false },
    DepRule { pkg: "ethers", algo: "secp256k1", note: "Ethereum SDK using secp256k1 ECDSA wallets", is_web3: true },
    DepRule { pkg: "viem", algo: "secp256k1", note: "Ethereum SDK using secp256k1 ECDSA wallets", is_web3: true },
    DepRule { pkg: "web3", algo: "secp256k1", note: "Web3 SDK using secp256k1 ECDSA wallets", is_web3: true },
    DepRule { pkg: "@solana/web3.js", algo: "Ed25519", note: "Solana SDK using Ed25519 transaction signatures", is_web3: true },
    DepRule { pkg: "@noble/post-quantum", algo: "ML-DSA-65", note: "Audited JS/TS NIST PQC library (ML-KEM, ML-DSA, SLH-DSA)", is_web3: false },
    DepRule { pkg: "mlkem", algo: "ML-KEM-768", note: "ML-KEM post-quantum package", is_web3: false },
];

const PY_DEPS: &[DepRule] = &[
    DepRule { pkg: "rsa", algo: "RSA", note: "Pure-Python RSA library (Shor-vulnerable)", is_web3: false },
    DepRule { pkg: "ecdsa", algo: "ECDSA", note: "Pure-Python ECDSA library (side-channel & Shor risks)", is_web3: false },
    DepRule { pkg: "pycryptodome", algo: "RSA", note: "Classical crypto suite (verify RSA/ECC usage)", is_web3: false },
    DepRule { pkg: "pyjwt", algo: "RSA", note: "JWT library (audit RS256/ES256 usage)", is_web3: false },
    DepRule { pkg: "paramiko", algo: "ECDH", note: "Python SSH library (check PQC KEX support)", is_web3: false },
    DepRule { pkg: "eth-account", algo: "secp256k1", note: "Ethereum secp256k1 signing library", is_web3: true },
    DepRule { pkg: "web3", algo: "secp256k1", note: "Web3.py Ethereum SDK (secp256k1)", is_web3: true },
    DepRule { pkg: "liboqs-python", algo: "ML-KEM-768", note: "Open Quantum Safe Python bindings (FIPS 203/204/205)", is_web3: false },
    DepRule { pkg: "pqcrypto", algo: "ML-KEM-768", note: "Post-quantum cryptography Python bindings", is_web3: false },
];

/// Scan dependency manifests (`Cargo.toml`, `package.json`, `go.mod`, `requirements.txt`, `pyproject.toml`)
/// and `Dockerfile` base runtimes for cryptographic libraries & PQC-incapable runtime baselines.
pub fn scan_dependency_file(rel_path: &str, path: &Path, text: &str, in_test: bool) -> Vec<Finding> {
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let fname_lower = fname.to_ascii_lowercase();

    let mut out = Vec::new();
    match fname_lower.as_str() {
        "cargo.toml" => scan_cargo_toml(rel_path, text, in_test, &mut out),
        "cargo.lock" => scan_cargo_lock(rel_path, text, in_test, &mut out),
        "package.json" => scan_package_json(rel_path, text, in_test, &mut out),
        "package-lock.json" => scan_package_lock(rel_path, text, in_test, &mut out),
        "pnpm-lock.yaml" => scan_pnpm_lock(rel_path, text, in_test, &mut out),
        "go.mod" => scan_go_mod(rel_path, text, in_test, &mut out),
        "go.sum" => scan_go_sum(rel_path, text, in_test, &mut out),
        "requirements.txt" | "requirements-prod.txt" | "pyproject.toml" | "poetry.lock" => {
            scan_python_deps(rel_path, text, in_test, &mut out)
        }
        "pom.xml" | "build.gradle" | "build.gradle.kts" => {
            scan_jvm_build(rel_path, text, in_test, &mut out)
        }
        _ if fname_lower == "dockerfile" || fname_lower.starts_with("dockerfile.") => {
            scan_dockerfile(rel_path, text, in_test, &mut out)
        }
        _ => {}
    }
    out
}

fn emit_dep_finding(
    rel_path: &str,
    rule_id: &str,
    pkg_name: &str,
    version: Option<&str>,
    algo: &str,
    note: &str,
    is_web3: bool,
    line: Option<usize>,
    in_test: bool,
) -> Finding {
    let spec = lookup_algo(algo);
    let mut severity = if spec.impact.is_vulnerable() {
        if spec.default_severity == Severity::Critical {
            Severity::High
        } else {
            spec.default_severity
        }
    } else {
        Severity::Info
    };
    if in_test && severity > Severity::Low {
        severity = Severity::Low;
    }

    let ver_display = version.map(|v| format!("@{v}")).unwrap_or_default();
    Finding {
        id: finding_id(rule_id, rel_path, line, pkg_name),
        rule_id: rule_id.to_string(),
        algorithm: spec.canonical_name.to_string(),
        oid: spec.oid.map(|s| s.to_string()),
        key_bits: None,
        primitive: PrimitiveKind::Library,
        layer: if is_web3 {
            ScanLayer::Web3Contract
        } else {
            ScanLayer::Dependency
        },
        impact: spec.impact,
        severity,
        nist_quantum_security_level: spec.nist_quantum_security_level,
        file_path: rel_path.to_string(),
        line,
        column: Some(1),
        language: Some("dependency".to_string()),
        symbol_or_context: format!("Dependency `{pkg_name}{ver_display}` — {note}"),
        code_snippet: None,
        in_test_code: in_test,
        hndl_exposed: !in_test && spec.impact.is_shor_or_broken() && spec.primitive.is_hndl_confidentiality(),
        nist_ir_8547_status: spec.nist_ir_8547_status.to_string(),
        cnsa_2_0_status: spec.cnsa_2_0_status.to_string(),
        recommended_replacement: spec.recommended_replacement.to_string(),
        hash_fallback_option: spec.hash_fallback_option.to_string(),
        migration_hint: spec.migration_hint.to_string(),
        cert_metadata: None,
    }
}

fn scan_cargo_toml(rel_path: &str, text: &str, in_test: bool, out: &mut Vec<Finding>) {
    let Ok(val) = text.parse::<toml::Value>() else {
        return;
    };
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        let sec_test = in_test || section == "dev-dependencies";
        if let Some(tbl) = val.get(section).and_then(|v| v.as_table()) {
            for (pkg, spec_val) in tbl {
                let ver = spec_val
                    .as_str()
                    .or_else(|| spec_val.get("version").and_then(|v| v.as_str()));
                for rule in RUST_DEPS {
                    if pkg.eq_ignore_ascii_case(rule.pkg) {
                        let line = find_line_containing(text, pkg);
                        out.push(emit_dep_finding(
                            rel_path,
                            "PQR-DEP-CARGO",
                            pkg,
                            ver,
                            rule.algo,
                            rule.note,
                            rule.is_web3,
                            line,
                            sec_test,
                        ));
                    }
                }
            }
        }
    }
}

fn scan_package_json(rel_path: &str, text: &str, in_test: bool, out: &mut Vec<Finding>) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(text) else {
        return;
    };
    for section in ["dependencies", "devDependencies", "peerDependencies"] {
        let sec_test = in_test || section == "devDependencies";
        if let Some(obj) = val.get(section).and_then(|v| v.as_object()) {
            for (pkg, ver_val) in obj {
                let ver = ver_val.as_str();
                for rule in JS_DEPS {
                    if pkg.eq_ignore_ascii_case(rule.pkg) {
                        let line = find_line_containing(text, pkg);
                        out.push(emit_dep_finding(
                            rel_path,
                            "PQR-DEP-NPM",
                            pkg,
                            ver,
                            rule.algo,
                            rule.note,
                            rule.is_web3,
                            line,
                            sec_test,
                        ));
                    }
                }
            }
        }
    }
}

fn scan_go_mod(rel_path: &str, text: &str, in_test: bool, out: &mut Vec<Finding>) {
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let line_no = idx + 1;
        // Check Go runtime baseline (< 1.24 lacks native X25519MLKEM768!)
        if let Some(ver_str) = line.strip_prefix("go ") {
            let ver = ver_str.trim();
            if let Some((major, minor)) = parse_major_minor(ver) {
                if major == 1 && minor < 24 {
                    out.push(Finding {
                        id: finding_id("PQR-RUNTIME-GO", rel_path, Some(line_no), "Go-TLS"),
                        rule_id: "PQR-RUNTIME-GO".to_string(),
                        algorithm: "X25519".to_string(),
                        oid: Some("1.3.101.110".to_string()),
                        key_bits: None,
                        primitive: PrimitiveKind::Runtime,
                        layer: ScanLayer::Dependency,
                        impact: QuantumImpact::ShorBreakable,
                        severity: Severity::High,
                        nist_quantum_security_level: 0,
                        file_path: rel_path.to_string(),
                        line: Some(line_no),
                        column: Some(1),
                        language: Some("go.mod".to_string()),
                        symbol_or_context: format!(
                            "Go runtime {ver} lacks native TLS 1.3 X25519MLKEM768 (introduced in Go 1.24)"
                        ),
                        code_snippet: Some(line.to_string()),
                        in_test_code: in_test,
                        hndl_exposed: true,
                        nist_ir_8547_status: "Pre-PQC TLS runtime — upgrade to Go 1.24+".to_string(),
                        cnsa_2_0_status: "Non-compliant runtime TLS stack".to_string(),
                        recommended_replacement: "Upgrade go.mod to `go 1.24`+ for native crypto/mlkem and default X25519MLKEM768 TLS".to_string(),
                        hash_fallback_option: "Layer TLS 1.3 with PSK if needed".to_string(),
                        migration_hint: "Updating Go to 1.24+ enables FIPS 203 X25519MLKEM768 hybrid TLS key exchange automatically across crypto/tls.".to_string(),
                        cert_metadata: None,
                    });
                } else if major > 1 || (major == 1 && minor >= 24) {
                    out.push(emit_dep_finding(
                        rel_path,
                        "PQR-RUNTIME-GO-PQC",
                        "go",
                        Some(ver),
                        "X25519MLKEM768",
                        "Go 1.24+ runtime with native crypto/mlkem & default X25519MLKEM768 TLS",
                        false,
                        Some(line_no),
                        in_test,
                    ));
                }
            }
        }
        if line.contains("github.com/cloudflare/circl") {
            out.push(emit_dep_finding(
                rel_path,
                "PQR-DEP-GO-PQC",
                "github.com/cloudflare/circl",
                None,
                "ML-KEM-768",
                "Cloudflare CIRCL post-quantum cryptography library",
                false,
                Some(line_no),
                in_test,
            ));
        } else if line.contains("github.com/ethereum/go-ethereum") || line.contains("btcd/btcec") {
            out.push(emit_dep_finding(
                rel_path,
                "PQR-DEP-GO-WEB3",
                line.split_whitespace().next().unwrap_or("web3-go"),
                None,
                "secp256k1",
                "Blockchain secp256k1 dependency",
                true,
                Some(line_no),
                in_test,
            ));
        }
    }
}

fn scan_python_deps(rel_path: &str, text: &str, in_test: bool, out: &mut Vec<Finding>) {
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        for rule in PY_DEPS {
            // Match exact package name token
            let pkg_match = lower.starts_with(rule.pkg)
                && lower
                    .as_bytes()
                    .get(rule.pkg.len())
                    .map(|b| matches!(b, b'=' | b'>' | b'<' | b'~' | b'!' | b'[' | b' ' | b'"' | b'\''))
                    .unwrap_or(true)
                || lower.contains(&format!("\"{}\"", rule.pkg))
                || lower.contains(&format!("'{}'", rule.pkg))
                || lower.contains(&format!("\"{}==", rule.pkg))
                || lower.contains(&format!("\"{}>=", rule.pkg));
            if pkg_match {
                out.push(emit_dep_finding(
                    rel_path,
                    "PQR-DEP-PY",
                    rule.pkg,
                    None,
                    rule.algo,
                    rule.note,
                    rule.is_web3,
                    Some(idx + 1),
                    in_test,
                ));
            }
        }
    }
}

fn scan_dockerfile(rel_path: &str, text: &str, in_test: bool, out: &mut Vec<Finding>) {
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let line_no = idx + 1;
        let upper = line.to_ascii_uppercase();
        if !upper.starts_with("FROM ") {
            continue;
        }
        let image = line[5..].split_whitespace().next().unwrap_or("");
        let lower = image.to_ascii_lowercase();
        // Flag golang < 1.24 images
        if let Some(tag) = lower.strip_prefix("golang:") {
            if let Some((maj, min)) = parse_major_minor(tag) {
                if maj == 1 && min < 24 {
                    out.push(Finding {
                        id: finding_id("PQR-DOCKER-GO", rel_path, Some(line_no), "Go-Docker"),
                        rule_id: "PQR-DOCKER-GO".to_string(),
                        algorithm: "X25519".to_string(),
                        oid: None,
                        key_bits: None,
                        primitive: PrimitiveKind::Runtime,
                        layer: ScanLayer::Infrastructure,
                        impact: QuantumImpact::ShorBreakable,
                        severity: Severity::High,
                        nist_quantum_security_level: 0,
                        file_path: rel_path.to_string(),
                        line: Some(line_no),
                        column: Some(1),
                        language: Some("dockerfile".to_string()),
                        symbol_or_context: format!(
                            "Container base `{image}` uses Go < 1.24 (no native X25519MLKEM768 TLS)"
                        ),
                        code_snippet: Some(line.to_string()),
                        in_test_code: in_test,
                        hndl_exposed: true,
                        nist_ir_8547_status: "Pre-PQC container runtime".to_string(),
                        cnsa_2_0_status: "Non-compliant".to_string(),
                        recommended_replacement: "Upgrade base image to `golang:1.24` or newer".to_string(),
                        hash_fallback_option: "N/A (runtime upgrade)".to_string(),
                        migration_hint: "Bump Dockerfile FROM image to golang:1.24+ for automatic FIPS 203 hybrid TLS.".to_string(),
                        cert_metadata: None,
                    });
                }
            }
        }
        // Flag older Node < 24 images (OpenSSL < 3.5)
        if let Some(tag) = lower.strip_prefix("node:") {
            if let Some((maj, _)) = parse_major_minor(tag) {
                if maj < 24 {
                    out.push(Finding {
                        id: finding_id("PQR-DOCKER-NODE", rel_path, Some(line_no), "Node-Docker"),
                        rule_id: "PQR-DOCKER-NODE".to_string(),
                        algorithm: "X25519".to_string(),
                        oid: None,
                        key_bits: None,
                        primitive: PrimitiveKind::Runtime,
                        layer: ScanLayer::Infrastructure,
                        impact: QuantumImpact::ShorBreakable,
                        severity: Severity::Medium,
                        nist_quantum_security_level: 0,
                        file_path: rel_path.to_string(),
                        line: Some(line_no),
                        column: Some(1),
                        language: Some("dockerfile".to_string()),
                        symbol_or_context: format!(
                            "Container base `{image}` bundles OpenSSL < 3.5 (no native ML-KEM/ML-DSA TLS)"
                        ),
                        code_snippet: Some(line.to_string()),
                        in_test_code: in_test,
                        hndl_exposed: true,
                        nist_ir_8547_status: "Pre-PQC Node.js OpenSSL baseline".to_string(),
                        cnsa_2_0_status: "Non-compliant".to_string(),
                        recommended_replacement: "Upgrade to Node 24+ (OpenSSL 3.5+) or terminate TLS behind a PQC-capable edge proxy".to_string(),
                        hash_fallback_option: "Terminate TLS at PQC edge (Cloudflare / Envoy / Nginx + OpenSSL 3.5+)".to_string(),
                        migration_hint: "Node < 24 lacks OpenSSL 3.5 native FIPS 203/204 support. Upgrade runtime or place behind a PQC-enabled TLS terminator.".to_string(),
                        cert_metadata: None,
                    });
                }
            }
        }
    }
}

fn scan_cargo_lock(rel_path: &str, text: &str, in_test: bool, out: &mut Vec<Finding>) {
    let mut seen = std::collections::HashSet::new();
    let lines: Vec<&str> = text.lines().collect();
    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("name = \"") {
            if let Some(pkg) = rest.strip_suffix('"') {
                if !seen.insert(pkg.to_string()) {
                    continue;
                }
                let ver = lines
                    .get(idx + 1)
                    .and_then(|l| l.trim().strip_prefix("version = \""))
                    .and_then(|l| l.strip_suffix('"'));
                for rule in RUST_DEPS {
                    if pkg.eq_ignore_ascii_case(rule.pkg) {
                        out.push(emit_dep_finding(
                            rel_path,
                            "PQR-LOCK-CARGO",
                            pkg,
                            ver,
                            rule.algo,
                            rule.note,
                            rule.is_web3,
                            Some(idx + 1),
                            in_test,
                        ));
                    }
                }
            }
        }
    }
}

fn scan_package_lock(rel_path: &str, text: &str, in_test: bool, out: &mut Vec<Finding>) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(text) else {
        return;
    };
    let mut seen = std::collections::HashSet::new();
    if let Some(pkgs) = val.get("packages").and_then(|p| p.as_object()) {
        for (path_key, meta) in pkgs {
            let pkg_name = path_key
                .rsplit("node_modules/")
                .next()
                .unwrap_or(path_key);
            if pkg_name.is_empty() || !seen.insert(pkg_name.to_string()) {
                continue;
            }
            let ver = meta.get("version").and_then(|v| v.as_str());
            for rule in JS_DEPS {
                if pkg_name.eq_ignore_ascii_case(rule.pkg) {
                    out.push(emit_dep_finding(
                        rel_path,
                        "PQR-LOCK-NPM",
                        pkg_name,
                        ver,
                        rule.algo,
                        rule.note,
                        rule.is_web3,
                        None,
                        in_test,
                    ));
                }
            }
        }
    }
}

fn scan_pnpm_lock(rel_path: &str, text: &str, in_test: bool, out: &mut Vec<Finding>) {
    let mut seen = std::collections::HashSet::new();
    for (idx, raw) in text.lines().enumerate() {
        let trimmed = raw.trim().trim_matches('\'').trim_matches('"');
        for rule in JS_DEPS {
            if (trimmed.starts_with(&format!("{}@", rule.pkg))
                || trimmed.starts_with(&format!("/{}@", rule.pkg))
                || trimmed.starts_with(&format!("{}:", rule.pkg)))
                && seen.insert(rule.pkg)
            {
                out.push(emit_dep_finding(
                    rel_path,
                    "PQR-LOCK-PNPM",
                    rule.pkg,
                    None,
                    rule.algo,
                    rule.note,
                    rule.is_web3,
                    Some(idx + 1),
                    in_test,
                ));
            }
        }
    }
}

fn scan_go_sum(rel_path: &str, text: &str, in_test: bool, out: &mut Vec<Finding>) {
    let mut seen = std::collections::HashSet::new();
    for (idx, raw) in text.lines().enumerate() {
        let mut parts = raw.split_whitespace();
        let Some(mod_path) = parts.next() else {
            continue;
        };
        let ver = parts.next().map(|v| v.trim_end_matches("/go.mod"));
        if !seen.insert(mod_path.to_string()) {
            continue;
        }
        if mod_path.contains("github.com/cloudflare/circl") {
            out.push(emit_dep_finding(
                rel_path,
                "PQR-LOCK-GO-PQC",
                mod_path,
                ver,
                "ML-KEM-768",
                "Transitive Cloudflare CIRCL PQC library",
                false,
                Some(idx + 1),
                in_test,
            ));
        } else if mod_path.contains("github.com/ethereum/go-ethereum") || mod_path.contains("btcd/btcec") {
            out.push(emit_dep_finding(
                rel_path,
                "PQR-LOCK-GO-WEB3",
                mod_path,
                ver,
                "secp256k1",
                "Transitive blockchain secp256k1 dependency",
                true,
                Some(idx + 1),
                in_test,
            ));
        } else if mod_path.contains("github.com/golang-jwt/jwt") {
            out.push(emit_dep_finding(
                rel_path,
                "PQR-LOCK-GO-JWT",
                mod_path,
                ver,
                "RSA",
                "Transitive Go JWT dependency (audit RS256/ES256)",
                false,
                Some(idx + 1),
                in_test,
            ));
        }
    }
}

fn scan_jvm_build(rel_path: &str, text: &str, in_test: bool, out: &mut Vec<Finding>) {
    let jvm_rules: &[(&str, &str, &str, bool)] = &[
        ("bcprov-jdk", "RSA", "BouncyCastle JCA provider (ensure 1.80+ for FIPS 203/204/205)", false),
        ("bcpqc", "ML-DSA-65", "BouncyCastle Post-Quantum Cryptography provider", false),
        ("nimbus-jose-jwt", "RSA", "Nimbus JOSE/JWT library (audit RS256/ES256 signing)", false),
        ("jjwt", "RSA", "Java JWT library (audit RS256/ES256 signing)", false),
        ("org.web3j", "secp256k1", "Web3j Ethereum SDK (secp256k1 ECDSA)", true),
    ];
    let mut seen = std::collections::HashSet::new();
    for (idx, raw) in text.lines().enumerate() {
        let lower = raw.to_ascii_lowercase();
        for &(needle, algo, note, is_web3) in jvm_rules {
            if lower.contains(needle) && seen.insert(needle) {
                out.push(emit_dep_finding(
                    rel_path,
                    "PQR-DEP-JVM",
                    needle,
                    None,
                    algo,
                    note,
                    is_web3,
                    Some(idx + 1),
                    in_test,
                ));
            }
        }
    }
}

fn find_line_containing(text: &str, needle: &str) -> Option<usize> {
    text.lines()
        .enumerate()
        .find(|(_, l)| l.contains(needle))
        .map(|(i, _)| i + 1)
}

fn parse_major_minor(s: &str) -> Option<(u32, u32)> {
    let mut parts = s.split(|c: char| !c.is_ascii_digit()).filter(|p| !p.is_empty());
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    Some((major, minor))
}
