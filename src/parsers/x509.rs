use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::catalog::oid_to_algo;
use crate::model::CertMetadata;
use crate::parsers::asn1::{DerNode, parse_tlv, to_hex};

/// A PEM block extracted from text with its 1-based start line.
#[derive(Debug, Clone)]
pub struct PemBlock {
    pub label: String,
    pub der: Vec<u8>,
    pub line: usize,
}

/// Decoded key or certificate artifact.
#[derive(Debug, Clone)]
pub struct ParsedKeyOrCert {
    pub label: String,
    pub algorithm: String,
    pub oid: Option<String>,
    pub key_bits: Option<u32>,
    pub line: Option<usize>,
    pub detail: String,
    pub cert_metadata: Option<CertMetadata>,
}

/// Extract all `-----BEGIN ...-----` PEM blocks from text (even when embedded in YAML/JSON/configs).
pub fn extract_pem_blocks(text: &str) -> Vec<PemBlock> {
    let mut blocks = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;

    while i < lines.len() {
        let trimmed = lines[i].trim().trim_matches('"').trim_matches('\'');
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ") {
            if let Some(label) = rest.strip_suffix("-----") {
                let start_line = i + 1;
                let end_marker = format!("-----END {label}-----");
                let mut b64 = String::new();
                i += 1;
                let mut closed = false;
                while i < lines.len() {
                    let l = lines[i].trim().trim_matches('"').trim_matches('\'');
                    if l.contains(&end_marker) {
                        closed = true;
                        break;
                    }
                    // Strip PEM headers like Proc-Type / DEK-Info if present
                    if !l.contains(':') {
                        for ch in l.chars() {
                            if !ch.is_whitespace() && ch != '\\' && ch != 'n' || ch.is_ascii_alphanumeric() || ch == '+' || ch == '/' || ch == '=' {
                                if !ch.is_whitespace() {
                                    b64.push(ch);
                                }
                            }
                        }
                    }
                    i += 1;
                }
                if closed {
                    if let Ok(der) = STANDARD.decode(&b64) {
                        blocks.push(PemBlock {
                            label: label.to_string(),
                            der,
                            line: start_line,
                        });
                    }
                }
            }
        }
        i += 1;
    }

    blocks
}

/// Parse a PEM block into a structured key or certificate finding.
pub fn parse_pem_block(block: &PemBlock) -> Option<ParsedKeyOrCert> {
    match block.label.as_str() {
        "CERTIFICATE" | "TRUSTED CERTIFICATE" | "X509 CERTIFICATE" => {
            parse_x509_der(&block.der, Some(block.line))
        }
        "PUBLIC KEY" => parse_spki_der(&block.der, "PUBLIC KEY", Some(block.line)),
        "RSA PUBLIC KEY" => parse_pkcs1_rsa_pub(&block.der, Some(block.line)),
        "RSA PRIVATE KEY" => parse_pkcs1_rsa_priv(&block.der, Some(block.line)),
        "EC PRIVATE KEY" => parse_sec1_ec_priv(&block.der, Some(block.line)),
        "PRIVATE KEY" => parse_pkcs8_priv(&block.der, Some(block.line)),
        "ENCRYPTED PRIVATE KEY" => Some(ParsedKeyOrCert {
            label: block.label.clone(),
            algorithm: "PKCS8-Encrypted-Key".to_string(),
            oid: Some("1.2.840.113549.1.5.13".to_string()),
            key_bits: None,
            line: Some(block.line),
            detail: "Encrypted PKCS#8 private key (inspect underlying asymmetric key type during migration)".to_string(),
            cert_metadata: None,
        }),
        "DSA PRIVATE KEY" => Some(ParsedKeyOrCert {
            label: block.label.clone(),
            algorithm: "DSA".to_string(),
            oid: Some("1.2.840.10040.4.1".to_string()),
            key_bits: None,
            line: Some(block.line),
            detail: "Legacy DSA private key".to_string(),
            cert_metadata: None,
        }),
        "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => {
            parse_csr_der(&block.der, Some(block.line))
        }
        _ => None,
    }
}

/// Parse raw DER X.509 certificate bytes.
pub fn parse_x509_der(der: &[u8], line: Option<usize>) -> Option<ParsedKeyOrCert> {
    let (root, _) = parse_tlv(der).ok()?;
    if !root.is_sequence() {
        return None;
    }
    let cert_children = root.children().ok()?;
    if cert_children.len() < 2 {
        return None;
    }
    let tbs = &cert_children[0];
    if !tbs.is_sequence() {
        return None;
    }
    let sig_alg_node = &cert_children[1];
    let (sig_algo_name, sig_oid) = parse_algorithm_identifier(sig_alg_node);

    let tbs_fields = tbs.children().ok()?;
    let mut idx = 0usize;
    // Optional explicit [0] version
    if idx < tbs_fields.len() && tbs_fields[idx].is_context_constructed(0) {
        idx += 1;
    }
    // serialNumber (INTEGER)
    let serial_hex = tbs_fields
        .get(idx)
        .filter(|n| n.is_integer())
        .map(|n| to_hex(n.value))
        .unwrap_or_else(|| "unknown".to_string());
    idx += 1;

    // signature AlgorithmIdentifier
    idx += 1;

    // issuer Name
    let issuer = tbs_fields
        .get(idx)
        .map(extract_x509_name)
        .unwrap_or_else(|| "unknown".to_string());
    idx += 1;

    // validity SEQUENCE { notBefore, notAfter }
    let (not_before, not_after, expires_after_2030) = tbs_fields
        .get(idx)
        .and_then(|v| v.children().ok())
        .map(|times| {
            let nb = times.first().and_then(|t| t.as_asn1_time());
            let na = times.get(1).and_then(|t| t.as_asn1_time());
            let after_2030 = na.as_ref().map(|(_, y)| *y >= 2030).unwrap_or(false);
            (nb.map(|(s, _)| s), na.map(|(s, _)| s), after_2030)
        })
        .unwrap_or((None, None, false));
    idx += 1;

    // subject Name
    let subject = tbs_fields
        .get(idx)
        .map(extract_x509_name)
        .unwrap_or_else(|| "unknown".to_string());
    idx += 1;

    // subjectPublicKeyInfo SEQUENCE
    let spki = tbs_fields.get(idx)?;
    let (pk_algo, pk_oid, pk_bits) = parse_spki_node(spki)?;

    let detail = format!(
        "X.509 cert subject='{subject}', pubkey={pk_algo}{}, sig={sig_algo_name}{}",
        pk_bits.map(|b| format!("-{b}")).unwrap_or_default(),
        not_after
            .as_deref()
            .map(|d| format!(", expires={d}"))
            .unwrap_or_default()
    );

    let effective_algo = if pk_algo == "RSA" && pk_bits.map(|b| b <= 1024).unwrap_or(false) {
        "RSA-1024".to_string()
    } else if sig_algo_name == "SHA-1" || sig_algo_name == "MD5" {
        sig_algo_name.clone()
    } else {
        pk_algo.clone()
    };

    Some(ParsedKeyOrCert {
        label: "X.509 Certificate".to_string(),
        algorithm: effective_algo,
        oid: pk_oid.or(sig_oid),
        key_bits: pk_bits,
        line,
        detail,
        cert_metadata: Some(CertMetadata {
            subject,
            issuer,
            serial_hex,
            not_before,
            not_after,
            expires_after_2030,
            signature_algorithm: sig_algo_name,
            public_key_algorithm: pk_algo,
            public_key_bits: pk_bits,
        }),
    })
}

fn parse_csr_der(der: &[u8], line: Option<usize>) -> Option<ParsedKeyOrCert> {
    let (root, _) = parse_tlv(der).ok()?;
    let children = root.children().ok()?;
    let cri = children.first()?;
    let fields = cri.children().ok()?;
    // CertificationRequestInfo: version(0), subject(1), subjectPKInfo(2)
    let subject = fields
        .get(1)
        .map(extract_x509_name)
        .unwrap_or_else(|| "unknown".to_string());
    let spki = fields.get(2)?;
    let (pk_algo, pk_oid, pk_bits) = parse_spki_node(spki)?;
    Some(ParsedKeyOrCert {
        label: "X.509 CSR".to_string(),
        algorithm: pk_algo.clone(),
        oid: pk_oid,
        key_bits: pk_bits,
        line,
        detail: format!(
            "Certificate Signing Request subject='{subject}', pubkey={pk_algo}{}",
            pk_bits.map(|b| format!("-{b}")).unwrap_or_default()
        ),
        cert_metadata: None,
    })
}

fn parse_spki_der(der: &[u8], label: &str, line: Option<usize>) -> Option<ParsedKeyOrCert> {
    let (root, _) = parse_tlv(der).ok()?;
    let (algo, oid, bits) = parse_spki_node(&root)?;
    Some(ParsedKeyOrCert {
        label: label.to_string(),
        algorithm: if algo == "RSA" && bits.map(|b| b <= 1024).unwrap_or(false) {
            "RSA-1024".to_string()
        } else {
            algo.clone()
        },
        oid,
        key_bits: bits,
        line,
        detail: format!(
            "SPKI public key ({algo}{})",
            bits.map(|b| format!("-{b}")).unwrap_or_default()
        ),
        cert_metadata: None,
    })
}

fn parse_spki_node(spki: &DerNode<'_>) -> Option<(String, Option<String>, Option<u32>)> {
    if !spki.is_sequence() {
        return None;
    }
    let fields = spki.children().ok()?;
    let alg_id = fields.first()?;
    let (mut algo, oid, curve_bits) = parse_algorithm_identifier_detailed(alg_id);
    let mut bits = curve_bits;

    // For RSA, decode the inner RSAPublicKey SEQUENCE { modulus INTEGER, publicExponent INTEGER } inside the BIT STRING
    if algo == "RSA" {
        if let Some(bit_str) = fields.get(1).and_then(|n| n.bit_string_bytes().ok()) {
            if let Ok((inner, _)) = parse_tlv(bit_str) {
                if let Ok(inner_fields) = inner.children() {
                    if let Some(modulus) = inner_fields.first() {
                        if let Ok(b) = modulus.integer_bit_len() {
                            bits = Some(round_key_bits(b));
                        }
                    }
                }
            }
        }
    } else if algo == "Ed25519" || algo == "X25519" {
        bits = Some(256);
    } else if algo == "Ed448" || algo == "X448" {
        bits = Some(448);
    } else if algo == "ECDSA" {
        // Fallback: infer curve from uncompressed EC point length inside BIT STRING (1 + 2*coord)
        if bits.is_none() {
            if let Some(pt) = fields.get(1).and_then(|n| n.bit_string_bytes().ok()) {
                bits = match pt.len() {
                    65 => Some(256),
                    97 => Some(384),
                    133 => Some(521),
                    _ => None,
                };
            }
        }
    }

    if algo.is_empty() {
        algo = "Unknown-SPKI".to_string();
    }
    Some((algo, oid, bits))
}

fn parse_pkcs1_rsa_pub(der: &[u8], line: Option<usize>) -> Option<ParsedKeyOrCert> {
    let (root, _) = parse_tlv(der).ok()?;
    let fields = root.children().ok()?;
    let bits = fields
        .first()
        .and_then(|n| n.integer_bit_len().ok())
        .map(round_key_bits);
    let algo = if bits.map(|b| b <= 1024).unwrap_or(false) {
        "RSA-1024"
    } else {
        "RSA"
    };
    Some(ParsedKeyOrCert {
        label: "PKCS#1 RSA Public Key".to_string(),
        algorithm: algo.to_string(),
        oid: Some("1.2.840.113549.1.1.1".to_string()),
        key_bits: bits,
        line,
        detail: format!(
            "PKCS#1 RSA public key ({} bits)",
            bits.map(|b| b.to_string()).unwrap_or_else(|| "unknown".into())
        ),
        cert_metadata: None,
    })
}

fn parse_pkcs1_rsa_priv(der: &[u8], line: Option<usize>) -> Option<ParsedKeyOrCert> {
    let (root, _) = parse_tlv(der).ok()?;
    let fields = root.children().ok()?;
    // RSAPrivateKey: version(0), modulus(1)
    let bits = fields
        .get(1)
        .and_then(|n| n.integer_bit_len().ok())
        .map(round_key_bits);
    let algo = if bits.map(|b| b <= 1024).unwrap_or(false) {
        "RSA-1024"
    } else {
        "RSA"
    };
    Some(ParsedKeyOrCert {
        label: "PKCS#1 RSA Private Key".to_string(),
        algorithm: algo.to_string(),
        oid: Some("1.2.840.113549.1.1.1".to_string()),
        key_bits: bits,
        line,
        detail: format!(
            "PKCS#1 RSA private key ({} bits)",
            bits.map(|b| b.to_string()).unwrap_or_else(|| "unknown".into())
        ),
        cert_metadata: None,
    })
}

fn parse_sec1_ec_priv(der: &[u8], line: Option<usize>) -> Option<ParsedKeyOrCert> {
    let (root, _) = parse_tlv(der).ok()?;
    let fields = root.children().ok()?;
    // ECPrivateKey: version(0), privateKey OCTET STRING(1), [0] parameters OPTIONAL
    let mut curve_oid = None;
    let mut algo = "ECDSA".to_string();
    let mut bits = fields.get(1).filter(|n| n.is_octet_string()).map(|n| (n.value.len() as u32) * 8);

    for f in fields.iter().skip(2) {
        if f.is_context_constructed(0) {
            if let Ok(inner) = f.children() {
                if let Some(oid_node) = inner.first() {
                    if let Ok(oid) = oid_node.as_oid() {
                        if let Some((canonical, _)) = oid_to_algo(&oid) {
                            algo = canonical.to_string();
                            bits = curve_oid_bits(&oid).or(bits);
                        }
                        curve_oid = Some(oid);
                    }
                }
            }
        }
    }

    Some(ParsedKeyOrCert {
        label: "SEC1 EC Private Key".to_string(),
        algorithm: algo.clone(),
        oid: curve_oid.or_else(|| Some("1.2.840.10045.2.1".to_string())),
        key_bits: bits,
        line,
        detail: format!(
            "SEC1 EC private key ({algo}{})",
            bits.map(|b| format!("-{b}")).unwrap_or_default()
        ),
        cert_metadata: None,
    })
}

fn parse_pkcs8_priv(der: &[u8], line: Option<usize>) -> Option<ParsedKeyOrCert> {
    let (root, _) = parse_tlv(der).ok()?;
    let fields = root.children().ok()?;
    // PrivateKeyInfo: version(0), privateKeyAlgorithm(1), privateKey OCTET STRING(2)
    let alg_id = fields.get(1)?;
    let (algo, oid, mut bits) = parse_algorithm_identifier_detailed(alg_id);

    if algo == "RSA" {
        if let Some(oct) = fields.get(2).filter(|n| n.is_octet_string()) {
            if let Ok((rsa_seq, _)) = parse_tlv(oct.value) {
                if let Ok(rsa_fields) = rsa_seq.children() {
                    if let Some(m) = rsa_fields.get(1) {
                        if let Ok(b) = m.integer_bit_len() {
                            bits = Some(round_key_bits(b));
                        }
                    }
                }
            }
        }
    } else if algo == "Ed25519" || algo == "X25519" {
        bits = Some(256);
    }

    let final_algo = if algo == "RSA" && bits.map(|b| b <= 1024).unwrap_or(false) {
        "RSA-1024".to_string()
    } else {
        algo.clone()
    };

    Some(ParsedKeyOrCert {
        label: "PKCS#8 Private Key".to_string(),
        algorithm: final_algo,
        oid,
        key_bits: bits,
        line,
        detail: format!(
            "PKCS#8 private key ({algo}{})",
            bits.map(|b| format!("-{b}")).unwrap_or_default()
        ),
        cert_metadata: None,
    })
}

fn parse_algorithm_identifier(node: &DerNode<'_>) -> (String, Option<String>) {
    let (algo, oid, _) = parse_algorithm_identifier_detailed(node);
    (algo, oid)
}

fn parse_algorithm_identifier_detailed(
    node: &DerNode<'_>,
) -> (String, Option<String>, Option<u32>) {
    let Ok(children) = node.children() else {
        return ("Unknown".to_string(), None, None);
    };
    let Some(oid_node) = children.first() else {
        return ("Unknown".to_string(), None, None);
    };
    let Ok(oid) = oid_node.as_oid() else {
        return ("Unknown".to_string(), None, None);
    };

    // Check optional second OID parameter (e.g., EC named curve OID)
    let param_oid = children.get(1).and_then(|n| n.as_oid().ok());

    if let Some(ref p_oid) = param_oid {
        if let Some((curve_algo, _)) = oid_to_algo(p_oid) {
            return (
                curve_algo.to_string(),
                Some(p_oid.clone()),
                curve_oid_bits(p_oid),
            );
        }
    }

    if let Some((canonical, _)) = oid_to_algo(&oid) {
        return (canonical.to_string(), Some(oid.clone()), curve_oid_bits(&oid));
    }

    (format!("OID:{oid}"), Some(oid), None)
}

fn curve_oid_bits(oid: &str) -> Option<u32> {
    match oid {
        "1.2.840.10045.3.1.7" | "1.3.132.0.10" | "1.3.101.110" | "1.3.101.112" => Some(256),
        "1.3.132.0.34" => Some(384),
        "1.3.132.0.35" => Some(521),
        "1.3.101.111" | "1.3.101.113" => Some(448),
        _ => None,
    }
}

fn round_key_bits(raw: u32) -> u32 {
    for std_bits in [512, 1024, 2048, 3072, 4096, 8192] {
        if raw.abs_diff(std_bits) <= 8 {
            return std_bits;
        }
    }
    raw
}

/// Extract Common Name (CN) and Organization (O) from an X.509 Name SEQUENCE.
fn extract_x509_name(name_node: &DerNode<'_>) -> String {
    let mut parts = Vec::new();
    if let Ok(rdns) = name_node.children() {
        for rdn in rdns {
            if let Ok(attrs) = rdn.children() {
                for attr in attrs {
                    if let Ok(pair) = attr.children() {
                        if pair.len() >= 2 {
                            if let (Ok(oid), Some(val)) = (pair[0].as_oid(), pair[1].as_str_lossy())
                            {
                                let key = match oid.as_str() {
                                    "2.5.4.3" => Some("CN"),
                                    "2.5.4.10" => Some("O"),
                                    "2.5.4.6" => Some("C"),
                                    _ => None,
                                };
                                if let Some(k) = key {
                                    parts.push(format!("{k}={val}"));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if parts.is_empty() {
        "unknown".to_string()
    } else {
        parts.join(", ")
    }
}
