use crate::model::{PrimitiveKind, QuantumImpact, Severity};

/// Authoritative specification for a cryptographic algorithm in the PQC Radar registry.
#[derive(Debug, Clone)]
pub struct AlgoSpec {
    pub canonical_name: &'static str,
    pub oid: Option<&'static str>,
    pub primitive: PrimitiveKind,
    pub impact: QuantumImpact,
    pub default_severity: Severity,
    pub nist_quantum_security_level: u8,
    pub nist_ir_8547_status: &'static str,
    pub cnsa_2_0_status: &'static str,
    pub recommended_replacement: &'static str,
    pub hash_fallback_option: &'static str,
    pub migration_hint: &'static str,
}

/// Look up an algorithm specification by canonical key (case-insensitive).
pub fn lookup_algo(name: &str) -> AlgoSpec {
    match name.trim().to_ascii_uppercase().as_str() {
        "RSA" | "RSA-2048" | "RSA-3072" | "RSA-4096" | "RS256" | "RS384" | "RS512" | "PS256"
        | "PS384" | "PS512" | "RSA-OAEP" | "RSA-PKCS1" => AlgoSpec {
            canonical_name: match name.trim().to_ascii_uppercase().as_str() {
                "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => "RSA-JWT",
                "RSA-OAEP" => "RSA-OAEP",
                _ => "RSA",
            },
            oid: Some("1.2.840.113549.1.1.1"),
            primitive: if name.to_ascii_uppercase().contains("OAEP") {
                PrimitiveKind::Pke
            } else {
                PrimitiveKind::Signature
            },
            impact: QuantumImpact::ShorBreakable,
            default_severity: Severity::Critical,
            nist_quantum_security_level: 0,
            nist_ir_8547_status: "Deprecated post-2030; Disallowed post-2035 (Shor-vulnerable)",
            cnsa_2_0_status: "Non-compliant (replace by 2030 for firmware/network, 2033 OS/cloud)",
            recommended_replacement: "ML-DSA-65/87 (FIPS 204) for signatures; ML-KEM-768/1024 (FIPS 203) for key establishment",
            hash_fallback_option: "SLH-DSA-SHA2-192s / LMS / XMSS (FIPS 205 / SP 800-208) — zero lattice assumptions",
            migration_hint: "Replace RSA key exchange immediately (HNDL risk) with hybrid X25519MLKEM768; migrate RSA signatures to ML-DSA-65/87 or hybrid RSA+ML-DSA.",
        },
        "RSA-1024" | "RSA-512" => AlgoSpec {
            canonical_name: "RSA-Weak",
            oid: Some("1.2.840.113549.1.1.1"),
            primitive: PrimitiveKind::Signature,
            impact: QuantumImpact::ClassicallyBroken,
            default_severity: Severity::Critical,
            nist_quantum_security_level: 0,
            nist_ir_8547_status: "DISALLOWED IMMEDIATELY (Classically weak & Shor-vulnerable)",
            cnsa_2_0_status: "Non-compliant (immediate remediation required)",
            recommended_replacement: "ML-DSA-65/87 (FIPS 204) or ML-KEM-768/1024 (FIPS 203)",
            hash_fallback_option: "SLH-DSA (FIPS 205)",
            migration_hint: "RSA <= 1024 bits is insecure even classically. Rotate keys immediately to NIST PQC (ML-DSA / ML-KEM).",
        },
        "ECDSA" | "ECDSA-P256" | "ECDSA-P384" | "ECDSA-P521" | "ES256" | "ES384" | "ES512"
        | "P-256" | "P-384" | "P-521" | "PRIME256V1" | "SECP256R1" | "SECP384R1" => AlgoSpec {
            canonical_name: "ECDSA",
            oid: Some("1.2.840.10045.2.1"),
            primitive: PrimitiveKind::Signature,
            impact: QuantumImpact::ShorBreakable,
            default_severity: Severity::High,
            nist_quantum_security_level: 0,
            nist_ir_8547_status: "Deprecated post-2030; Disallowed post-2035 (Shor-vulnerable)",
            cnsa_2_0_status: "Non-compliant (replace with ML-DSA-87 or LMS/XMSS)",
            recommended_replacement: "ML-DSA-65/87 (FIPS 204) or FN-DSA (Falcon) for compact signatures",
            hash_fallback_option: "SLH-DSA-SHAKE-192f (FIPS 205) — pure hash-based fallback",
            migration_hint: "Adopt hybrid ECDSA+ML-DSA or pure ML-DSA-65/87 for code signing, JWTs, and certificates.",
        },
        "SECP256K1" | "ECRECOVER" | "ETH-ECDSA" | "BTC-ECDSA" | "BIP32" | "BIP39" => AlgoSpec {
            canonical_name: "secp256k1",
            oid: Some("1.3.132.0.10"),
            primitive: PrimitiveKind::Signature,
            impact: QuantumImpact::ShorBreakable,
            default_severity: Severity::Critical,
            nist_quantum_security_level: 0,
            nist_ir_8547_status: "Disallowed (non-NIST curve & Shor-vulnerable)",
            cnsa_2_0_status: "Non-compliant",
            recommended_replacement: "Account Abstraction with ML-DSA-65 / FN-DSA (Falcon) or STARK-verified SLH-DSA smart wallets",
            hash_fallback_option: "SLH-DSA / XMSS / WOTS+ verified via PQ-safe STARK proof (zero lattice assumptions)",
            migration_hint: "secp256k1 public keys exposed on-chain can be targeted via Shor's algorithm. Avoid address reuse; migrate custody/contracts to PQ-capable Account Abstraction (ERC-4337 / EIP-7702 / EIP-8141).",
        },
        "ECDH" | "X25519" | "X448" | "DH" | "DIFFIE-HELLMAN" | "MODP" => AlgoSpec {
            canonical_name: if name.to_ascii_uppercase().contains("25519") {
                "X25519"
            } else if name.to_ascii_uppercase().contains("ECDH") {
                "ECDH"
            } else {
                "Diffie-Hellman"
            },
            oid: if name.to_ascii_uppercase().contains("25519") {
                Some("1.3.101.110")
            } else {
                Some("1.2.840.113549.1.3.1")
            },
            primitive: PrimitiveKind::KeyAgree,
            impact: QuantumImpact::ShorBreakable,
            default_severity: Severity::Critical,
            nist_quantum_security_level: 0,
            nist_ir_8547_status: "Deprecated post-2030; Disallowed post-2035 — IMMEDIATE HNDL RISK",
            cnsa_2_0_status: "Non-compliant (replace with ML-KEM-1024)",
            recommended_replacement: "Hybrid X25519MLKEM768 (RFC 10024) or ML-KEM-1024 (FIPS 203)",
            hash_fallback_option: "Pre-shared symmetric keys (RFC 9258 / TLS PSK with 256-bit entropy) layered with ML-KEM",
            migration_hint: "Key exchange is the #1 Harvest-Now-Decrypt-Later target. Enable hybrid X25519MLKEM768 (TLS 1.3 / OpenSSL 3.5+ / Go 1.24+ / OpenSSH 9.9+ mlkem768x25519-sha256) immediately.",
        },
        "ED25519" | "ED448" | "EDDSA" => AlgoSpec {
            canonical_name: "Ed25519",
            oid: Some("1.3.101.112"),
            primitive: PrimitiveKind::Signature,
            impact: QuantumImpact::ShorBreakable,
            default_severity: Severity::High,
            nist_quantum_security_level: 0,
            nist_ir_8547_status: "Deprecated post-2030; Disallowed post-2035 (Shor-vulnerable)",
            cnsa_2_0_status: "Non-compliant (replace with ML-DSA-87 or SLH-DSA)",
            recommended_replacement: "ML-DSA-65/87 (FIPS 204) or hybrid Ed25519+ML-DSA-65",
            hash_fallback_option: "SLH-DSA-SHA2-128f / SLH-DSA-SHAKE-256f (FIPS 205)",
            migration_hint: "Ed25519 is classically strong but vulnerable to Shor's algorithm. Plan dual-signature / crypto-agile transition to ML-DSA or SLH-DSA.",
        },
        "DSA" | "SSH-DSS" => AlgoSpec {
            canonical_name: "DSA",
            oid: Some("1.2.840.10040.4.1"),
            primitive: PrimitiveKind::Signature,
            impact: QuantumImpact::ClassicallyBroken,
            default_severity: Severity::Critical,
            nist_quantum_security_level: 0,
            nist_ir_8547_status: "DISALLOWED (FIPS 186-5 removed DSA)",
            cnsa_2_0_status: "Disallowed",
            recommended_replacement: "ML-DSA-65/87 (FIPS 204)",
            hash_fallback_option: "SLH-DSA (FIPS 205)",
            migration_hint: "DSA is deprecated both classically and post-quantum. Remove immediately and migrate to ML-DSA.",
        },
        "BLS12-381" | "BN254" | "ALT_BN128" | "KZG" | "GROTH16" | "PLONK-KZG" => AlgoSpec {
            canonical_name: match name.trim().to_ascii_uppercase().as_str() {
                "KZG" | "PLONK-KZG" => "KZG-Commitment",
                "GROTH16" => "Groth16-Pairing",
                "BN254" | "ALT_BN128" => "BN254-Pairing",
                _ => "BLS12-381",
            },
            oid: None,
            primitive: PrimitiveKind::ZkProof,
            impact: QuantumImpact::ShorBreakable,
            default_severity: Severity::Critical,
            nist_quantum_security_level: 0,
            nist_ir_8547_status: "Pairing-based elliptic curve — Shor-vulnerable (soundness/forging risk)",
            cnsa_2_0_status: "Non-compliant",
            recommended_replacement: "Hash-based STARKs (FRI / WHIR / Plonky3 / Stwo) or Lattice-based folding (LatticeFold)",
            hash_fallback_option: "Pure hash-based STARKs (BLAKE3 / Poseidon2 / SHA-3) — zero curve & zero lattice assumptions",
            migration_hint: "Pairing-based curves (BLS12-381/BN254) and KZG trusted setups break under Shor's algorithm, enabling forged proofs/signatures. Migrate ZK and consensus aggregation to hash-based STARKs.",
        },
        "MD5" | "SHA1" | "SHA-1" | "RC4" | "DES" | "3DES" | "DES-EDE3" | "TLS1.0" | "TLS1.1"
        | "SSL3" => AlgoSpec {
            canonical_name: match name.trim().to_ascii_uppercase().as_str() {
                "MD5" => "MD5",
                "SHA1" | "SHA-1" => "SHA-1",
                "RC4" => "RC4",
                "DES" => "DES",
                "3DES" | "DES-EDE3" => "3DES",
                "TLS1.0" => "TLS-1.0",
                "TLS1.1" => "TLS-1.1",
                _ => "Legacy-Broken-Crypto",
            },
            oid: match name.trim().to_ascii_uppercase().as_str() {
                "MD5" => Some("1.2.840.113549.2.5"),
                "SHA1" | "SHA-1" => Some("1.3.14.3.2.26"),
                _ => None,
            },
            primitive: if name.to_ascii_uppercase().contains("TLS")
                || name.to_ascii_uppercase().contains("SSL")
            {
                PrimitiveKind::Protocol
            } else if name.to_ascii_uppercase().contains("SHA")
                || name.to_ascii_uppercase().contains("MD5")
            {
                PrimitiveKind::Hash
            } else {
                PrimitiveKind::BlockCipher
            },
            impact: QuantumImpact::ClassicallyBroken,
            default_severity: Severity::Critical,
            nist_quantum_security_level: 0,
            nist_ir_8547_status: "DISALLOWED IMMEDIATELY (Classically broken)",
            cnsa_2_0_status: "Disallowed",
            recommended_replacement: "SHA-384 / SHA-512 / SHA3-384 / BLAKE3; AES-256-GCM; TLS 1.3 with X25519MLKEM768",
            hash_fallback_option: "SHA3-512 / BLAKE3 / AES-256-GCM",
            migration_hint: "This primitive is already broken classically. Replace immediately before or alongside PQC migration.",
        },
        "AES-128" | "AES128" => AlgoSpec {
            canonical_name: "AES-128",
            oid: Some("2.16.840.1.101.3.4.1.6"),
            primitive: PrimitiveKind::Ae,
            impact: QuantumImpact::GroverWeakened,
            default_severity: Severity::Medium,
            nist_quantum_security_level: 1,
            nist_ir_8547_status: "Allowed for NIST Level 1, but upgrade to AES-256 for CNSA 2.0 / long-term HNDL",
            cnsa_2_0_status: "Non-compliant (CNSA 2.0 mandates AES-256)",
            recommended_replacement: "AES-256-GCM or ChaCha20-Poly1305",
            hash_fallback_option: "AES-256-GCM (128-bit post-Grover security)",
            migration_hint: "Upgrade key length from 128-bit to 256-bit (AES-256-GCM) to preserve 128-bit security under Grover's algorithm and satisfy CNSA 2.0.",
        },
        "SHA-256" | "SHA256" => AlgoSpec {
            canonical_name: "SHA-256",
            oid: Some("2.16.840.1.101.3.4.2.1"),
            primitive: PrimitiveKind::Hash,
            impact: QuantumImpact::GroverWeakened,
            default_severity: Severity::Low,
            nist_quantum_security_level: 2,
            nist_ir_8547_status: "Allowed under NIST IR 8547 (upgrade to SHA-384/512 for CNSA 2.0)",
            cnsa_2_0_status: "Non-compliant (CNSA 2.0 mandates SHA-384 or SHA-512)",
            recommended_replacement: "SHA-384 / SHA-512 / SHA3-384 / BLAKE3",
            hash_fallback_option: "SHA3-384 / SHA3-512",
            migration_hint: "SHA-256 remains acceptable for general NIST usage, but CNSA 2.0 requires SHA-384 or SHA-512 for long-term quantum security margin.",
        },
        "TLS1.2" | "TLS-1.2" => AlgoSpec {
            canonical_name: "TLS-1.2",
            oid: None,
            primitive: PrimitiveKind::Protocol,
            impact: QuantumImpact::ShorBreakable,
            default_severity: Severity::High,
            nist_quantum_security_level: 0,
            nist_ir_8547_status: "Does not support standardized hybrid ML-KEM key exchange",
            cnsa_2_0_status: "Non-compliant (TLS 1.3 + ML-KEM required)",
            recommended_replacement: "TLS 1.3 with X25519MLKEM768 (RFC 10024) or SecP384r1MLKEM1024",
            hash_fallback_option: "TLS 1.3 + PSK + ML-KEM",
            migration_hint: "TLS 1.2 cannot negotiate standardized X25519MLKEM768 hybrid key exchange. Enforce TLS 1.3 minimum and enable hybrid ML-KEM groups.",
        },
        "KYBER-DRAFT" | "X25519KYBER768DRAFT00" | "DILITHIUM-DRAFT" => AlgoSpec {
            canonical_name: if name.to_ascii_uppercase().contains("DILITHIUM") {
                "CRYSTALS-Dilithium (Draft)"
            } else {
                "CRYSTALS-Kyber (Draft)"
            },
            oid: None,
            primitive: if name.to_ascii_uppercase().contains("DILITHIUM") {
                PrimitiveKind::Signature
            } else {
                PrimitiveKind::Kem
            },
            impact: QuantumImpact::DraftPqc,
            default_severity: Severity::Medium,
            nist_quantum_security_level: 3,
            nist_ir_8547_status: "Pre-standard draft — migrate to finalized FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA)",
            cnsa_2_0_status: "Non-compliant (must use finalized FIPS 203/204 codepoints)",
            recommended_replacement: "ML-KEM-768/1024 (FIPS 203, TLS 0x11EC) or ML-DSA-65/87 (FIPS 204)",
            hash_fallback_option: "SLH-DSA (FIPS 205)",
            migration_hint: "Draft Kyber/Dilithium parameters and wire formats differ from final NIST FIPS 203/204 standards and are being phased out by browsers/servers. Upgrade to ML-KEM / ML-DSA.",
        },
        "ML-KEM" | "ML-KEM-512" | "ML-KEM-768" | "ML-KEM-1024" | "X25519MLKEM768"
        | "SECP256R1MLKEM768" | "SECP384R1MLKEM1024" | "MLKEM768X25519-SHA256" => AlgoSpec {
            canonical_name: match name.trim().to_ascii_uppercase().as_str() {
                "ML-KEM-1024" | "SECP384R1MLKEM1024" => "ML-KEM-1024",
                "X25519MLKEM768" | "MLKEM768X25519-SHA256" => "X25519MLKEM768",
                "ML-KEM-512" => "ML-KEM-512",
                _ => "ML-KEM-768",
            },
            oid: match name.trim().to_ascii_uppercase().as_str() {
                "ML-KEM-1024" | "SECP384R1MLKEM1024" => Some("2.16.840.1.101.3.4.4.3"),
                "ML-KEM-512" => Some("2.16.840.1.101.3.4.4.1"),
                _ => Some("2.16.840.1.101.3.4.4.2"),
            },
            primitive: PrimitiveKind::Kem,
            impact: QuantumImpact::QuantumSafeLattice,
            default_severity: Severity::Info,
            nist_quantum_security_level: if name.contains("1024") { 5 } else { 3 },
            nist_ir_8547_status: "Compliant (NIST FIPS 203)",
            cnsa_2_0_status: if name.contains("1024") {
                "Compliant (CNSA 2.0 approved)"
            } else {
                "Compliant for NIST; CNSA 2.0 prefers ML-KEM-1024"
            },
            recommended_replacement: "Already quantum-safe (FIPS 203); maintain crypto-agility",
            hash_fallback_option: "Layer with high-entropy symmetric PSK if hedging lattice assumptions",
            migration_hint: "Compliant NIST FIPS 203 post-quantum key encapsulation detected.",
        },
        "ML-DSA" | "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" | "FALCON" | "FN-DSA" => AlgoSpec {
            canonical_name: match name.trim().to_ascii_uppercase().as_str() {
                "ML-DSA-87" => "ML-DSA-87",
                "ML-DSA-44" => "ML-DSA-44",
                "FALCON" | "FN-DSA" => "FN-DSA (Falcon)",
                _ => "ML-DSA-65",
            },
            oid: match name.trim().to_ascii_uppercase().as_str() {
                "ML-DSA-44" => Some("2.16.840.1.101.3.4.3.17"),
                "ML-DSA-87" => Some("2.16.840.1.101.3.4.3.19"),
                "ML-DSA-65" | "ML-DSA" => Some("2.16.840.1.101.3.4.3.18"),
                _ => None,
            },
            primitive: PrimitiveKind::Signature,
            impact: QuantumImpact::QuantumSafeLattice,
            default_severity: Severity::Info,
            nist_quantum_security_level: if name.contains("87") { 5 } else { 3 },
            nist_ir_8547_status: "Compliant (NIST FIPS 204 / FN-DSA)",
            cnsa_2_0_status: if name.contains("87") {
                "Compliant (CNSA 2.0 approved)"
            } else {
                "Compliant for NIST; CNSA 2.0 prefers ML-DSA-87"
            },
            recommended_replacement: "Already quantum-safe; keep SLH-DSA hash-based fallback ready for crypto-agility",
            hash_fallback_option: "SLH-DSA (FIPS 205)",
            migration_hint: "Compliant lattice-based post-quantum signature detected. Ensure verification abstraction allows switching to SLH-DSA if needed.",
        },
        "SLH-DSA" | "SPHINCS+" | "SPHINCS" | "XMSS" | "LMS" | "STARK" => AlgoSpec {
            canonical_name: match name.trim().to_ascii_uppercase().as_str() {
                "XMSS" => "XMSS",
                "LMS" => "LMS",
                "STARK" => "Hash-Based-STARK",
                _ => "SLH-DSA",
            },
            oid: Some("2.16.840.1.101.3.4.3.20"),
            primitive: if name.eq_ignore_ascii_case("STARK") {
                PrimitiveKind::ZkProof
            } else {
                PrimitiveKind::Signature
            },
            impact: QuantumImpact::QuantumSafeHashOrSymmetric,
            default_severity: Severity::Info,
            nist_quantum_security_level: 5,
            nist_ir_8547_status: "Compliant (NIST FIPS 205 / SP 800-208 — Hash-based)",
            cnsa_2_0_status: "Compliant (Highest cryptographic conservatism)",
            recommended_replacement: "Already highest-assurance hash-based PQC",
            hash_fallback_option: "Native hash-based security (no lattice or curve assumptions)",
            migration_hint: "Hash-based post-quantum primitive detected — immune to both Shor's algorithm and lattice cryptanalysis.",
        },
        "AES-256" | "AES-256-GCM" | "CHACHA20-POLY1305" | "SHA-384" | "SHA-512" | "SHA3"
        | "BLAKE3" => AlgoSpec {
            canonical_name: match name.trim().to_ascii_uppercase().as_str() {
                "CHACHA20-POLY1305" => "ChaCha20-Poly1305",
                "SHA-384" => "SHA-384",
                "SHA-512" => "SHA-512",
                "SHA3" => "SHA3",
                "BLAKE3" => "BLAKE3",
                _ => "AES-256-GCM",
            },
            oid: match name.trim().to_ascii_uppercase().as_str() {
                "AES-256" | "AES-256-GCM" => Some("2.16.840.1.101.3.4.1.46"),
                "SHA-384" => Some("2.16.840.1.101.3.4.2.2"),
                "SHA-512" => Some("2.16.840.1.101.3.4.2.3"),
                _ => None,
            },
            primitive: if name.to_ascii_uppercase().contains("SHA")
                || name.to_ascii_uppercase().contains("BLAKE")
            {
                PrimitiveKind::Hash
            } else {
                PrimitiveKind::Ae
            },
            impact: QuantumImpact::QuantumSafeHashOrSymmetric,
            default_severity: Severity::Info,
            nist_quantum_security_level: 5,
            nist_ir_8547_status: "Compliant (Quantum-resistant symmetric/hash)",
            cnsa_2_0_status: "Compliant (CNSA 2.0 approved)",
            recommended_replacement: "Already quantum-safe",
            hash_fallback_option: "Native symmetric/hash security",
            migration_hint: "Quantum-safe symmetric/hash primitive detected.",
        },
        _ => AlgoSpec {
            canonical_name: "Unknown-Crypto",
            oid: None,
            primitive: PrimitiveKind::Library,
            impact: QuantumImpact::ShorBreakable,
            default_severity: Severity::Medium,
            nist_quantum_security_level: 0,
            nist_ir_8547_status: "Review required",
            cnsa_2_0_status: "Review required",
            recommended_replacement: "Verify against NIST FIPS 203/204/205",
            hash_fallback_option: "SLH-DSA / SHA3-384 / AES-256-GCM",
            migration_hint: "Inspect cryptographic algorithm usage and confirm PQC readiness.",
        },
    }
}

/// Map an ASN.1 OID string to canonical algorithm name and human-readable label.
pub fn oid_to_algo(oid: &str) -> Option<(&'static str, &'static str)> {
    match oid {
        // RSA family
        "1.2.840.113549.1.1.1" => Some(("RSA", "rsaEncryption")),
        "1.2.840.113549.1.1.4" => Some(("MD5", "md5WithRSAEncryption")),
        "1.2.840.113549.1.1.5" => Some(("SHA-1", "sha1WithRSAEncryption")),
        "1.2.840.113549.1.1.10" => Some(("RSA", "RSASSA-PSS")),
        "1.2.840.113549.1.1.11" => Some(("RSA", "sha256WithRSAEncryption")),
        "1.2.840.113549.1.1.12" => Some(("RSA", "sha384WithRSAEncryption")),
        "1.2.840.113549.1.1.13" => Some(("RSA", "sha512WithRSAEncryption")),
        "1.2.840.113549.1.1.7" => Some(("RSA-OAEP", "id-RSAES-OAEP")),
        // ECDSA / EC curves
        "1.2.840.10045.2.1" => Some(("ECDSA", "id-ecPublicKey")),
        "1.2.840.10045.4.3.2" => Some(("ECDSA", "ecdsa-with-SHA256")),
        "1.2.840.10045.4.3.3" => Some(("ECDSA", "ecdsa-with-SHA384")),
        "1.2.840.10045.4.3.4" => Some(("ECDSA", "ecdsa-with-SHA512")),
        "1.2.840.10045.3.1.7" => Some(("ECDSA-P256", "prime256v1 (P-256)")),
        "1.3.132.0.34" => Some(("ECDSA-P384", "secp384r1 (P-384)")),
        "1.3.132.0.35" => Some(("ECDSA-P521", "secp521r1 (P-521)")),
        "1.3.132.0.10" => Some(("secp256k1", "secp256k1")),
        // EdDSA / XDH
        "1.3.101.110" => Some(("X25519", "id-X25519")),
        "1.3.101.111" => Some(("X448", "id-X448")),
        "1.3.101.112" => Some(("Ed25519", "id-Ed25519")),
        "1.3.101.113" => Some(("Ed448", "id-Ed448")),
        // DSA / DH
        "1.2.840.10040.4.1" => Some(("DSA", "id-dsa")),
        "1.2.840.10040.4.3" => Some(("DSA", "dsa-with-sha1")),
        "1.2.840.113549.1.3.1" => Some(("DH", "dhKeyAgreement")),
        // NIST PQC Finalized OIDs (FIPS 203, 204, 205)
        "2.16.840.1.101.3.4.4.1" => Some(("ML-KEM-512", "id-alg-ml-kem-512")),
        "2.16.840.1.101.3.4.4.2" => Some(("ML-KEM-768", "id-alg-ml-kem-768")),
        "2.16.840.1.101.3.4.4.3" => Some(("ML-KEM-1024", "id-alg-ml-kem-1024")),
        "2.16.840.1.101.3.4.3.17" => Some(("ML-DSA-44", "id-ml-dsa-44")),
        "2.16.840.1.101.3.4.3.18" => Some(("ML-DSA-65", "id-ml-dsa-65")),
        "2.16.840.1.101.3.4.3.19" => Some(("ML-DSA-87", "id-ml-dsa-87")),
        "2.16.840.1.101.3.4.3.20"
        | "2.16.840.1.101.3.4.3.21"
        | "2.16.840.1.101.3.4.3.22"
        | "2.16.840.1.101.3.4.3.23"
        | "2.16.840.1.101.3.4.3.24"
        | "2.16.840.1.101.3.4.3.25"
        | "2.16.840.1.101.3.4.3.26"
        | "2.16.840.1.101.3.4.3.27"
        | "2.16.840.1.101.3.4.3.28"
        | "2.16.840.1.101.3.4.3.29"
        | "2.16.840.1.101.3.4.3.30"
        | "2.16.840.1.101.3.4.3.31" => Some(("SLH-DSA", "id-slh-dsa")),
        // Hash-based stateful
        "1.2.840.113549.1.9.16.3.17" => Some(("LMS", "id-alg-hss-lms-hashsig")),
        _ => None,
    }
}
