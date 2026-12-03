use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Quantum cryptanalysis impact classification for an algorithm or protocol primitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuantumImpact {
    /// Already broken on classical computers (MD5, SHA-1, DES, 3DES, RC4, RSA-1024, TLS 1.0/1.1).
    ClassicallyBroken,
    /// Broken in polynomial time by Shor's algorithm (or targeted by accelerated cryptanalysis):
    /// RSA, ECDSA, ECDH, Ed25519, X25519, DSA, DH, secp256k1, BLS12-381, KZG/Groth16.
    ShorBreakable,
    /// Weakened quadratically by Grover's algorithm (e.g., AES-128 -> 64-bit effective, SHA-256 -> 128-bit preimage).
    GroverWeakened,
    /// Draft/pre-standard PQC algorithm (e.g., Kyber768 draft 0x6399, Dilithium draft) — migrate to finalized NIST FIPS.
    DraftPqc,
    /// Standardized NIST lattice-based PQC or hybrid (ML-KEM, ML-DSA, FN-DSA/Falcon, X25519MLKEM768).
    QuantumSafeLattice,
    /// Ultra-conservative hash-based PQC / symmetric 256-bit (SLH-DSA, XMSS, LMS, STARK, AES-256, SHA-3, BLAKE3).
    /// Survives even if future AI/math breakthroughs weaken lattice assumptions.
    QuantumSafeHashOrSymmetric,
}

impl QuantumImpact {
    pub fn is_vulnerable(self) -> bool {
        matches!(
            self,
            QuantumImpact::ClassicallyBroken
                | QuantumImpact::ShorBreakable
                | QuantumImpact::GroverWeakened
                | QuantumImpact::DraftPqc
        )
    }

    pub fn is_shor_or_broken(self) -> bool {
        matches!(
            self,
            QuantumImpact::ClassicallyBroken | QuantumImpact::ShorBreakable
        )
    }

    pub fn label(self) -> &'static str {
        match self {
            QuantumImpact::ClassicallyBroken => "CLASSICALLY_BROKEN",
            QuantumImpact::ShorBreakable => "SHOR_BREAKABLE",
            QuantumImpact::GroverWeakened => "GROVER_WEAKENED",
            QuantumImpact::DraftPqc => "DRAFT_PQC",
            QuantumImpact::QuantumSafeLattice => "QUANTUM_SAFE_LATTICE",
            QuantumImpact::QuantumSafeHashOrSymmetric => "QUANTUM_SAFE_HASH_SYMMETRIC",
        }
    }
}

/// Severity level for reporting, SARIF mapping, and CI exit gating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::Info => "note",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" | "med" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" | "crit" => Some(Severity::Critical),
            _ => None,
        }
    }
}

/// Cryptographic primitive category (aligned with CycloneDX 1.6 CBOM).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PrimitiveKind {
    Signature,
    KeyAgree,
    Kem,
    Pke,
    BlockCipher,
    StreamCipher,
    Ae,
    Hash,
    Mac,
    Kdf,
    Protocol,
    Certificate,
    KeyMaterial,
    ZkProof,
    Library,
    Runtime,
}

impl PrimitiveKind {
    pub fn cyclonedx_primitive(self) -> &'static str {
        match self {
            PrimitiveKind::Signature => "signature",
            PrimitiveKind::KeyAgree => "key-agree",
            PrimitiveKind::Kem => "kem",
            PrimitiveKind::Pke => "pke",
            PrimitiveKind::BlockCipher => "block-cipher",
            PrimitiveKind::StreamCipher => "stream-cipher",
            PrimitiveKind::Ae => "ae",
            PrimitiveKind::Hash => "hash",
            PrimitiveKind::Mac => "mac",
            PrimitiveKind::Kdf => "kdf",
            PrimitiveKind::Protocol => "other",
            PrimitiveKind::Certificate => "other",
            PrimitiveKind::KeyMaterial => "other",
            PrimitiveKind::ZkProof => "other",
            PrimitiveKind::Library => "other",
            PrimitiveKind::Runtime => "other",
        }
    }

    /// True if this primitive protects data confidentiality over time (directly exposed to Harvest Now, Decrypt Later).
    pub fn is_hndl_confidentiality(self) -> bool {
        matches!(
            self,
            PrimitiveKind::KeyAgree
                | PrimitiveKind::Kem
                | PrimitiveKind::Pke
                | PrimitiveKind::Protocol
                | PrimitiveKind::BlockCipher
                | PrimitiveKind::StreamCipher
                | PrimitiveKind::Ae
        )
    }
}

/// Source layer where the cryptographic asset was discovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanLayer {
    SourceCode,
    Web3Contract,
    CertificateOrKey,
    Dependency,
    Infrastructure,
    NetworkProbe,
}

/// Compliance mandate profiles supported by `pqradar`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mandate {
    /// NIST IR 8547 (finalized Oct 2026): deprecate quantum-vulnerable public-key post-2030, disallow post-2035.
    NistIr8547,
    /// NSA CNSA 2.0 (accelerated Dec 2026): ML-KEM-1024, ML-DSA-87, SLH-DSA, LMS/XMSS, AES-256, SHA-384/512 only.
    Cnsa20,
    /// Web3 / Blockchain PQ readiness: flags secp256k1, ecrecover, Ed25519, BLS12-381, KZG, Groth16.
    Web3Pq,
    /// Combined strict policy (all checks active).
    All,
}

impl Mandate {
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "nist" | "nist-ir-8547" | "nist8547" => Some(Mandate::NistIr8547),
            "cnsa" | "cnsa-2.0" | "cnsa2" | "cnsa2.0" => Some(Mandate::Cnsa20),
            "web3" | "web3-pq" | "blockchain" => Some(Mandate::Web3Pq),
            "all" | "strict" => Some(Mandate::All),
            _ => None,
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Mandate::NistIr8547 => "NIST IR 8547 (2026)",
            Mandate::Cnsa20 => "NSA CNSA 2.0 (Accelerated Dec 2026)",
            Mandate::Web3Pq => "Web3 / Blockchain PQ Readiness",
            Mandate::All => "All Mandates (NIST IR 8547 + CNSA 2.0 + Web3-PQ)",
        }
    }
}

/// Optional X.509 certificate metadata when parsed from PEM/DER files or TLS handshakes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertMetadata {
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    pub expires_after_2030: bool,
    pub signature_algorithm: String,
    pub public_key_algorithm: String,
    pub public_key_bits: Option<u32>,
}

/// A single cryptographic asset or vulnerability finding discovered by `pqradar`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub algorithm: String,
    pub oid: Option<String>,
    pub key_bits: Option<u32>,
    pub primitive: PrimitiveKind,
    pub layer: ScanLayer,
    pub impact: QuantumImpact,
    pub severity: Severity,
    pub nist_quantum_security_level: u8,
    pub file_path: String,
    pub line: Option<usize>,
    pub column: Option<usize>,
    pub language: Option<String>,
    pub symbol_or_context: String,
    pub code_snippet: Option<String>,
    pub in_test_code: bool,
    pub hndl_exposed: bool,
    pub nist_ir_8547_status: String,
    pub cnsa_2_0_status: String,
    pub recommended_replacement: String,
    pub hash_fallback_option: String,
    pub migration_hint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_metadata: Option<CertMetadata>,
}

/// Mosca's Theorem risk parameters & verdict: if X + Y > Z, you are ALREADY overdue.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoscaAssessment {
    /// X: Required confidentiality shelf-life of data in years.
    pub shelf_life_years: u32,
    /// Y: Estimated time to migrate systems to PQC in years.
    pub migration_years: u32,
    /// Z: Estimated years until cryptographically relevant quantum/AI threat.
    pub threat_horizon_years: u32,
    /// X + Y > Z -> urgent HNDL breach risk today.
    pub overdue: bool,
    /// Margin = Z - (X + Y). Negative means years overdue.
    pub margin_years: i32,
    pub verdict: String,
}

/// Aggregated risk & readiness scores for the scanned target.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskSummary {
    pub total_assets: usize,
    pub vulnerable_assets: usize,
    pub quantum_safe_assets: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub info_count: usize,
    pub shor_breakable_count: usize,
    pub classically_broken_count: usize,
    pub grover_weakened_count: usize,
    pub draft_pqc_count: usize,
    pub lattice_safe_count: usize,
    pub hash_or_symmetric_safe_count: usize,
    pub hndl_exposed_count: usize,
    pub web3_exposed_count: usize,
    /// 0..=100 overall post-quantum readiness score.
    pub readiness_score: u8,
    pub grade: String,
    /// 0..=100 Harvest Now, Decrypt Later risk score (higher = worse exposure).
    pub hndl_risk_score: u8,
    /// 0..=100 Crypto-Agility & Lattice-Hedge score (measures hash-based fallback & abstraction).
    pub crypto_agility_score: u8,
    pub mandate: Mandate,
    pub mandate_violations: usize,
    pub suppressed_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_new_count: Option<usize>,
    pub mosca: MoscaAssessment,
    pub by_algorithm: BTreeMap<String, usize>,
    pub by_layer: BTreeMap<String, usize>,
}

/// A deterministic, auto-applicable file patch generated by `pqradar fix`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixPatch {
    pub file_path: String,
    pub rule_id: String,
    pub summary: String,
    pub unified_diff: String,
    pub updated_content: String,
    pub lines_changed: usize,
}

/// Actionable drop-in migration recipe grouped by pattern/language.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationRecipe {
    pub id: String,
    pub title: String,
    pub priority: Severity,
    pub affected_count: usize,
    pub affected_files: Vec<String>,
    pub target_standard: String,
    pub hash_based_fallback: String,
    pub rationale: String,
    pub before_snippet: String,
    pub after_snippet: String,
    pub steps: Vec<String>,
}

/// Complete report returned by `pqradar scan`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub tool_name: String,
    pub tool_version: String,
    pub generated_at_utc: String,
    pub target: String,
    pub files_scanned: usize,
    pub scan_duration_ms: u128,
    pub summary: RiskSummary,
    pub findings: Vec<Finding>,
    pub migration_plan: Vec<MigrationRecipe>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub network_probes: Vec<NetworkProbeResult>,
}

/// Status of a live TLS 1.3 post-quantum wire probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsPqcStatus {
    /// Server negotiated finalized NIST FIPS 203 hybrid PQC (e.g., X25519MLKEM768 0x11EC).
    HybridPqcStandard,
    /// Server only negotiated legacy draft PQC (e.g., X25519Kyber768Draft00 0x6399).
    HybridPqcDraftOnly,
    /// Server fell back to classical-only key exchange (e.g., X25519 or secp256r1) — HNDL vulnerable!
    ClassicalOnly,
    /// Large PQC ClientHello (~1.4 KB) timed out/reset while tiny classical ClientHello succeeded!
    MiddleboxPqcDrop,
    /// Server only supports legacy TLS <= 1.2.
    LegacyTls,
    /// Could not connect or handshake failed completely.
    ConnectionFailed,
}

/// Result of probing a live TLS or SSH endpoint directly over raw TCP.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkProbeResult {
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub latency_ms: u128,
    pub status: String,
    pub pqc_protected: bool,
    pub negotiated_version: Option<String>,
    pub negotiated_group_or_kex: Option<String>,
    pub negotiated_group_codepoint: Option<String>,
    pub offered_kex_algorithms: Vec<String>,
    pub host_key_algorithms: Vec<String>,
    pub server_banner: Option<String>,
    pub middlebox_drop_detected: bool,
    pub severity: Severity,
    pub diagnosis: String,
    pub recommendation: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub cert_metadata: Option<CertMetadata>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub cert_chain_length: Option<usize>,
}

/// Scan configuration options passed from CLI, `.pqradar.toml`, web API, or MCP server.
#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub target: String,
    pub mandate: Mandate,
    pub shelf_life_years: u32,
    pub migration_years: u32,
    pub threat_horizon_years: u32,
    pub include_tests: bool,
    pub max_file_size_bytes: u64,
    pub threads: usize,
    pub baseline_path: Option<String>,
    pub exclude_paths: Vec<String>,
    pub ignore_rules: Vec<String>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            target: ".".to_string(),
            mandate: Mandate::NistIr8547,
            shelf_life_years: 7,
            migration_years: 2,
            threat_horizon_years: 5,
            include_tests: true,
            max_file_size_bytes: 4 * 1024 * 1024,
            threads: 0,
            baseline_path: None,
            exclude_paths: Vec::new(),
            ignore_rules: Vec::new(),
        }
    }
}
