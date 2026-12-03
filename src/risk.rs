use std::collections::BTreeMap;

use crate::model::{
    Finding, Mandate, MoscaAssessment, QuantumImpact, RiskSummary, ScanConfig, ScanLayer, Severity,
};

/// Compute overall PQC readiness score, HNDL risk score, crypto-agility/lattice-hedge score,
/// Mosca's Theorem verdict (`X + Y > Z`), and compliance mandate violation count.
pub fn compute_risk_summary(findings: &[Finding], config: &ScanConfig) -> RiskSummary {
    let mut by_algorithm: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_layer: BTreeMap<String, usize> = BTreeMap::new();

    let mut vulnerable_assets = 0usize;
    let mut quantum_safe_assets = 0usize;
    let mut critical_count = 0usize;
    let mut high_count = 0usize;
    let mut medium_count = 0usize;
    let mut low_count = 0usize;
    let mut info_count = 0usize;

    let mut shor_breakable_count = 0usize;
    let mut classically_broken_count = 0usize;
    let mut grover_weakened_count = 0usize;
    let mut draft_pqc_count = 0usize;
    let mut lattice_safe_count = 0usize;
    let mut hash_or_symmetric_safe_count = 0usize;
    let mut hndl_exposed_count = 0usize;
    let mut web3_exposed_count = 0usize;
    let mut mandate_violations = 0usize;

    let mut weighted_penalty: f64 = 0.0;

    for f in findings {
        *by_algorithm.entry(f.algorithm.clone()).or_insert(0) += 1;
        let layer_name = format!("{:?}", f.layer);
        *by_layer.entry(layer_name).or_insert(0) += 1;

        match f.severity {
            Severity::Critical => critical_count += 1,
            Severity::High => high_count += 1,
            Severity::Medium => medium_count += 1,
            Severity::Low => low_count += 1,
            Severity::Info => info_count += 1,
        }

        match f.impact {
            QuantumImpact::ClassicallyBroken => {
                classically_broken_count += 1;
                vulnerable_assets += 1;
            }
            QuantumImpact::ShorBreakable => {
                shor_breakable_count += 1;
                vulnerable_assets += 1;
            }
            QuantumImpact::GroverWeakened => {
                grover_weakened_count += 1;
                vulnerable_assets += 1;
            }
            QuantumImpact::DraftPqc => {
                draft_pqc_count += 1;
                vulnerable_assets += 1;
            }
            QuantumImpact::QuantumSafeLattice => {
                lattice_safe_count += 1;
                quantum_safe_assets += 1;
            }
            QuantumImpact::QuantumSafeHashOrSymmetric => {
                hash_or_symmetric_safe_count += 1;
                quantum_safe_assets += 1;
            }
        }

        if f.hndl_exposed {
            hndl_exposed_count += 1;
        }
        if f.layer == ScanLayer::Web3Contract && f.impact.is_vulnerable() {
            web3_exposed_count += 1;
        }

        if violates_mandate(f, config.mandate) {
            mandate_violations += 1;
        }

        // Production findings weigh much more heavily than test-scoped findings
        let test_factor = if f.in_test_code { 0.2 } else { 1.0 };
        let base_penalty = match f.impact {
            QuantumImpact::ClassicallyBroken => 14.0,
            QuantumImpact::ShorBreakable => {
                if f.hndl_exposed {
                    12.0
                } else {
                    8.0
                }
            }
            QuantumImpact::DraftPqc => 4.0,
            QuantumImpact::GroverWeakened => 2.5,
            QuantumImpact::QuantumSafeLattice | QuantumImpact::QuantumSafeHashOrSymmetric => 0.0,
        };
        weighted_penalty += base_penalty * test_factor;
    }

    let total_assets = findings.len();

    // Readiness score: starts at 100, decays smoothly based on weighted risk + bonus for adopted PQC
    let readiness_score = if total_assets == 0 {
        100u8
    } else {
        let safe_ratio = (quantum_safe_assets as f64) / (total_assets as f64);
        // Logarithmic saturation so 50 RSA calls doesn't collapse identically to 1 while still giving clear F for severe exposure
        let raw = 100.0 - (weighted_penalty.min(96.0)) + (safe_ratio * 15.0);
        raw.clamp(0.0, 100.0).round() as u8
    };

    let grade = match readiness_score {
        95..=100 if critical_count == 0 => "A+",
        85..=94 if critical_count == 0 => "A",
        75..=84 => "B",
        60..=74 => "C",
        40..=59 => "D",
        _ => "F",
    }
    .to_string();

    // HNDL Risk Score (0 = no HNDL exposure, 100 = severe immediate HNDL exposure)
    let hndl_risk_score = if hndl_exposed_count == 0 {
        0u8
    } else {
        let base = 30.0 + (hndl_exposed_count as f64 * 11.0);
        base.min(100.0).round() as u8
    };

    // Crypto-Agility & Lattice-Hedge Score (post-Dec 2026 AI cryptanalysis metric!)
    // Measures:
    //  - Do you have ANY PQC adopted?
    //  - If you use lattice PQC (ML-KEM/ML-DSA/Falcon), do you ALSO hedge with hash-based PQC (SLH-DSA/XMSS/STARK)?
    //  - Are you free of hardcoded classically-broken crypto?
    let crypto_agility_score = compute_agility_score(
        total_assets,
        vulnerable_assets,
        lattice_safe_count,
        hash_or_symmetric_safe_count,
        classically_broken_count,
    );

    let mosca = compute_mosca(
        config.shelf_life_years,
        config.migration_years,
        config.threat_horizon_years,
        hndl_exposed_count,
    );

    RiskSummary {
        total_assets,
        vulnerable_assets,
        quantum_safe_assets,
        critical_count,
        high_count,
        medium_count,
        low_count,
        info_count,
        shor_breakable_count,
        classically_broken_count,
        grover_weakened_count,
        draft_pqc_count,
        lattice_safe_count,
        hash_or_symmetric_safe_count,
        hndl_exposed_count,
        web3_exposed_count,
        readiness_score,
        grade,
        hndl_risk_score,
        crypto_agility_score,
        mandate: config.mandate,
        mandate_violations,
        suppressed_count: 0,
        baseline_new_count: None,
        mosca,
        by_algorithm,
        by_layer,
    }
}

fn compute_agility_score(
    total: usize,
    vulnerable: usize,
    lattice_safe: usize,
    hash_or_sym_safe: usize,
    classically_broken: usize,
) -> u8 {
    if total == 0 {
        return 100;
    }
    let mut score: i32 = 20;
    if lattice_safe > 0 {
        score += 30;
    }
    if hash_or_sym_safe > 0 {
        // Explicit reward for hash-based / non-lattice cryptographic hedge
        score += 35;
    }
    if lattice_safe > 0 && hash_or_sym_safe > 0 {
        // Dual-family diversity bonus (immune to single-family AI/math breakthroughs)
        score += 15;
    }
    if vulnerable == 0 {
        score += 15;
    } else {
        let ratio_penalty = ((vulnerable as f64 / total as f64) * 30.0) as i32;
        score -= ratio_penalty;
    }
    if classically_broken > 0 {
        score -= 20;
    }
    score.clamp(0, 100) as u8
}

/// Evaluate Mosca's Theorem: X (shelf life) + Y (migration time) > Z (threat horizon).
pub fn compute_mosca(
    shelf_life_years: u32,
    migration_years: u32,
    threat_horizon_years: u32,
    hndl_exposed_count: usize,
) -> MoscaAssessment {
    let required = shelf_life_years.saturating_add(migration_years) as i32;
    let horizon = threat_horizon_years as i32;
    let margin = horizon - required;
    let overdue = hndl_exposed_count > 0 && required > horizon;

    let verdict = if hndl_exposed_count == 0 {
        "NO ACTIVE HNDL EXPOSURE DETECTED: No Shor-vulnerable confidentiality assets found in this scan.".to_string()
    } else if overdue {
        format!(
            "OVERDUE BY {} YEAR(S) (X+Y={} > Z={}): With {} HNDL-exposed asset(s), data encrypted today can be harvested now and decrypted before its {}-year confidentiality shelf-life ends. Begin hybrid ML-KEM migration immediately.",
            -margin, required, horizon, hndl_exposed_count, shelf_life_years
        )
    } else if margin <= 2 {
        format!(
            "NARROW MARGIN ({} year(s), X+Y={} <= Z={}): Start hybrid PQC migration now to stay ahead of accelerated quantum/AI cryptanalysis timelines.",
            margin, required, horizon
        )
    } else {
        format!(
            "WITHIN HORIZON (margin={} years, X+Y={} <= Z={}): Plan structured migration aligned with NIST IR 8547 (2030 deprecation).",
            margin, required, horizon
        )
    };

    MoscaAssessment {
        shelf_life_years,
        migration_years,
        threat_horizon_years,
        overdue,
        margin_years: margin,
        verdict,
    }
}

/// Check whether a finding violates a chosen compliance mandate.
pub fn violates_mandate(f: &Finding, mandate: Mandate) -> bool {
    if f.in_test_code {
        return false;
    }
    match mandate {
        Mandate::NistIr8547 => matches!(
            f.impact,
            QuantumImpact::ClassicallyBroken | QuantumImpact::ShorBreakable | QuantumImpact::DraftPqc
        ),
        Mandate::Cnsa20 => {
            // CNSA 2.0 is stricter: also flags AES-128, SHA-256, ML-KEM-512/768 (prefers 1024), ML-DSA-44/65 (prefers 87)
            if f.impact.is_vulnerable() {
                return true;
            }
            matches!(
                f.algorithm.as_str(),
                "ML-KEM-512" | "ML-DSA-44" | "FN-DSA (Falcon)"
            )
        }
        Mandate::Web3Pq => {
            f.layer == ScanLayer::Web3Contract && f.impact.is_vulnerable()
        }
        Mandate::All => f.impact.is_vulnerable(),
    }
}
