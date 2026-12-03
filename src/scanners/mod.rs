pub mod artifacts;
pub mod code;
pub mod deps;
pub mod infra;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use crate::migrate::build_migration_plan;
use crate::model::{Finding, ScanConfig, ScanReport};
use crate::parsers::lexer::SourceLang;
use crate::risk::compute_risk_summary;
use crate::util::{collect_files, display_rel_path, is_test_path, looks_like_text, utc_now_iso8601};

/// Execute a full multi-threaded PQC scan across source code, Web3 contracts, keys/certs, dependencies, and infra.
pub fn run_scan(config: &ScanConfig) -> Result<ScanReport, String> {
    let start = Instant::now();
    let root = PathBuf::from(&config.target);
    if !root.exists() {
        return Err(format!("Target path does not exist: {}", config.target));
    }

    let files = collect_files(&root, config.max_file_size_bytes);
    let files_scanned = files.len();

    let num_threads = if config.threads > 0 {
        config.threads
    } else {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .min(16)
    };

    let all_findings: Mutex<Vec<Finding>> = Mutex::new(Vec::new());

    if files.len() <= 8 || num_threads <= 1 {
        let mut local = Vec::new();
        for f in &files {
            local.extend(scan_single_file(&root, f, config));
        }
        *all_findings.lock().unwrap() = local;
    } else {
        let chunk_size = files.len().div_ceil(num_threads);
        std::thread::scope(|s| {
            for chunk in files.chunks(chunk_size) {
                let root_ref = &root;
                let findings_ref = &all_findings;
                s.spawn(move || {
                    let mut local = Vec::new();
                    for path in chunk {
                        local.extend(scan_single_file(root_ref, path, config));
                    }
                    if !local.is_empty() {
                        findings_ref.lock().unwrap().extend(local);
                    }
                });
            }
        });
    }

    let mut findings = all_findings.into_inner().unwrap();

    if !config.include_tests {
        findings.retain(|f| !f.in_test_code);
    }

    // Deterministic sort: highest severity first, then path, then line
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.algorithm.cmp(&b.algorithm))
    });

    let summary = compute_risk_summary(&findings, config);
    let migration_plan = build_migration_plan(&findings);

    Ok(ScanReport {
        tool_name: "pqradar".to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        generated_at_utc: utc_now_iso8601(),
        target: config.target.clone(),
        files_scanned,
        scan_duration_ms: start.elapsed().as_millis(),
        summary,
        findings,
        migration_plan,
        network_probes: Vec::new(),
    })
}

fn scan_single_file(root: &Path, path: &Path, _config: &ScanConfig) -> Vec<Finding> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let rel_path = display_rel_path(root, path);
    let in_test = is_test_path(path);
    let text_owned = if looks_like_text(&bytes) {
        String::from_utf8(bytes.clone()).ok()
    } else {
        None
    };
    let text_opt = text_owned.as_deref();

    let mut out = Vec::new();

    // 1. Cryptographic artifacts (DER/PEM certs, PKCS keys, OpenSSH keys, JWKs — also catches embedded PEMs)
    out.extend(artifacts::scan_artifact_file(
        &rel_path, path, &bytes, text_opt, in_test,
    ));

    let Some(text) = text_opt else {
        return out;
    };

    // 2. AST-aware Source Code & Web3 Smart Contract analysis
    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        if let Some(lang) = SourceLang::from_extension(ext) {
            out.extend(code::scan_source_file(&rel_path, text, lang, in_test));
        }
    }

    // 3. Dependencies & Runtime Baselines
    out.extend(deps::scan_dependency_file(&rel_path, path, text, in_test));

    // 4. Infrastructure configs (Nginx, OpenSSH, Terraform, K8s, Envoy)
    out.extend(infra::scan_infra_file(&rel_path, path, text, in_test));

    out
}
