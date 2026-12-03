pub mod artifacts;
pub mod code;
pub mod deps;
pub mod infra;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use crate::config::{load_baseline_ids, path_matches_exclude};
use crate::migrate::build_migration_plan;
use crate::model::{Finding, ScanConfig, ScanReport};
use crate::parsers::lexer::SourceLang;
use crate::risk::compute_risk_summary;
use crate::util::{collect_files, display_rel_path, is_test_path, looks_like_text, utc_now_iso8601};

/// Execute a full multi-threaded PQC scan across source code, Web3 contracts, keys/certs, dependencies, and infra.
/// Honors `.pqradar.toml` exclusions, `ignore_rules`, inline `pqradar:ignore` comments, and `--baseline` diffing.
pub fn run_scan(config: &ScanConfig) -> Result<ScanReport, String> {
    let start = Instant::now();
    let root = PathBuf::from(&config.target);
    if !root.exists() {
        return Err(format!("Target path does not exist: {}", config.target));
    }

    let baseline_ids = match config.baseline_path.as_deref() {
        Some(bp) => Some(load_baseline_ids(bp)?),
        None => None,
    };

    let all_files = collect_files(&root, config.max_file_size_bytes);
    let files: Vec<PathBuf> = all_files
        .into_iter()
        .filter(|p| {
            let rel = display_rel_path(&root, p);
            !path_matches_exclude(&rel, &config.exclude_paths)
        })
        .collect();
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
    let suppressed_total: Mutex<usize> = Mutex::new(0);

    if files.len() <= 8 || num_threads <= 1 {
        let mut local = Vec::new();
        let mut local_suppressed = 0usize;
        for f in &files {
            let (fs_out, sup) = scan_single_file(&root, f, config);
            local.extend(fs_out);
            local_suppressed += sup;
        }
        *all_findings.lock().unwrap() = local;
        *suppressed_total.lock().unwrap() = local_suppressed;
    } else {
        let chunk_size = files.len().div_ceil(num_threads);
        std::thread::scope(|s| {
            for chunk in files.chunks(chunk_size) {
                let root_ref = &root;
                let findings_ref = &all_findings;
                let sup_ref = &suppressed_total;
                s.spawn(move || {
                    let mut local = Vec::new();
                    let mut local_sup = 0usize;
                    for path in chunk {
                        let (fs_out, sup) = scan_single_file(root_ref, path, config);
                        local.extend(fs_out);
                        local_sup += sup;
                    }
                    if !local.is_empty() {
                        findings_ref.lock().unwrap().extend(local);
                    }
                    if local_sup > 0 {
                        *sup_ref.lock().unwrap() += local_sup;
                    }
                });
            }
        });
    }

    let mut findings = all_findings.into_inner().unwrap();
    let mut suppressed_count = suppressed_total.into_inner().unwrap();

    if !config.include_tests {
        findings.retain(|f| !f.in_test_code);
    }

    if !config.ignore_rules.is_empty() {
        let before = findings.len();
        findings.retain(|f| !config.ignore_rules.iter().any(|r| r.eq_ignore_ascii_case(&f.rule_id)));
        suppressed_count += before - findings.len();
    }

    let baseline_new_count = if let Some(ref b_ids) = baseline_ids {
        let before = findings.len();
        findings.retain(|f| !b_ids.contains(&f.id));
        let new_cnt = findings.len();
        suppressed_count += before - new_cnt;
        Some(new_cnt)
    } else {
        None
    };

    // Deterministic sort: highest severity first, then path, then line
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.algorithm.cmp(&b.algorithm))
    });

    let mut summary = compute_risk_summary(&findings, config);
    summary.suppressed_count = suppressed_count;
    summary.baseline_new_count = baseline_new_count;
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

fn scan_single_file(root: &Path, path: &Path, _config: &ScanConfig) -> (Vec<Finding>, usize) {
    let Ok(bytes) = fs::read(path) else {
        return (Vec::new(), 0);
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
        return (out, 0);
    };

    // 2. AST-aware Source Code & Web3 Smart Contract analysis
    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        if let Some(lang) = SourceLang::from_extension(ext) {
            out.extend(code::scan_source_file(&rel_path, text, lang, in_test));
        }
    }

    // 3. Dependencies, Lockfiles & Runtime Baselines
    out.extend(deps::scan_dependency_file(&rel_path, path, text, in_test));

    // 4. Infrastructure configs (Nginx, OpenSSH, Terraform, K8s, Envoy)
    out.extend(infra::scan_infra_file(&rel_path, path, text, in_test));

    // 5. Filter inline `pqradar:ignore` suppressions (current line or immediately preceding line)
    let lines: Vec<&str> = text.lines().collect();
    let before = out.len();
    out.retain(|f| {
        if let Some(l) = f.line {
            let cur_ignored = lines
                .get(l.saturating_sub(1))
                .map(|s| s.to_ascii_lowercase().contains("pqradar:ignore"))
                .unwrap_or(false);
            let prev_ignored = l > 1
                && lines
                    .get(l - 2)
                    .map(|s| s.to_ascii_lowercase().contains("pqradar:ignore"))
                    .unwrap_or(false);
            !(cur_ignored || prev_ignored)
        } else {
            true
        }
    });
    let suppressed = before - out.len();

    (out, suppressed)
}
