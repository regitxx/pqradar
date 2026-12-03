use std::collections::HashSet;
use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::model::{Mandate, ScanConfig, Severity};

/// Project-level `.pqradar.toml` configuration file.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProjectConfigFile {
    pub mandate: Option<String>,
    pub shelf_life_years: Option<u32>,
    pub migration_years: Option<u32>,
    pub threat_horizon_years: Option<u32>,
    pub include_tests: Option<bool>,
    pub fail_on: Option<String>,
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    #[serde(default)]
    pub ignore_rules: Vec<String>,
}

/// Load `.pqradar.toml` from `root` (if present) and merge defaults into `config` without overwriting explicit CLI flags.
pub fn load_project_config(root: &Path) -> Option<ProjectConfigFile> {
    let dir = if root.is_file() {
        root.parent().unwrap_or(root)
    } else {
        root
    };
    let cfg_path = dir.join(".pqradar.toml");
    let raw = fs::read_to_string(&cfg_path).ok()?;
    toml::from_str::<ProjectConfigFile>(&raw).ok()
}

pub fn apply_project_config(
    cfg: &mut ScanConfig,
    file_cfg: &ProjectConfigFile,
    explicit_mandate: bool,
    explicit_mosca: bool,
    fail_on: &mut Option<Severity>,
) {
    if !explicit_mandate {
        if let Some(ref m) = file_cfg.mandate {
            if let Some(parsed) = Mandate::from_str_opt(m) {
                cfg.mandate = parsed;
            }
        }
    }
    if !explicit_mosca {
        if let Some(x) = file_cfg.shelf_life_years {
            cfg.shelf_life_years = x;
        }
        if let Some(y) = file_cfg.migration_years {
            cfg.migration_years = y;
        }
        if let Some(z) = file_cfg.threat_horizon_years {
            cfg.threat_horizon_years = z;
        }
    }
    if let Some(inc) = file_cfg.include_tests {
        cfg.include_tests = inc;
    }
    if fail_on.is_none() {
        if let Some(ref f) = file_cfg.fail_on {
            *fail_on = Severity::from_str_opt(f);
        }
    }
    for pat in &file_cfg.exclude_paths {
        if !cfg.exclude_paths.contains(pat) {
            cfg.exclude_paths.push(pat.clone());
        }
    }
    for r in &file_cfg.ignore_rules {
        if !cfg.ignore_rules.contains(r) {
            cfg.ignore_rules.push(r.clone());
        }
    }
}

/// Load previously recorded finding IDs (from either a CycloneDX 1.6 CBOM JSON or a `pqradar` JSON report)
/// so CI runs can filter to ONLY newly introduced quantum debt via `--baseline`.
pub fn load_baseline_ids(path: &str) -> Result<HashSet<String>, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read baseline file `{path}`: {e}"))?;
    let val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("Invalid JSON in baseline file `{path}`: {e}"))?;

    let mut ids = HashSet::new();

    // Format 1: CycloneDX 1.6 CBOM (`components[].bom-ref`)
    if let Some(comps) = val.get("components").and_then(|v| v.as_array()) {
        for c in comps {
            if let Some(bom_ref) = c.get("bom-ref").and_then(|v| v.as_str()) {
                ids.insert(bom_ref.to_string());
            }
        }
    }

    // Format 2: pqradar ScanReport JSON (`findings[].id`)
    if let Some(findings) = val.get("findings").and_then(|v| v.as_array()) {
        for f in findings {
            if let Some(id) = f.get("id").and_then(|v| v.as_str()) {
                ids.insert(id.to_string());
            }
        }
    }

    // Format 3: SARIF 2.1.0 (`runs[].results[].fingerprints["pqradar/v1"]`)
    if let Some(runs) = val.get("runs").and_then(|v| v.as_array()) {
        for run in runs {
            if let Some(results) = run.get("results").and_then(|v| v.as_array()) {
                for r in results {
                    if let Some(fp) = r
                        .get("fingerprints")
                        .and_then(|f| f.get("pqradar/v1"))
                        .and_then(|v| v.as_str())
                    {
                        ids.insert(fp.to_string());
                    }
                }
            }
        }
    }

    Ok(ids)
}

/// Simple glob matcher supporting `*`, `**`, and prefix/substring path filters for `.pqradar.toml`.
pub fn path_matches_exclude(rel_path: &str, patterns: &[String]) -> bool {
    let norm = rel_path.replace('\\', "/");
    for pat in patterns {
        let p = pat.trim().replace('\\', "/");
        if p.is_empty() {
            continue;
        }
        if let Some(prefix) = p.strip_suffix("/**") {
            if norm == prefix || norm.starts_with(&format!("{prefix}/")) {
                return true;
            }
        } else if let Some(ext) = p.strip_prefix("*.") {
            if norm.ends_with(&format!(".{ext}")) {
                return true;
            }
        } else if norm == p || norm.starts_with(&format!("{p}/")) || norm.contains(&p) {
            return true;
        }
    }
    false
}
