use std::fs;
use std::path::Path;

use crate::model::FixPatch;
use crate::util::{collect_files, display_rel_path, looks_like_text};

/// Generate deterministic, safe, reviewable unified diffs for common infrastructure & runtime PQC upgrades:
/// - `nginx.conf` (TLSv1.3 + X25519MLKEM768)
/// - `sshd_config` (mlkem768x25519-sha256 + remove legacy ssh-rsa)
/// - `go.mod` (bump Go < 1.24 -> 1.24 for native crypto/mlkem & X25519MLKEM768 TLS)
/// - `Dockerfile` (bump `golang:1.2x` -> `golang:1.24`)
/// - `*.tf` (upgrade AWS ALB `ELBSecurityPolicy-TLS-1-2-*` -> `ELBSecurityPolicy-TLS13-1-2-PQ-2025-09`)
pub fn generate_fixes(target: &str, apply: bool) -> Result<Vec<FixPatch>, String> {
    let root = Path::new(target);
    if !root.exists() {
        return Err(format!("Target path does not exist: {target}"));
    }

    let files = collect_files(root, 4 * 1024 * 1024);
    let mut patches = Vec::new();

    for path in files {
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        if !looks_like_text(&bytes) {
            continue;
        }
        let Ok(original) = String::from_utf8(bytes) else {
            continue;
        };
        let rel = display_rel_path(root, &path);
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

        let patched = if fname.contains("nginx")
            || (ext == "conf"
                && (original.contains("ssl_protocols") || original.contains("ssl_ecdh_curve")))
        {
            patch_nginx(&rel, &original)
        } else if fname.contains("sshd_config")
            || fname.contains("ssh_config")
            || (ext == "conf" && original.contains("KexAlgorithms"))
        {
            patch_ssh_config(&rel, &original)
        } else if fname == "go.mod" {
            patch_go_mod(&rel, &original)
        } else if fname == "dockerfile" || fname.starts_with("dockerfile.") {
            patch_dockerfile(&rel, &original)
        } else if ext == "tf" {
            patch_terraform(&rel, &original)
        } else {
            None
        };

        if let Some(p) = patched {
            if apply {
                fs::write(&path, &p.updated_content)
                    .map_err(|e| format!("Failed writing patched file `{}`: {e}", path.display()))?;
            }
            patches.push(p);
        }
    }

    Ok(patches)
}

fn patch_nginx(rel: &str, orig: &str) -> Option<FixPatch> {
    let mut out_lines = Vec::new();
    let mut changed = 0usize;

    for line in orig.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        let indent = &line[..line.len() - line.trim_start().len()];

        if !trimmed.starts_with('#')
            && lower.starts_with("ssl_protocols")
            && !lower.contains("tlsv1.3")
        {
            out_lines.push(format!("{indent}ssl_protocols TLSv1.3;"));
            changed += 1;
        } else if !trimmed.starts_with('#')
            && lower.starts_with("ssl_ecdh_curve")
            && !lower.contains("x25519mlkem768")
        {
            out_lines.push(format!(
                "{indent}ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:X25519;"
            ));
            changed += 1;
        } else {
            out_lines.push(line.to_string());
        }
    }

    if changed == 0 {
        return None;
    }
    let updated = preserve_trailing_newline(orig, &out_lines);
    Some(FixPatch {
        file_path: rel.to_string(),
        rule_id: "PQR-FIX-NGINX".to_string(),
        summary: "Upgrade Nginx TLS to TLSv1.3 + NIST FIPS 203 X25519MLKEM768 hybrid group"
            .to_string(),
        unified_diff: make_unified_diff(rel, orig, &updated),
        updated_content: updated,
        lines_changed: changed,
    })
}

fn patch_ssh_config(rel: &str, orig: &str) -> Option<FixPatch> {
    let mut out_lines = Vec::new();
    let mut changed = 0usize;

    for line in orig.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        let indent = &line[..line.len() - line.trim_start().len()];

        if !trimmed.starts_with('#')
            && lower.starts_with("kexalgorithms")
            && !lower.contains("mlkem768x25519-sha256")
        {
            let rest = trimmed
                .split_once(char::is_whitespace)
                .map(|(_, r)| r.trim())
                .unwrap_or("curve25519-sha256");
            out_lines.push(format!(
                "{indent}KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,{rest}"
            ));
            changed += 1;
        } else if !trimmed.starts_with('#')
            && lower.starts_with("hostkeyalgorithms")
            && lower.contains("ssh-rsa")
        {
            let rest = trimmed
                .split_once(char::is_whitespace)
                .map(|(_, r)| r.trim())
                .unwrap_or("ssh-ed25519");
            let filtered: Vec<&str> = rest
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.eq_ignore_ascii_case("ssh-rsa"))
                .collect();
            let clean = if filtered.is_empty() {
                "ssh-ed25519".to_string()
            } else {
                filtered.join(",")
            };
            out_lines.push(format!("{indent}HostKeyAlgorithms {clean}"));
            changed += 1;
        } else {
            out_lines.push(line.to_string());
        }
    }

    if changed == 0 {
        return None;
    }
    let updated = preserve_trailing_newline(orig, &out_lines);
    Some(FixPatch {
        file_path: rel.to_string(),
        rule_id: "PQR-FIX-SSH".to_string(),
        summary: "Enable OpenSSH FIPS 203 mlkem768x25519-sha256 KEX & remove legacy SHA-1 ssh-rsa"
            .to_string(),
        unified_diff: make_unified_diff(rel, orig, &updated),
        updated_content: updated,
        lines_changed: changed,
    })
}

fn patch_go_mod(rel: &str, orig: &str) -> Option<FixPatch> {
    let mut out_lines = Vec::new();
    let mut changed = 0usize;

    for line in orig.lines() {
        let trimmed = line.trim();
        if let Some(ver) = trimmed.strip_prefix("go ") {
            let mut parts = ver.trim().split('.');
            let maj = parts.next().and_then(|s| s.parse::<u32>().ok());
            let min = parts.next().and_then(|s| s.parse::<u32>().ok());
            if maj == Some(1) && min.map(|m| m < 24).unwrap_or(false) {
                out_lines.push("go 1.24".to_string());
                changed += 1;
                continue;
            }
        }
        out_lines.push(line.to_string());
    }

    if changed == 0 {
        return None;
    }
    let updated = preserve_trailing_newline(orig, &out_lines);
    Some(FixPatch {
        file_path: rel.to_string(),
        rule_id: "PQR-FIX-GOMOD".to_string(),
        summary: "Bump go.mod to Go 1.24 for native crypto/mlkem and default X25519MLKEM768 TLS"
            .to_string(),
        unified_diff: make_unified_diff(rel, orig, &updated),
        updated_content: updated,
        lines_changed: changed,
    })
}

fn patch_dockerfile(rel: &str, orig: &str) -> Option<FixPatch> {
    let mut out_lines = Vec::new();
    let mut changed = 0usize;

    for line in orig.lines() {
        let trimmed = line.trim();
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("FROM GOLANG:1.") {
            let lower = trimmed.to_ascii_lowercase();
            if let Some(idx) = lower.find("golang:1.") {
                let after = &trimmed[idx + "golang:1.".len()..];
                let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(minor) = digits.parse::<u32>() {
                    if minor < 24 {
                        let replaced = format!(
                            "{}golang:1.24{}",
                            &trimmed[..idx],
                            &after[digits.len()..]
                        );
                        out_lines.push(replaced);
                        changed += 1;
                        continue;
                    }
                }
            }
        }
        out_lines.push(line.to_string());
    }

    if changed == 0 {
        return None;
    }
    let updated = preserve_trailing_newline(orig, &out_lines);
    Some(FixPatch {
        file_path: rel.to_string(),
        rule_id: "PQR-FIX-DOCKER".to_string(),
        summary: "Upgrade Dockerfile Go base image to golang:1.24+ for native FIPS 203 hybrid TLS"
            .to_string(),
        unified_diff: make_unified_diff(rel, orig, &updated),
        updated_content: updated,
        lines_changed: changed,
    })
}

fn patch_terraform(rel: &str, orig: &str) -> Option<FixPatch> {
    let mut out_lines = Vec::new();
    let mut changed = 0usize;

    for line in orig.lines() {
        let lower = line.to_ascii_lowercase();
        if !line.trim_start().starts_with('#')
            && lower.contains("ssl_policy")
            && (line.contains("ELBSecurityPolicy-TLS-1-2-") || line.contains("ELBSecurityPolicy-2016-08"))
        {
            if let Some(eq) = line.find('=') {
                let prefix = &line[..=eq];
                out_lines.push(format!("{prefix} \"ELBSecurityPolicy-TLS13-1-2-PQ-2025-09\""));
                changed += 1;
                continue;
            }
        }
        out_lines.push(line.to_string());
    }

    if changed == 0 {
        return None;
    }
    let updated = preserve_trailing_newline(orig, &out_lines);
    Some(FixPatch {
        file_path: rel.to_string(),
        rule_id: "PQR-FIX-TERRAFORM".to_string(),
        summary: "Upgrade Terraform Load Balancer ssl_policy to PQ-enabled TLS 1.3 policy"
            .to_string(),
        unified_diff: make_unified_diff(rel, orig, &updated),
        updated_content: updated,
        lines_changed: changed,
    })
}

fn preserve_trailing_newline(orig: &str, lines: &[String]) -> String {
    let mut s = lines.join("\n");
    if orig.ends_with('\n') {
        s.push('\n');
    }
    s
}

/// Produce a clean standard unified diff between `old` and `new`.
pub fn make_unified_diff(rel_path: &str, old: &str, new: &str) -> String {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let max_len = old_lines.len().max(new_lines.len());

    let mut diff = format!("--- a/{rel_path}\n+++ b/{rel_path}\n");
    let mut i = 0;
    while i < max_len {
        let o = old_lines.get(i).copied();
        let n = new_lines.get(i).copied();
        if o != n {
            let start = i.saturating_sub(2);
            let mut end = i + 1;
            while end < max_len && old_lines.get(end) != new_lines.get(end) {
                end += 1;
            }
            let ctx_end = (end + 2).min(max_len);
            let old_count = ctx_end.min(old_lines.len()).saturating_sub(start);
            let new_count = ctx_end.min(new_lines.len()).saturating_sub(start);
            diff.push_str(&format!(
                "@@ -{},{} +{},{} @@\n",
                start + 1,
                old_count,
                start + 1,
                new_count
            ));
            for line_idx in start..ctx_end {
                let ol = old_lines.get(line_idx).copied();
                let nl = new_lines.get(line_idx).copied();
                if ol == nl {
                    if let Some(l) = ol {
                        diff.push_str(&format!(" {l}\n"));
                    }
                } else {
                    if let Some(l) = ol {
                        diff.push_str(&format!("-{l}\n"));
                    }
                    if let Some(l) = nl {
                        diff.push_str(&format!("+{l}\n"));
                    }
                }
            }
            i = ctx_end;
        } else {
            i += 1;
        }
    }
    diff
}
