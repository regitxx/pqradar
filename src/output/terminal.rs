use crate::model::{NetworkProbeResult, ScanReport, Severity};

/// Render a rich terminal report (with optional ANSI color).
pub fn render_terminal_report(report: &ScanReport, color: bool) -> String {
    let mut out = String::new();
    let bold = if color { "\x1b[1m" } else { "" };
    let dim = if color { "\x1b[2m" } else { "" };
    let reset = if color { "\x1b[0m" } else { "" };
    let cyan = if color { "\x1b[36m" } else { "" };
    let green = if color { "\x1b[32m" } else { "" };
    let yellow = if color { "\x1b[33m" } else { "" };
    let red = if color { "\x1b[31m" } else { "" };
    let magenta = if color { "\x1b[35m" } else { "" };

    let s = &report.summary;
    let grade_col = match s.grade.as_str() {
        "A+" | "A" => green,
        "B" | "C" => yellow,
        _ => red,
    };

    out.push_str(&format!(
        "\n{bold}{cyan}╔══════════════════════════════════════════════════════════════════════╗{reset}\n"
    ));
    out.push_str(&format!(
        "{bold}{cyan}║  PQC RADAR v{}  —  Post-Quantum & Post-AI Readiness Assessment   ║{reset}\n",
        report.tool_version
    ));
    out.push_str(&format!(
        "{bold}{cyan}╚══════════════════════════════════════════════════════════════════════╝{reset}\n\n"
    ));

    out.push_str(&format!(
        "  {bold}Target:{reset}    {}\n  {bold}Mandate:{reset}   {}\n  {bold}Scanned:{reset}   {} files in {} ms  ({dim}{}{reset})\n\n",
        report.target,
        s.mandate.display_name(),
        report.files_scanned,
        report.scan_duration_ms,
        report.generated_at_utc
    ));

    // Executive Scorecard
    out.push_str(&format!(
        "  {bold}READINESS GRADE:{reset}  {bold}{grade_col}{}{reset} ({}/100)    {bold}HNDL RISK:{reset} {}/100    {bold}CRYPTO-AGILITY:{reset} {}/100\n",
        s.grade, s.readiness_score, s.hndl_risk_score, s.crypto_agility_score
    ));
    out.push_str(&format!(
        "  {bold}ASSETS:{reset} {} total | {red}{} vulnerable{reset} ({} Shor, {} broken, {} Grover, {} draft) | {green}{} quantum-safe{reset} ({} lattice, {} hash/sym)\n",
        s.total_assets,
        s.vulnerable_assets,
        s.shor_breakable_count,
        s.classically_broken_count,
        s.grover_weakened_count,
        s.draft_pqc_count,
        s.quantum_safe_assets,
        s.lattice_safe_count,
        s.hash_or_symmetric_safe_count,
    ));
    out.push_str(&format!(
        "  {bold}SEVERITY:{reset} {red}CRIT:{}{reset}  {red}HIGH:{}{reset}  {yellow}MED:{}{reset}  {cyan}LOW:{}{reset}  {dim}INFO:{}{reset}   |  {bold}MANDATE VIOLATIONS:{reset} {}\n",
        s.critical_count,
        s.high_count,
        s.medium_count,
        s.low_count,
        s.info_count,
        s.mandate_violations
    ));
    if s.suppressed_count > 0 || s.baseline_new_count.is_some() {
        let base_str = s
            .baseline_new_count
            .map(|n| format!("  |  {bold}NEW SINCE BASELINE:{reset} {n}"))
            .unwrap_or_default();
        out.push_str(&format!(
            "  {dim}Suppressed / baselined: {}{reset}{base_str}\n",
            s.suppressed_count
        ));
    }
    if s.web3_exposed_count > 0 {
        out.push_str(&format!(
            "  {bold}{magenta}WEB3 / BLOCKCHAIN EXPOSURE:{reset} {} vulnerable on-chain/wallet primitives (secp256k1 / pairing / ZK)\n",
            s.web3_exposed_count
        ));
    }

    // Mosca's Theorem Verdict
    let mosca_col = if s.mosca.overdue { red } else { green };
    out.push_str(&format!(
        "\n  {bold}MOSCA'S THEOREM (X={}y shelf + Y={}y migration vs Z={}y horizon):{reset}\n  {mosca_col}▸ {}{reset}\n",
        s.mosca.shelf_life_years,
        s.mosca.migration_years,
        s.mosca.threat_horizon_years,
        s.mosca.verdict
    ));

    // Findings table
    out.push_str(&format!(
        "\n{bold}── FINDINGS ({}) ──────────────────────────────────────────────────────{reset}\n",
        report.findings.len()
    ));

    if report.findings.is_empty() {
        out.push_str(&format!(
            "  {green}No cryptographic assets or PQC vulnerabilities detected.{reset}\n"
        ));
    } else {
        for f in &report.findings {
            let sev_col = match f.severity {
                Severity::Critical | Severity::High => red,
                Severity::Medium => yellow,
                Severity::Low => cyan,
                Severity::Info => green,
            };
            let loc = match f.line {
                Some(l) => format!("{}:{}", f.file_path, l),
                None => f.file_path.clone(),
            };
            let bits = f
                .key_bits
                .map(|b| format!("-{b}"))
                .unwrap_or_default();
            let tags = format!(
                "{}{}{}",
                if f.hndl_exposed { " [HNDL]" } else { "" },
                if f.in_test_code { " [TEST]" } else { "" },
                if f.cert_metadata.as_ref().map(|c| c.expires_after_2030).unwrap_or(false) {
                    " [EXPIRES>=2030]"
                } else {
                    ""
                }
            );
            out.push_str(&format!(
                "  {bold}{sev_col}[{:^8}]{reset} {bold}{}{}{reset} {dim}({}){reset}{magenta}{}{reset}\n",
                f.severity.label(),
                f.algorithm,
                bits,
                f.impact.label(),
                tags
            ));
            out.push_str(&format!(
                "             {cyan}{loc}{reset} — {}\n",
                f.symbol_or_context
            ));
            if f.impact.is_vulnerable() {
                out.push_str(&format!(
                    "             {dim}→ Replace with: {}{reset}\n",
                    f.recommended_replacement
                ));
            }
        }
    }

    // Prioritized Migration Plan
    if !report.migration_plan.is_empty() {
        out.push_str(&format!(
            "\n{bold}── PRIORITIZED MIGRATION PLAN ({} recipes) ────────────────────────────{reset}\n",
            report.migration_plan.len()
        ));
        for rec in &report.migration_plan {
            let pcol = match rec.priority {
                Severity::Critical | Severity::High => red,
                Severity::Medium => yellow,
                _ => cyan,
            };
            out.push_str(&format!(
                "\n  {bold}{pcol}[{}] {}{reset} ({} findings across {} file(s))\n",
                rec.id,
                rec.title,
                rec.affected_count,
                rec.affected_files.len()
            ));
            out.push_str(&format!(
                "    {bold}Target Standard:{reset} {}\n",
                rec.target_standard
            ));
            out.push_str(&format!(
                "    {bold}Hash Fallback:{reset}   {}\n",
                rec.hash_based_fallback
            ));
            for (i, step) in rec.steps.iter().enumerate() {
                out.push_str(&format!("    {}. {}\n", i + 1, step));
            }
        }
    }

    out.push('\n');
    out
}

/// Render a live TLS or SSH network probe result cleanly to terminal.
pub fn render_probe_terminal(res: &NetworkProbeResult, color: bool) -> String {
    let bold = if color { "\x1b[1m" } else { "" };
    let reset = if color { "\x1b[0m" } else { "" };
    let green = if color { "\x1b[32m" } else { "" };
    let yellow = if color { "\x1b[33m" } else { "" };
    let red = if color { "\x1b[31m" } else { "" };
    let cyan = if color { "\x1b[36m" } else { "" };

    let st_col = if res.pqc_protected {
        green
    } else if res.severity == Severity::Medium {
        yellow
    } else {
        red
    };

    let mut out = String::new();
    out.push_str(&format!(
        "\n{bold}{cyan}PQC RADAR LIVE {} PROBE — {}:{}{reset} ({} ms)\n",
        res.protocol.to_ascii_uppercase(),
        res.host,
        res.port,
        res.latency_ms
    ));
    out.push_str(&format!(
        "  {bold}Status:{reset}        {bold}{st_col}{}{reset} (PQC Protected: {})\n",
        res.status.to_ascii_uppercase(),
        if res.pqc_protected { "YES" } else { "NO" }
    ));
    if let Some(ref v) = res.negotiated_version {
        out.push_str(&format!("  {bold}Protocol:{reset}      {v}\n"));
    }
    if let Some(ref b) = res.server_banner {
        out.push_str(&format!("  {bold}Banner:{reset}        {b}\n"));
    }
    if let Some(ref g) = res.negotiated_group_or_kex {
        let cp = res
            .negotiated_group_codepoint
            .as_deref()
            .map(|c| format!(" ({c})"))
            .unwrap_or_default();
        out.push_str(&format!("  {bold}KEX / Group:{reset}   {g}{cp}\n"));
    }
    if res.middlebox_drop_detected {
        out.push_str(&format!(
            "  {bold}{red}Middlebox:{reset}     PQC ClientHello (>1.2KB) DROP DETECTED!\n"
        ));
    }
    if !res.offered_kex_algorithms.is_empty() {
        out.push_str(&format!(
            "  {bold}Algorithms:{reset}    {}\n",
            res.offered_kex_algorithms.join(", ")
        ));
    }
    if !res.host_key_algorithms.is_empty() {
        out.push_str(&format!(
            "  {bold}Host Keys:{reset}     {}\n",
            res.host_key_algorithms.join(", ")
        ));
    }
    if let Some(ref cm) = res.cert_metadata {
        let bits = cm
            .public_key_bits
            .filter(|b| !cm.public_key_algorithm.contains(&b.to_string()))
            .map(|b| format!("-{b}"))
            .unwrap_or_default();
        let chain = res
            .cert_chain_length
            .map(|c| format!(" (chain: {c} cert(s))"))
            .unwrap_or_default();
        let exp = cm.not_after.as_deref().unwrap_or("unknown");
        out.push_str(&format!(
            "  {bold}Certificate:{reset}   {}{}  sig={}  expires={}{chain}\n",
            cm.public_key_algorithm, bits, cm.signature_algorithm, exp
        ));
        out.push_str(&format!(
            "  {bold}Subject:{reset}       {}  |  Issuer: {}\n",
            cm.subject, cm.issuer
        ));
    }
    out.push_str(&format!("  {bold}Diagnosis:{reset}     {}\n", res.diagnosis));
    out.push_str(&format!(
        "  {bold}Action:{reset}        {}\n\n",
        res.recommendation
    ));
    out
}

/// Render Markdown summary report (great for PR comments / GitHub Job Summaries).
pub fn render_markdown_report(report: &ScanReport) -> String {
    let s = &report.summary;
    let mut md = String::new();
    md.push_str(&format!(
        "# PQC Radar Report — Grade **{}** ({}/100)\n\n",
        s.grade, s.readiness_score
    ));
    md.push_str(&format!(
        "- **Target:** `{}`\n- **Mandate:** {}\n- **Files Scanned:** {} ({} ms)\n- **HNDL Risk Score:** {}/100 ({} exposed assets)\n- **Crypto-Agility / Lattice-Hedge Score:** {}/100\n- **Mandate Violations:** {}\n- **Mosca's Theorem (X={}, Y={}, Z={}):** {}\n\n",
        report.target,
        s.mandate.display_name(),
        report.files_scanned,
        report.scan_duration_ms,
        s.hndl_risk_score,
        s.hndl_exposed_count,
        s.crypto_agility_score,
        s.mandate_violations,
        s.mosca.shelf_life_years,
        s.mosca.migration_years,
        s.mosca.threat_horizon_years,
        s.mosca.verdict
    ));

    md.push_str("## Findings\n\n");
    md.push_str("| Severity | Algorithm | Impact | Location | Context | Replacement |\n");
    md.push_str("|---|---|---|---|---|---|\n");
    for f in &report.findings {
        let loc = match f.line {
            Some(l) => format!("`{}:{}`", f.file_path, l),
            None => format!("`{}`", f.file_path),
        };
        md.push_str(&format!(
            "| **{}** | {} | `{}` | {} | {} | {} |\n",
            f.severity.label(),
            f.algorithm,
            f.impact.label(),
            loc,
            f.symbol_or_context.replace('|', "\\|"),
            f.recommended_replacement.replace('|', "\\|")
        ));
    }

    if !report.migration_plan.is_empty() {
        md.push_str("\n## Migration Playbook\n\n");
        for rec in &report.migration_plan {
            md.push_str(&format!(
                "### {} — {} ({} findings)\n\n",
                rec.id, rec.title, rec.affected_count
            ));
            md.push_str(&format!(
                "- **Target Standard:** {}\n- **Hash-Based Fallback:** {}\n- **Rationale:** {}\n\n",
                rec.target_standard, rec.hash_based_fallback, rec.rationale
            ));
            md.push_str("**Before:**\n```\n");
            md.push_str(&rec.before_snippet);
            md.push_str("\n```\n**After:**\n```\n");
            md.push_str(&rec.after_snippet);
            md.push_str("\n```\n\n");
        }
    }

    md
}
