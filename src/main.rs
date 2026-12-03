use std::fs;
use std::path::Path;
use std::process::ExitCode;

use pqradar::cli::{Command, OutputFormat, help_text, parse_args};
use pqradar::config::{apply_project_config, load_project_config};
use pqradar::fixer::generate_fixes;
use pqradar::mcp::run_mcp_stdio_server;
use pqradar::net::ssh_probe::probe_ssh_endpoint;
use pqradar::net::tls_probe::probe_tls_endpoint;
use pqradar::output::cbom::render_cyclonedx_cbom;
use pqradar::output::html::render_html_dashboard;
use pqradar::output::sarif::render_sarif;
use pqradar::output::terminal::{
    render_markdown_report, render_probe_terminal, render_terminal_report,
};
use pqradar::scanners::run_scan;
use pqradar::web::run_web_server;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = match parse_args(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    match cmd {
        Command::Help => {
            print!("{}", help_text());
            ExitCode::SUCCESS
        }
        Command::Version => {
            println!("pqradar {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Command::Mcp => match run_mcp_stdio_server() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("mcp error: {e}");
                ExitCode::from(1)
            }
        },
        Command::Serve(serve_cfg) => match run_web_server(serve_cfg) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("serve error: {e}");
                ExitCode::from(1)
            }
        },
        Command::Fix {
            target,
            apply,
            patch_out,
            json_output,
        } => {
            let patches = match generate_fixes(&target, apply) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("fix error: {e}");
                    return ExitCode::from(1);
                }
            };
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&patches).unwrap_or_else(|_| "[]".into())
                );
                return ExitCode::SUCCESS;
            }
            if patches.is_empty() {
                println!("pqradar fix: no deterministic config patches needed in `{target}`.");
                return ExitCode::SUCCESS;
            }
            let combined_diff: String = patches
                .iter()
                .map(|p| p.unified_diff.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            if let Some(ref out_p) = patch_out {
                if let Err(e) = fs::write(out_p, &combined_diff) {
                    eprintln!("failed to write patch file `{out_p}`: {e}");
                    return ExitCode::from(1);
                }
                println!(
                    "pqradar fix: wrote unified patch for {} file(s) to {out_p}",
                    patches.len()
                );
            } else {
                for p in &patches {
                    println!(
                        "# [{}] {} ({} line(s))",
                        p.rule_id, p.summary, p.lines_changed
                    );
                    println!("{}", p.unified_diff);
                }
            }
            if apply {
                eprintln!(
                    "pqradar fix: applied updates to {} file(s).",
                    patches.len()
                );
            } else {
                eprintln!(
                    "pqradar fix: dry-run preview ({} file(s)). Re-run with `--apply` to write changes.",
                    patches.len()
                );
            }
            ExitCode::SUCCESS
        }
        Command::ProbeTls {
            host,
            port,
            timeout_secs,
            json_output,
            no_color,
        } => {
            let res = probe_tls_endpoint(&host, port, timeout_secs);
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".into())
                );
            } else {
                print!("{}", render_probe_terminal(&res, !no_color));
            }
            if res.pqc_protected {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        Command::ProbeSsh {
            host,
            port,
            timeout_secs,
            json_output,
            no_color,
        } => {
            let res = probe_ssh_endpoint(&host, port, timeout_secs);
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".into())
                );
            } else {
                print!("{}", render_probe_terminal(&res, !no_color));
            }
            if res.pqc_protected {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        Command::Scan {
            mut config,
            explicit_mandate,
            explicit_mosca,
            format,
            output_file,
            mut fail_on,
            no_color,
        } => {
            // Auto-load `.pqradar.toml` from target root if present
            if let Some(file_cfg) = load_project_config(Path::new(&config.target)) {
                apply_project_config(
                    &mut config,
                    &file_cfg,
                    explicit_mandate,
                    explicit_mosca,
                    &mut fail_on,
                );
            }

            let report = match run_scan(&config) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("scan error: {e}");
                    return ExitCode::from(1);
                }
            };

            let rendered = match format {
                OutputFormat::Terminal => {
                    render_terminal_report(&report, !no_color && output_file.is_none())
                }
                OutputFormat::Json => {
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
                }
                OutputFormat::Cbom => serde_json::to_string_pretty(&render_cyclonedx_cbom(&report))
                    .unwrap_or_else(|_| "{}".into()),
                OutputFormat::Sarif => serde_json::to_string_pretty(&render_sarif(&report))
                    .unwrap_or_else(|_| "{}".into()),
                OutputFormat::Html => render_html_dashboard(&report),
                OutputFormat::Markdown => render_markdown_report(&report),
            };

            if let Some(ref out_path) = output_file {
                if let Err(e) = fs::write(out_path, &rendered) {
                    eprintln!("failed to write `{out_path}`: {e}");
                    return ExitCode::from(1);
                }
                eprintln!(
                    "pqradar: wrote {:?} report to {} (Grade {}, {}/100, {} findings in {} ms)",
                    format,
                    out_path,
                    report.summary.grade,
                    report.summary.readiness_score,
                    report.findings.len(),
                    report.scan_duration_ms
                );
            } else {
                print!("{rendered}");
            }

            if let Some(threshold) = fail_on {
                let triggered = report.findings.iter().any(|f| {
                    !f.in_test_code && f.impact.is_vulnerable() && f.severity >= threshold
                });
                if triggered {
                    return ExitCode::from(2);
                }
            }

            ExitCode::SUCCESS
        }
    }
}
