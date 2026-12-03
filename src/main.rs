use std::fs;
use std::process::ExitCode;

use pqradar::cli::{Command, OutputFormat, help_text, parse_args};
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
            config,
            format,
            output_file,
            fail_on,
            no_color,
        } => {
            let report = match run_scan(&config) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("scan error: {e}");
                    return ExitCode::from(1);
                }
            };

            let rendered = match format {
                OutputFormat::Terminal => render_terminal_report(&report, !no_color && output_file.is_none()),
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
