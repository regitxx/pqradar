use crate::model::{Mandate, ScanConfig, Severity};
use crate::web::ServeConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Terminal,
    Json,
    Cbom,
    Sarif,
    Html,
    Markdown,
}

impl OutputFormat {
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "terminal" | "text" | "cli" => Some(Self::Terminal),
            "json" => Some(Self::Json),
            "cbom" | "cyclonedx" => Some(Self::Cbom),
            "sarif" => Some(Self::Sarif),
            "html" | "dashboard" => Some(Self::Html),
            "md" | "markdown" => Some(Self::Markdown),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum Command {
    Scan {
        config: ScanConfig,
        explicit_mandate: bool,
        explicit_mosca: bool,
        format: OutputFormat,
        output_file: Option<String>,
        fail_on: Option<Severity>,
        no_color: bool,
    },
    Fix {
        target: String,
        apply: bool,
        patch_out: Option<String>,
        json_output: bool,
    },
    Serve(ServeConfig),
    ProbeTls {
        host: String,
        port: u16,
        timeout_secs: u64,
        json_output: bool,
        no_color: bool,
    },
    ProbeSsh {
        host: String,
        port: u16,
        timeout_secs: u64,
        json_output: bool,
        no_color: bool,
    },
    Mcp,
    Help,
    Version,
}

pub fn parse_args(args: &[String]) -> Result<Command, String> {
    if args.is_empty() {
        return Ok(Command::Help);
    }

    match args[0].as_str() {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "-V" | "--version" | "version" => Ok(Command::Version),
        "mcp" => Ok(Command::Mcp),
        "scan" => parse_scan_args(&args[1..]),
        "fix" => parse_fix_args(&args[1..]),
        "serve" => parse_serve_args(&args[1..]),
        "probe" => parse_probe_args(&args[1..]),
        other => Err(format!(
            "Unknown subcommand `{other}`. Run `pqradar --help` for usage."
        )),
    }
}

fn parse_scan_args(args: &[String]) -> Result<Command, String> {
    let mut config = ScanConfig::default();
    let mut explicit_mandate = false;
    let mut explicit_mosca = false;
    let mut format = OutputFormat::Terminal;
    let mut output_file = None;
    let mut fail_on = None;
    let mut no_color = false;
    let mut target_set = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "-f" | "--format" => {
                let val = next_val(args, &mut i, "--format")?;
                format = OutputFormat::from_str_opt(&val).ok_or_else(|| {
                    format!(
                        "Invalid format `{val}`. Expected: terminal, json, cbom, sarif, html, markdown"
                    )
                })?;
            }
            "-o" | "--output" => {
                output_file = Some(next_val(args, &mut i, "--output")?);
            }
            "-m" | "--mandate" => {
                let val = next_val(args, &mut i, "--mandate")?;
                config.mandate = Mandate::from_str_opt(&val).ok_or_else(|| {
                    format!("Invalid mandate `{val}`. Expected: nist-ir-8547, cnsa-2.0, web3-pq, all")
                })?;
                explicit_mandate = true;
            }
            "-b" | "--baseline" => {
                config.baseline_path = Some(next_val(args, &mut i, "--baseline")?);
            }
            "--exclude" => {
                config.exclude_paths.push(next_val(args, &mut i, "--exclude")?);
            }
            "--ignore-rule" => {
                config.ignore_rules.push(next_val(args, &mut i, "--ignore-rule")?);
            }
            "--fail-on" => {
                let val = next_val(args, &mut i, "--fail-on")?;
                fail_on = Some(Severity::from_str_opt(&val).ok_or_else(|| {
                    format!("Invalid severity `{val}`. Expected: critical, high, medium, low")
                })?);
            }
            "--shelf-life" => {
                config.shelf_life_years = next_val(args, &mut i, "--shelf-life")?
                    .parse()
                    .map_err(|_| "--shelf-life must be a positive integer (years)".to_string())?;
                explicit_mosca = true;
            }
            "--migration-years" => {
                config.migration_years = next_val(args, &mut i, "--migration-years")?
                    .parse()
                    .map_err(|_| "--migration-years must be a positive integer".to_string())?;
                explicit_mosca = true;
            }
            "--horizon" => {
                config.threat_horizon_years = next_val(args, &mut i, "--horizon")?
                    .parse()
                    .map_err(|_| "--horizon must be a positive integer (years)".to_string())?;
                explicit_mosca = true;
            }
            "--threads" => {
                config.threads = next_val(args, &mut i, "--threads")?
                    .parse()
                    .map_err(|_| "--threads must be an integer".to_string())?;
            }
            "--no-tests" => config.include_tests = false,
            "--no-color" => no_color = true,
            arg if arg.starts_with('-') => {
                return Err(format!("Unknown option `{arg}` for `scan`"));
            }
            positional => {
                if !target_set {
                    config.target = positional.to_string();
                    target_set = true;
                } else {
                    return Err(format!("Unexpected extra positional argument `{positional}`"));
                }
            }
        }
        i += 1;
    }

    Ok(Command::Scan {
        config,
        explicit_mandate,
        explicit_mosca,
        format,
        output_file,
        fail_on,
        no_color,
    })
}

fn parse_fix_args(args: &[String]) -> Result<Command, String> {
    let mut target = ".".to_string();
    let mut target_set = false;
    let mut apply = false;
    let mut patch_out = None;
    let mut json_output = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--apply" => apply = true,
            "--json" => json_output = true,
            "-o" | "--patch-out" => {
                patch_out = Some(next_val(args, &mut i, "--patch-out")?);
            }
            arg if arg.starts_with('-') => return Err(format!("Unknown option `{arg}` for `fix`")),
            pos => {
                if !target_set {
                    target = pos.to_string();
                    target_set = true;
                } else {
                    return Err(format!("Unexpected extra argument `{pos}` for `fix`"));
                }
            }
        }
        i += 1;
    }

    Ok(Command::Fix {
        target,
        apply,
        patch_out,
        json_output,
    })
}

fn parse_serve_args(args: &[String]) -> Result<Command, String> {
    let mut cfg = ServeConfig::default();
    if let Ok(port_env) = std::env::var("PORT") {
        if let Ok(p) = port_env.parse::<u16>() {
            cfg.port = p;
            cfg.host = "0.0.0.0".to_string();
        }
    }
    if let Ok(dir) = std::env::var("PQRADAR_DATA_DIR") {
        if !dir.trim().is_empty() {
            cfg.data_dir = Some(dir);
        }
    }
    if let Ok(tok) = std::env::var("PQRADAR_ADMIN_TOKEN") {
        if !tok.trim().is_empty() {
            cfg.admin_token = Some(tok);
        }
    }

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--host" => cfg.host = next_val(args, &mut i, "--host")?,
            "-p" | "--port" => {
                cfg.port = next_val(args, &mut i, "--port")?
                    .parse()
                    .map_err(|_| "--port must be 1..65535".to_string())?;
            }
            "--data-dir" => cfg.data_dir = Some(next_val(args, &mut i, "--data-dir")?),
            "--admin-token" => cfg.admin_token = Some(next_val(args, &mut i, "--admin-token")?),
            "--allow-local-scan" => cfg.allow_local_scan = true,
            "--allow-private-net" => cfg.allow_private_net = true,
            arg => return Err(format!("Unknown option `{arg}` for `serve`")),
        }
        i += 1;
    }

    Ok(Command::Serve(cfg))
}

fn parse_probe_args(args: &[String]) -> Result<Command, String> {
    if args.is_empty() {
        return Err("Usage: pqradar probe <tls|ssh> <host[:port]> [--timeout N] [--json]".to_string());
    }
    let proto = args[0].to_ascii_lowercase();
    if proto == "-h" || proto == "--help" {
        return Ok(Command::Help);
    }
    let default_port: u16 = match proto.as_str() {
        "tls" | "https" => 443,
        "ssh" => 22,
        other => return Err(format!("Unsupported probe protocol `{other}`. Use `tls` or `ssh`.")),
    };

    let mut host_arg: Option<String> = None;
    let mut explicit_port: Option<u16> = None;
    let mut timeout_secs = 5u64;
    let mut json_output = false;
    let mut no_color = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--port" | "-p" => {
                explicit_port = Some(
                    next_val(args, &mut i, "--port")?
                        .parse()
                        .map_err(|_| "--port must be 1..65535".to_string())?,
                );
            }
            "--timeout" | "-t" => {
                timeout_secs = next_val(args, &mut i, "--timeout")?
                    .parse()
                    .map_err(|_| "--timeout must be a positive integer (seconds)".to_string())?;
            }
            "--json" => json_output = true,
            "--no-color" => no_color = true,
            arg if arg.starts_with('-') => return Err(format!("Unknown flag `{arg}`")),
            val => host_arg = Some(val.to_string()),
        }
        i += 1;
    }

    let raw_target = host_arg.ok_or_else(|| "Missing target host for `probe`".to_string())?;
    let stripped = raw_target
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or(&raw_target);

    let (host, port) = if let Some((h, p_str)) = stripped.rsplit_once(':') {
        if let Ok(p) = p_str.parse::<u16>() {
            (h.trim_matches(['[', ']']).to_string(), explicit_port.unwrap_or(p))
        } else {
            (stripped.to_string(), explicit_port.unwrap_or(default_port))
        }
    } else {
        (stripped.to_string(), explicit_port.unwrap_or(default_port))
    };

    if proto == "ssh" {
        Ok(Command::ProbeSsh {
            host,
            port,
            timeout_secs,
            json_output,
            no_color,
        })
    } else {
        Ok(Command::ProbeTls {
            host,
            port,
            timeout_secs,
            json_output,
            no_color,
        })
    }
}

fn next_val(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    if *i + 1 >= args.len() {
        return Err(format!("Missing value after `{flag}`"));
    }
    *i += 1;
    Ok(args[*i].clone())
}

pub fn help_text() -> String {
    format!(
        r#"pqradar v{} — Post-Quantum & Post-AI Cryptography Readiness Scanner, CBOM Generator, Live Wire Prober & Web UI

USAGE:
  pqradar scan [PATH] [OPTIONS]
  pqradar fix [PATH] [--apply] [--patch-out FILE] [--json]
  pqradar probe tls <host[:port]> [--timeout N] [--json]
  pqradar probe ssh <host[:port]> [--timeout N] [--json]
  pqradar serve [--host 127.0.0.1] [--port 8080] [--allow-local-scan]
  pqradar mcp

SCAN OPTIONS:
  -f, --format <FMT>        terminal (default), json, cbom, sarif, html, markdown
  -o, --output <FILE>       Write output to file instead of stdout
  -m, --mandate <PROFILE>   nist-ir-8547 (default), cnsa-2.0, web3-pq, all
  -b, --baseline <FILE>     Only report NEW findings not present in baseline CBOM/JSON/SARIF
      --exclude <GLOB>      Exclude path pattern (repeatable; also via .pqradar.toml)
      --ignore-rule <ID>    Ignore specific rule ID (repeatable; or use inline `pqradar:ignore`)
      --fail-on <SEV>       Exit with code 2 if non-test findings >= critical|high|medium|low
      --shelf-life <YRS>    Mosca X: data confidentiality shelf-life in years (default: 7)
      --migration-years <Y> Mosca Y: estimated migration duration in years (default: 2)
      --horizon <YRS>       Mosca Z: threat horizon in years (default: 5)
      --no-tests            Exclude test-scoped findings
      --threads <N>         Worker threads (default: auto)
      --no-color            Disable ANSI colors

EXAMPLES:
  pqradar scan . --mandate cnsa-2.0 --format html -o pqc-report.html
  pqradar scan . --baseline prev-cbom.json --format sarif --fail-on high
  pqradar fix ./infra --patch-out pqc-upgrade.patch
  pqradar probe tls cloudflare.com:443
  pqradar probe ssh github.com:22
  pqradar serve --port 8080 --allow-local-scan
  pqradar mcp
"#,
        env!("CARGO_PKG_VERSION")
    )
}
