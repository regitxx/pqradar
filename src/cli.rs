use crate::model::{Mandate, ScanConfig, Severity};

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
        format: OutputFormat,
        output_file: Option<String>,
        fail_on: Option<Severity>,
        no_color: bool,
    },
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
        "probe" => parse_probe_args(&args[1..]),
        other => Err(format!(
            "Unknown subcommand `{other}`. Run `pqradar --help` for usage."
        )),
    }
}

fn parse_scan_args(args: &[String]) -> Result<Command, String> {
    let mut config = ScanConfig::default();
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
            }
            "--migration-years" => {
                config.migration_years = next_val(args, &mut i, "--migration-years")?
                    .parse()
                    .map_err(|_| "--migration-years must be a positive integer".to_string())?;
            }
            "--horizon" => {
                config.threat_horizon_years = next_val(args, &mut i, "--horizon")?
                    .parse()
                    .map_err(|_| "--horizon must be a positive integer (years)".to_string())?;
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
        format,
        output_file,
        fail_on,
        no_color,
    })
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
        r#"pqradar v{} — Post-Quantum & Post-AI Cryptography Readiness Scanner, CBOM Generator & Live Wire Prober

USAGE:
  pqradar scan [PATH] [OPTIONS]
  pqradar probe tls <host[:port]> [--timeout N] [--json]
  pqradar probe ssh <host[:port]> [--timeout N] [--json]
  pqradar mcp

SCAN OPTIONS:
  -f, --format <FMT>        Output format: terminal (default), json, cbom, sarif, html, markdown
  -o, --output <FILE>       Write output to file instead of stdout
  -m, --mandate <PROFILE>   Compliance mandate: nist-ir-8547 (default), cnsa-2.0, web3-pq, all
      --fail-on <SEV>       Exit with code 2 if non-test findings >= critical|high|medium|low
      --shelf-life <YRS>    Mosca X: data confidentiality shelf-life in years (default: 7)
      --migration-years <Y> Mosca Y: estimated migration duration in years (default: 2)
      --horizon <YRS>       Mosca Z: threat horizon in years (default: 5)
      --no-tests            Exclude test-scoped findings from output
      --threads <N>         Worker threads (default: auto)
      --no-color            Disable ANSI colors

EXAMPLES:
  pqradar scan . --mandate cnsa-2.0 --format html -o pqc-report.html
  pqradar scan ./repo --format cbom -o cbom-1.6.json
  pqradar scan ./repo --format sarif --fail-on high -o pqradar.sarif
  pqradar probe tls cloudflare.com:443
  pqradar probe ssh github.com:22
  pqradar mcp
"#,
        env!("CARGO_PKG_VERSION")
    )
}
