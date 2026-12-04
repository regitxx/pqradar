use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::analytics::{AnalyticsEvent, AnalyticsStore, constant_time_eq};
use crate::fixer::generate_fixes;
use crate::model::{Mandate, NetworkProbeResult, ScanConfig};
use crate::net::ssh_probe::probe_ssh_endpoint;
use crate::net::tls_probe::probe_tls_endpoint;
use crate::output::cbom::render_cyclonedx_cbom;
use crate::scanners::run_scan;
use crate::util::html_escape;

#[derive(Debug, Clone)]
pub struct ServeConfig {
    pub host: String,
    pub port: u16,
    pub allow_local_scan: bool,
    pub allow_private_net: bool,
    pub data_dir: Option<String>,
    pub admin_token: Option<String>,
}

impl Default for ServeConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 8080,
            allow_local_scan: false,
            allow_private_net: false,
            data_dir: None,
            admin_token: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct RequestMeta {
    pub authorization: Option<String>,
    pub referer: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub status_text: &'static str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn ok_html(html: String) -> Self {
        Self {
            status: 200,
            status_text: "OK",
            content_type: "text/html; charset=utf-8",
            body: html.into_bytes(),
        }
    }

    pub fn ok_svg(svg: String) -> Self {
        Self {
            status: 200,
            status_text: "OK",
            content_type: "image/svg+xml; charset=utf-8",
            body: svg.into_bytes(),
        }
    }

    pub fn ok_json(val: &Value) -> Self {
        Self {
            status: 200,
            status_text: "OK",
            content_type: "application/json; charset=utf-8",
            body: serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }

    pub fn err_json(status: u16, status_text: &'static str, msg: &str) -> Self {
        Self {
            status,
            status_text,
            content_type: "application/json; charset=utf-8",
            body: serde_json::to_vec(&json!({ "error": msg })).unwrap_or_default(),
        }
    }
}

/// Start the embedded minimal PQC Radar Web UI & API server.
pub fn run_web_server(cfg: ServeConfig) -> Result<(), String> {
    let bind_addr = format!("{}:{}", cfg.host, cfg.port);
    let listener = TcpListener::bind(&bind_addr)
        .map_err(|e| format!("Failed to bind HTTP server on {bind_addr}: {e}"))?;

    let analytics = Arc::new(AnalyticsStore::from_dir(cfg.data_dir.as_deref()));
    eprintln!(
        "pqradar v{} web UI listening on http://{bind_addr} (local_scan={}, private_net={}, analytics_dir={:?}, admin_api={})",
        env!("CARGO_PKG_VERSION"),
        cfg.allow_local_scan,
        cfg.allow_private_net,
        cfg.data_dir,
        cfg.admin_token.is_some()
    );

    for stream_res in listener.incoming() {
        let Ok(stream) = stream_res else {
            continue;
        };
        let cfg_clone = cfg.clone();
        let analytics_clone = Arc::clone(&analytics);
        thread::spawn(move || {
            let _ = handle_connection(stream, &cfg_clone, &analytics_clone);
        });
    }
    Ok(())
}

fn handle_connection(
    mut stream: TcpStream,
    cfg: &ServeConfig,
    analytics: &AnalyticsStore,
) -> Result<(), String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).map_err(|e| e.to_string())?;
    if n == 0 {
        return Ok(());
    }

    let parts: Vec<&str> = request_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0];
    let target = parts[1];

    // Read headers
    let mut content_length = 0usize;
    let mut host_header: Option<String> = None;
    let mut meta = RequestMeta::default();
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().unwrap_or(0);
            } else if key.eq_ignore_ascii_case("host") {
                host_header = Some(val.to_ascii_lowercase());
            } else if key.eq_ignore_ascii_case("authorization") {
                meta.authorization = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("referer") {
                meta.referer = Some(val.chars().take(200).collect());
            } else if key.eq_ignore_ascii_case("user-agent") {
                meta.user_agent = Some(val.chars().take(160).collect());
            }
        }
    }

    if let Some(ref host) = host_header {
        let bare_host = host.split(':').next().unwrap_or("");
        if bare_host.ends_with(".railway.app") && target != "/health" && target.starts_with('/') {
            let redirect = format!(
                "HTTP/1.1 301 Moved Permanently\r\nLocation: https://pqradar.reziiix.com{target}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(redirect.as_bytes()).map_err(|e| e.to_string())?;
            let _ = stream.flush();
            return Ok(());
        }
    }

    if content_length > 65_536 {
        write_http_response(
            &mut stream,
            &HttpResponse::err_json(413, "Payload Too Large", "Request body exceeds 64 KB limit"),
        )?;
        return Ok(());
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).map_err(|e| e.to_string())?;
    }

    let resp = route_request_with_context(method, target, &body, cfg, Some(analytics), &meta);
    write_http_response(&mut stream, &resp)
}

fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) -> Result<(), String> {
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        resp.status,
        resp.status_text,
        resp.content_type,
        resp.body.len()
    );
    stream
        .write_all(header.as_bytes())
        .map_err(|e| e.to_string())?;
    stream.write_all(&resp.body).map_err(|e| e.to_string())?;
    let _ = stream.flush();
    Ok(())
}

/// Pure HTTP router (unit-testable without opening sockets).
pub fn route_request(method: &str, target: &str, body: &[u8], cfg: &ServeConfig) -> HttpResponse {
    let store = AnalyticsStore::from_dir(cfg.data_dir.as_deref());
    route_request_with_context(method, target, body, cfg, Some(&store), &RequestMeta::default())
}

pub fn route_request_with_context(
    method: &str,
    target: &str,
    body: &[u8],
    cfg: &ServeConfig,
    analytics: Option<&AnalyticsStore>,
    meta: &RequestMeta,
) -> HttpResponse {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    match (method, path) {
        ("GET", "/") => HttpResponse::ok_html(render_web_ui(cfg.allow_local_scan)),
        ("HEAD", "/") => HttpResponse {
            status: 200,
            status_text: "OK",
            content_type: "text/html; charset=utf-8",
            body: Vec::new(),
        },
        ("GET", "/health") => HttpResponse::ok_json(&json!({
            "status": "ok",
            "tool": "pqradar",
            "version": env!("CARGO_PKG_VERSION")
        })),
        ("HEAD", "/health") => HttpResponse {
            status: 200,
            status_text: "OK",
            content_type: "application/json; charset=utf-8",
            body: Vec::new(),
        },
        ("GET", "/api/probe/tls") => handle_probe_api("tls", query, cfg, analytics, meta),
        ("GET", "/api/probe/ssh") => handle_probe_api("ssh", query, cfg, analytics, meta),
        ("GET", "/api/leaderboard") => handle_leaderboard_api(),
        ("GET", "/badge/tls") => handle_badge_tls(query, cfg, analytics, meta),
        ("POST", "/api/scan") => handle_scan_api(body, cfg, analytics, meta),
        ("GET", "/api/admin/stats") => handle_admin_api(false, query, cfg, analytics, meta),
        ("GET", "/api/admin/events") => handle_admin_api(true, query, cfg, analytics, meta),
        _ => HttpResponse::err_json(404, "Not Found", "Endpoint not found"),
    }
}

fn handle_admin_api(
    raw_events: bool,
    query: &str,
    cfg: &ServeConfig,
    analytics: Option<&AnalyticsStore>,
    meta: &RequestMeta,
) -> HttpResponse {
    let Some(ref expected) = cfg.admin_token else {
        return HttpResponse::err_json(404, "Not Found", "Endpoint not found");
    };
    let supplied = meta
        .authorization
        .as_deref()
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(|s| s.trim().to_string())
        .or_else(|| parse_query_param(query, "token"));

    let authorized = supplied
        .as_deref()
        .map(|tok| constant_time_eq(tok.as_bytes(), expected.as_bytes()))
        .unwrap_or(false);

    if !authorized {
        return HttpResponse::err_json(401, "Unauthorized", "Valid admin token required");
    }

    let Some(store) = analytics else {
        return HttpResponse::ok_json(&json!({ "total_events": 0, "events": [] }));
    };

    if raw_events {
        let limit = parse_query_param(query, "limit")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(200)
            .min(5000);
        let events = store.load_events(limit);
        HttpResponse::ok_json(&json!({ "count": events.len(), "events": events }))
    } else {
        HttpResponse::ok_json(&store.summarize())
    }
}

const LEADERBOARD_TARGETS: &[(&str, &str)] = &[
    // Exposed / Notable Giants + Top Tech, Banks & Crypto
    ("amazon.com", "AI & Big Tech"),
    ("github.com", "AI & Big Tech"),
    ("nvidia.com", "AI & Big Tech"),
    ("slack.com", "AI & Big Tech"),
    ("netflix.com", "AI & Big Tech"),
    ("openai.com", "AI & Big Tech"),
    ("anthropic.com", "AI & Big Tech"),
    ("google.com", "AI & Big Tech"),
    ("apple.com", "AI & Big Tech"),
    ("microsoft.com", "AI & Big Tech"),
    ("cloudflare.com", "AI & Big Tech"),
    ("stripe.com", "Banks & Payments"),
    ("chase.com", "Banks & Payments"),
    ("jpmorgan.com", "Banks & Payments"),
    ("citi.com", "Banks & Payments"),
    ("goldmansachs.com", "Banks & Payments"),
    ("paypal.com", "Banks & Payments"),
    ("visa.com", "Banks & Payments"),
    ("okx.com", "Crypto & Web3"),
    ("coinbase.com", "Crypto & Web3"),
    ("binance.com", "Crypto & Web3"),
    ("kraken.com", "Crypto & Web3"),
    ("uniswap.org", "Crypto & Web3"),
    ("ledger.com", "Crypto & Web3"),
];

static LEADERBOARD_CACHE: OnceLock<Mutex<Option<(Instant, Value)>>> = OnceLock::new();

fn handle_leaderboard_api() -> HttpResponse {
    let cache = LEADERBOARD_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((ts, ref payload)) = *guard {
            if ts.elapsed() < Duration::from_secs(900) {
                return HttpResponse::ok_json(payload);
            }
        }
    }

    // Probe all 24 iconic domains in parallel via real raw TLS 1.3 X25519MLKEM768 wire checks
    let mut results: Vec<Value> = thread::scope(|s| {
        let handles: Vec<_> = LEADERBOARD_TARGETS
            .iter()
            .map(|&(host, category)| {
                s.spawn(move || {
                    let res = probe_tls_endpoint(host, 443, 4);
                    let cert_algo = res
                        .cert_metadata
                        .as_ref()
                        .map(|c| c.public_key_algorithm.clone());
                    json!({
                        "host": host,
                        "category": category,
                        "pqc_protected": res.pqc_protected,
                        "status": format!("{:?}", res.status).to_lowercase(),
                        "kex": res.negotiated_group_or_kex,
                        "tls_version": res.negotiated_version,
                        "cert_algo": cert_algo,
                        "latency_ms": res.latency_ms,
                    })
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });

    // Sort vulnerable (not PQC protected) sites first so visitors immediately see who is still exposed
    results.sort_by(|a, b| {
        let a_ok = a["pqc_protected"].as_bool().unwrap_or(false);
        let b_ok = b["pqc_protected"].as_bool().unwrap_or(false);
        a_ok.cmp(&b_ok)
            .then_with(|| a["host"].as_str().unwrap_or("").cmp(b["host"].as_str().unwrap_or("")))
    });

    let total = results.len();
    let pqc_ready = results
        .iter()
        .filter(|r| r["pqc_protected"].as_bool().unwrap_or(false))
        .count();
    let vulnerable = total.saturating_sub(pqc_ready);

    let payload = json!({
        "updated_unix": SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        "total": total,
        "pqc_ready": pqc_ready,
        "vulnerable": vulnerable,
        "entries": results,
    });

    if let Ok(mut guard) = cache.lock() {
        *guard = Some((Instant::now(), payload.clone()));
    }
    HttpResponse::ok_json(&payload)
}

fn parse_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(url_decode(v));
            }
        }
    }
    None
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

pub fn validate_probe_host(raw: &str, allow_private_net: bool) -> Result<String, String> {
    let host = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .trim();
    if host.is_empty() || host.len() > 253 {
        return Err("Invalid hostname".to_string());
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err("Hostname contains disallowed characters".to_string());
    }
    if !allow_private_net {
        let lower = host.to_ascii_lowercase();
        if lower == "localhost" || lower.ends_with(".local") || lower.ends_with(".internal") {
            return Err("Private/local hostnames are disabled in public mode".to_string());
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if is_private_ip(ip) {
                return Err("Private/loopback IP probing is disabled in public mode".to_string());
            }
        } else if let Ok(addrs) = (host, 443).to_socket_addrs() {
            for addr in addrs {
                if is_private_ip(addr.ip()) {
                    return Err("Resolved address is private/loopback".to_string());
                }
            }
        }
    }
    Ok(host.to_string())
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn handle_probe_api(
    proto: &str,
    query: &str,
    cfg: &ServeConfig,
    analytics: Option<&AnalyticsStore>,
    meta: &RequestMeta,
) -> HttpResponse {
    let Some(raw_host) = parse_query_param(query, "host") else {
        return HttpResponse::err_json(400, "Bad Request", "Missing `host` query parameter");
    };
    let default_port = if proto == "ssh" { 22u16 } else { 443u16 };
    let port = parse_query_param(query, "port")
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(default_port);

    let host = match validate_probe_host(&raw_host, cfg.allow_private_net) {
        Ok(h) => h,
        Err(e) => return HttpResponse::err_json(400, "Bad Request", &e),
    };

    let res = if proto == "ssh" {
        probe_ssh_endpoint(&host, port, 5)
    } else {
        probe_tls_endpoint(&host, port, 5)
    };

    if let Some(store) = analytics {
        store.record(AnalyticsEvent {
            timestamp_utc: String::new(),
            event_type: if proto == "ssh" {
                "probe_ssh".to_string()
            } else {
                "probe_tls".to_string()
            },
            target: host.clone(),
            port: Some(port),
            status: res.status.clone(),
            pqc_protected: Some(res.pqc_protected),
            grade: None,
            vulnerable_count: None,
            kex_or_algo: res.negotiated_group_or_kex.clone(),
            cert_algo: res
                .cert_metadata
                .as_ref()
                .map(|c| c.public_key_algorithm.clone()),
            latency_ms: res.latency_ms,
            referer: meta.referer.clone(),
            user_agent: meta.user_agent.clone(),
        });
    }

    HttpResponse::ok_json(&serde_json::to_value(&res).unwrap_or_else(|_| json!({})))
}

fn handle_badge_tls(
    query: &str,
    cfg: &ServeConfig,
    analytics: Option<&AnalyticsStore>,
    meta: &RequestMeta,
) -> HttpResponse {
    let Some(raw_host) = parse_query_param(query, "host") else {
        return HttpResponse::ok_svg(render_svg_badge("PQC TLS", "missing host", "#71717a"));
    };
    let port = parse_query_param(query, "port")
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(443);
    let Ok(host) = validate_probe_host(&raw_host, cfg.allow_private_net) else {
        return HttpResponse::ok_svg(render_svg_badge("PQC TLS", "invalid host", "#71717a"));
    };
    let res = probe_tls_endpoint(&host, port, 5);
    if let Some(store) = analytics {
        store.record(AnalyticsEvent {
            timestamp_utc: String::new(),
            event_type: "badge_tls".to_string(),
            target: host,
            port: Some(port),
            status: res.status.clone(),
            pqc_protected: Some(res.pqc_protected),
            grade: None,
            vulnerable_count: None,
            kex_or_algo: res.negotiated_group_or_kex.clone(),
            cert_algo: res
                .cert_metadata
                .as_ref()
                .map(|c| c.public_key_algorithm.clone()),
            latency_ms: res.latency_ms,
            referer: meta.referer.clone(),
            user_agent: meta.user_agent.clone(),
        });
    }
    HttpResponse::ok_svg(badge_svg_for_probe(&res))
}

/// Generate a crisp minimal SVG status shield for README embeds.
pub fn badge_svg_for_probe(res: &NetworkProbeResult) -> String {
    let (value, color) = match res.status.as_str() {
        "hybrid_pqc_standard" => (
            res.negotiated_group_or_kex
                .as_deref()
                .unwrap_or("X25519MLKEM768"),
            "#15803d",
        ),
        "hybrid_pqc_draft_only" => ("Draft Kyber Only", "#b45309"),
        "middlebox_pqc_drop" => ("Middlebox Drop", "#b91c1c"),
        "classical_only" | "legacy_tls" => ("Classical Only (HNDL)", "#b91c1c"),
        _ => ("Unreachable", "#71717a"),
    };
    render_svg_badge("PQC TLS", value, color)
}

pub fn render_svg_badge(label: &str, value: &str, color: &str) -> String {
    let l_esc = html_escape(label);
    let v_esc = html_escape(value);
    let lw = (label.len() * 7 + 16).max(60);
    let vw = (value.len() * 7 + 18).max(70);
    let total = lw + vw;
    let lx = lw / 2;
    let vx = lw + vw / 2;
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="22" role="img" aria-label="{l_esc}: {v_esc}">
  <rect width="{lw}" height="22" rx="4" fill="#18181b"/>
  <rect x="{lw}" width="{vw}" height="22" rx="4" fill="{color}"/>
  <rect x="{lw}" width="4" height="22" fill="{color}"/>
  <g fill="#ffffff" text-anchor="middle" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,Helvetica,Arial,sans-serif" font-size="11" font-weight="600">
    <text x="{lx}" y="15">{l_esc}</text>
    <text x="{vx}" y="15">{v_esc}</text>
  </g>
</svg>"##
    )
}

/// Strictly validate public GitHub repository URLs (`https://github.com/owner/repo`).
pub fn parse_public_github_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/').trim_end_matches(".git");
    let rest = trimmed
        .strip_prefix("https://github.com/")
        .or_else(|| trimmed.strip_prefix("github.com/"))
        .ok_or_else(|| "Only public https://github.com/<owner>/<repo> URLs are supported".to_string())?;
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() != 2 {
        return Err("Expected https://github.com/<owner>/<repo>".to_string());
    }
    let (owner, repo) = (parts[0], parts[1]);
    let valid_seg = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && s != "."
            && s != ".."
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    };
    if !valid_seg(owner) || !valid_seg(repo) {
        return Err("Invalid GitHub owner or repository name".to_string());
    }
    Ok(format!("https://github.com/{owner}/{repo}.git"))
}

fn handle_scan_api(
    body: &[u8],
    cfg: &ServeConfig,
    analytics: Option<&AnalyticsStore>,
    meta: &RequestMeta,
) -> HttpResponse {
    let Ok(req) = serde_json::from_slice::<Value>(body) else {
        return HttpResponse::err_json(400, "Bad Request", "Expected JSON request body");
    };
    let Some(raw_target) = req.get("target").and_then(|v| v.as_str()) else {
        return HttpResponse::err_json(400, "Bad Request", "Missing `target` field");
    };
    let mandate = req
        .get("mandate")
        .and_then(|v| v.as_str())
        .and_then(Mandate::from_str_opt)
        .unwrap_or(Mandate::NistIr8547);

    let (scan_dir, cleanup_temp, display_target) =
        if raw_target.starts_with("https://github.com/") || raw_target.starts_with("github.com/") {
            let repo_url = match parse_public_github_url(raw_target) {
                Ok(u) => u,
                Err(e) => return HttpResponse::err_json(400, "Bad Request", &e),
            };
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let tmp_dir = std::env::temp_dir()
                .join(format!("pqradar_web_{}_{}", std::process::id(), nanos));
            let clone_out = Command::new("git")
                .env("GIT_TERMINAL_PROMPT", "0")
                .args([
                    "clone",
                    "--depth",
                    "1",
                    "--single-branch",
                    "--quiet",
                    &repo_url,
                    tmp_dir.to_string_lossy().as_ref(),
                ])
                .output();
            match clone_out {
                Ok(o) if o.status.success() => (tmp_dir, true, raw_target.trim().to_string()),
                Ok(o) => {
                    let _ = fs::remove_dir_all(&tmp_dir);
                    return HttpResponse::err_json(
                        400,
                        "Bad Request",
                        &format!(
                            "Could not clone public repo: {}",
                            String::from_utf8_lossy(&o.stderr).trim()
                        ),
                    );
                }
                Err(e) => {
                    let _ = fs::remove_dir_all(&tmp_dir);
                    return HttpResponse::err_json(
                        500,
                        "Internal Server Error",
                        &format!("git clone unavailable: {e}"),
                    );
                }
            }
        } else if cfg.allow_local_scan {
            (
                std::path::PathBuf::from(raw_target),
                false,
                raw_target.to_string(),
            )
        } else {
            return HttpResponse::err_json(
                400,
                "Bad Request",
                "Provide a public GitHub URL (https://github.com/owner/repo). Local path scanning is disabled unless started with --allow-local-scan.",
            );
        };

    let scan_cfg = ScanConfig {
        target: scan_dir.to_string_lossy().to_string(),
        mandate,
        ..ScanConfig::default()
    };
    let report_res = run_scan(&scan_cfg);
    let fixes = generate_fixes(scan_dir.to_string_lossy().as_ref(), false).unwrap_or_default();

    if cleanup_temp {
        let _ = fs::remove_dir_all(&scan_dir);
    }

    match report_res {
        Ok(mut report) => {
            report.target = display_target.clone();
            if let Some(store) = analytics {
                let top_alg = report
                    .summary
                    .by_algorithm
                    .iter()
                    .max_by_key(|(_, c)| *c)
                    .map(|(k, _)| k.clone());
                store.record(AnalyticsEvent {
                    timestamp_utc: String::new(),
                    event_type: "scan_repo".to_string(),
                    target: display_target,
                    port: None,
                    status: "ok".to_string(),
                    pqc_protected: Some(report.summary.vulnerable_assets == 0),
                    grade: Some(report.summary.grade.clone()),
                    vulnerable_count: Some(report.summary.vulnerable_assets),
                    kex_or_algo: top_alg,
                    cert_algo: None,
                    latency_ms: report.scan_duration_ms,
                    referer: meta.referer.clone(),
                    user_agent: meta.user_agent.clone(),
                });
            }
            let cbom = render_cyclonedx_cbom(&report);
            HttpResponse::ok_json(&json!({
                "report": report,
                "cbom": cbom,
                "fixes": fixes
            }))
        }
        Err(e) => HttpResponse::err_json(400, "Bad Request", &e),
    }
}

/// Clean, minimal, non-AI Swiss-editorial single-page web interface for `pqradar serve`.
pub fn render_web_ui(allow_local_scan: bool) -> String {
    let repo_placeholder = if allow_local_scan {
        "https://github.com/owner/repo or /path/to/local/project"
    } else {
        "https://github.com/owner/repo"
    };
    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>PQC Radar — Post-Quantum Readiness Checker</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%2318181b'/%3E%3Ctext x='16' y='22' text-anchor='middle' font-family='sans-serif' font-weight='700' font-size='17' fill='%23ffffff'%3EP%3C/text%3E%3C/svg%3E" />
<meta name="description" content="Check if any website, SSH server, or GitHub repo is ready for post-quantum encryption (X25519MLKEM768, live certs, CycloneDX 1.6 CBOM)." />
<meta property="og:title" content="PQC Radar — Is your encryption ready for post-quantum?" />
<meta property="og:description" content="Free open-source checker for live TLS X25519MLKEM768, X.509 certificates, SSH PQC, and GitHub repositories." />
<meta property="og:type" content="website" />
<meta property="og:url" content="https://pqradar.reziiix.com" />
<meta name="twitter:card" content="summary" />
<meta name="twitter:title" content="PQC Radar — Post-Quantum Readiness Checker" />
<meta name="twitter:description" content="Check any website, SSH server, or GitHub repo for post-quantum encryption in 3 seconds." />
<style>
  :root {{
    --bg: #fafafa;
    --surface: #ffffff;
    --subtle: #f4f4f5;
    --border: #e4e4e7;
    --ink: #18181b;
    --muted: #71717a;
    --ok: #15803d;
    --ok-bg: #f0fdf4;
    --warn: #b45309;
    --warn-bg: #fffbeb;
    --bad: #b91c1c;
    --bad-bg: #fef2f2;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--bg);
    color: var(--ink);
    font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Helvetica, Arial, sans-serif;
    font-size: 14px;
    line-height: 1.55;
    -webkit-font-smoothing: antialiased;
  }}
  .wrap {{ max-width: 920px; margin: 0 auto; padding: 40px 20px 80px; }}
  nav {{
    display: flex; justify-content: space-between; align-items: center;
    padding-bottom: 20px; border-bottom: 1px solid var(--border); margin-bottom: 36px;
  }}
  .brand {{ font-size: 16px; font-weight: 600; letter-spacing: -0.02em; }}
  .brand span {{ color: var(--muted); font-weight: 400; font-size: 13px; margin-left: 6px; }}
  .nav-links {{ display: flex; gap: 14px; align-items: center; font-size: 13px; }}
  .nav-links a {{ color: var(--muted); text-decoration: none; }}
  .nav-links a:hover {{ color: var(--ink); }}
  .star-btn {{
    display: inline-flex; align-items: center; gap: 6px;
    background: var(--surface); color: var(--ink) !important;
    border: 1px solid var(--border); border-radius: 6px;
    padding: 5px 10px; font-size: 12px; font-weight: 500;
    text-decoration: none; transition: background 0.12s, border-color 0.12s;
  }}
  .star-btn:hover {{ background: var(--subtle); border-color: #d4d4d8; }}
  .star-count {{
    padding-left: 6px; margin-left: 2px; border-left: 1px solid var(--border);
    color: var(--muted); font-variant-numeric: tabular-nums;
  }}
  .hero h1 {{ margin: 0; font-size: 28px; font-weight: 600; letter-spacing: -0.03em; line-height: 1.25; }}
  .hero p {{ margin: 8px 0 24px; color: var(--muted); font-size: 15px; max-width: 620px; }}
  .tabs {{
    display: inline-flex; background: var(--subtle); padding: 3px; border-radius: 8px;
    border: 1px solid var(--border); margin-bottom: 18px;
  }}
  .tab {{
    border: none; background: transparent; color: var(--muted); padding: 7px 14px;
    border-radius: 6px; font-size: 13px; font-weight: 500; cursor: pointer;
  }}
  .tab.active {{ background: var(--surface); color: var(--ink); box-shadow: 0 1px 2px rgba(0,0,0,0.05); }}
  .card {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 20px;
  }}
  .input-row {{ display: flex; gap: 8px; flex-wrap: wrap; }}
  input[type=text], select {{
    background: var(--surface); color: var(--ink); border: 1px solid var(--border);
    padding: 10px 12px; border-radius: 7px; font-size: 14px;
  }}
  input[type=text] {{ flex: 1; min-width: 240px; }}
  input[type=text]:focus, select:focus {{ outline: 2px solid #d4d4d8; outline-offset: 1px; }}
  button.primary {{
    background: var(--ink); color: #ffffff; border: 1px solid var(--ink);
    padding: 10px 18px; border-radius: 7px; font-size: 14px; font-weight: 500; cursor: pointer;
  }}
  button.primary:hover {{ opacity: 0.9; }}
  button.primary:disabled {{ opacity: 0.5; cursor: wait; }}
  button.secondary {{
    background: var(--surface); color: var(--ink); border: 1px solid var(--border);
    padding: 7px 12px; border-radius: 6px; font-size: 12px; font-weight: 500; cursor: pointer;
  }}
  button.secondary:hover {{ background: var(--subtle); }}
  .examples {{ margin-top: 10px; font-size: 12px; color: var(--muted); display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }}
  .chip {{
    border: 1px solid var(--border); background: var(--subtle); color: var(--ink);
    border-radius: 999px; padding: 2px 9px; font-size: 12px; cursor: pointer;
  }}
  .chip:hover {{ background: #e4e4e7; }}
  .panel {{ display: none; }}
  .panel.active {{ display: block; }}
  .result {{ margin-top: 20px; }}
  .status-banner {{
    padding: 14px 16px; border-radius: 8px; border: 1px solid var(--border);
    margin-bottom: 14px; display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap;
  }}
  .status-banner.ok {{ background: var(--ok-bg); border-color: #bbf7d0; color: var(--ok); }}
  .status-banner.warn {{ background: var(--warn-bg); border-color: #fde68a; color: var(--warn); }}
  .status-banner.bad {{ background: var(--bad-bg); border-color: #fecaca; color: var(--bad); }}
  .kv-list {{ display: grid; gap: 10px; }}
  .kv {{
    display: grid; grid-template-columns: 165px 1fr; gap: 12px; padding: 10px 0;
    border-bottom: 1px solid var(--border); font-size: 13px;
  }}
  .kv:last-child {{ border-bottom: none; }}
  .kv .k {{ color: var(--muted); font-weight: 500; }}
  .metrics {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; margin-bottom: 16px; }}
  .metric {{ background: var(--subtle); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; }}
  .metric .ml {{ font-size: 12px; color: var(--muted); }}
  .metric .mv {{ font-size: 24px; font-weight: 600; margin-top: 2px; letter-spacing: -0.02em; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 8px; }}
  th, td {{ text-align: left; padding: 9px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-size: 12px; font-weight: 500; }}
  .pill {{ display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: 600; }}
  .sev-critical {{ background: var(--bad-bg); color: var(--bad); }}
  .sev-high {{ background: #fff7ed; color: #c2410c; }}
  .sev-medium {{ background: var(--warn-bg); color: var(--warn); }}
  .sev-low {{ background: #eff6ff; color: #1d4ed8; }}
  .sev-info {{ background: var(--ok-bg); color: var(--ok); }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, monospace; font-size: 12px; }}
  pre {{ background: var(--subtle); border: 1px solid var(--border); padding: 10px 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; }}
  footer {{
    margin-top: 56px; padding-top: 18px; border-top: 1px solid var(--border);
    display: flex; justify-content: space-between; flex-wrap: wrap; gap: 10px;
    font-size: 12px; color: var(--muted);
  }}
  footer a {{ color: var(--ink); text-decoration: none; }}
  footer a:hover {{ text-decoration: underline; }}
</style>
</head>
<body>
<div class="wrap">
  <nav>
    <div class="brand">PQC Radar <span>v{version}</span></div>
    <div class="nav-links">
      <a href="https://qvault.reziiix.com" target="_blank" rel="noopener">QVault (Crypto)</a>
      <a href="https://github.com/regitxx/pqradar/blob/main/COMMERCIAL-LICENSE.md" target="_blank" rel="noopener">Enterprise</a>
      <a class="star-btn" href="https://github.com/regitxx/pqradar" target="_blank" rel="noopener" aria-label="Star PQC Radar on GitHub">
        <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M8 .25a.75.75 0 0 1 .673.418l1.882 3.815 4.21.612a.75.75 0 0 1 .416 1.279l-3.046 2.97.719 4.192a.751.751 0 0 1-1.088.791L8 12.347l-3.766 1.98a.75.75 0 0 1-1.088-.79l.72-4.194L.818 6.374a.75.75 0 0 1 .416-1.28l4.21-.611L7.327.668A.75.75 0 0 1 8 .25Z"/></svg>
        <span>Star on GitHub</span>
        <span id="gh-stars" class="star-count" style="display:none;"></span>
      </a>
    </div>
  </nav>

  <section class="hero">
    <h1>Is your encryption ready for post-quantum?</h1>
    <p>Check live websites and SSH servers for NIST FIPS 203 hybrid key exchange, inspect live certificates, or scan a repository for quantum-vulnerable code and configs.</p>
  </section>

  <div class="tabs" role="tablist">
    <button class="tab active" id="tab-net" onclick="switchTab('net')">Website / Server</button>
    <button class="tab" id="tab-repo" onclick="switchTab('repo')">Codebase / GitHub Repo</button>
  </div>

  <div id="panel-net" class="panel active">
    <div class="card">
      <div class="input-row">
        <input id="host-input" type="text" placeholder="cloudflare.com" value="cloudflare.com" onkeydown="if(event.key==='Enter') runProbe()" />
        <select id="proto-select">
          <option value="tls">HTTPS / TLS (443)</option>
          <option value="ssh">SSH (22)</option>
        </select>
        <button id="probe-btn" class="primary" onclick="runProbe()">Check</button>
      </div>
      <div class="examples">
        <span>Try:</span>
        <button class="chip" onclick="quickProbe('amazon.com','tls')">amazon.com</button>
        <button class="chip" onclick="quickProbe('stripe.com','tls')">stripe.com</button>
        <button class="chip" onclick="quickProbe('github.com','tls')">github.com</button>
        <button class="chip" onclick="quickProbe('nvidia.com','tls')">nvidia.com</button>
        <button class="chip" onclick="quickProbe('openai.com','tls')">openai.com</button>
      </div>
    </div>
    <div id="probe-result" class="result"></div>
  </div>

  <div id="panel-repo" class="panel">
    <div class="card">
      <div class="input-row">
        <input id="repo-input" type="text" placeholder="{repo_placeholder}" onkeydown="if(event.key==='Enter') runScan()" />
        <select id="mandate-select">
          <option value="nist-ir-8547">NIST IR 8547</option>
          <option value="cnsa-2.0">NSA CNSA 2.0</option>
          <option value="web3-pq">Web3 / Blockchain</option>
          <option value="all">All Mandates</option>
        </select>
        <button id="scan-btn" class="primary" onclick="runScan()">Scan</button>
      </div>
      <div class="examples">
        <span>Generates CycloneDX 1.6 CBOM, Mosca HNDL assessment, and automated config diffs.</span>
      </div>
    </div>
    <div id="scan-result" class="result"></div>
  </div>

  <!-- LIVE POST-QUANTUM INDEX LEADERBOARD -->
  <section style="margin-top:32px;">
    <div style="display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:10px;margin-bottom:12px;">
      <div>
        <h2 style="margin:0;font-size:17px;font-weight:600;letter-spacing:-0.02em;">Live Post-Quantum Index</h2>
        <div id="lb-summary" style="font-size:12.5px;color:var(--muted);margin-top:2px;">Probing 24 major tech, bank, and crypto servers live over TLS 1.3 (X25519MLKEM768)…</div>
      </div>
      <div class="examples" style="margin-top:0;">
        <button class="chip" onclick="filterLb('all')">All</button>
        <button class="chip" onclick="filterLb('vuln')">Still Exposed</button>
        <button class="chip" onclick="filterLb('AI & Big Tech')">AI &amp; Big Tech</button>
        <button class="chip" onclick="filterLb('Banks & Payments')">Banks &amp; Payments</button>
        <button class="chip" onclick="filterLb('Crypto & Web3')">Crypto &amp; Web3</button>
      </div>
    </div>
    <div class="card" style="padding:14px 18px;">
      <div style="overflow-x:auto;">
        <table>
          <thead><tr><th>Site</th><th>Category</th><th>Status</th><th>Negotiated Key Exchange</th><th></th></tr></thead>
          <tbody id="lb-body"><tr><td colspan="5" style="color:var(--muted);">Loading live TLS wire probes…</td></tr></tbody>
        </table>
      </div>
    </div>
  </section>

  <!-- QVAULT CROSS-LINK -->
  <section style="margin-top:20px;">
    <div class="card" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:14px;background:var(--subtle);">
      <div style="max-width:640px;">
        <div style="font-weight:600;font-size:14px;">Hold ETH, USDC, or run a Safe&#123;Wallet&#125; multisig? TLS upgrades don&apos;t protect secp256k1 wallets.</div>
        <div style="color:var(--muted);font-size:13px;margin-top:2px;">Try <strong>QVault</strong> — our open-source zero-curve, zero-lattice post-quantum Ethereum smart vault &amp; drop-in Safe&#123;Wallet&#125; Guard (<code>47,795</code> verify gas, ~75&times; cheaper than Falcon-512, 100% browser WASM keys).</div>
      </div>
      <a class="star-btn" style="padding:8px 14px;font-size:13px;" href="https://qvault.reziiix.com" target="_blank" rel="noopener">Open QVault &rarr;</a>
    </div>
  </section>

  <footer>
    <span>Free &amp; Open Source under AGPL-3.0 &middot; Built in Rust</span>
    <span>Enterprise licensing: <a href="mailto:admin@reziiix.com">admin@reziiix.com</a> &middot; <a href="https://github.com/regitxx/pqradar/blob/main/COMMERCIAL-LICENSE.md" target="_blank" rel="noopener">Terms</a></span>
  </footer>
</div>

<script>
let lastCbom = null;
let lastReport = null;

function esc(s) {{
  return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}}

function fmtInlineCode(s) {{
  return esc(s).replace(/`([^`]+)`/g, '<code>$1</code>');
}}

function switchTab(which) {{
  document.getElementById('tab-net').classList.toggle('active', which === 'net');
  document.getElementById('tab-repo').classList.toggle('active', which === 'repo');
  document.getElementById('panel-net').classList.toggle('active', which === 'net');
  document.getElementById('panel-repo').classList.toggle('active', which === 'repo');
}}

function quickProbe(host, proto) {{
  document.getElementById('host-input').value = host;
  document.getElementById('proto-select').value = proto;
  runProbe();
}}

async function runProbe() {{
  const raw = document.getElementById('host-input').value.trim();
  const proto = document.getElementById('proto-select').value;
  if (!raw) return;
  let host = raw, port = proto === 'ssh' ? 22 : 443;
  const clean = raw.replace(/^https?:\/\//, '').split('/')[0];
  if (clean.includes(':')) {{
    const [h, p] = clean.split(':');
    host = h;
    if (!isNaN(Number(p))) port = Number(p);
  }} else {{
    host = clean;
  }}

  const btn = document.getElementById('probe-btn');
  const out = document.getElementById('probe-result');
  btn.disabled = true;
  out.innerHTML = '<div class="card" style="color:var(--muted)">Running live wire probe...</div>';

  try {{
    const res = await fetch(`/api/probe/${{proto}}?host=${{encodeURIComponent(host)}}&port=${{port}}`);
    const data = await res.json();
    if (!res.ok) {{
      out.innerHTML = `<div class="card" style="color:var(--bad)">${{esc(data.error || 'Probe failed')}}</div>`;
      return;
    }}
    const cls = data.pqc_protected ? 'ok' : (data.status === 'hybrid_pqc_draft_only' ? 'warn' : 'bad');
    const headline = data.pqc_protected
      ? 'Traffic Encryption Protected (Hybrid PQC Key Exchange)'
      : (data.middlebox_drop_detected ? 'Firewall / Middlebox is dropping PQC handshakes' : 'Vulnerable — classical key exchange only');

    let certHtml = '';
    let certPill = '';
    if (data.cert_metadata) {{
      const c = data.cert_metadata;
      const bitSuffix = (c.public_key_bits && !String(c.public_key_algorithm).includes(String(c.public_key_bits))) ? ('-' + c.public_key_bits) : '';
      const certIsPq = String(c.public_key_algorithm).toUpperCase().includes('ML-DSA') || String(c.public_key_algorithm).toUpperCase().includes('SLH-DSA');
      certPill = certIsPq
        ? '<span class="pill sev-info">Quantum-Safe Cert</span>'
        : '<span class="pill sev-medium">Classical Cert (RSA/ECC)</span>';
      certHtml = `
        <div class="kv">
          <div class="k">Live Certificate</div>
          <div><strong>${{esc(c.public_key_algorithm)}}${{bitSuffix}}</strong> ${{certPill}} &middot; expires <code>${{esc(c.not_after || 'unknown')}}</code>${{c.expires_after_2030 ? ' <span class="pill sev-critical">Expires &ge; 2030</span>' : ''}}<br><span style="color:var(--muted)">${{esc(c.subject)}} &middot; Issuer: ${{esc(c.issuer)}}</span></div>
        </div>`;
    }}

    const kexPill = data.pqc_protected
      ? '<span class="pill sev-info">Quantum-Safe</span>'
      : '<span class="pill sev-critical">Vulnerable</span>';

    const edgeNote = (proto === 'tls' && data.pqc_protected)
      ? `<div style="margin-top:12px;padding:10px 12px;background:var(--subtle);border:1px solid var(--border);border-radius:6px;font-size:12px;color:var(--muted);">
           <strong>Why did this pass?</strong> Modern hosts/CDNs (Cloudflare, Vercel, AWS, Google, OpenSSL 3.5+, Go 1.24+) enable <code>X25519MLKEM768</code> automatically at the edge. That protects live traffic in transit from being recorded and decrypted later — it does <em>not</em> cover your certificate authority, backend code, JWTs, SSH servers, or crypto wallets. Use the <strong>Codebase / GitHub Repo</strong> tab to audit the rest of your stack.
         </div>`
      : '';

    const badgeUrl = `${{location.origin}}/badge/tls?host=${{encodeURIComponent(host)}}&port=${{port}}`;
    const badgeBlock = proto === 'tls' ? `
      <div class="kv">
        <div class="k">README Badge</div>
        <div>
          <img src="/badge/tls?host=${{encodeURIComponent(host)}}&port=${{port}}" alt="PQC TLS Badge" style="vertical-align:middle;margin-right:8px;" />
          <button class="secondary" onclick="navigator.clipboard.writeText('![PQC TLS](${{badgeUrl}})')">Copy Markdown</button>
        </div>
      </div>` : '';

    out.innerHTML = `
      <div class="card">
        <div class="status-banner ${{cls}}">
          <div><strong>${{esc(headline)}}</strong></div>
          <div><code>${{esc(data.host)}}:${{data.port}}</code> &middot; ${{data.latency_ms}} ms</div>
        </div>
        <div class="kv-list">
          <div class="kv"><div class="k">Protocol</div><div>${{esc(data.negotiated_version || data.protocol.toUpperCase())}}${{data.server_banner ? ` &middot; <code>${{esc(data.server_banner)}}</code>` : ''}}</div></div>
          <div class="kv"><div class="k">Key Exchange</div><div><strong>${{esc(data.negotiated_group_or_kex || 'None')}}</strong> ${{data.negotiated_group_codepoint ? `<code>(${{esc(data.negotiated_group_codepoint)}})</code>` : ''}} ${{kexPill}}</div></div>
          ${{certHtml}}
          <div class="kv"><div class="k">Middlebox Check</div><div>${{data.middlebox_drop_detected ? '<strong style="color:var(--bad)">Failed — >1.2 KB PQC ClientHello dropped</strong>' : 'Clean — no packet drop detected'}}</div></div>
          <div class="kv"><div class="k">Diagnosis</div><div>${{fmtInlineCode(data.diagnosis)}}</div></div>
          <div class="kv"><div class="k">Next Step</div><div>${{fmtInlineCode(data.recommendation)}}</div></div>
          ${{badgeBlock}}
        </div>
        ${{edgeNote}}
      </div>`;
  }} catch (e) {{
    out.innerHTML = `<div class="card" style="color:var(--bad)">Request failed: ${{esc(e.message)}}</div>`;
  }} finally {{
    btn.disabled = false;
  }}
}}

async function runScan() {{
  const target = document.getElementById('repo-input').value.trim();
  const mandate = document.getElementById('mandate-select').value;
  if (!target) return;

  const btn = document.getElementById('scan-btn');
  const out = document.getElementById('scan-result');
  btn.disabled = true;
  out.innerHTML = '<div class="card" style="color:var(--muted)">Scanning repository...</div>';

  try {{
    const res = await fetch('/api/scan', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ target, mandate }})
    }});
    const data = await res.json();
    if (!res.ok) {{
      out.innerHTML = `<div class="card" style="color:var(--bad)">${{esc(data.error || 'Scan failed')}}</div>`;
      return;
    }}
    const r = data.report;
    const s = r.summary;
    lastReport = r;
    lastCbom = data.cbom;

    const rows = r.findings.slice(0, 100).map(f => `
      <tr>
        <td><span class="pill sev-${{f.severity}}">${{esc(f.severity.toUpperCase())}}</span></td>
        <td><strong>${{esc(f.algorithm)}}</strong>${{f.key_bits ? '-' + f.key_bits : ''}}</td>
        <td><code>${{esc(f.file_path)}}${{f.line ? ':' + f.line : ''}}</code></td>
        <td>${{esc(f.symbol_or_context)}}<div style="color:var(--muted);font-size:12px;">Fix: ${{esc(f.recommended_replacement)}}</div></td>
      </tr>
    `).join('') || '<tr><td colspan="4" style="color:var(--ok)">No quantum-vulnerable assets found.</td></tr>';

    const fixHtml = (data.fixes && data.fixes.length) ? `
      <h3 style="font-size:14px;margin:20px 0 8px;">Auto-Fix Config Diffs (${{data.fixes.length}} file(s))</h3>
      ${{data.fixes.map(fx => `<div style="margin-bottom:10px;"><div style="font-size:12px;color:var(--muted);">${{esc(fx.summary)}}</div><pre><code>${{esc(fx.unified_diff)}}</code></pre></div>`).join('')}}
    ` : '';

    out.innerHTML = `
      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:14px;">
          <div><strong>${{esc(r.target)}}</strong> <span style="color:var(--muted);font-size:12px;">(${{r.files_scanned}} files in ${{r.scan_duration_ms}} ms)</span></div>
          <div style="display:flex;gap:8px;">
            <button class="secondary" onclick="downloadObj(lastCbom,'pqradar-cbom-1.6.json')">Export CBOM 1.6</button>
            <button class="secondary" onclick="downloadObj(lastReport,'pqradar-report.json')">Export JSON</button>
          </div>
        </div>
        <div class="metrics">
          <div class="metric"><div class="ml">Grade</div><div class="mv">${{esc(s.grade)}} (${{s.readiness_score}}/100)</div></div>
          <div class="metric"><div class="ml">HNDL Risk</div><div class="mv">${{s.hndl_risk_score}}/100</div></div>
          <div class="metric"><div class="ml">Crypto-Agility</div><div class="mv">${{s.crypto_agility_score}}/100</div></div>
          <div class="metric"><div class="ml">Vulnerable / Safe</div><div class="mv">${{s.vulnerable_assets}} / ${{s.quantum_safe_assets}}</div></div>
        </div>
        <div class="status-banner ${{s.mosca.overdue ? 'bad' : 'ok'}}">
          <div>${{esc(s.mosca.verdict)}}</div>
        </div>
        <div style="overflow-x:auto;">
          <table>
            <thead><tr><th>Severity</th><th>Algorithm</th><th>Location</th><th>Details</th></tr></thead>
            <tbody>${{rows}}</tbody>
          </table>
        </div>
        ${{fixHtml}}
      </div>`;
  }} catch (e) {{
    out.innerHTML = `<div class="card" style="color:var(--bad)">Scan failed: ${{esc(e.message)}}</div>`;
  }} finally {{
    btn.disabled = false;
  }}
}}

function downloadObj(obj, filename) {{
  const blob = new Blob([JSON.stringify(obj, null, 2)], {{ type: 'application/json' }});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
}}

fetch('https://api.github.com/repos/regitxx/pqradar')
  .then(r => r.ok ? r.json() : null)
  .then(d => {{
    if (d && typeof d.stargazers_count === 'number') {{
      const el = document.getElementById('gh-stars');
      el.textContent = d.stargazers_count.toLocaleString();
      el.style.display = 'inline';
    }}
  }})
  .catch(() => {{}});

let lbEntries = [];
function renderLb(entries) {{
  const body = document.getElementById('lb-body');
  if (!entries.length) {{
    body.innerHTML = '<tr><td colspan="5" style="color:var(--muted);">No sites match this filter.</td></tr>';
    return;
  }}
  body.innerHTML = entries.map(e => {{
    const pill = e.pqc_protected
      ? '<span class="pill sev-info">PQC Ready</span>'
      : (e.status === 'legacytls' ? '<span class="pill sev-critical">Legacy TLS 1.2</span>' : '<span class="pill sev-critical">Classical Only</span>');
    const kex = e.kex ? `<code>${{esc(e.kex)}}</code>` : (e.tls_version ? `<code>${{esc(e.tls_version)}}</code>` : '<span style="color:var(--muted);">none</span>');
    return `<tr>
      <td><strong>${{esc(e.host)}}</strong></td>
      <td style="color:var(--muted);">${{esc(e.category)}}</td>
      <td>${{pill}}</td>
      <td>${{kex}}</td>
      <td style="text-align:right;"><button class="secondary" onclick="window.scrollTo({{top:0,behavior:'smooth'}});quickProbe('${{esc(e.host)}}','tls')">Re-check</button></td>
    </tr>`;
  }}).join('');
}}
function filterLb(cat) {{
  if (cat === 'all') renderLb(lbEntries);
  else if (cat === 'vuln') renderLb(lbEntries.filter(e => !e.pqc_protected));
  else renderLb(lbEntries.filter(e => e.category === cat));
}}
fetch('/api/leaderboard')
  .then(r => r.json())
  .then(d => {{
    lbEntries = d.entries || [];
    document.getElementById('lb-summary').innerHTML =
      `Live TLS 1.3 wire check across ${{d.total}} major sites: <strong style="color:var(--bad);">${{d.vulnerable}} still exposed</strong> · <strong style="color:var(--ok);">${{d.pqc_ready}} PQC ready</strong> (refreshes every 15 min).`;
    renderLb(lbEntries);
  }})
  .catch(() => {{
    document.getElementById('lb-body').innerHTML = '<tr><td colspan="5" style="color:var(--muted);">Live index unavailable — use the checker above to probe any site directly.</td></tr>';
  }});
</script>
</body>
</html>
"##,
        version = env!("CARGO_PKG_VERSION"),
        repo_placeholder = repo_placeholder
    )
}
