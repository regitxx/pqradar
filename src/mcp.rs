use std::io::{self, BufRead, Write};

use serde_json::{Value, json};

use crate::fixer::generate_fixes;
use crate::model::{Mandate, ScanConfig};
use crate::net::ssh_probe::probe_ssh_endpoint;
use crate::net::tls_probe::probe_tls_endpoint;
use crate::output::cbom::render_cyclonedx_cbom;
use crate::scanners::run_scan;

/// Run a standards-compliant Model Context Protocol (MCP) JSON-RPC 2.0 stdio server
/// so AI coding agents can invoke PQC scanning, CBOM generation, and TLS/SSH probing natively.
pub fn run_mcp_stdio_server() -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = line_res.map_err(|e| format!("MCP stdin read error: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = handle_mcp_request_line(trimmed) {
            let serialized = serde_json::to_string(&resp).map_err(|e| e.to_string())?;
            writeln!(out, "{serialized}").map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Pure function processing a single JSON-RPC 2.0 MCP message (easily unit-testable!).
pub fn handle_mcp_request_line(raw: &str) -> Option<Value> {
    let req: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(e) => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("Parse error: {e}") }
            }));
        }
    };

    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(Value::Null);

    // Notifications without id require no response
    if id.is_none() && method.starts_with("notifications/") {
        return None;
    }

    let id_val = id.unwrap_or(Value::Null);

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {
                "tools": {}
            },
            "serverInfo": {
                "name": "pqradar",
                "version": env!("CARGO_PKG_VERSION")
            }
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({
            "tools": [
                {
                    "name": "scan_path",
                    "description": "Scan a local repository, file, certificate, or infrastructure folder for Post-Quantum Cryptography (PQC) vulnerabilities, HNDL exposure, Mosca's Theorem risk, and concrete migration recipes.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string", "description": "Directory or file path to scan" },
                            "mandate": { "type": "string", "enum": ["nist-ir-8547", "cnsa-2.0", "web3-pq", "all"] },
                            "shelf_life_years": { "type": "integer", "default": 7 },
                            "migration_years": { "type": "integer", "default": 2 },
                            "threat_horizon_years": { "type": "integer", "default": 5 }
                        },
                        "required": ["path"]
                    }
                },
                {
                    "name": "generate_cbom",
                    "description": "Generate a schema-valid CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON for a repository.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string", "description": "Directory or file path to inventory" },
                            "mandate": { "type": "string", "enum": ["nist-ir-8547", "cnsa-2.0", "web3-pq", "all"] }
                        },
                        "required": ["path"]
                    }
                },
                {
                    "name": "probe_tls",
                    "description": "Probe a live TLS endpoint over raw TCP for NIST FIPS 203 X25519MLKEM768 (0x11EC) hybrid key exchange and middlebox ClientHello drop interference.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "host": { "type": "string", "description": "Hostname or IP address" },
                            "port": { "type": "integer", "default": 443 },
                            "timeout_secs": { "type": "integer", "default": 5 }
                        },
                        "required": ["host"]
                    }
                },
                {
                    "name": "probe_ssh",
                    "description": "Probe a live SSH-2.0 server over raw TCP for mlkem768x25519-sha256 and sntrup761x25519 post-quantum hybrid key exchange.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "host": { "type": "string", "description": "Hostname or IP address" },
                            "port": { "type": "integer", "default": 22 },
                            "timeout_secs": { "type": "integer", "default": 5 }
                        },
                        "required": ["host"]
                    }
                },
                {
                    "name": "generate_fixes",
                    "description": "Generate deterministic PQC unified diff patches for Nginx, OpenSSH, Go go.mod, Dockerfiles, and Terraform TLS policies.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string", "description": "Directory or file path to generate patches for" },
                            "apply": { "type": "boolean", "default": false }
                        },
                        "required": ["path"]
                    }
                }
            ]
        })),
        "tools/call" => dispatch_tool_call(&params),
        _ => Err((-32601, format!("Method not found: {method}"))),
    };

    match result {
        Ok(res) => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": res
        })),
        Err((code, msg)) => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "error": { "code": code, "message": msg }
        })),
    }
}

fn dispatch_tool_call(params: &Value) -> Result<Value, (i32, String)> {
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or((-32602, "Missing tool name".to_string()))?;
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let payload_json = match name {
        "scan_path" => {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or((-32602, "Missing required argument `path`".to_string()))?;
            let mandate = args
                .get("mandate")
                .and_then(|v| v.as_str())
                .and_then(Mandate::from_str_opt)
                .unwrap_or(Mandate::NistIr8547);
            let cfg = ScanConfig {
                target: path.to_string(),
                mandate,
                shelf_life_years: args
                    .get("shelf_life_years")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(7) as u32,
                migration_years: args
                    .get("migration_years")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(2) as u32,
                threat_horizon_years: args
                    .get("threat_horizon_years")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(5) as u32,
                ..ScanConfig::default()
            };
            let report = run_scan(&cfg).map_err(|e| (-32000, e))?;
            serde_json::to_string_pretty(&report).map_err(|e| (-32000, e.to_string()))?
        }
        "generate_cbom" => {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or((-32602, "Missing required argument `path`".to_string()))?;
            let mandate = args
                .get("mandate")
                .and_then(|v| v.as_str())
                .and_then(Mandate::from_str_opt)
                .unwrap_or(Mandate::NistIr8547);
            let cfg = ScanConfig {
                target: path.to_string(),
                mandate,
                ..ScanConfig::default()
            };
            let report = run_scan(&cfg).map_err(|e| (-32000, e))?;
            let cbom = render_cyclonedx_cbom(&report);
            serde_json::to_string_pretty(&cbom).map_err(|e| (-32000, e.to_string()))?
        }
        "probe_tls" => {
            let host = args
                .get("host")
                .and_then(|v| v.as_str())
                .ok_or((-32602, "Missing required argument `host`".to_string()))?;
            let port = args.get("port").and_then(|v| v.as_u64()).unwrap_or(443) as u16;
            let timeout = args
                .get("timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(5);
            let res = probe_tls_endpoint(host, port, timeout);
            serde_json::to_string_pretty(&res).map_err(|e| (-32000, e.to_string()))?
        }
        "probe_ssh" => {
            let host = args
                .get("host")
                .and_then(|v| v.as_str())
                .ok_or((-32602, "Missing required argument `host`".to_string()))?;
            let port = args.get("port").and_then(|v| v.as_u64()).unwrap_or(22) as u16;
            let timeout = args
                .get("timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(5);
            let res = probe_ssh_endpoint(host, port, timeout);
            serde_json::to_string_pretty(&res).map_err(|e| (-32000, e.to_string()))?
        }
        "generate_fixes" => {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or((-32602, "Missing required argument `path`".to_string()))?;
            let apply = args.get("apply").and_then(|v| v.as_bool()).unwrap_or(false);
            let patches = generate_fixes(path, apply).map_err(|e| (-32000, e))?;
            serde_json::to_string_pretty(&patches).map_err(|e| (-32000, e.to_string()))?
        }
        _ => return Err((-32602, format!("Unknown tool: {name}"))),
    };

    Ok(json!({
        "content": [
            {
                "type": "text",
                "text": payload_json
            }
        ]
    }))
}
