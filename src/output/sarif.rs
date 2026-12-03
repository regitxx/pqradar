use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::model::ScanReport;

/// Export GitHub Code Scanning compatible SARIF 2.1.0 JSON.
pub fn render_sarif(report: &ScanReport) -> Value {
    let mut rules_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut results: Vec<Value> = Vec::new();

    for f in &report.findings {
        // SARIF reports actionable vulnerabilities (skip pure informational positive PQC assets)
        if !f.impact.is_vulnerable() {
            continue;
        }

        rules_map.entry(f.rule_id.clone()).or_insert_with(|| {
            json!({
                "id": f.rule_id,
                "name": f.algorithm,
                "shortDescription": {
                    "text": format!("Quantum-vulnerable cryptography: {}", f.algorithm)
                },
                "fullDescription": {
                    "text": format!("{} — {}. Hash-based fallback: {}", f.nist_ir_8547_status, f.migration_hint, f.hash_fallback_option)
                },
                "defaultConfiguration": {
                    "level": f.severity.sarif_level()
                },
                "properties": {
                    "tags": ["security", "post-quantum", "cryptography", "cbom", "nist-ir-8547"],
                    "precision": "high"
                }
            })
        });

        let mut region = serde_json::Map::new();
        region.insert("startLine".to_string(), json!(f.line.unwrap_or(1)));
        if let Some(c) = f.column {
            region.insert("startColumn".to_string(), json!(c));
        }

        results.push(json!({
            "ruleId": f.rule_id,
            "level": f.severity.sarif_level(),
            "message": {
                "text": format!(
                    "[{}] {} ({}) — {}. Replace with: {}",
                    f.impact.label(),
                    f.algorithm,
                    f.symbol_or_context,
                    f.nist_ir_8547_status,
                    f.recommended_replacement
                )
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f.file_path
                        },
                        "region": Value::Object(region)
                    }
                }
            ],
            "fingerprints": {
                "pqradar/v1": f.id
            }
        }));
    }

    let rules: Vec<Value> = rules_map.into_values().collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pqradar",
                        "version": report.tool_version,
                        "informationUri": "https://github.com/regitxx/pqradar",
                        "rules": rules
                    }
                },
                "results": results
            }
        ]
    })
}
