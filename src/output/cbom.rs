use serde_json::{Value, json};

use crate::model::{PrimitiveKind, ScanReport};
use crate::util::pseudo_uuid_v4;

/// Export a schema-aligned CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON document.
pub fn render_cyclonedx_cbom(report: &ScanReport) -> Value {
    let serial = format!("urn:uuid:{}", pseudo_uuid_v4(&report.target));

    let components: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let asset_type = match f.primitive {
                PrimitiveKind::Certificate => "certificate",
                PrimitiveKind::KeyMaterial => "related-crypto-material",
                PrimitiveKind::Protocol => "protocol",
                _ => "algorithm",
            };

            let mut crypto_props = serde_json::Map::new();
            crypto_props.insert("assetType".to_string(), json!(asset_type));

            if let Some(ref oid) = f.oid {
                crypto_props.insert("oid".to_string(), json!(oid));
            }

            if asset_type == "algorithm" {
                let mut alg_props = serde_json::Map::new();
                alg_props.insert(
                    "primitive".to_string(),
                    json!(f.primitive.cyclonedx_primitive()),
                );
                if let Some(bits) = f.key_bits {
                    alg_props.insert("parameterSetIdentifier".to_string(), json!(bits.to_string()));
                    alg_props.insert("classicalSecurityLevel".to_string(), json!(classical_security_bits(&f.algorithm, bits)));
                }
                alg_props.insert(
                    "nistQuantumSecurityLevel".to_string(),
                    json!(f.nist_quantum_security_level),
                );
                crypto_props.insert("algorithmProperties".to_string(), Value::Object(alg_props));
            } else if asset_type == "certificate" {
                if let Some(ref cm) = f.cert_metadata {
                    crypto_props.insert(
                        "certificateProperties".to_string(),
                        json!({
                            "subjectName": cm.subject,
                            "issuerName": cm.issuer,
                            "notValidBefore": cm.not_before,
                            "notValidAfter": cm.not_after,
                            "signatureAlgorithmRef": cm.signature_algorithm,
                            "subjectPublicKeyRef": cm.public_key_algorithm,
                        }),
                    );
                }
            } else if asset_type == "related-crypto-material" {
                crypto_props.insert(
                    "relatedCryptoMaterialProperties".to_string(),
                    json!({
                        "type": if f.symbol_or_context.to_ascii_lowercase().contains("private") {
                            "private-key"
                        } else {
                            "public-key"
                        },
                        "size": f.key_bits,
                    }),
                );
            } else if asset_type == "protocol" {
                crypto_props.insert(
                    "protocolProperties".to_string(),
                    json!({
                        "type": "tls",
                        "version": f.algorithm,
                    }),
                );
            }

            let mut occ = serde_json::Map::new();
            occ.insert("location".to_string(), json!(f.file_path));
            if let Some(l) = f.line {
                occ.insert("line".to_string(), json!(l));
            }
            if let Some(ref snippet) = f.code_snippet {
                occ.insert("additionalContext".to_string(), json!(snippet));
            }

            json!({
                "type": "cryptographic-asset",
                "bom-ref": f.id,
                "name": match f.key_bits {
                    Some(bits) => format!("{}-{}", f.algorithm, bits),
                    None => f.algorithm.clone(),
                },
                "description": f.symbol_or_context,
                "cryptoProperties": Value::Object(crypto_props),
                "evidence": {
                    "occurrences": [Value::Object(occ)]
                },
                "properties": [
                    { "name": "pqradar:ruleId", "value": f.rule_id },
                    { "name": "pqradar:quantumImpact", "value": f.impact.label() },
                    { "name": "pqradar:severity", "value": f.severity.label() },
                    { "name": "pqradar:hndlExposed", "value": f.hndl_exposed.to_string() },
                    { "name": "pqradar:nistIr8547Status", "value": f.nist_ir_8547_status },
                    { "name": "pqradar:cnsa20Status", "value": f.cnsa_2_0_status },
                    { "name": "pqradar:recommendedReplacement", "value": f.recommended_replacement },
                    { "name": "pqradar:hashFallbackOption", "value": f.hash_fallback_option },
                ]
            })
        })
        .collect();

    json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": report.generated_at_utc,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": report.tool_name,
                        "version": report.tool_version,
                        "description": "Post-Quantum Cryptography Readiness Scanner & CycloneDX 1.6 CBOM Generator"
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": report.target,
                "properties": [
                    { "name": "pqradar:readinessGrade", "value": report.summary.grade },
                    { "name": "pqradar:readinessScore", "value": report.summary.readiness_score.to_string() },
                    { "name": "pqradar:hndlRiskScore", "value": report.summary.hndl_risk_score.to_string() },
                    { "name": "pqradar:cryptoAgilityScore", "value": report.summary.crypto_agility_score.to_string() },
                    { "name": "pqradar:mandate", "value": report.summary.mandate.display_name() },
                    { "name": "pqradar:moscaOverdue", "value": report.summary.mosca.overdue.to_string() }
                ]
            }
        },
        "components": components
    })
}

fn classical_security_bits(algo: &str, key_bits: u32) -> u32 {
    let u = algo.to_ascii_uppercase();
    if u.contains("RSA") || u.contains("DH") || u.contains("DSA") {
        match key_bits {
            0..=1024 => 80,
            1025..=2048 => 112,
            2049..=3072 => 128,
            _ => 152,
        }
    } else if u.contains("EC") || u.contains("25519") || u.contains("SECP") {
        key_bits / 2
    } else {
        key_bits
    }
}
