use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct ParsedJwk {
    pub algorithm: String,
    pub key_bits: Option<u32>,
    pub detail: String,
}

/// Parse a JWK or JWKS JSON document into cryptographic key descriptors.
pub fn parse_jwk_json(text: &str) -> Vec<ParsedJwk> {
    let Ok(val) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();

    if let Some(keys) = val.get("keys").and_then(|k| k.as_array()) {
        for key in keys {
            if let Some(p) = parse_single_jwk(key) {
                out.push(p);
            }
        }
    } else if val.get("kty").is_some() {
        if let Some(p) = parse_single_jwk(&val) {
            out.push(p);
        }
    }

    out
}

fn parse_single_jwk(obj: &Value) -> Option<ParsedJwk> {
    let kty = obj.get("kty")?.as_str()?;
    let alg = obj.get("alg").and_then(|a| a.as_str());
    let crv = obj.get("crv").and_then(|c| c.as_str());
    let kid = obj.get("kid").and_then(|k| k.as_str()).unwrap_or("unnamed");

    match kty {
        "RSA" => {
            let bits = obj.get("n").and_then(|n| n.as_str()).and_then(|n_b64| {
                URL_SAFE_NO_PAD
                    .decode(n_b64)
                    .ok()
                    .map(|bytes| (bytes.len() as u32) * 8)
            });
            let algo = if bits.map(|b| b <= 1024).unwrap_or(false) {
                "RSA-1024"
            } else if let Some(a) = alg {
                a
            } else {
                "RSA"
            };
            Some(ParsedJwk {
                algorithm: algo.to_string(),
                key_bits: bits,
                detail: format!(
                    "JWK kid='{kid}' kty=RSA alg={} bits={}",
                    alg.unwrap_or("unspecified"),
                    bits.map(|b| b.to_string()).unwrap_or_else(|| "unknown".into())
                ),
            })
        }
        "EC" => {
            let (algo, bits) = match crv.unwrap_or("") {
                "P-256" => ("ECDSA-P256", Some(256)),
                "P-384" => ("ECDSA-P384", Some(384)),
                "P-521" => ("ECDSA-P521", Some(521)),
                "secp256k1" => ("secp256k1", Some(256)),
                _ => ("ECDSA", None),
            };
            Some(ParsedJwk {
                algorithm: algo.to_string(),
                key_bits: bits,
                detail: format!(
                    "JWK kid='{kid}' kty=EC crv={} alg={}",
                    crv.unwrap_or("unknown"),
                    alg.unwrap_or("unspecified")
                ),
            })
        }
        "OKP" => {
            let (algo, bits) = match crv.unwrap_or("") {
                "Ed25519" => ("Ed25519", Some(256)),
                "Ed448" => ("Ed448", Some(448)),
                "X25519" => ("X25519", Some(256)),
                "X448" => ("X448", Some(448)),
                _ => ("Ed25519", None),
            };
            Some(ParsedJwk {
                algorithm: algo.to_string(),
                key_bits: bits,
                detail: format!(
                    "JWK kid='{kid}' kty=OKP crv={} alg={}",
                    crv.unwrap_or("unknown"),
                    alg.unwrap_or("unspecified")
                ),
            })
        }
        "AKP" => {
            // RFC draft Algorithm Key Pair for ML-DSA / SLH-DSA JWKs
            let algo = alg.unwrap_or("ML-DSA");
            Some(ParsedJwk {
                algorithm: algo.to_string(),
                key_bits: None,
                detail: format!("Post-quantum JWK kid='{kid}' kty=AKP alg={algo}"),
            })
        }
        _ => None,
    }
}
