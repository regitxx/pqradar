use std::collections::HashSet;

use crate::catalog::lookup_algo;
use crate::model::{Finding, PrimitiveKind, ScanLayer, Severity};
use crate::parsers::lexer::{CallExpr, ImportRecord, ParsedSource, PathRef, SourceLang, parse_source};
use crate::util::{finding_id, line_snippet};

/// Helper to emit a standardized Finding from an AST match.
#[allow(clippy::too_many_arguments)]
fn make_finding(
    rule_id: &str,
    algo_key: &str,
    key_bits: Option<u32>,
    primitive_override: Option<PrimitiveKind>,
    layer: ScanLayer,
    rel_path: &str,
    line: usize,
    col: usize,
    lang: SourceLang,
    context: String,
    source: &str,
    in_test_code: bool,
) -> Finding {
    let spec = lookup_algo(algo_key);
    let primitive = primitive_override.unwrap_or(spec.primitive);
    let mut severity = spec.default_severity;
    if in_test_code && severity > Severity::Low {
        severity = Severity::Low;
    }
    let hndl_exposed = !in_test_code
        && spec.impact.is_shor_or_broken()
        && (primitive.is_hndl_confidentiality() || algo_key.eq_ignore_ascii_case("RSA"));

    Finding {
        id: finding_id(rule_id, rel_path, Some(line), spec.canonical_name),
        rule_id: rule_id.to_string(),
        algorithm: spec.canonical_name.to_string(),
        oid: spec.oid.map(|s| s.to_string()),
        key_bits,
        primitive,
        layer,
        impact: spec.impact,
        severity,
        nist_quantum_security_level: spec.nist_quantum_security_level,
        file_path: rel_path.to_string(),
        line: Some(line),
        column: Some(col),
        language: Some(lang.name().to_string()),
        symbol_or_context: context,
        code_snippet: line_snippet(source, line),
        in_test_code,
        hndl_exposed,
        nist_ir_8547_status: spec.nist_ir_8547_status.to_string(),
        cnsa_2_0_status: spec.cnsa_2_0_status.to_string(),
        recommended_replacement: spec.recommended_replacement.to_string(),
        hash_fallback_option: spec.hash_fallback_option.to_string(),
        migration_hint: spec.migration_hint.to_string(),
        cert_metadata: None,
    }
}

/// Analyze source code via AST-level lexing, import-alias resolution, and balanced call-expression matching.
/// Comments and non-crypto log strings are structurally ignored to eliminate regex false positives.
pub fn scan_source_file(
    rel_path: &str,
    source: &str,
    lang: SourceLang,
    file_is_test: bool,
) -> Vec<Finding> {
    let parsed = parse_source(source, lang);
    let mut findings = Vec::new();
    let mut seen: HashSet<(usize, String, String)> = HashSet::new();

    let mut push_unique = |f: Finding| {
        let key = (f.line.unwrap_or(0), f.algorithm.clone(), f.rule_id.clone());
        if seen.insert(key) {
            findings.push(f);
        }
    };

    // 1. Inspect Call Expressions (highest precision: captures exact algorithms, curves, key sizes, JWT algs)
    for call in &parsed.calls {
        let in_test = file_is_test || call.in_test_scope;
        for f in analyze_call(call, &parsed, rel_path, source, in_test) {
            push_unique(f);
        }
    }

    // 2. Inspect Qualified Path / Type / Constant References (catches C constants, Rust types, Solidity precompiles, PQC types)
    for pref in &parsed.paths {
        let in_test = file_is_test || pref.in_test_scope;
        for f in analyze_path_ref(pref, &parsed, rel_path, source, in_test) {
            push_unique(f);
        }
    }

    // 3. Inspect Crypto Imports that may not have direct call matches (e.g. type-only / library wiring)
    for imp in &parsed.imports {
        for f in analyze_import(imp, lang, rel_path, source, file_is_test) {
            push_unique(f);
        }
    }

    findings
}

fn infer_key_bits(call: &CallExpr) -> Option<u32> {
    for &n in &call.int_args {
        if matches!(n, 128 | 192 | 256 | 384 | 512 | 521 | 768 | 1024 | 2048 | 3072 | 4096 | 8192) {
            return Some(n);
        }
    }
    None
}

fn analyze_call(
    call: &CallExpr,
    parsed: &ParsedSource,
    rel_path: &str,
    source: &str,
    in_test: bool,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let lang = parsed.lang;
    let resolved_lower = call.resolved_callee.to_ascii_lowercase();
    let callee_lower = call.callee.to_ascii_lowercase();

    // Ignore obvious logging/formatting calls so strings like `console.log("RSA")` NEVER trigger!
    if is_logging_or_print_call(&callee_lower) {
        return out;
    }

    let layer = if lang == SourceLang::Solidity {
        ScanLayer::Web3Contract
    } else {
        ScanLayer::SourceCode
    };

    // --- A. Language-specific high-precision call rules ---

    // 1. RSA key generation / signing / encryption across Python, JS/TS, Go, Rust, Java, C/C++, C#
    if resolved_lower.contains("rsa.generate_private_key")
        || resolved_lower.contains("rsa.generatekey")
        || resolved_lower.contains("rsa.generate")
        || resolved_lower.contains("rsaprivatekey::new")
        || resolved_lower.contains("rsa_generate_key")
        || resolved_lower.contains("rsa.newkeys")
        || resolved_lower.contains("rsa.create")
        || resolved_lower.contains("rsacryptoserviceprovider")
        || resolved_lower.contains("rsa_sign")
        || resolved_lower.contains("rsa_public_encrypt")
    {
        let bits = infer_key_bits(call);
        let algo = if bits.map(|b| b <= 1024).unwrap_or(false) {
            "RSA-1024"
        } else {
            "RSA"
        };
        out.push(make_finding(
            "PQR-CODE-RSA",
            algo,
            bits,
            None,
            layer,
            rel_path,
            call.line,
            call.col,
            lang,
            format!("Call `{}`", call.resolved_callee),
            source,
            in_test,
        ));
    }

    // 2. Node.js `crypto.generateKeyPair` / `generateKeyPairSync` / WebCrypto `subtle.generateKey`
    if resolved_lower.contains("generatekeypair")
        || resolved_lower.contains("subtle.generatekey")
        || resolved_lower.contains("subtle.importkey")
        || resolved_lower.contains("subtle.sign")
        || resolved_lower.contains("subtle.derivebits")
    {
        let bits = infer_key_bits(call);
        let joined_args = call.args.join(" ").to_ascii_lowercase();
        let first_str = call
            .string_args
            .first()
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();

        if first_str == "rsa"
            || first_str == "rsa-pss"
            || joined_args.contains("rsassa-pkcs1-v1_5")
            || joined_args.contains("rsa-oaep")
            || joined_args.contains("rsa-pss")
        {
            let algo = if joined_args.contains("rsa-oaep") {
                "RSA-OAEP"
            } else if bits.map(|b| b <= 1024).unwrap_or(false) {
                "RSA-1024"
            } else {
                "RSA"
            };
            out.push(make_finding(
                "PQR-CODE-KEYGEN-RSA",
                algo,
                bits,
                None,
                layer,
                rel_path,
                call.line,
                call.col,
                lang,
                format!("Key generation `{}`", call.resolved_callee),
                source,
                in_test,
            ));
        } else if first_str == "ec" || joined_args.contains("\"ecdsa\"") || joined_args.contains("'ecdsa'")
        {
            let algo = if joined_args.contains("secp256k1") {
                "secp256k1"
            } else if joined_args.contains("p-384") || joined_args.contains("secp384r1") {
                "ECDSA-P384"
            } else {
                "ECDSA"
            };
            out.push(make_finding(
                "PQR-CODE-KEYGEN-EC",
                algo,
                bits.or(Some(256)),
                Some(PrimitiveKind::Signature),
                layer,
                rel_path,
                call.line,
                call.col,
                lang,
                format!("EC key generation `{}`", call.resolved_callee),
                source,
                in_test,
            ));
        } else if first_str == "ed25519" || first_str == "ed448" || joined_args.contains("\"ed25519\"")
        {
            out.push(make_finding(
                "PQR-CODE-KEYGEN-ED",
                "Ed25519",
                Some(256),
                Some(PrimitiveKind::Signature),
                layer,
                rel_path,
                call.line,
                call.col,
                lang,
                format!("EdDSA key generation `{}`", call.resolved_callee),
                source,
                in_test,
            ));
        } else if first_str == "x25519"
            || first_str == "x448"
            || first_str == "dh"
            || joined_args.contains("\"ecdh\"")
        {
            let algo = if first_str == "x25519" {
                "X25519"
            } else if first_str == "dh" {
                "DH"
            } else {
                "ECDH"
            };
            out.push(make_finding(
                "PQR-CODE-KEYGEN-KEX",
                algo,
                Some(256),
                Some(PrimitiveKind::KeyAgree),
                layer,
                rel_path,
                call.line,
                call.col,
                lang,
                format!("Key agreement generation `{}`", call.resolved_callee),
                source,
                in_test,
            ));
        } else if first_str == "dsa" {
            out.push(make_finding(
                "PQR-CODE-KEYGEN-DSA",
                "DSA",
                bits,
                Some(PrimitiveKind::Signature),
                layer,
                rel_path,
                call.line,
                call.col,
                lang,
                format!("Legacy DSA key generation `{}`", call.resolved_callee),
                source,
                in_test,
            ));
        }
    }

    // 3. Java / Kotlin JCA: `KeyPairGenerator.getInstance("RSA")`, `Signature.getInstance("SHA256withECDSA")`, `Cipher.getInstance(...)`, `KeyAgreement.getInstance("ECDH")`
    if resolved_lower.contains("keypairgenerator.getinstance")
        || resolved_lower.contains("signature.getinstance")
        || resolved_lower.contains("keyagreement.getinstance")
        || resolved_lower.contains("cipher.getinstance")
        || resolved_lower.contains("messagedigest.getinstance")
    {
        for s in &call.string_args {
            if let Some((algo, prim)) = match_jca_algorithm_string(s) {
                out.push(make_finding(
                    "PQR-CODE-JCA",
                    algo,
                    infer_key_bits(call),
                    prim,
                    layer,
                    rel_path,
                    call.line,
                    call.col,
                    lang,
                    format!("JCA `{}`(\"{s}\")", call.callee),
                    source,
                    in_test,
                ));
            }
        }
    }

    // 4. ECDSA / ECDH / Ed25519 / X25519 calls (Python cryptography, Go stdlib, Rust crates, C OpenSSL, C#, Swift)
    if resolved_lower.contains("ec.generate_private_key")
        || resolved_lower.contains("ecdsa.generatekey")
        || resolved_lower.contains("ecdsa.sign")
        || resolved_lower.contains("ecdsa.verify")
        || resolved_lower.contains("ecdsa.create")
        || resolved_lower.contains("p256::ecdsa")
        || resolved_lower.contains("p384::ecdsa")
        || resolved_lower.contains("ec_key_new_by_curve_name")
        || resolved_lower.contains("signingkey.generate")
    {
        let joined = call.args.join(" ").to_ascii_lowercase();
        let algo = if joined.contains("secp256k1") {
            "secp256k1"
        } else if joined.contains("384") {
            "ECDSA-P384"
        } else {
            "ECDSA"
        };
        out.push(make_finding(
            "PQR-CODE-ECDSA",
            algo,
            Some(if joined.contains("384") { 384 } else { 256 }),
            Some(PrimitiveKind::Signature),
            layer,
            rel_path,
            call.line,
            call.col,
            lang,
            format!("ECDSA operation `{}`", call.resolved_callee),
            source,
            in_test,
        ));
    }

    if resolved_lower.contains("ed25519.generatekey")
        || resolved_lower.contains("ed25519privatekey.generate")
        || resolved_lower.contains("ed25519keypair::")
        || resolved_lower.contains("ed25519_dalek")
        || resolved_lower.contains("ed25519.sign")
        || resolved_lower.contains("curve25519.signing")
    {
        out.push(make_finding(
            "PQR-CODE-ED25519",
            "Ed25519",
            Some(256),
            Some(PrimitiveKind::Signature),
            layer,
            rel_path,
            call.line,
            call.col,
            lang,
            format!("Ed25519 operation `{}`", call.resolved_callee),
            source,
            in_test,
        ));
    }

    if resolved_lower.contains("x25519privatekey.generate")
        || resolved_lower.contains("ecdh.x25519")
        || resolved_lower.contains("ecdh.p256")
        || resolved_lower.contains("ecdh.p384")
        || resolved_lower.contains("x25519_dalek")
        || resolved_lower.contains("createecdh")
        || resolved_lower.contains("creatediffiehellman")
        || resolved_lower.contains("dh.generate_parameters")
        || resolved_lower.contains("curve25519.keyagreement")
    {
        let algo = if resolved_lower.contains("x25519") {
            "X25519"
        } else if resolved_lower.contains("diffiehellman") || resolved_lower.contains("dh.") {
            "DH"
        } else {
            "ECDH"
        };
        out.push(make_finding(
            "PQR-CODE-KEX",
            algo,
            Some(256),
            Some(PrimitiveKind::KeyAgree),
            layer,
            rel_path,
            call.line,
            call.col,
            lang,
            format!("Classical key exchange `{}`", call.resolved_callee),
            source,
            in_test,
        ));
    }

    // 5. JWT signing/verification with asymmetric algorithms (`RS256`, `ES256`, `PS256`, `EdDSA`)
    if resolved_lower.contains("jwt.sign")
        || resolved_lower.contains("jwt.encode")
        || resolved_lower.contains("jwt.verify")
        || resolved_lower.contains("jwt.decode")
        || resolved_lower.contains("signjwt")
        || resolved_lower.contains("setprotectedheader")
        || resolved_lower.contains("jwt.newWithClaims".to_ascii_lowercase().as_str())
    {
        for s in &call.string_args {
            match s.as_str() {
                "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
                    out.push(make_finding(
                        "PQR-CODE-JWT-RSA",
                        s,
                        None,
                        Some(PrimitiveKind::Signature),
                        layer,
                        rel_path,
                        call.line,
                        call.col,
                        lang,
                        format!("JWT RSA signature `{}` (alg={s})", call.callee),
                        source,
                        in_test,
                    ));
                }
                "ES256" | "ES384" | "ES512" | "ES256K" => {
                    let algo = if s == "ES256K" { "secp256k1" } else { s };
                    out.push(make_finding(
                        "PQR-CODE-JWT-ECDSA",
                        algo,
                        None,
                        Some(PrimitiveKind::Signature),
                        layer,
                        rel_path,
                        call.line,
                        call.col,
                        lang,
                        format!("JWT ECDSA signature `{}` (alg={s})", call.callee),
                        source,
                        in_test,
                    ));
                }
                "EdDSA" => {
                    out.push(make_finding(
                        "PQR-CODE-JWT-EDDSA",
                        "Ed25519",
                        Some(256),
                        Some(PrimitiveKind::Signature),
                        layer,
                        rel_path,
                        call.line,
                        call.col,
                        lang,
                        format!("JWT EdDSA signature `{}`", call.callee),
                        source,
                        in_test,
                    ));
                }
                _ => {}
            }
        }
    }

    // 6. Web3 / Blockchain Cryptography (Solidity, ethers, viem, web3, k256, secp256k1, BLS12-381, KZG, Groth16)
    if callee_lower == "ecrecover"
        || resolved_lower.contains("ecdsa.recover")
        || resolved_lower.contains("ecdsa.tryrecover")
        || resolved_lower.contains("signaturechecker.isvalidsignaturenow")
        || resolved_lower.contains("k256::ecdsa")
        || resolved_lower.contains("secp256k1::")
        || resolved_lower.contains("secp256k1.sign")
        || resolved_lower.contains("secp256k1.verify")
        || resolved_lower.contains("wallet.createrandom")
        || resolved_lower.contains("privatetokey")
        || resolved_lower.contains("privatetoaddress")
        || resolved_lower.contains("privatekeytoaccount")
        || resolved_lower.contains("account.from_key")
        || resolved_lower.contains("account.sign_message")
    {
        out.push(make_finding(
            "PQR-WEB3-SECP256K1",
            "secp256k1",
            Some(256),
            Some(PrimitiveKind::Signature),
            ScanLayer::Web3Contract,
            rel_path,
            call.line,
            call.col,
            lang,
            format!("Web3 secp256k1/ECDSA call `{}`", call.resolved_callee),
            source,
            in_test,
        ));
    }

    if resolved_lower.contains("bls12_381")
        || resolved_lower.contains("blst::")
        || resolved_lower.contains("bn254")
        || resolved_lower.contains("ecpairing")
        || resolved_lower.contains("groth16::")
        || resolved_lower.contains("verifykzgproof")
        || resolved_lower.contains("kzg::")
    {
        let algo = if resolved_lower.contains("kzg") {
            "KZG"
        } else if resolved_lower.contains("groth16") {
            "GROTH16"
        } else if resolved_lower.contains("bn254") || resolved_lower.contains("ecpairing") {
            "BN254"
        } else {
            "BLS12-381"
        };
        out.push(make_finding(
            "PQR-WEB3-PAIRING",
            algo,
            None,
            Some(PrimitiveKind::ZkProof),
            ScanLayer::Web3Contract,
            rel_path,
            call.line,
            call.col,
            lang,
            format!("Pairing/ZK elliptic-curve call `{}`", call.resolved_callee),
            source,
            in_test,
        ));
    }

    // 7. Weak / Classically Broken Hashes & Ciphers (MD5, SHA-1, DES/3DES, RC4, AES-128)
    if resolved_lower.contains("hashlib.md5")
        || resolved_lower.contains("md5.new")
        || resolved_lower.contains("md5.sum")
        || resolved_lower.contains("md5::compute")
        || (resolved_lower.contains("createhash")
            && call.string_args.iter().any(|s| s.eq_ignore_ascii_case("md5")))
    {
        out.push(make_finding(
            "PQR-CODE-BROKEN-HASH",
            "MD5",
            Some(128),
            Some(PrimitiveKind::Hash),
            layer,
            rel_path,
            call.line,
            call.col,
            lang,
            format!("Broken MD5 call `{}`", call.resolved_callee),
            source,
            in_test,
        ));
    }

    if resolved_lower.contains("hashlib.sha1")
        || resolved_lower.contains("sha1.new")
        || resolved_lower.contains("sha1.sum")
        || (resolved_lower.contains("createhash")
            && call
                .string_args
                .iter()
                .any(|s| s.eq_ignore_ascii_case("sha1") || s.eq_ignore_ascii_case("sha-1")))
    {
        out.push(make_finding(
            "PQR-CODE-BROKEN-HASH",
            "SHA-1",
            Some(160),
            Some(PrimitiveKind::Hash),
            layer,
            rel_path,
            call.line,
            call.col,
            lang,
            format!("Broken SHA-1 call `{}`", call.resolved_callee),
            source,
            in_test,
        ));
    }

    if resolved_lower.contains("createcipheriv") || resolved_lower.contains("createdecipheriv") {
        for s in &call.string_args {
            let sl = s.to_ascii_lowercase();
            if sl.contains("des") || sl.contains("rc4") {
                out.push(make_finding(
                    "PQR-CODE-BROKEN-CIPHER",
                    if sl.contains("rc4") { "RC4" } else { "3DES" },
                    None,
                    Some(PrimitiveKind::BlockCipher),
                    layer,
                    rel_path,
                    call.line,
                    call.col,
                    lang,
                    format!("Broken cipher `{s}` in `{}`", call.callee),
                    source,
                    in_test,
                ));
            } else if sl.starts_with("aes-128") {
                out.push(make_finding(
                    "PQR-CODE-AES128",
                    "AES-128",
                    Some(128),
                    Some(PrimitiveKind::Ae),
                    layer,
                    rel_path,
                    call.line,
                    call.col,
                    lang,
                    format!("AES-128 cipher `{s}` (Grover-weakened for CNSA 2.0)"),
                    source,
                    in_test,
                ));
            } else if sl.starts_with("aes-256") || sl.contains("chacha20-poly1305") {
                let algo = if sl.contains("chacha20") {
                    "CHACHA20-POLY1305"
                } else {
                    "AES-256-GCM"
                };
                out.push(make_finding(
                    "PQR-CODE-SAFE-SYM",
                    algo,
                    Some(256),
                    Some(PrimitiveKind::Ae),
                    layer,
                    rel_path,
                    call.line,
                    call.col,
                    lang,
                    format!("Quantum-safe symmetric cipher `{s}`"),
                    source,
                    in_test,
                ));
            }
        }
    }

    // 8. Positive PQC Detection (ML-KEM, ML-DSA, SLH-DSA, Falcon, XMSS, LMS, STARK, draft Kyber/Dilithium)
    if resolved_lower.contains("ml_kem")
        || resolved_lower.contains("mlkem")
        || resolved_lower.contains("oqs.keyencapsulation")
        || resolved_lower.contains("oqs_kem_new")
    {
        let joined = format!("{} {}", resolved_lower, call.string_args.join(" ").to_ascii_lowercase());
        let algo = if joined.contains("kyber") {
            "KYBER-DRAFT"
        } else if joined.contains("1024") {
            "ML-KEM-1024"
        } else if joined.contains("512") {
            "ML-KEM-512"
        } else {
            "ML-KEM-768"
        };
        out.push(make_finding(
            "PQR-CODE-PQC-KEM",
            algo,
            None,
            Some(PrimitiveKind::Kem),
            layer,
            rel_path,
            call.line,
            call.col,
            lang,
            format!("PQC KEM call `{}`", call.resolved_callee),
            source,
            in_test,
        ));
    }

    if resolved_lower.contains("ml_dsa")
        || resolved_lower.contains("mldsa")
        || resolved_lower.contains("oqs.signature")
        || resolved_lower.contains("oqs_sig_new")
        || resolved_lower.contains("falcon")
        || resolved_lower.contains("fn_dsa")
    {
        let joined = format!("{} {}", resolved_lower, call.string_args.join(" ").to_ascii_lowercase());
        let algo = if joined.contains("dilithium") {
            "DILITHIUM-DRAFT"
        } else if joined.contains("sphincs") || joined.contains("slh") {
            "SLH-DSA"
        } else if joined.contains("falcon") || joined.contains("fn_dsa") {
            "FALCON"
        } else if joined.contains("87") {
            "ML-DSA-87"
        } else if joined.contains("44") {
            "ML-DSA-44"
        } else {
            "ML-DSA-65"
        };
        out.push(make_finding(
            "PQR-CODE-PQC-SIG",
            algo,
            None,
            Some(PrimitiveKind::Signature),
            layer,
            rel_path,
            call.line,
            call.col,
            lang,
            format!("PQC signature call `{}`", call.resolved_callee),
            source,
            in_test,
        ));
    }

    if resolved_lower.contains("slh_dsa")
        || resolved_lower.contains("slhdsa")
        || resolved_lower.contains("sphincs")
        || resolved_lower.contains("xmss")
        || resolved_lower.contains("lms")
    {
        let algo = if resolved_lower.contains("xmss") {
            "XMSS"
        } else if resolved_lower.contains("lms") {
            "LMS"
        } else {
            "SLH-DSA"
        };
        out.push(make_finding(
            "PQR-CODE-PQC-HASH-SIG",
            algo,
            None,
            Some(PrimitiveKind::Signature),
            layer,
            rel_path,
            call.line,
            call.col,
            lang,
            format!("Hash-based PQC signature `{}`", call.resolved_callee),
            source,
            in_test,
        ));
    }

    // 9. C/C++ OpenSSL EVP_PKEY_CTX_new_id / EVP_PKEY_Q_keygen
    if resolved_lower.contains("evp_pkey_ctx_new_id")
        || resolved_lower.contains("evp_pkey_ctx_new_from_name")
        || resolved_lower.contains("evp_pkey_q_keygen")
    {
        let joined = call.args.join(" ").to_ascii_uppercase();
        if joined.contains("EVP_PKEY_RSA") || joined.contains("\"RSA\"") {
            out.push(make_finding(
                "PQR-CODE-OPENSSL-RSA",
                "RSA",
                infer_key_bits(call),
                None,
                layer,
                rel_path,
                call.line,
                call.col,
                lang,
                format!("OpenSSL EVP RSA `{}`", call.callee),
                source,
                in_test,
            ));
        } else if joined.contains("EVP_PKEY_EC") || joined.contains("\"EC\"") {
            out.push(make_finding(
                "PQR-CODE-OPENSSL-EC",
                "ECDSA",
                None,
                None,
                layer,
                rel_path,
                call.line,
                call.col,
                lang,
                format!("OpenSSL EVP EC `{}`", call.callee),
                source,
                in_test,
            ));
        } else if joined.contains("EVP_PKEY_ED25519") || joined.contains("\"ED25519\"") {
            out.push(make_finding(
                "PQR-CODE-OPENSSL-ED25519",
                "Ed25519",
                Some(256),
                None,
                layer,
                rel_path,
                call.line,
                call.col,
                lang,
                format!("OpenSSL EVP Ed25519 `{}`", call.callee),
                source,
                in_test,
            ));
        } else if joined.contains("EVP_PKEY_X25519") || joined.contains("\"X25519\"") {
            out.push(make_finding(
                "PQR-CODE-OPENSSL-X25519",
                "X25519",
                Some(256),
                Some(PrimitiveKind::KeyAgree),
                layer,
                rel_path,
                call.line,
                call.col,
                lang,
                format!("OpenSSL EVP X25519 `{}`", call.callee),
                source,
                in_test,
            ));
        } else if joined.contains("ML-KEM") || joined.contains("MLKEM") {
            out.push(make_finding(
                "PQR-CODE-OPENSSL-MLKEM",
                "ML-KEM-768",
                None,
                Some(PrimitiveKind::Kem),
                layer,
                rel_path,
                call.line,
                call.col,
                lang,
                format!("OpenSSL 3.5+ ML-KEM `{}`", call.callee),
                source,
                in_test,
            ));
        } else if joined.contains("ML-DSA") || joined.contains("MLDSA") {
            out.push(make_finding(
                "PQR-CODE-OPENSSL-MLDSA",
                "ML-DSA-65",
                None,
                Some(PrimitiveKind::Signature),
                layer,
                rel_path,
                call.line,
                call.col,
                lang,
                format!("OpenSSL 3.5+ ML-DSA `{}`", call.callee),
                source,
                in_test,
            ));
        }
    }

    out
}

fn analyze_path_ref(
    pref: &PathRef,
    parsed: &ParsedSource,
    rel_path: &str,
    source: &str,
    in_test: bool,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let lang = parsed.lang;
    let p = pref.resolved_path.as_str();
    let layer = if lang == SourceLang::Solidity {
        ScanLayer::Web3Contract
    } else {
        ScanLayer::SourceCode
    };

    // Go TLS 1.3 PQC curve constants or classical-only CurvePreferences
    if lang == SourceLang::Go {
        if p.ends_with("X25519MLKEM768") {
            out.push(make_finding(
                "PQR-CODE-GO-PQC-TLS",
                "X25519MLKEM768",
                None,
                Some(PrimitiveKind::Kem),
                layer,
                rel_path,
                pref.line,
                pref.col,
                lang,
                format!("Go TLS PQC hybrid group `{p}`"),
                source,
                in_test,
            ));
        } else if p.ends_with("VersionTLS10") || p.ends_with("VersionTLS11") {
            out.push(make_finding(
                "PQR-CODE-GO-LEGACY-TLS",
                if p.ends_with("10") { "TLS1.0" } else { "TLS1.1" },
                None,
                Some(PrimitiveKind::Protocol),
                layer,
                rel_path,
                pref.line,
                pref.col,
                lang,
                format!("Legacy Go TLS version `{p}`"),
                source,
                in_test,
            ));
        } else if p.ends_with("VersionTLS12") {
            out.push(make_finding(
                "PQR-CODE-GO-TLS12",
                "TLS1.2",
                None,
                Some(PrimitiveKind::Protocol),
                layer,
                rel_path,
                pref.line,
                pref.col,
                lang,
                format!("Go TLS 1.2 reference `{p}`"),
                source,
                in_test,
            ));
        }
    }

    // Rust / C++ explicit crypto types and constants
    if p == "EVP_PKEY_RSA" || p == "NID_secp256k1" || p == "NID_X9_62_prime256v1" {
        let algo = match p {
            "EVP_PKEY_RSA" => "RSA",
            "NID_secp256k1" => "secp256k1",
            _ => "ECDSA-P256",
        };
        out.push(make_finding(
            "PQR-CODE-C-CONST",
            algo,
            None,
            None,
            layer,
            rel_path,
            pref.line,
            pref.col,
            lang,
            format!("OpenSSL constant `{p}`"),
            source,
            in_test,
        ));
    }

    if p.contains("X25519MLKEM768") && lang != SourceLang::Go {
        out.push(make_finding(
            "PQR-CODE-HYBRID-TLS",
            "X25519MLKEM768",
            None,
            Some(PrimitiveKind::Kem),
            layer,
            rel_path,
            pref.line,
            pref.col,
            lang,
            format!("Hybrid PQC symbol `{p}`"),
            source,
            in_test,
        ));
    }

    // Hash-based STARK provers (positive quantum-safe ZK detection)
    let pl = p.to_ascii_lowercase();
    if pl.contains("plonky3") || pl.contains("winterfell") || pl.contains("stwo") {
        out.push(make_finding(
            "PQR-WEB3-STARK",
            "STARK",
            None,
            Some(PrimitiveKind::ZkProof),
            ScanLayer::Web3Contract,
            rel_path,
            pref.line,
            pref.col,
            lang,
            format!("Hash-based PQ-safe STARK prover `{p}`"),
            source,
            in_test,
        ));
    }

    out
}

fn analyze_import(
    imp: &ImportRecord,
    lang: SourceLang,
    rel_path: &str,
    source: &str,
    in_test: bool,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let m = imp.module_path.to_ascii_lowercase();
    let sym = imp
        .imported_symbol
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let full = if sym.is_empty() {
        m.clone()
    } else {
        format!("{m}.{sym}")
    };
    let layer = if lang == SourceLang::Solidity {
        ScanLayer::Web3Contract
    } else {
        ScanLayer::SourceCode
    };

    // High-signal crypto-specific imports (avoid noisy generic `crypto` or `hashlib` imports)
    let matched: Option<(&str, &str, Option<PrimitiveKind>, ScanLayer)> = if full.contains("crypto/rsa")
        || full.contains("asymmetric.rsa")
        || full == "rsa"
        || m == "node-rsa"
        || m == "openssl/rsa.h"
    {
        Some(("PQR-IMP-RSA", "RSA", Some(PrimitiveKind::Signature), layer))
    } else if full.contains("crypto/ecdsa")
        || full.contains("asymmetric.ec")
        || m == "ecdsa"
        || m == "p256"
        || m == "p384"
        || m == "openssl/ecdsa.h"
    {
        Some(("PQR-IMP-ECDSA", "ECDSA", Some(PrimitiveKind::Signature), layer))
    } else if full.contains("crypto/ed25519")
        || full.contains("asymmetric.ed25519")
        || m.starts_with("ed25519_dalek")
        || m.starts_with("ed25519-dalek")
        || m == "@noble/ed25519"
    {
        Some(("PQR-IMP-ED25519", "Ed25519", Some(PrimitiveKind::Signature), layer))
    } else if full.contains("crypto/ecdh")
        || full.contains("asymmetric.x25519")
        || full.contains("asymmetric.dh")
        || m.starts_with("x25519_dalek")
        || m.starts_with("x25519-dalek")
    {
        Some(("PQR-IMP-KEX", "X25519", Some(PrimitiveKind::KeyAgree), layer))
    } else if m == "k256"
        || m.starts_with("k256::")
        || m == "secp256k1"
        || m.starts_with("secp256k1::")
        || m == "@noble/secp256k1"
        || m == "eth_account"
        || m == "ethers"
        || m == "viem"
        || m.contains("openzeppelin/contracts/utils/cryptography/ecdsa")
    {
        Some((
            "PQR-IMP-WEB3-SECP256K1",
            "secp256k1",
            Some(PrimitiveKind::Signature),
            ScanLayer::Web3Contract,
        ))
    } else if m.starts_with("blst")
        || m.starts_with("ark_groth16")
        || m.starts_with("c_kzg")
        || m.starts_with("bls12_381")
    {
        Some((
            "PQR-IMP-WEB3-PAIRING",
            if m.contains("kzg") {
                "KZG"
            } else if m.contains("groth16") {
                "GROTH16"
            } else {
                "BLS12-381"
            },
            Some(PrimitiveKind::ZkProof),
            ScanLayer::Web3Contract,
        ))
    } else if full.contains("crypto/mlkem")
        || m.starts_with("ml_kem")
        || m.contains("@noble/post-quantum/ml-kem")
        || m.contains("circl/kem/mlkem")
    {
        Some(("PQR-IMP-PQC-MLKEM", "ML-KEM-768", Some(PrimitiveKind::Kem), layer))
    } else if m.starts_with("ml_dsa")
        || m.contains("@noble/post-quantum/ml-dsa")
        || m.contains("circl/sign/mldsa")
    {
        Some(("PQR-IMP-PQC-MLDSA", "ML-DSA-65", Some(PrimitiveKind::Signature), layer))
    } else if m.starts_with("slh_dsa")
        || m.contains("@noble/post-quantum/slh-dsa")
        || m.contains("sphincs")
    {
        Some(("PQR-IMP-PQC-SLHDSA", "SLH-DSA", Some(PrimitiveKind::Signature), layer))
    } else {
        None
    };

    if let Some((rule_id, algo, prim, lyr)) = matched {
        out.push(make_finding(
            rule_id,
            algo,
            None,
            prim,
            lyr,
            rel_path,
            imp.line,
            imp.col,
            lang,
            format!("Import `{}`", imp.module_path),
            source,
            in_test,
        ));
    }

    out
}

fn match_jca_algorithm_string(alg: &str) -> Option<(&'static str, Option<PrimitiveKind>)> {
    let u = alg.trim().to_ascii_uppercase();
    if u == "RSA" || u.starts_with("RSA/") || u.ends_with("WITHRSA") || u.contains("RSASSA") {
        let prim = if u.contains("OAEP") || u.starts_with("RSA/") {
            Some(PrimitiveKind::Pke)
        } else {
            Some(PrimitiveKind::Signature)
        };
        return Some(("RSA", prim));
    }
    if u == "EC" || u == "ECDSA" || u.ends_with("WITHECDSA") {
        return Some(("ECDSA", Some(PrimitiveKind::Signature)));
    }
    if u == "ECDH" || u == "XDH" || u == "X25519" || u == "DIFFIEHELLMAN" || u == "DH" {
        return Some((
            if u == "X25519" { "X25519" } else { "ECDH" },
            Some(PrimitiveKind::KeyAgree),
        ));
    }
    if u == "ED25519" || u == "ED448" || u == "EDDSA" {
        return Some(("Ed25519", Some(PrimitiveKind::Signature)));
    }
    if u == "DSA" || u.ends_with("WITHDSA") {
        return Some(("DSA", Some(PrimitiveKind::Signature)));
    }
    if u == "MD5" {
        return Some(("MD5", Some(PrimitiveKind::Hash)));
    }
    if u == "SHA-1" || u == "SHA1" {
        return Some(("SHA-1", Some(PrimitiveKind::Hash)));
    }
    if u.starts_with("DES") || u.contains("DESEDE") || u == "RC4" {
        return Some(("3DES", Some(PrimitiveKind::BlockCipher)));
    }
    if u.starts_with("ML-KEM") {
        return Some(("ML-KEM-768", Some(PrimitiveKind::Kem)));
    }
    if u.starts_with("ML-DSA") {
        return Some(("ML-DSA-65", Some(PrimitiveKind::Signature)));
    }
    if u.starts_with("SLH-DSA") || u.contains("SPHINCS") {
        return Some(("SLH-DSA", Some(PrimitiveKind::Signature)));
    }
    None
}

fn is_logging_or_print_call(callee_lower: &str) -> bool {
    matches!(
        callee_lower,
        "print"
            | "println"
            | "eprintln"
            | "format"
            | "console.log"
            | "console.warn"
            | "console.error"
            | "console.info"
            | "console.debug"
            | "fmt.println"
            | "fmt.printf"
            | "fmt.sprintf"
            | "log.println"
            | "log.printf"
            | "log.info"
            | "log.warn"
            | "log.error"
            | "log.debug"
            | "logger.info"
            | "logger.warn"
            | "logger.error"
            | "logger.debug"
            | "logging.info"
            | "logging.warning"
            | "logging.error"
            | "system.out.println"
    )
}
