use std::collections::{BTreeMap, BTreeSet};

use crate::model::{Finding, MigrationRecipe, QuantumImpact, ScanLayer, Severity};

/// Group findings into prioritized, language-specific, drop-in PQC migration recipes with real before/after snippets.
pub fn build_migration_plan(findings: &[Finding]) -> Vec<MigrationRecipe> {
    let mut buckets: BTreeMap<&'static str, Vec<&Finding>> = BTreeMap::new();

    for f in findings {
        if !f.impact.is_vulnerable() || f.in_test_code {
            continue;
        }
        let key = classify_recipe_bucket(f);
        buckets.entry(key).or_default().push(f);
    }

    let mut recipes = Vec::new();
    for (bucket, group) in buckets {
        let mut files_set: BTreeSet<String> = BTreeSet::new();
        let mut max_sev = Severity::Info;
        for f in &group {
            files_set.insert(f.file_path.clone());
            if f.severity > max_sev {
                max_sev = f.severity;
            }
        }
        let affected_files: Vec<String> = files_set.into_iter().collect();
        recipes.push(recipe_for_bucket(bucket, max_sev, group.len(), affected_files));
    }

    recipes.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| b.affected_count.cmp(&a.affected_count))
    });
    recipes
}

fn classify_recipe_bucket(f: &Finding) -> &'static str {
    let lang = f.language.as_deref().unwrap_or("");
    if f.impact == QuantumImpact::ClassicallyBroken {
        return "broken_classical";
    }
    if f.layer == ScanLayer::Web3Contract {
        if matches!(
            f.algorithm.as_str(),
            "BLS12-381" | "BN254-Pairing" | "KZG-Commitment" | "Groth16-Pairing"
        ) {
            return "web3_pairing_zk";
        }
        return "web3_secp256k1";
    }
    if lang == "nginx" || f.rule_id.contains("NGINX") || f.rule_id.contains("ENVOY") || f.rule_id.contains("TF-TLS") {
        return "infra_tls_pqc";
    }
    if lang == "openssh-config" || f.rule_id.contains("SSH") {
        return "infra_ssh_pqc";
    }
    if lang == "go" || lang == "go.mod" || f.rule_id.contains("DOCKER-GO") {
        return "go_pqc";
    }
    if lang == "python" || f.rule_id == "PQR-DEP-PY" {
        return "python_pqc";
    }
    if matches!(lang, "javascript" | "typescript") || f.rule_id == "PQR-DEP-NPM" || f.rule_id == "PQR-DOCKER-NODE" {
        return "js_ts_pqc";
    }
    if lang == "rust" || f.rule_id == "PQR-DEP-CARGO" {
        return "rust_pqc";
    }
    if matches!(lang, "java" | "kotlin") {
        return "java_pqc";
    }
    if matches!(lang, "c" | "cpp") {
        return "cpp_openssl_pqc";
    }
    if f.layer == ScanLayer::CertificateOrKey {
        return "certs_and_keys";
    }
    if lang == "terraform" || lang == "kubernetes" {
        return "cloud_kms_k8s";
    }
    "general_pqc"
}

fn recipe_for_bucket(
    bucket: &'static str,
    priority: Severity,
    affected_count: usize,
    affected_files: Vec<String>,
) -> MigrationRecipe {
    match bucket {
        "broken_classical" => MigrationRecipe {
            id: "MIG-001".into(),
            title: "Eliminate Classically Broken Primitives (MD5 / SHA-1 / DES / RSA-1024 / TLS 1.0-1.1)".into(),
            priority: Severity::Critical,
            affected_count,
            affected_files,
            target_standard: "SHA-384/SHA3-384/BLAKE3 + AES-256-GCM + TLS 1.3 (X25519MLKEM768)".into(),
            hash_based_fallback: "SHA3-512 / BLAKE3 / AES-256-GCM".into(),
            rationale: "These primitives are already breakable on classical computers today — fix immediately as Phase 0 before PQC rollout.".into(),
            before_snippet: "hashlib.md5(data).hexdigest()  # or TLSv1.0 / RSA-1024".into(),
            after_snippet: "hashlib.sha3_384(data).hexdigest()  # CNSA 2.0 & quantum-safe hash".into(),
            steps: vec![
                "Replace MD5/SHA-1 with SHA-384, SHA3-384, or BLAKE3 everywhere.".into(),
                "Rotate any RSA <= 1024-bit keys or DSA keys immediately.".into(),
                "Disable TLS 1.0 and TLS 1.1 on all proxies and application runtimes.".into(),
            ],
        },
        "infra_tls_pqc" => MigrationRecipe {
            id: "MIG-002".into(),
            title: "Enable Hybrid Post-Quantum TLS 1.3 (X25519MLKEM768 — RFC 10024)".into(),
            priority: Severity::Critical,
            affected_count,
            affected_files,
            target_standard: "TLS 1.3 + X25519MLKEM768 (FIPS 203 / RFC 10024)".into(),
            hash_based_fallback: "TLS 1.3 + External 256-bit PSK (RFC 9258) layered with ML-KEM".into(),
            rationale: "Stops Harvest-Now-Decrypt-Later (HNDL) interception on live traffic immediately with near-zero latency impact.".into(),
            before_snippet: "ssl_protocols TLSv1.2;\nssl_ecdh_curve X25519:prime256v1;".into(),
            after_snippet: "# Requires OpenSSL 3.5+ (native FIPS 203 support)\nssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:X25519;".into(),
            steps: vec![
                "Upgrade TLS edge stack to OpenSSL 3.5+, BoringSSL, or Go 1.24+.".into(),
                "Enable TLS 1.3 and prioritize `X25519MLKEM768` first in supported groups.".into(),
                "Run `pqradar probe tls your-domain.com:443` to verify negotiation and confirm no middlebox drops >1.4KB ClientHello packets.".into(),
            ],
        },
        "infra_ssh_pqc" => MigrationRecipe {
            id: "MIG-003".into(),
            title: "Enable Post-Quantum Hybrid Key Exchange in OpenSSH (mlkem768x25519-sha256)".into(),
            priority: Severity::High,
            affected_count,
            affected_files,
            target_standard: "OpenSSH 9.9+ `mlkem768x25519-sha256` (FIPS 203)".into(),
            hash_based_fallback: "Dual hybrid: mlkem768x25519-sha256 + sntrup761x25519-sha512@openssh.com".into(),
            rationale: "Protects SSH admin/deploy sessions and git traffic from HNDL recording.".into(),
            before_snippet: "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256".into(),
            after_snippet: "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256".into(),
            steps: vec![
                "Upgrade OpenSSH servers & bastion hosts to OpenSSH 9.9 or newer.".into(),
                "Update `/etc/ssh/sshd_config` KexAlgorithms to prefer `mlkem768x25519-sha256`.".into(),
                "Verify live over TCP with `pqradar probe ssh host:22`.".into(),
            ],
        },
        "web3_secp256k1" => MigrationRecipe {
            id: "MIG-004".into(),
            title: "Migrate Web3 secp256k1 / ecrecover Custody & Contracts to PQ-Ready Account Abstraction".into(),
            priority: Severity::Critical,
            affected_count,
            affected_files,
            target_standard: "ERC-4337 / EIP-7702 / EIP-8141 Smart Accounts with ML-DSA / FN-DSA (Falcon) or STARK-Verified SLH-DSA".into(),
            hash_based_fallback: "Hash-only SLH-DSA / XMSS / WOTS+ verified via PQ-safe STARK proof (zero curve & zero lattice risk)".into(),
            rationale: "On-chain transactions expose raw secp256k1 public keys permanently, enabling direct Shor private-key recovery once capable quantum/AI attacks mature.".into(),
            before_snippet: "address signer = ecrecover(digest, v, r, s);\nrequire(signer == owner, \"invalid sig\");".into(),
            after_snippet: "// Crypto-agile ERC-1271 / PQ Account Abstraction verification\nrequire(IPQVerifier(pqVerifier).verify(algId, pubKeyHash, digest, pqSigOrStarkProof), \"invalid PQ sig\");".into(),
            steps: vec![
                "Stop reusing EOA addresses; commit to public-key hashes (`keccak256(pqPubKey)`) until spend time.".into(),
                "Abstract signature verification behind a crypto-agile verifier interface (supporting ML-DSA, Falcon, and hash-based SLH-DSA/STARK fallback).".into(),
                "Move treasury/long-term funds into a Post-Quantum Smart Account / Vault supporting ML-DSA or Falcon with hash-based SLH-DSA/STARK recovery.".into(),
            ],
        },
        "web3_pairing_zk" => MigrationRecipe {
            id: "MIG-005".into(),
            title: "Transition Pairing-Based ZK / BLS12-381 / KZG Proofs to Hash-Based STARKs".into(),
            priority: Severity::Critical,
            affected_count,
            affected_files,
            target_standard: "Hash-based STARKs (FRI / WHIR — Plonky3 / Stwo) + Poseidon2 / BLAKE3 / SHA-3".into(),
            hash_based_fallback: "Pure hash-based STARKs (no elliptic curves, no trusted setup, no lattice assumptions)".into(),
            rationale: "Shor's algorithm breaks discrete logs on BN254/BLS12-381, allowing attackers to forge Groth16/KZG proofs and BLS consensus signatures.".into(),
            before_snippet: "use ark_groth16::Groth16;\n// Vulnerable pairing-based SNARK on BN254/BLS12-381".into(),
            after_snippet: "// Migrate proof system to hash-based STARKs (e.g., Plonky3 / Stwo)\n// Security reduces solely to collision resistance of SHA-3 / BLAKE3".into(),
            steps: vec![
                "Audit all Groth16/KZG/BLS12-381 verifier contracts and consensus signature paths.".into(),
                "Evaluate hash-based STARK stacks (Plonky3, Stwo, Winterfell) for PQ-sound proof generation and signature aggregation.".into(),
            ],
        },
        "go_pqc" => MigrationRecipe {
            id: "MIG-006".into(),
            title: "Upgrade Go Stack to Go 1.24+ (`crypto/mlkem`) & Hybrid ML-DSA Signatures".into(),
            priority,
            affected_count,
            affected_files,
            target_standard: "Go 1.24+ stdlib `crypto/mlkem` + `tls.X25519MLKEM768` + `cloudflare/circl/sign/mldsa`".into(),
            hash_based_fallback: "SLH-DSA (`cloudflare/circl/sign/slhdsa`)".into(),
            rationale: "Go 1.24+ ships FIPS 203 ML-KEM in stdlib and enables X25519MLKEM768 by default in `crypto/tls`.".into(),
            before_snippet: "tlsCfg := &tls.Config{\n    MinVersion: tls.VersionTLS12,\n    CurvePreferences: []tls.CurveID{tls.X25519},\n}".into(),
            after_snippet: "tlsCfg := &tls.Config{\n    MinVersion: tls.VersionTLS13,\n    CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},\n}".into(),
            steps: vec![
                "Bump `go.mod` and Dockerfiles to `go 1.24` or newer.".into(),
                "Remove hardcoded classical-only `CurvePreferences` so `tls.X25519MLKEM768` is negotiated.".into(),
                "Migrate RSA/ECDSA application signing to `mldsa65`/`mldsa87` with a crypto-agile signer interface.".into(),
            ],
        },
        "python_pqc" => MigrationRecipe {
            id: "MIG-007".into(),
            title: "Migrate Python RSA/ECDSA/JWT Code to NIST PQC (`liboqs-python` / ML-KEM & ML-DSA)".into(),
            priority,
            affected_count,
            affected_files,
            target_standard: "NIST FIPS 203 (ML-KEM-768/1024) + FIPS 204 (ML-DSA-65/87) via liboqs / OpenSSL 3.5".into(),
            hash_based_fallback: "SLH-DSA (`SLH-DSA-SHA2-192s`) via liboqs".into(),
            rationale: "Python `rsa`, `ecdsa`, and classical `cryptography` asymmetric keys are vulnerable to Shor's algorithm and HNDL.".into(),
            before_snippet: "from cryptography.hazmat.primitives.asymmetric import rsa\npriv = rsa.generate_private_key(public_exponent=65537, key_size=2048)".into(),
            after_snippet: "import oqs\n# FIPS 204 ML-DSA-65 (with SLH-DSA-SHA2-192s configurable via env/policy)\nwith oqs.Signature('ML-DSA-65') as signer:\n    pub_key = signer.generate_keypair()\n    sig = signer.sign(message)".into(),
            steps: vec![
                "Replace pure-Python `rsa` and `ecdsa` libraries with NIST FIPS 203/204 bindings (`liboqs-python` or OpenSSL 3.5-backed crypto).".into(),
                "Abstract signing behind a versioned algorithm header so you can switch from ML-DSA to SLH-DSA without breaking stored data.".into(),
                "For JWTs, shorten token TTLs immediately and plan transition from RS256/ES256 to JOSE/COSE ML-DSA.".into(),
            ],
        },
        "js_ts_pqc" => MigrationRecipe {
            id: "MIG-008".into(),
            title: "Migrate Node.js / TypeScript Crypto to `@noble/post-quantum` & Node 24+ (OpenSSL 3.5)".into(),
            priority,
            affected_count,
            affected_files,
            target_standard: "@noble/post-quantum (`ml_kem768`, `ml_dsa65`, `slh_dsa_sha2_128f`) + Node 24+".into(),
            hash_based_fallback: "@noble/post-quantum `slh_dsa_sha2_192f` (pure hash-based)".into(),
            rationale: "`@noble/post-quantum` is zero-dependency, audited, and runs identically in Node.js and browsers.".into(),
            before_snippet: "import { generateKeyPairSync } from 'node:crypto';\nconst { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });".into(),
            after_snippet: "import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';\nimport { ml_kem768 } from '@noble/post-quantum/ml-kem';\nconst keys = ml_dsa65.keygen();\nconst sig = ml_dsa65.sign(keys.secretKey, msgBytes);".into(),
            steps: vec![
                "Install `@noble/post-quantum` and upgrade Node.js containers to Node 24+ (OpenSSL 3.5+).".into(),
                "Replace `node-rsa` / `elliptic` / `RS256` key flows with hybrid X25519+ML-KEM-768 and ML-DSA-65.".into(),
                "Include an algorithm version byte in serialized signatures to preserve crypto-agility (SLH-DSA fallback).".into(),
            ],
        },
        "rust_pqc" => MigrationRecipe {
            id: "MIG-009".into(),
            title: "Migrate Rust Crates to RustCrypto FIPS 203/204/205 (`ml-kem`, `ml-dsa`, `slh-dsa`) & `aws-lc-rs`".into(),
            priority,
            affected_count,
            affected_files,
            target_standard: "RustCrypto `ml-kem` + `ml-dsa` + `slh-dsa` + `rustls` with `aws-lc-rs` X25519MLKEM768".into(),
            hash_based_fallback: "RustCrypto `slh-dsa` (FIPS 205 stateless hash signatures)".into(),
            rationale: "RustCrypto's native pure-Rust FIPS 203/204/205 crates provide constant-time, memory-safe PQC with zero C dependencies.".into(),
            before_snippet: "use ed25519_dalek::{SigningKey, Signer};\nlet sk = SigningKey::generate(&mut rng);".into(),
            after_snippet: "use ml_dsa::{MlDsa65, KeyGen, signature::Signer};\n// Wrap in a CryptoAgileSigner enum supporting MlDsa65 + SlhDsaSha2_192s\nlet kp = MlDsa65::key_gen(&mut rng);\nlet sig = kp.signing_key().sign(msg);".into(),
            steps: vec![
                "Switch `rustls` crypto provider to `aws-lc-rs` to enable `X25519MLKEM768` TLS 1.3 immediately.".into(),
                "Introduce a `Signer` enum supporting `MlDsa65` / `MlDsa87` and `SlhDsa` fallback for long-lived roots of trust.".into(),
            ],
        },
        "java_pqc" => MigrationRecipe {
            id: "MIG-010".into(),
            title: "Migrate Java / JVM JCA Calls to JDK 24+ Native `ML-KEM` / `ML-DSA` (JEP 496/497)".into(),
            priority,
            affected_count,
            affected_files,
            target_standard: "JDK 24+ JEP 496 (`ML-KEM`) & JEP 497 (`ML-DSA`) or BouncyCastle 1.80+".into(),
            hash_based_fallback: "BouncyCastle `SLH-DSA` / `LMS`".into(),
            rationale: "Java 24+ natively provides `KeyPairGenerator.getInstance(\"ML-DSA\")` and `KEM.getInstance(\"ML-KEM\")` directly in JCA.".into(),
            before_snippet: "KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"RSA\");\nkpg.initialize(2048);".into(),
            after_snippet: "KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"ML-DSA-65\");\nKeyPair kp = kpg.generateKeyPair();".into(),
            steps: vec![
                "Upgrade JVM runtime to JDK 24+ (or add BouncyCastle PQC provider for JDK 17/21 LTS).".into(),
                "Replace hardcoded `RSA`/`EC` JCA strings with config-driven `ML-DSA-65` and `ML-KEM-768`.".into(),
            ],
        },
        "cpp_openssl_pqc" => MigrationRecipe {
            id: "MIG-011".into(),
            title: "Upgrade C/C++ OpenSSL Calls to OpenSSL 3.5 Native `EVP_PKEY` ML-KEM & ML-DSA".into(),
            priority,
            affected_count,
            affected_files,
            target_standard: "OpenSSL 3.5+ native FIPS 203/204/205 EVP API".into(),
            hash_based_fallback: "OpenSSL 3.5 `SLH-DSA-SHA2-192s` via EVP_PKEY_Q_keygen".into(),
            rationale: "OpenSSL 3.5 natively integrates ML-KEM, ML-DSA, and SLH-DSA without needing external oqs-provider patches.".into(),
            before_snippet: "EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);".into(),
            after_snippet: "EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, \"ML-DSA-65\");\n// And SSL_CTX_set1_groups_list(ssl_ctx, \"X25519MLKEM768:X25519\");".into(),
            steps: vec![
                "Upgrade linked OpenSSL to 3.5+ across build images.".into(),
                "Replace deprecated `RSA_*`/`EC_KEY_*` APIs with algorithm-agile `EVP_PKEY_Q_keygen`.".into(),
            ],
        },
        "certs_and_keys" => MigrationRecipe {
            id: "MIG-012".into(),
            title: "Shorten X.509 Certificate Lifetimes & Prepare PKI / JWK Key Rotation to ML-DSA".into(),
            priority,
            affected_count,
            affected_files,
            target_standard: "Short-lived automated certs (<=47 days) + PQ-ready PKI (ML-DSA / composite certs)".into(),
            hash_based_fallback: "SLH-DSA / LMS for long-lived offline root CAs & firmware signing".into(),
            rationale: "Certificates expiring past 2030 violate NIST IR 8547 deprecation timelines, and static keys in repos/JWKs cannot rotate rapidly in a cryptographic emergency.".into(),
            before_snippet: "# Static long-lived RSA-2048 cert/key or JWK".into(),
            after_snippet: "# Automate short-lived ACME certs + keep PQ root CA (ML-DSA-87 / SLH-DSA) ready\nopenssl genpkey -algorithm ML-DSA-65 -out service-mldsa.key".into(),
            steps: vec![
                "Inventory and shorten validity of any X.509 cert expiring in/after 2030.".into(),
                "Remove static private keys from repositories; migrate to automated KMS/ACME rotation.".into(),
                "Test OpenSSL 3.5 `ML-DSA-65` internal mTLS/PKI certs in staging.".into(),
            ],
        },
        "cloud_kms_k8s" => MigrationRecipe {
            id: "MIG-013".into(),
            title: "Enable Post-Quantum KMS Key Specs & Automated Cert-Manager Agility in IaC".into(),
            priority,
            affected_count,
            affected_files,
            target_standard: "Cloud KMS ML-DSA signing keys + TLS 1.3 PQ Load Balancer policies".into(),
            hash_based_fallback: "KMS dual-signing / HSM hash-based root keys".into(),
            rationale: "Infrastructure-as-Code templates lock in legacy RSA/ECC specs across dozens of cloud services if not updated at the module level.".into(),
            before_snippet: "resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"RSA_2048\"\n}".into(),
            after_snippet: "resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"ML_DSA_65\"  # NIST FIPS 204 in AWS KMS\n  key_usage                = \"SIGN_VERIFY\"\n}".into(),
            steps: vec![
                "Update Terraform ALB/NLB `ssl_policy` to PQ-enabled TLS 1.3 policies (e.g., `ELBSecurityPolicy-TLS13-1-2-PQ-2025-09`).".into(),
                "Provision ML-DSA signing keys in KMS for code/artifact signing.".into(),
            ],
        },
        _ => MigrationRecipe {
            id: "MIG-099".into(),
            title: "Adopt Cryptographic Agility & NIST FIPS 203/204/205 Standards".into(),
            priority,
            affected_count,
            affected_files,
            target_standard: "NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)".into(),
            hash_based_fallback: "SLH-DSA + SHA3-384 + AES-256-GCM".into(),
            rationale: "Abstract cryptographic primitives behind versioned interfaces so algorithms can be rotated rapidly.".into(),
            before_snippet: "// Direct hardcoded classical RSA/ECDSA calls".into(),
            after_snippet: "// Versioned crypto envelope: { alg: 'ML-DSA-65' | 'SLH-DSA-192s', payload, sig }".into(),
            steps: vec![
                "Wrap all signing and key-exchange primitives behind a crypto-agile abstraction layer.".into(),
                "Track CBOM drift in CI using `pqradar scan . --format sarif --fail-on high`.".into(),
            ],
        },
    }
}
