# PQC Radar (`pqradar`)

**Zero-dependency Rust CLI, CycloneDX 1.6 CBOM generator, AST-aware Post-Quantum Cryptography (PQC) scanner, raw TLS/SSH hybrid wire prober, and built-in MCP server.**

Built for rapid cryptographic inventory & migration in response to accelerated **NIST IR 8547 (2026)**, **NSA CNSA 2.0**, and **post-AI / post-quantum** migration mandates.

---

## Key Capabilities

1. **AST-Aware, Comment-Immune Multi-Language Source Scanner**
   - Supports **Python, TypeScript/JavaScript, Go, Rust, Solidity, Java, Kotlin, C/C++, C#, Swift**.
   - Full language-specific lexing + import alias resolution (`from ... import rsa as my_rsa`, `import { generateKeyPairSync as genKey }`) + balanced call-expression parsing + Rust `#[cfg(test)]` scope tracking.
   - Zero regex false positives in comments, docstrings, or `console.log`/`print` statements.
   - Detects both **classical/Web3 vulnerabilities** (`RSA`, `ECDSA`, `Ed25519`, `X25519`, `secp256k1`, `ecrecover`, `BLS12-381`, `KZG`, `Groth16`, `MD5`/`SHA-1`) and **adopted PQC** (`ML-KEM`, `ML-DSA`, `FN-DSA/Falcon`, `SLH-DSA`, `XMSS`, `LMS`, hash-based `STARKs`).
2. **Native Binary Cryptographic Artifact Parsers**
   - Pure-Rust **ASN.1 DER / X.509 / PKCS#8 / PKCS#1 / SEC1** parser (extracts exact RSA modulus bit lengths, EC curve OIDs, Subject/Issuer CN, and flags certificates expiring >= 2030).
   - Pure-Rust **OpenSSH** public key & `openssh-key-v1` private key binary decoder.
   - **JWK / JWKS** JSON key decoder.
3. **Dependencies, Runtime Baselines & Infrastructure-as-Code**
   - Scans `Cargo.toml`, `package.json`, `go.mod` (flags `go < 1.24` lacking native `X25519MLKEM768`), `requirements.txt`, `pyproject.toml`, `Dockerfile` (`golang < 1.24`, `node < 24`).
   - Scans `nginx.conf`, `sshd_config`, Terraform (`.tf` KMS/ACM/ALB TLS policies), Envoy, and Kubernetes `cert-manager` YAML.
4. **Zero-Dependency Raw-Socket Wire Probers (TLS 1.3 + SSH-2.0)**
   - **`pqradar probe tls <host[:port]>`**: Crafts a real RFC 8446 / RFC 10024 TLS 1.3 `ClientHello` with mathematically valid FIPS 203 **ML-KEM-768** polynomial coefficients (`< 3329`) for **`X25519MLKEM768` (`0x11EC`)**, detects legacy draft `X25519Kyber768Draft00` (`0x6399`), classical fallback, AND **middlebox packet drops** on >1.2 KB ClientHello frames—without requiring OpenSSL 3.5 locally!
   - **`pqradar probe ssh <host[:port]>`**: Parses raw RFC 4253 `SSH_MSG_KEXINIT` packets to check for **`mlkem768x25519-sha256`** and `sntrup761x25519-sha512`.
5. **Mosca's Theorem (`X + Y > Z`), Crypto-Agility & Lattice-Hedge Scoring**
   - Computes **Readiness Grade (A+ to F)**, **Harvest-Now-Decrypt-Later (HNDL) Risk**, and a **Crypto-Agility / Lattice-Hedge Score** rewarding dual-family resilience (NIST lattice PQC + hash-based `SLH-DSA`/STARK fallback).
6. **Standards Outputs & Native AI Agent MCP Server**
   - `--format terminal | json | cbom | sarif | html | markdown`
   - Schema-aligned **CycloneDX 1.6 CBOM**, GitHub Code Scanning **SARIF 2.1.0**, and an **offline Interactive HTML Dashboard** with live Mosca sliders & downloadable CBOM.
   - **`pqradar mcp`**: Built-in JSON-RPC 2.0 stdio MCP server exposing `scan_path`, `generate_cbom`, `probe_tls`, and `probe_ssh` to AI coding agents.

---

## Quick Start

```bash
# Build optimized single binary
cargo build --release

# Scan a repository (terminal summary + prioritized migration playbook)
./target/release/pqradar scan ./examples/sample_polyglot_app

# Generate offline interactive HTML dashboard
./target/release/pqradar scan ./examples/sample_polyglot_app --format html -o pqc-dashboard.html

# Generate CycloneDX 1.6 CBOM JSON
./target/release/pqradar scan ./examples/sample_polyglot_app --format cbom -o cbom-1.6.json

# CI/CD Gate with SARIF 2.1.0 (exits with code 2 on findings >= high)
./target/release/pqradar scan . --mandate cnsa-2.0 --format sarif --fail-on high -o pqradar.sarif

# Live TLS 1.3 X25519MLKEM768 & middlebox probe
./target/release/pqradar probe tls cloudflare.com:443

# Live SSH-2.0 mlkem768x25519-sha256 probe
./target/release/pqradar probe ssh github.com:22

# Start MCP stdio server for AI agents
./target/release/pqradar mcp
```
