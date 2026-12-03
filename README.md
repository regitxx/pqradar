# PQC Radar (`pqradar`)

[![Live Web Checker](https://pqradar.up.railway.app/badge/tls?host=pqradar.up.railway.app)](https://pqradar.reziiix.com)
[![License: AGPL-3.0 + Commercial](https://img.shields.io/badge/license-AGPL--3.0%20%7C%20Commercial-18181b)](COMMERCIAL-LICENSE.md)

**Live Web Checker:** **https://pqradar.reziiix.com** *(mirror: https://pqradar.up.railway.app)*

**Fast, zero-dependency Post-Quantum Cryptography (PQC) scanner, CycloneDX 1.6 CBOM generator, live TLS/SSH hybrid & certificate prober, automated config patcher, minimal Web UI, and MCP server.**

Built in Rust for developers, security teams, and Web3 builders migrating to **NIST FIPS 203 / 204 / 205**, **NIST IR 8547 (2026)**, and **NSA CNSA 2.0**.

---

## Features

- **AST-Aware Code & Web3 Scanner:** Tokenizes Python, TypeScript/JS, Go, Rust, Solidity, Java, Kotlin, C/C++, C#, and Swift. Ignores comments/logs, resolves import aliases, extracts key sizes, tracks `#[cfg(test)]`, and detects both classical/Web3 vulnerabilities (`RSA`, `ECDSA`, `secp256k1`, `ecrecover`, `BLS12-381`, `KZG`, `Groth16`) and adopted PQC (`ML-KEM`, `ML-DSA`, `Falcon`, `SLH-DSA`, `STARKs`).
- **Binary Keys, Certs, Lockfiles & Cloud Infra:** Pure-Rust ASN.1 X.509/PKCS#8/PKCS#1/SEC1 decoder (flags certs expiring >= 2030), OpenSSH public/private key decoder, JWK/JWKS parser, deep lockfiles (`Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, `go.sum`, `pom.xml`, `build.gradle`), Dockerfiles, Nginx, `sshd_config`, Terraform, Envoy, and Kubernetes `cert-manager`.
- **Live TLS 1.3 & SSH-2.0 Probing:**
  - `pqradar probe tls host:443`: Crafts a raw FIPS 203 **ML-KEM-768** `ClientHello` (`X25519MLKEM768` / `0x11EC`), detects outdated Kyber draft (`0x6399`), detects firewalls dropping >1.2 KB PQC ClientHellos, **and** inspects the server's live X.509 certificate chain.
  - `pqradar probe ssh host:22`: Parses raw `SSH_MSG_KEXINIT` packets for `mlkem768x25519-sha256` and `sntrup761x25519`.
- **CI / Team Ergonomics:** `.pqradar.toml` project config, inline `pqradar:ignore` suppressions, `--baseline prev-cbom.json` diffing (fail only on *new* quantum debt), and `pqradar fix` deterministic unified diff patching for Nginx, OpenSSH, `go.mod`, `Dockerfile`, and Terraform.
- **Minimal Built-In Web UI & Badges:** `pqradar serve --port 8080` serves a clean web checker for websites, SSH servers, and public GitHub repos, plus embeddable SVG badges (`/badge/tls?host=example.com`).
- **Standards & AI Agent Integration:** CycloneDX 1.6 CBOM, SARIF 2.1.0, offline minimal HTML report, GitHub Action (`action.yml`), and built-in JSON-RPC stdio MCP server (`pqradar mcp`).

---

## Install & Quick Start

```bash
# Build from source (requires Rust 1.85+)
cargo install --git https://github.com/regitxx/pqradar.git
# or download a prebuilt binary from GitHub Releases
```

```bash
# 1. Check a live website (hybrid X25519MLKEM768 + live X.509 certificate + middlebox test)
pqradar probe tls cloudflare.com:443

# 2. Check a live SSH server (mlkem768x25519-sha256)
pqradar probe ssh github.com:22

# 3. Scan a repository & generate a clean offline HTML report
pqradar scan ./examples/sample_polyglot_app --format html -o pqc-report.html

# 4. Export a CycloneDX 1.6 CBOM & gate CI only on NEW findings
pqradar scan . --format cbom -o baseline-cbom.json
pqradar scan . --baseline baseline-cbom.json --format sarif --fail-on high -o pqradar.sarif

# 5. Preview or apply automated PQC config patches
pqradar fix ./examples/sample_polyglot_app
pqradar fix ./examples/sample_polyglot_app --apply

# 6. Launch the minimal Web UI locally (or deploy via Dockerfile)
pqradar serve --port 8080 --allow-local-scan

# 7. Run as an MCP server for AI coding agents
pqradar mcp
```

---

## GitHub Action

Drop PQC scanning and SARIF Code Scanning into any GitHub repository:

```yaml
- uses: regitxx/pqradar@v0.2.0
  with:
    path: '.'
    mandate: 'nist-ir-8547'
    fail-on: 'high'
```

---

## Licensing (Open-Core)

- **Open Source (Free Forever):** Licensed under **GNU AGPL-3.0** ([LICENSE](LICENSE)). Free for individuals, open-source projects, and teams complying with AGPL-3.0.
- **Commercial / Enterprise License:** Organizations embedding PQC Radar in proprietary services/products without AGPL-3.0 obligations, or requiring enterprise fleet governance and support, can license commercially — see [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md).
