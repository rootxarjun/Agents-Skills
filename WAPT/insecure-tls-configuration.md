---
skill: insecure-tls-configuration
name: Insecure TLS Configuration Testing (Orchestrator)
version: 1.0.0
category: misconfig
severity: medium-high
owasp: [A02:2021]
cwe: [CWE-326, CWE-327, CWE-295, CWE-319]
tags: [vapt, tls, ssl, misconfig, orchestrator]
mcp_tools: [send_http1_request, send_http2_request, get_proxy_history]
inputs: [target, endpoints, hostnames]
outputs: [findings.json, evidence/]
---
# Insecure TLS Configuration (Orchestrator)

## Purpose
Orchestrator — assesses TLS configuration across hostnames:
protocol versions, cipher suites, certificate validity, HSTS,
HTTPS enforcement.

## Cross-refs
- `121-weak-ssl-tls-protocols`
- `122-weak-cipher-suites`
- `123-missing-https-enforcement`
- `102-missing-hsts`
- `124-improper-cache-control` (HTTP cache)

## When to Use
Any HTTPS endpoint. Any hostname with TLS.

## Workflow
1. **Enumerate hostnames** — `get_proxy_history` for all HTTPS hosts.
2. **For each hostname, test**:
   - **Protocol versions** (→ `121`): TLS 1.0, 1.1, 1.2, 1.3;
     SSLv3, SSLv2.
   - **Cipher suites** (→ `122`): weak ciphers, export ciphers,
     RC4, DES, 3DES, NULL, anonymous.
   - **Certificate**:
     - Validity (expired?).
     - Hostname match.
     - Chain of trust (self-signed?).
     - Key strength (RSA < 2048, EC < 256).
     - Signature algorithm (SHA-1 deprecated).
     - Wildcard vs specific.
     - CAA / CT logs (optional).
   - **HSTS** (→ `102`).
   - **HTTPS enforcement** (→ `123`): HTTP redirect? Mixed content?
   - **TLS extensions**:
     - SNI.
     - ALPN (`h2`).
     - OCSP stapling.
   - **Certificate Transparency** — certs in CT logs.
3. **Tooling**:
   - `testssl.sh` (CLI).
   - `sslyze` (CLI).
   - `sslscan` (CLI).
   - `nmap --script ssl-enum-ciphers`.
   - `SSL Labs` (external).
   - Burp's TLS scanner.
4. **Report** — one finding per category.

## Reference strong TLS
- Protocols: TLS 1.2, TLS 1.3 only.
- Ciphers: AEAD (AES-GCM, ChaCha20-Poly1305).
- Key exchange: ECDHE.
- Certificate: RSA 2048+ / EC 256+, valid, matching.
- HSTS: `max-age=31536000; includeSubDomains; preload`.
- OCSP stapling: enabled.

## Detection
| Signal | Meaning |
|---|---|
| TLS 1.0 / 1.1 accepted | Weak protocol |
| SSLv3 accepted | Very weak |
| RC4 / DES / 3DES | Weak cipher |
| Expired / self-signed cert | Cert issue |
| No HSTS | Downgrade |
| HTTP accepted | No HTTPS enforcement |
| Mixed content | Active |

## Remediation
- TLS 1.2 + TLS 1.3 only.
- Strong cipher suite.
- Valid cert from trusted CA.
- HSTS (see `102`).
- HTTPS-only (redirect HTTP→HTTPS, see `123`).
- No mixed content.
- OCSP stapling.

## Card
```markdown
---
skill: insecure-tls-configuration
card: true
full: full/120-insecure-tls-configuration.md
severity: medium-high
---
# Insecure TLS Configuration — Card

## Purpose
Orchestrator — TLS protocol, cipher, certificate, HSTS, HTTPS.

## Load when
- Any HTTPS endpoint
- Any hostname with TLS

## Signal dispatch
| Found | Skill |
|---|---|
| TLS 1.0 / 1.1 | 121 |
| Weak cipher | 122 |
| HTTP accepted | 123 |
| No HSTS | 102 |
| Cert issue | 120 (this file) |

## Tools
`testssl.sh`, `sslyze`, `sslscan`, `nmap --script ssl-enum-ciphers`

## MCP tools
`get_proxy_history`, `send_http1_request`, `send_http2_request`.

## Cross-refs
- 121 protocols · 122 ciphers · 123 HTTPS · 102 HSTS
```