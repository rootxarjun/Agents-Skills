---
skill: weak-cipher-suites
name: Weak Cipher Suites Testing
version: 1.0.0
category: misconfig
severity: medium
owasp: [A02:2021]
cwe: [CWE-327, CWE-326]
tags: [vapt, tls, ciphers, ssl]
mcp_tools: [send_http1_request, send_http2_request, get_proxy_history]
inputs: [target, hostnames]
outputs: [findings.json, evidence/]
---
# Weak Cipher Suites

## Purpose
Detect weak TLS ciphers — RC4, DES, 3DES, export ciphers, NULL ciphers,
anonymous cipher suites.

## Cross-refs
- `120-insecure-tls-configuration` (orchestrator)
- `121-weak-ssl-tls-protocols`

## When to Use
Any HTTPS endpoint.

## Workflow
1. Enumerate cipher suites:
   ```bash
   nmap --script ssl-enum-ciphers -p 443 host
   testssl.sh --cipher host
   sslyze --regular host:443
   ```
2. **Check for weak ciphers**:
   - NULL ciphers (`NULL-NULL-NULL`) — no encryption.
   - Anonymous ciphers (`ADH-AES`) — no auth.
   - Export ciphers (`EXP-...`) — 40-bit, broken.
   - RC4 (`RC4-...`) — broken.
   - DES / 3DES (`DES-CBC3-SHA`) — deprecated.
   - CBC with SSLv3 (POODLE).
   - Static RSA key exchange (`RSA-...`) — no forward secrecy.
   - Non-AEAD ciphers (no GCM / ChaCha20-Poly1305).
3. **Preferred ciphers**:
   - `TLS_AES_256_GCM_SHA384` (TLS 1.3).
   - `TLS_AES_128_GCM_SHA256` (TLS 1.3).
   - `TLS_CHACHA20_POLY1305_SHA256` (TLS 1.3).
   - `ECDHE-ECDSA-AES256-GCM-SHA384` (TLS 1.2).
   - `ECDHE-RSA-AES128-GCM-SHA256` (TLS 1.2).
4. **Report** — one finding per weak cipher.

## Payload Library

**testssl.sh**
```bash
testssl.sh --cipher host
testssl.sh --vulnerable host  # includes ciphers
```

**sslyze**
```bash
sslyze --regular host:443
sslyze --export_ciphers host:443
sslyze --ssl3 host:443
```

**nmap**
```bash
nmap --script ssl-enum-ciphers -p 443 host
```

**openssl specific cipher**
```bash
openssl s_client -connect host:443 -cipher 'RC4'
openssl s_client -connect host:443 -cipher 'DES-CBC3-SHA'
openssl s_client -connect host:443 -cipher 'EXP-RC4-MD5'
openssl s_client -connect host:443 -cipher 'NULL'
openssl s_client -connect host:443 -cipher 'ADH-AES256-SHA'
openssl s_client -connect host:443 -cipher 'aNULL'
```

## Detection
| Signal | Meaning |
|---|---|
| NULL cipher accepted | Critical |
| Anonymous cipher | Critical |
| Export cipher | Critical |
| RC4 accepted | Weak |
| DES / 3DES | Weak |
| Static RSA (no PFS) | Weak |
| CBC only | Medium (POODLE) |
| AEAD + ECDHE | Pass |

## Remediation
- Disable NULL, anonymous, export, RC4, DES, 3DES.
- Enable AEAD (AES-GCM, ChaCha20-Poly1305).
- Enable ECDHE for forward secrecy.
- Prefer TLS 1.3.
- Configure `ssl_ciphers` (nginx) / `SSLCipherSuite` (Apache) with
  strong only.

## Card
```markdown
---
skill: weak-cipher-suites
card: true
full: full/122-weak-cipher-suites.md
severity: medium
---
# Weak Cipher Suites — Card

## Purpose
Weak TLS ciphers accepted (RC4, DES, EXP, NULL, aNULL).

## Load when
- Any HTTPS endpoint

## Tools
```bash
nmap --script ssl-enum-ciphers -p 443 host
testssl.sh --cipher host
sslyze --regular host:443
```

## Confirmed when
- RC4 / DES / NULL / EXP / aNULL accepted → weak

## Cross-refs
- 120 TLS orchestrator · 121 protocols
```