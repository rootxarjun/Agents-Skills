---
skill: weak-ssl-tls-protocols
name: Weak SSL/TLS Protocols Testing
version: 1.0.0
category: misconfig
severity: medium
owasp: [A02:2021]
cwe: [CWE-327, CWE-326]
tags: [vapt, tls, protocols, ssl]
mcp_tools: [send_http1_request, send_http2_request, get_proxy_history]
inputs: [target, hostnames]
outputs: [findings.json, evidence/]
---
# Weak SSL/TLS Protocols

## Purpose
Detect deprecated protocols (SSLv2, SSLv3, TLS 1.0, TLS 1.1) accepted
by the server.

## Cross-refs
- `120-insecure-tls-configuration` (orchestrator)
- `122-weak-cipher-suites`

## When to Use
Any HTTPS endpoint. Especially if client's TLS is old.

## Workflow
1. Test protocols per hostname:
   - SSLv2 — verify with `openssl s_client -ssl2`
   - SSLv3 — `openssl s_client -ssl3`
   - TLS 1.0 — `openssl s_client -tls1`
   - TLS 1.1 — `openssl s_client -tls1_1`
   - TLS 1.2 — `openssl s_client -tls1_2`
   - TLS 1.3 — `openssl s_client -tls1_3`
2. **Check acceptance**:
   - If SSLv3/TLS 1.0/1.1 accepted → finding.
   - If TLS 1.2 + 1.3 accepted (only) → pass.
3. **Note POODLE (SSLv3)**, BEAST (TLS 1.0), DROWN, SLOTH.
4. **Report** — one finding per protocol.

## Payload Library

**OpenSSL connect per protocol**
```bash
# SSLv3
openssl s_client -connect host:443 -ssl3

# TLS 1.0
openssl s_client -connect host:443 -tls1

# TLS 1.1
openssl s_client -connect host:443 -tls1_1

# TLS 1.2
openssl s_client -connect host:443 -tls1_2

# TLS 1.3
openssl s_client -connect host:443 -tls1_3
```

**nmap protocol enum**
```bash
nmap --script ssl-enum-ciphers -p 443 host
```

**testssl.sh**
```bash
testssl.sh --protocols host
```

**sslyze**
```bash
sslyze --tlsv1 --tlsv1_1 --tlsv1_2 --tlsv1_3 host:443
```

**DROWN probe**
```
SSLv2 with export cipher → vulnerable
```

**POODLE probe**
```
SSLv3 with CBC cipher → vulnerable
```

**BEAST probe**
```
TLS 1.0 with CBC cipher → vulnerable
```

## Detection
| Signal | Meaning |
|---|---|
| SSLv3 accepted | POODLE (medium) |
| TLS 1.0 accepted | BEAST (low-medium) |
| TLS 1.1 accepted | Deprecated (low) |
| TLS 1.2 + 1.3 only | Pass |
| SSLv2 accepted | Very critical |

## Remediation
- Disable SSLv2, SSLv3, TLS 1.0, TLS 1.1.
- Allow TLS 1.2 + TLS 1.3 only.
- Update cipher configuration.
- Monitor with testssl.sh in CI.

## Card
```markdown
---
skill: weak-ssl-tls-protocols
card: true
full: full/121-weak-ssl-tls-protocols.md
severity: medium
---
# Weak SSL/TLS Protocols — Card

## Purpose
Deprecated protocols accepted.

## Load when
- Any HTTPS endpoint
- TLS version concern

## Quick check
```bash
openssl s_client -connect host:443 -tls1
openssl s_client -connect host:443 -tls1_1
openssl s_client -connect host:443 -ssl3
```

## Confirmed when
- TLS 1.0 / 1.1 / SSLv3 accepted → deprecated

## Cross-refs
- 120 TLS orchestrator · 122 ciphers
```