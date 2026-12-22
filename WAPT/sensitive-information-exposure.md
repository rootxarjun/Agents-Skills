---
skill: sensitive-information-exposure
name: Sensitive Information Exposure (Orchestrator)
version: 1.0.0
category: misconfig
severity: high
owasp: [A01:2021]
cwe: [CWE-200]
tags: [vapt, disclosure, orchestrator]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Sensitive Information Exposure (Orchestrator)

## Purpose
Orchestrator — dispatch to secret-type-specific consolidators.

## Cross-refs
Load `115-information-disclosure` (general) + specific type:
- `127-api-key-exposure` · `128-secret-key-exposure` · `129-database-credential-exposure`
- `130-password-disclosure` · `131-internal-ip-disclosure` · `132-internal-network-info`
- `133-stack-trace-disclosure` · `134-source-map-exposure` · `135-backup-database-exposure`
- `136-metadata-exposure` · `137-email-address-disclosure` · `138-user-id-disclosure`
- `139-predictable-resource-identifiers`
- `88-sensitive-file-exposure` · `104-verbose-error-messages` · `119-exposed-environment-files`

## Workflow
1. Run `115` first (general disclosure).
2. For each leaked artifact, dispatch by type.
3. Consolidate — one finding per leaked secret-class per endpoint.
4. Severity: API key → critical; secret key → critical; DB creds →
   critical; password → critical; internal IP → low/medium; stack
   trace → low/medium; source map → medium; backup DB → critical;
   metadata → low; email → medium (PII); user ID → low; predictable
   IDs → high (chain to IDOR).

## Card
```markdown
---
skill: sensitive-information-exposure
card: true
full: full/126-sensitive-information-exposure.md
severity: high
---
# Sensitive Info Exposure — Card

## Purpose
Orchestrator for secret-type-specific consolidators (127–139).

## Load when
- Client asks "sensitive info exposed?"
- After `115` finds candidates

## Dispatch
| Secret type | Load |
|---|---|
| API key | 127 |
| Secret key | 128 |
| DB creds | 129 |
| Password | 130 |
| Internal IP | 131, 132 |
| Stack trace | 133 |
| Source map | 134 |
| Backup DB | 135 |
| Metadata | 136 |
| Email | 137 |
| User ID | 138 |
| Predictable IDs | 139 |

## Cross-refs
- **115 information disclosure** (parent)
- **88 sensitive files** · **119 .env**
```