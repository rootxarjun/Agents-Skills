---
skill: excessive-data-exposure
name: Excessive Data Exposure (Redirect)
version: 1.0.0
category: api
severity: high
owasp: [API3:2023, A01:2021]
cwe: [CWE-213, CWE-200]
tags: [vapt, api, bopla, redirect]
canonical: 60-broken-object-property-level-authorization
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Excessive Data Exposure — Redirect

**Load `60-bopla.md` + `88-sensitive-file-exposure.md`.** Excessive
Data Exposure is the API3:2019 name that got folded into BOPLA (API3:2023).
Same root cause: API returns fields the client shouldn't see.

## Quick reference (top 5)
```
GET /api/users/1       → password_hash / ssn / internal_notes
GET /api/orders/1      → cost_price / margin / supplier
GET /api/me            → admin_notes / internal_flags
?fields=*  ?include=*  ?expand=*
```

## Card
```markdown
---
skill: excessive-data-exposure
card: true
full: full/160-excessive-data-exposure.md
canonical: 60-broken-object-property-level-authorization
severity: high
---
# Excessive Data Exposure — Card

## Purpose
Redirect. **Load `60` + `88`.**

## Load when
- "excessive data" · "API returns too many fields"

## Redirect
→ **60-broken-object-property-level-authorization** (primary)
→ **88-sensitive-file-exposure** (if file-based)

## Cross-refs
- **60** (primary) · **88** · 59 mass assignment
```