---
skill: improper-api-authentication
name: Improper API Authentication (Redirect)
version: 1.0.0
category: api
severity: critical
owasp: [API2:2023, A07:2021]
cwe: [CWE-287, CWE-306]
tags: [vapt, api, auth, redirect]
canonical: 20-weak-authentication-mechanism
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Improper API Authentication — Redirect

**Load `20-weak-authentication-mechanism.md` + `50-authentication-bypass.md`.**
API2:2023 covers JWT attacks, API key bypass, missing auth, client-side
trust — all in `20` and `50`.

## Quick reference (top 5)
```
JWT alg:none
JWT RS256 → HS256 confusion
JWT weak secret crack
Missing Authorization header → 200?
API key from client (JS/localStorage)
```

## Card
```markdown
---
skill: improper-api-authentication
card: true
full: full/161-improper-api-authentication.md
canonical: 20-weak-authentication-mechanism
severity: critical
---
# Improper API Authentication — Card

## Purpose
Redirect. **Load `20` + `50`.**

## Load when
- "API2:2023" · "API auth" · "JWT auth" · "API key auth"

## Redirect
→ **20-weak-authentication-mechanism** (primary)
→ **50-authentication-bypass** (orchestrator)
→ **71/72** (JWT family)

## Cross-refs
- **20** · **50** · 71/72 JWT · 47 credential stuffing
```