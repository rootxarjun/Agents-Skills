---
skill: missing-api-authentication
name: Missing API Authentication (Redirect)
version: 1.0.0
category: api
severity: critical
owasp: [API2:2023, A07:2021]
cwe: [CWE-306]
tags: [vapt, api, auth, redirect]
canonical: 54-missing-function-level-access-control
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Missing API Authentication — Redirect

**Load `54-missing-function-level-access-control.md`.** Endpoints with
no auth check at all — 200 without credentials.

## Quick reference (top 5)
```
GET /api/users             (no auth → 200?)
GET /api/admin/*           (no auth → 200?)
POST /api/users            (no auth → 200?)
GET /api/internal/*
GET /actuator/*
```

## Card
```markdown
---
skill: missing-api-authentication
card: true
full: full/162-missing-api-authentication.md
canonical: 54-missing-function-level-access-control
severity: critical
---
# Missing API Auth — Card

## Purpose
Redirect. **Load `54`.**

## Load when
- "no auth" · "unauthenticated access" · "API without login"

## Redirect
→ **54-missing-function-level-access-control**
→ **20-weak-authentication-mechanism** (auth mechanism)

## Cross-refs
- **54** · **20** · 56 forced browsing
```