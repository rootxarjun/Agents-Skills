---
skill: bfla
name: Broken Function Level Authorization (Redirect)
version: 1.0.0
category: api
severity: critical
owasp: [API5:2023, A01:2021]
cwe: [CWE-285, CWE-862]
tags: [vapt, api, authz, bfla, redirect]
canonical: 54-missing-function-level-access-control
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints, roles]
outputs: [findings.json, evidence/]
---
# BFLA — Redirect

**Load `54-missing-function-level-access-control.md`.** BFLA is the OWASP
API Top 10 name for missing function-level authz; the full methodology
lives in `54`.

## Quick reference (top 5)
```
GET  /api/admin/users             (low-priv → 200?)
POST /api/users/create            (low-priv → 200?)
DELETE /api/users/1               (low-priv → 200?)
GET  /api/admin/settings
POST /api/admin/role
```

## Card
```markdown
---
skill: bfla
card: true
full: full/158-bfla.md
canonical: 54-missing-function-level-access-control
severity: critical
---
# BFLA — Card

## Purpose
Redirect. **Load `54`.**

## Load when
- "BFLA" · "function level" · "API5" · "admin endpoint for low-priv"

## Redirect
→ **54-missing-function-level-access-control**

## Cross-refs
- **54** (primary) · 51/52/53 · 57
```