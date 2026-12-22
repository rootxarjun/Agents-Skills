---
skill: bopla
name: Broken Object Property Level Authorization (Redirect)
version: 1.0.0
category: api
severity: high
owasp: [API3:2023, A01:2021]
cwe: [CWE-213, CWE-915]
tags: [vapt, api, authz, bopla, redirect]
canonical: 60-broken-object-property-level-authorization
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints, roles]
outputs: [findings.json, evidence/]
---
# BOPLA — Redirect

**Load `60-broken-object-property-level-authorization.md`.** BOPLA is
the OWASP API Top 10 2023 category covering both **field-level read**
and **field-level write** authz.

## Quick reference (top 5)
```
GET /api/users/1                → password_hash / ssn / internal_notes?
GET /api/users/1?fields=*       → all fields?
GET /api/users/1?include=*
PATCH /api/users/1 {"role":"admin"}   (over-post)
GraphQL user { password_hash }
```

## Card
```markdown
---
skill: bopla
card: true
full: full/159-bopla.md
canonical: 60-broken-object-property-level-authorization
severity: high
---
# BOPLA — Card

## Purpose
Redirect. **Load `60`.**

## Load when
- "BOPLA" · "API3" · "field-level authz" · "excessive data"

## Redirect
→ **60-broken-object-property-level-authorization**

## Cross-refs
- **60** (primary) · 59 mass assignment · 88 files
```