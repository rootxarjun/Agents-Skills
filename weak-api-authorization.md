---
skill: weak-api-authorization
name: Weak API Authorization (Redirect)
version: 1.0.0
category: api
severity: critical
owasp: [API1:2023, API5:2023, A01:2021]
cwe: [CWE-285, CWE-639]
tags: [vapt, api, authz, redirect]
canonical: 51-privilege-escalation
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints, roles]
outputs: [findings.json, evidence/]
---
# Weak API Authorization — Redirect

**Load `51-privilege-escalation.md`** (orchestrator) and its
specialists `52` (horizontal), `53` (vertical), `57` (parameter-based),
`58` (multi-tenant).

## Quick reference (top 5)
```
GET /api/users/2                     (low-priv IDOR)
GET /api/admin/users                 (vertical)
?role=admin ?isAdmin=true            (param-based)
X-User-Id: 2                         (header spoof)
?tenant_id=2                         (multi-tenant)
```

## Card
```markdown
---
skill: weak-api-authorization
card: true
full: full/163-weak-api-authorization.md
canonical: 51-privilege-escalation
severity: critical
---
# Weak API Authorization — Card

## Purpose
Redirect. **Load `51`.**

## Load when
- "API1" · "API5" · "authz" · "BOLA" · "IDOR"

## Redirect
→ **51-privilege-escalation** (orchestrator)
→ 52 horizontal · 53 vertical · 57 parameter · 58 tenant

## Cross-refs
- **51** · **52** · **53** · **57** · **58**
```