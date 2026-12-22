---
skill: api-version-disclosure
name: API Version Disclosure (Redirect)
version: 1.0.0
category: api
severity: low
owasp: [API9:2023, A05:2021]
cwe: [CWE-200]
tags: [vapt, api, version, disclosure, redirect]
canonical: 112-version-disclosure
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# API Version Disclosure — Redirect

**Load `112-version-disclosure.md`** + **`116-technology-stack-disclosure.md`**.
API version in headers (`X-API-Version`), paths (`/api/v1/`), response
metadata.

## Quick reference (top 5)
```
X-API-Version: 2.3.1
X-Powered-By: Express
Server: nginx/1.18
/api/v2/users
{"version": "2.3.1"}
```

## Card
```markdown
---
skill: api-version-disclosure
card: true
full: full/169-api-version-disclosure.md
canonical: 112-version-disclosure
severity: low
---
# API Version Disclosure — Card

## Purpose
Redirect. **Load `112` + `116`.**

## Load when
- "API version" · "API9" · "version header"

## Redirect
→ **112-version-disclosure** (primary)
→ **116-technology-stack-disclosure** (broader)

## Cross-refs
- **112** · **116** · 100 headers · 167 API misconfig
```