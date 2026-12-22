---
skill: api-token-leakage
name: API Token Leakage (Redirect)
version: 1.0.0
category: api
severity: high
owasp: [API2:2023, A07:2021]
cwe: [CWE-200, CWE-522]
tags: [vapt, api, token, disclosure, redirect]
canonical: 63-session-token-leakage
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# API Token Leakage — Redirect

**Load `63-session-token-leakage.md`** (token leakage channels) +
**`128-secret-key-exposure.md`** (JWT/HMAC secrets).

## Quick reference (top 5 channels)
```
Referer header with token
localStorage token (XSS-readable)
URL query string token (history, logs)
Error response echo
Source map with token
```

## Card
```markdown
---
skill: api-token-leakage
card: true
full: full/165-api-token-leakage.md
canonical: 63-session-token-leakage
severity: high
---
# API Token Leakage — Card

## Purpose
Redirect. **Load `63` + `128`.**

## Load when
- "token leaked" · "bearer exposed" · "JWT leaked"

## Redirect
→ **63-session-token-leakage** (channels)
→ **128-secret-key-exposure** (signing secrets)

## Cross-refs
- **63** · **128** · 73 token storage · 127 API keys
```