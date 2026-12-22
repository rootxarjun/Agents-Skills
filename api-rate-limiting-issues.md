---
skill: api-rate-limiting-issues
name: API Rate Limiting Issues (Redirect)
version: 1.0.0
category: api
severity: medium
owasp: [API4:2023, A04:2021]
cwe: [CWE-799, CWE-770]
tags: [vapt, api, rate-limit, redirect]
canonical: 22-brute-force-protection-bypass
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# API Rate Limiting Issues — Redirect

**Load `22-brute-force-protection-bypass.md`** (bypass) + **`98-race-conditions.md`**
(parallel bypass) + **`170-unrestricted-resource-consumption.md`** (API4).

## Quick reference (top 5 bypass)
```
X-Forwarded-For: 1.1.1.1        (IP spoof)
/user, /user , /USER            (username variation)
/login, /Login, /login/         (path variation)
GET/POST/PUT /login             (method variation)
20× parallel request            (race)
```

## Card
```markdown
---
skill: api-rate-limiting-issues
card: true
full: full/166-api-rate-limiting-issues.md
canonical: 22-brute-force-protection-bypass
severity: medium
---
# API Rate Limit Issues — Card

## Purpose
Redirect. **Load `22` + `98`.**

## Load when
- "rate limit" · "API4" · "quota" · "throttle"

## Redirect
→ **22-brute-force-protection-bypass** (bypass)
→ **98-race-conditions** (parallel)
→ **170-unrestricted-resource-consumption** (resource DoS)

## Cross-refs
- **22** · **98** · 170 · 23 lockout
```