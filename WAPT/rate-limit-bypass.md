---
skill: rate-limit-bypass
name: Rate Limit Bypass (Consolidator)
version: 1.0.0
category: logic
severity: medium
owasp: [A04:2021, A07:2021]
cwe: [CWE-799, CWE-307]
tags: [vapt, rate-limit, bypass, consolidator, duplicate]
mcp_tools: [send_http1_request, get_proxy_history, set_active_editor_contents]
inputs: [target, endpoints, rate_limit_endpoint]
outputs: [findings.json, evidence/]
---
# Rate Limit Bypass (Consolidator)

## Purpose
**Duplicate of `22-brute-force-protection-bypass`.** This file
exists only to catch the query "rate limit bypass" — the full skill
is `22`.

## Cross-refs
- **`22-brute-force-protection-bypass`** — **THE skill** (load this)
- **`98-race-conditions`** — parallel bypass
- `21-username-enumeration` — enumeration rate limits

## Do NOT use this file for testing. Load `22` instead.

## Quick reference (subset of 22)
- IP spoof via `X-Forwarded-For` / `X-Real-IP`
- Username variation (`user`, `user `, `user.`, `USER`)
- Path variation (`/login`, `/Login`, `/login/`)
- Method variation (`POST`, `PUT`, `PATCH`)
- Parallel requests (cross-ref `98`)
- Cookie / session rotation
- Content-Type variation
- Captcha bypass

## Card
```markdown
---
skill: rate-limit-bypass
card: true
full: full/154-rate-limit-bypass.md
severity: medium
---
# Rate Limit Bypass — Card

## Purpose
Redundant. **Load `22-brute-force-protection-bypass`.**

## Load when
- Query mentions "rate limit bypass"

## Redirect
→ **22-brute-force-protection-bypass** (full skill)

## Cross-refs
- **22 rate limit bypass** (primary — use this)
- 98 race · 21 enumeration
```