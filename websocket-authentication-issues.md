---
skill: websocket-authentication-issues
name: WebSocket Authentication Issues (Redirect)
version: 1.0.0
category: api
severity: high
owasp: [API2:2023, A07:2021]
cwe: [CWE-306, CWE-287]
tags: [vapt, websocket, auth, redirect]
canonical: 46-cross-site-websocket-hijacking
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, ws_urls]
outputs: [findings.json, evidence/]
---
# WebSocket Authentication Issues — Redirect

**Load `46-cross-site-websocket-hijacking.md`.** WS auth is
cookie-based (CSWSH) or token-based (query / first message). 46 covers
CSWSH; token-auth WS uses the same auth checks as `20-weak-authentication-mechanism`.

## Quick reference (top 5)
```
WS with cookie only, no Origin check → CSWSH
WS with ?token=<jwt> (cross-origin leak risk)
WS with no auth → anonymous
WS with weak JWT (alg:none)
WS upgrade accepts any Origin
```

## Card
```markdown
---
skill: websocket-authentication-issues
card: true
full: full/173-websocket-authentication-issues.md
canonical: 46-cross-site-websocket-hijacking
severity: high
---
# WS Authentication Issues — Card

## Purpose
Redirect. **Load `46`.**

## Load when
- "WebSocket auth" · "WS cookie" · "WS token"

## Redirect
→ **46-cross-site-websocket-hijacking** (primary)
→ **20** (token / JWT auth) · **72** (JWT signing)

## Cross-refs
- **46** · **20** · 72
```