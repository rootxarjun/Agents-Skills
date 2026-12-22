---
skill: api-key-leakage
name: API Key Leakage (Redirect)
version: 1.0.0
category: api
severity: critical
owasp: [API2:2023, A05:2021]
cwe: [CWE-798, CWE-200]
tags: [vapt, api, api-key, disclosure, redirect]
canonical: 127-api-key-exposure
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# API Key Leakage — Redirect

**Load `127-api-key-exposure.md`.** API keys in responses, JS, `.env`,
git, source maps.

## Quick reference (top 5 patterns)
```
AKIA[0-9A-Z]{16}               AWS
AIza[0-9A-Za-z\-_]{35}         Google
sk_live_[0-9a-zA-Z]{24,}       Stripe
ghp_[A-Za-z0-9]{36}            GitHub
xox[baprs]-[0-9a-zA-Z]{10,}    Slack
```

## Card
```markdown
---
skill: api-key-leakage
card: true
full: full/164-api-key-leakage.md
canonical: 127-api-key-exposure
severity: critical
---
# API Key Leakage — Card

## Purpose
Redirect. **Load `127`.**

## Load when
- "API key leaked" · "key in JS" · "key in .env"

## Redirect
→ **127-api-key-exposure** (primary)
→ 119 .env · 134 source maps · 88 files

## Cross-refs
- **127** · 119 · 128 · 134
```