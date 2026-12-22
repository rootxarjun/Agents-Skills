---
skill: race-condition
name: Race Condition (Consolidator)
version: 1.0.0
category: logic
severity: high
owasp: [A04:2021]
cwe: [CWE-362]
tags: [vapt, race, consolidator, duplicate]
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Race Condition (Consolidator)

## Purpose
**Duplicate of `98-race-conditions`.** This file exists only to
catch the query "race condition" — the full skill is `98`.

## Cross-refs
- **`98-race-conditions`** — **THE skill** (load this, not 149)
- `150-duplicate-transaction` · `151-transaction-replay`

## Do NOT use this file for testing. Load `98` instead.

## Card
```markdown
---
skill: race-condition
card: true
full: full/149-race-condition.md
severity: high
---
# Race Condition — Card

## Purpose
Redundant. **Load `98-race-conditions`.**

## Load when
- Query mentions "race condition"

## Redirect
→ **98-race-conditions** (full skill with single-packet attack,
Turbo Intruder, last-byte sync)

## Cross-refs
- **98 race conditions** (primary — use this)
- 150 duplicate · 151 replay
```