---
skill: improper-input-validation
name: Improper Input Validation (Redirect)
version: 1.0.0
category: api
severity: high
owasp: [API8:2023, A03:2021]
cwe: [CWE-20]
tags: [vapt, api, validation, redirect]
canonical: 32-authentication-logic-flaws
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Improper Input Validation — Redirect

**Load `32-authentication-logic-flaws.md`** (type confusion, missing
validation) + the injection family for the specific sink:
`01`/`02`/`03`/`07`/`08`/`09`/`33–41`/`89–90`.

## Quick reference (top 5)
```
{"age": -1}
{"age": 99999999999}
{"price": null}
{"role": true}
{"username": [""]}
```

## Card
```markdown
---
skill: improper-input-validation
card: true
full: full/168-improper-input-validation.md
canonical: 32-authentication-logic-flaws
severity: high
---
# Improper Input Validation — Card

## Purpose
Redirect. **Load `32` + injection family.**

## Load when
- "input validation" · "type confusion" · "missing validation"

## Redirect
→ **32-authentication-logic-flaws** (type confusion, missing checks)
→ injection skills by sink (01–09, 33–41, 89–90)
→ **157** (transaction validation)

## Cross-refs
- **32** · **157** · injection family
```