---
skill: price-manipulation
name: Price Manipulation (Consolidator)
version: 1.0.0
category: logic
severity: high
owasp: [A04:2021]
cwe: [CWE-840, CWE-841]
tags: [vapt, logic, price, consolidator]
mcp_tools: [send_http1_request, get_proxy_history, set_active_editor_contents]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Price Manipulation (Consolidator)

## Purpose
Consolidator — **load `99-business-logic-vulnerabilities` first**.
This file is the taxonomy entry for client-supplied price tampering.

## Cross-refs
- **`99-business-logic-vulnerabilities`** — **primary** (Phase 1 — numeric manipulation)
- `98-race-conditions` — parallel price changes
- `124-improper-cache-control` — cached price responses

## Top payloads (subset of 99)
```json
{"price": 0.01}
{"price": -1}
{"price": 0}
{"price": 999999999}
{"price": "0.01"}
{"price": [100, 0.01]}
{"price": 100, "price": 0.01}
{"amount": 0.01, "currency": "JPY"}      (currency switch)
```

**Tactic summary**
- Manipulate `price` / `amount` / `unit_price` / `total` / `subtotal` in any request.
- Switch currency after price is set (cross-ref `99`).
- Duplicate JSON field / array (first vs last).
- Negative quantity → reduces total.

## Confirmed when
- Order total < expected → price manipulation
- Payment charged less than displayed → confirmed

## Card
```markdown
---
skill: price-manipulation
card: true
full: full/140-price-manipulation.md
severity: high
---
# Price Manipulation — Card

## Purpose
Client-supplied price tampering. Cross-ref `99`.

## Load when
- Any cart / checkout / order
- `price`, `amount`, `total` in request

## Top payloads
`{"price": 0.01}`, `{"price": -1}`, `{"price": 0}`,
`{"price": [100, 0.01]}`, currency switch

## Confirmed when
- Order / charge < expected → confirmed

## Cross-refs
- **99 business logic** (primary)
- 98 race · 124 cache
```