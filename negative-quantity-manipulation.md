---
skill: negative-quantity-manipulation
name: Negative Quantity Manipulation (Consolidator)
version: 1.0.0
category: logic
severity: high
owasp: [A04:2021]
cwe: [CWE-840]
tags: [vapt, logic, quantity, consolidator]
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Negative Quantity Manipulation (Consolidator)

## Purpose
Consolidator — **load `99` first**. Taxonomy entry for negative /
zero / decimal quantity abuse.

## Cross-refs
- **`99-business-logic-vulnerabilities`** — **primary**
- `98-race-conditions` — parallel quantity manipulation

## Top payloads (subset of 99)
```json
{"quantity": -1}
{"quantity": -100}
{"quantity": 0}
{"quantity": 0.01}
{"quantity": 1.5}
{"quantity": 999999999}
{"quantity": "1"}
{"quantity": "0x10"}
{"quantity": [1, -1]}
{"quantity": 1, "quantity": -1}
```

**Attack pattern**
- Add item with quantity `-1` → total reduces.
- Add expensive item with negative qty, cheap item with positive qty → net small or negative.
- Order total becomes negative → refund without purchase.
- `quantity: 0` → bypass min-order, but item still added.

## Confirmed when
- Order total < 0
- Negative quantity accepted → total manipulation
- Refund issued for negative-qty order

## Card
```markdown
---
skill: negative-quantity-manipulation
card: true
full: full/141-negative-quantity-manipulation.md
severity: high
---
# Negative Quantity — Card

## Purpose
Negative/zero/decimal quantity abuse. Cross-ref `99`.

## Load when
- Cart / order / add-to-cart endpoint

## Top payloads
`{"quantity": -1}`, `{"quantity": 0}`, `{"quantity": 1.5}`,
`{"quantity": 999999999}`, `{"quantity": [1, -1]}`

## Confirmed when
- Total < 0 or manipulated via negative qty

## Cross-refs
- **99 business logic** (primary)
- 98 race
```