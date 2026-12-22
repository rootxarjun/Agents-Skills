---
skill: inventory-manipulation
name: Inventory Manipulation (Consolidator)
version: 1.0.0
category: logic
severity: high
owasp: [A04:2021]
cwe: [CWE-840, CWE-362]
tags: [vapt, logic, inventory, stock, consolidator]
mcp_tools: [send_http1_request, get_proxy_history, set_active_editor_contents]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Inventory Manipulation (Consolidator)

## Purpose
Consolidator — **load `99` + `98` first**. Taxonomy entry for
inventory / stock abuse.

## Cross-refs
- **`99-business-logic-vulnerabilities`** — **primary**
- **`98-race-conditions`** — inventory race (oversell)
- `152` — inventory + ATO

## Top payloads (subset of 99)
```json
{"quantity": -1}
{"quantity": 999999999}
{"quantity": 0}
{"stock": -1}
{"stock": 999999999}
```

**Attack vectors**
- **Oversell via race** — buy last item ×10 parallel.
- **Negative stock** — return item → stock `-1`? Sell at negative.
- **Hold inventory** — reserve stock, never pay.
- **Negative quantity order** — order `-1` → stock increases.
- **Inventory reset via cancel** — cancel order restores stock, then
  refund (race).
- **Stock manipulation via admin endpoint** — mass assignment.

## Confirmed when
- Stock goes negative
- Multiple orders for 1 item (oversell)
- Inventory reserved indefinitely
- Stock restored via cancel → reorder → re-cancel (double-credit)

## Card
```markdown
---
skill: inventory-manipulation
card: true
full: full/153-inventory-manipulation.md
severity: high
---
# Inventory Manipulation — Card

## Purpose
Oversell / negative stock / hold. Cross-ref `99` + `98`.

## Load when
- Order / cart / stock endpoint
- "Last item" scenario

## Top payloads
| Attack | Payload |
|---|---|
| Oversell race | POST /order ×10 parallel (last item) |
| Negative stock | POST /order {"quantity": -1} |
| Hold stock | order, never pay |
| Negative qty | {"quantity": 999999999} |

## Confirmed when
- Stock negative / oversold / held indefinitely

## Cross-refs
- **99 business logic** (primary) · **98 race**
- 152 ATO
```