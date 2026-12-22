---
skill: payment-bypass
name: Payment Bypass (Consolidator)
version: 1.0.0
category: logic
severity: critical
owasp: [A04:2021]
cwe: [CWE-840, CWE-841]
tags: [vapt, logic, payment, consolidator]
mcp_tools: [send_http1_request, get_proxy_history, set_active_editor_contents]
inputs: [target, endpoints, test_user]
outputs: [findings.json, evidence/]
---
# Payment Bypass (Consolidator)

## Purpose
Consolidator — **load `99` first**. Skip / bypass payment step,
achieve fulfilment without paying.

## Cross-refs
- **`99-business-logic-vulnerabilities`** — **primary**
- `145-payment-verification-bypass` — verification flow
- `148-workflow-bypass` — step skip
- `150-duplicate-transaction` · `151-transaction-replay`

## Top payloads (subset of 99)
```json
{"payment_method": "none"}
{"payment_method": "free"}
{"skip_payment": true}
{"paid": true}
{"paid_amount": 0}
{"amount": 0}
{"amount": -100}
{"currency": "JPY"}                (currency switch — see 99)
{"status": "paid"}
{"status": "completed"}
{"paid": true, "amount": 0}
```

**Attack vectors**
- Skip payment step (cross-ref `148`).
- Manipulate amount to 0 / negative.
- Fake status "paid" in state.
- Fake payment confirmation (cross-ref `145`).
- Use free plan instead of pro.
- Race between checkout and confirm (cross-ref `98`).
- Cancel payment but keep order.

## Confirmed when
- Order fulfilled without payment
- Order confirmed with amount 0
- State "paid" accepted from client

## Card
```markdown
---
skill: payment-bypass
card: true
full: full/144-payment-bypass.md
severity: critical
---
# Payment Bypass — Card

## Purpose
Skip / bypass payment. Cross-ref `99`.

## Load when
- Checkout / payment / order confirm endpoint

## Top payloads
`{"payment_method": "free"}`, `{"skip_payment": true}`,
`{"paid": true}`, `{"amount": 0}`, `{"status": "paid"}`

## Confirmed when
- Order fulfilled without payment
- Charge = 0 but order created

## Cross-refs
- **99 business logic** (primary)
- 145 payment verification · 148 workflow
- 150 duplicate · 151 replay
```