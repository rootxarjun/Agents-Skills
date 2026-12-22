---
skill: duplicate-transaction
name: Duplicate Transaction Testing
version: 1.0.0
category: logic
severity: high
owasp: [A04:2021]
cwe: [CWE-362, CWE-840, CWE-799]
tags: [vapt, logic, duplicate, transaction, idempotency]
mcp_tools: [send_http1_request, get_proxy_history, set_active_editor_contents]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Duplicate Transaction

## Purpose
Detect duplicate transactions — a single user action creating
multiple records (charges, orders, emails, notifications) — due to
missing idempotency or race conditions.

> **Partial novelty over `98` + `99`** — 98 covers race; 99 covers
> logic. This skill focuses on **idempotency keys** specifically.

## Cross-refs
- **`98-race-conditions`** — **primary** for parallel testing
- **`99-business-logic-vulnerabilities`** — logic side
- `151-transaction-replay` — sequential replay

## When to Use
- Payment / charge endpoint (Stripe-like).
- Order creation endpoint.
- Email / SMS / notification send.
- Subscription / plan upgrade.
- Any "one-time" action (vote, transfer, refund).

## Workflow
1. **Baseline** — send one request, note result + side effects.
2. **Duplicate ID test**:
   - Send `Idempotency-Key: <uuid>` → expect single charge.
   - Send same key twice → expect single charge.
   - Send different key twice → expect 2 charges (correct behaviour).
   - Send **no** key twice → expect 2 charges (bug).
3. **Parallel duplicate**:
   - Send 20× same request in parallel (cross-ref `98`).
   - Count side effects (charges, orders).
   - Expected: 1 charge (idempotent).
   - If > 1 → duplicate confirmed.
4. **Sequential duplicate**:
   - Send once → wait → send again.
   - If both succeed → duplicate confirmed.
5. **State validation**:
   - After first success, does the endpoint reject the second?
   - Does it validate `status` (already processed → reject)?
6. **Time-window duplicate**:
   - Send twice within 1 second → both succeed?
   - Send twice within 1 minute → both succeed?
   - Send twice within 1 hour → both succeed?
7. **Confirm** — duplicate confirmed.

## Payload Library

**Idempotency key tests**
```http
POST /payment/charge HTTP/1.1
Idempotency-Key: <uuid>

{"amount": 100, "card": "..."}
```
- Test with key.
- Test without key.
- Test with `Idempotency-Key: ""` (empty).
- Test with same key twice.

**Parallel duplicate**
```
POST /payment/charge ×20 in parallel
(single-packet attack — cross-ref 98)
```

**Sequential duplicate**
```
1. POST /payment/charge → 200, charge_id=ch_1
2. Wait 1s
3. POST /payment/charge (same body) → 200, charge_id=ch_2?
   (If ch_2 != ch_1 → duplicate)
```

**Idempotency key formats**
```
Idempotency-Key: <uuid>
Idempotency-Key: 12345
Idempotency-Key: <previous-key>
X-Idempotency-Key: <uuid>
X-Request-ID: <uuid>
X-Request-Id: <uuid>
```

**Side effect counters**
```
# Test charges
POST /payment/charge ×20 → count charges in response
# Test emails
POST /password/reset ×20 → count emails sent
# Test notifications
POST /notify {"user": 1} ×20 → count notifications
# Test votes
POST /vote {"post": 1} ×20 → count votes
# Test orders
POST /order {"item": 1} ×20 → count orders
```

**Double-submit patterns**
```
1. Submit form → server returns "processing".
2. Client sends same request again (before first completes).
3. Both succeed → duplicate.

Simulated:
  - Send in parallel (cross-ref 98).
  - Retry on timeout (send request, hold response).
  - Back button → resubmit.
```

**Email duplicate test**
```
POST /register {"email": "test@x.com"} ×5 parallel
Expected: 1 welcome email.
Actual: 5 emails → duplicate.
```

**Order duplicate test**
```
POST /order {"items": [...]} ×5 parallel
Expected: 1 order created.
Actual: 5 orders → duplicate.
```

**Charge duplicate test**
```
POST /charge {"amount": 100} ×5 parallel
Expected: 1 charge.
Actual: 5 charges → duplicate.
```

**Refund duplicate test**
```
POST /refund {"order": 1} ×5 parallel
Expected: 1 refund.
Actual: 5 refunds → duplicate.
```

**Vote duplicate test**
```
POST /vote {"post": 1} ×5 parallel
Expected: 1 vote.
Actual: 5 votes → duplicate.
```

**Invite duplicate test**
```
POST /invite {"email": "x@x.com"} ×5 parallel
Expected: 1 email.
Actual: 5 emails → duplicate.
```

**Subscribe duplicate test**
```
POST /subscribe {"plan": "pro"} ×5 parallel
Expected: 1 subscription.
Actual: 2+ subscriptions → duplicate.
```

**Transfer duplicate test**
```
POST /transfer {"to": "B", "amount": 100} ×5 parallel
Expected: 1 transfer.
Actual: 5 transfers → duplicate.
```

**Composite key tests**
```
{"idempotency_key": "key-1"}
{"IdempotencyKey": "key-1"}
{"request_id": "key-1"}
{"client_id": "key-1"}
```

**Test "no key" behaviour**
```
POST /charge {"amount": 100}  (no idempotency header)
Expected on duplicate: 2 charges (correct — no key)
If 1 charge → server implicitly idempotent (good).
```

## Detection
| Signal | Meaning |
|---|---|
| 2+ charges for 1 action | Duplicate confirmed |
| 2+ orders for 1 action | Duplicate confirmed |
| 2+ emails for 1 action | Duplicate confirmed |
| Idempotency key ignored | Duplicate confirmed |
| State check `already processed` present | Defence works |
| Sequential duplicate rejected | Idempotent |

## False Positives
- Endpoint is intentionally multi-use (e.g., send message twice
  explicitly).
- Server enforces idempotency correctly.
- Duplicate is by design (e.g., 2 notifications for different events).
- Test ran on a cache hit (not duplicate).

## Burp MCP Hooks
- `set_active_editor_contents` for Repeater parallel groups.
- `send_http1_request` for each duplicate test.
- `get_proxy_history` to compare response IDs.
- For race testing, cross-ref `98` (single-packet attack).
- Use Intruder with parallel engine if available.

## Reporting
Endpoint, technique (parallel duplicate / sequential duplicate /
idempotency key missing), payload, side effect count (5× charges),
evidence, impact (financial loss / spam / data integrity),
CVSS.

## Remediation
- **Idempotency keys** for payment / state-changing operations.
  - Client generates UUID → sends `Idempotency-Key` header.
  - Server stores key + result.
  - Duplicate request → return same result (not new record).
  - Key TTL: 24h.
- **Database unique constraints** on one-time resources.
- **State validation** — "already processed" check before processing.
- **Atomic state transitions** — cross-ref `98`.
- **Rate limiting** — cross-ref `154`.
- **Confirmation step** — "Are you sure?" for payments.
- **Client-side double-click prevention** (UX only, not security).
- **Order status** in DB — reject transitions if status is terminal.

## Safety & Rules
- Authorized scope only.
- **Test payment / charge endpoints with test cards only.**
- **Do not** trigger real duplicate charges on production.
- **Do not** send 1000 requests — cap at 20 parallel.
- **Do not** trigger duplicate emails to real users.
- Use test account / staging.
- Revert test charges (refund).
- Stop at proof.
- Log every request.

## References
- OWASP: "Business Logic Vulnerabilities"
- CWE-362 / CWE-840 / CWE-799
- Stripe: "Idempotent requests"
- "Idempotency" research

## Card
```markdown
---
skill: duplicate-transaction
card: true
full: full/150-duplicate-transaction.md
severity: high
---
# Duplicate Transaction — Card

## Purpose
One action → multiple records due to missing idempotency.

## Load when
- Payment / charge / order / email / vote / refund
- "One-time" action endpoints
- Idempotency key mentioned

## Signals
- No `Idempotency-Key` required
- Server doesn't check "already processed"
- Multiple DB records on duplicate

## Top tests
| Action | Test |
|---|---|
| Charge | POST /charge ×5 parallel → 5 charges? |
| Order | POST /order ×5 parallel → 5 orders? |
| Email | POST /register ×5 parallel → 5 emails? |
| Vote | POST /vote ×5 parallel → 5 votes? |
| Refund | POST /refund ×5 parallel → 5 refunds? |

## Confirmed when
- 2+ side effects for 1 action
- Idempotency key ignored

## MCP tools
`set_active_editor_contents` (parallel groups), `send_http1_request`,
`get_proxy_history`.

## Cross-refs
- **98 race** (primary — for parallel) · **99 logic**
- 151 replay
```