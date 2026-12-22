---
skill: transaction-replay
name: Transaction Replay Testing
version: 1.0.0
category: logic
severity: high
owasp: [A04:2021]
cwe: [CWE-294, CWE-345, CWE-840]
tags: [vapt, logic, replay, transaction, idempotency]
mcp_tools: [send_http1_request, get_proxy_history, set_active_editor_contents]
inputs: [target, endpoints, sample_transaction]
outputs: [findings.json, poc/, evidence/]
---
# Transaction Replay

## Purpose
Detect replayable transactions — a valid request (payment,
confirmation, token redemption, one-time action) can be replayed
sequentially to create duplicate side effects.

> **Partial novelty over `98`** — 98 is parallel (race); this is
> **sequential replay** (send once, wait, send again).

## Cross-refs
- **`98-race-conditions`** — **primary** for parallel replay
- **`99-business-logic-vulnerabilities`** — logic
- `150-duplicate-transaction` — idempotency key
- `145-payment-verification-bypass` — payment webhook replay

## When to Use
- Payment / charge endpoint (sequential retry).
- Password reset token.
- Email verification link.
- Invite code.
- One-time token.
- Webhook (provider retry / attacker replay).
- API with `nonce` / `timestamp` / `signature` fields.

## Workflow
1. **Capture a valid transaction**:
   - Payment confirmation.
   - Email verification.
   - Invite acceptance.
   - Webhook delivery.
2. **Replay it**:
   - Send same request again **immediately**.
   - Wait 1 min, replay.
   - Wait 1 hour, replay.
   - Wait 1 day, replay.
3. **Check side effects**:
   - Second charge? → replayable payment.
   - Second email sent? → replayable email.
   - Second invite accepted? → replayable invite.
   - Second password reset? → replayable token.
4. **Test with modified payload**:
   - Change `order_id` → replay to another order.
   - Change `amount` → replay for different amount.
   - Change `user_id` → replay for another user.
5. **Test nonce / timestamp**:
   - Remove `nonce` → accepted?
   - Reuse `nonce` → accepted?
   - Change `timestamp` → accepted?
   - Change `signature` → accepted?
6. **Test webhook replay** (cross-ref `145`):
   - Re-send same webhook event ID.
   - Re-send with modified event data.
7. **Confirm** — second request accepted with side effect.

## Payload Library

**Sequential replay — payment**
```
1. POST /payment/charge {"amount": 100} → 200, charge_id=ch_1
2. POST /payment/charge {"amount": 100} → 200, charge_id=ch_2
3. If ch_2 != ch_1 → replayable
```

**Replay with modified order**
```
1. POST /payment/confirm {"order_id": 1, "txn": "TXN_VALID"}
2. POST /payment/confirm {"order_id": 2, "txn": "TXN_VALID"}
3. If order 2 marked paid → replay to other order
```

**Replay with modified amount**
```
1. POST /payment/confirm {"order_id": 1, "amount": 100, "txn": "TXN_VALID"}
2. POST /payment/confirm {"order_id": 1, "amount": 10000, "txn": "TXN_VALID"}
3. If accepted → amount tampering + replay
```

**Webhook replay**
```
1. Capture webhook POST /webhook/payment body + signature
2. Re-send same body + signature → 200?
3. Re-send with modified `event_id` → 200?
4. Re-send with modified `order_id` → 200?
```

**Webhook event ID replay**
```
1. Capture `{"id": "evt_1", "type": "payment.success", "order_id": "O1"}`
2. Re-send `{"id": "evt_1", "type": "payment.success", "order_id": "O2"}`
3. If accepted → order 2 marked paid
```

**Password reset token replay**
```
1. POST /reset {"token": "T1", "password": "newpass"} → 200
2. POST /reset {"token": "T1", "password": "newpass2"} → 200?
3. If accepted → token reusable
```

**Email verification replay**
```
1. GET /verify?token=T1 → 200 (verified)
2. GET /verify?token=T1 → 200 (verified again)?
3. If accepted → token reusable
```

**Invite code replay**
```
1. POST /invite/redeem {"code": "INVITE1"} → 200
2. POST /invite/redeem {"code": "INVITE1"} → 200?
3. If accepted → code reusable
```

**OTP replay**
```
1. POST /mfa/verify {"otp": "123456"} → 200
2. POST /mfa/verify {"otp": "123456"} → 200?
3. If accepted → OTP reusable (cross-ref 155)
```

**Nonce / timestamp / signature tests**
```
1. POST /api/transfer {"amount": 100, "nonce": "N1", "sig": "S1"} → 200
2. POST /api/transfer {"amount": 100, "nonce": "N1", "sig": "S1"} → 200?
3. Replay with same nonce → accepted? → replayable
```

**Signature reuse**
```
1. Capture signed request (HMAC / JWT / etc.)
2. Replay exactly → 200?
3. Modify body, keep signature → 200?
4. Change timestamp, keep signature → 200?
```

**Session token replay** — cross-ref `49-improper-logout` / `64-session-timeout-misconfiguration`.

## Detection
| Signal | Meaning |
|---|---|
| Same request accepted twice | Replayable confirmed |
| Payment charged twice | Replayable payment |
| Token accepted twice | Reusable token |
| Webhook accepted twice | Replayable webhook |
| Nonce reused accepted | Replayable API |
| Signature accepted on modified body | Signature bypass + replay |

## False Positives
- Endpoint is idempotent (returns same result — correct behaviour).
- Endpoint is intentionally multi-use (send message twice on purpose).
- Server uses idempotency key (test with key).
- Replay within grace period (Stripe-style 5-min window) — still
  report as limitation.
- Response error but side effect occurred (silent).
- WAF rate-limits after 1 request (defence works).

## Burp MCP Hooks
- `send_http1_request` for sequential replay.
- `get_proxy_history` to capture valid request.
- `set_active_editor_contents` for Repeater (save + resend).
- For parallel replay, cross-ref `98`.
- `get_proxy_history` to compare first vs second response.

## Reporting
Endpoint, technique (sequential replay / modified replay / webhook
replay / token replay), payload, side effect count (2 charges),
evidence, impact (financial loss, data integrity), CVSS.

## Remediation
- **Idempotency keys** for payment (cross-ref `150`).
- **One-time tokens** — mark used after first use.
- **Nonce** — server validates + tracks used nonces (TTL window).
- **Timestamp + signature** — reject old timestamps (>5 min).
- **Webhook event ID tracking** — reject duplicate event IDs.
- **Database unique constraints** on transaction ID.
- **Atomic state transitions** — cross-ref `98`.
- **Token TTL** — short expiry (≤15 min for reset).
- **Token binding** — bind token to user + request context.
- **Log + alert** on replay attempts.

## Safety & Rules
- Authorized scope only.
- **Use test cards / test tokens only.**
- **Do not** replay payment for real charges.
- **Do not** trigger real email / SMS to real users.
- **Do not** replay refunds on production.
- Cap replay attempts at 3 per test.
- Revert side effects (refund, delete duplicate).
- Stop at proof.
- Log every request.

## References
- OWASP: "Business Logic Vulnerabilities"
- CWE-294 / CWE-345 / CWE-840
- Stripe: "Idempotent requests"
- "Replay attacks" research

## Card
```markdown
---
skill: transaction-replay
card: true
full: full/151-transaction-replay.md
severity: high
---
# Transaction Replay — Card

## Purpose
Sequential replay of valid request → duplicate side effects.

## Load when
- Payment / webhook / token endpoint
- "One-time" action
- Password reset / email verification / invite / OTP

## Signals
- No nonce / timestamp / idempotency key
- Token accepted twice
- Webhook event ID not tracked
- Signature doesn't bind body / timestamp

## Top tests
| Type | Test |
|---|---|
| Payment | POST /charge twice → 2 charges? |
| Webhook | replay valid webhook → accepted? |
| Reset token | submit twice → both succeed? |
| Verify token | GET twice → both succeed? |
| Invite code | redeem twice → both succeed? |
| Nonce | reuse nonce → accepted? |
| Signature | replay signed → accepted? |

## Confirmed when
- Same request accepted twice → confirmed
- Second charge / email / order created

## MCP tools
`send_http1_request`, `get_proxy_history`,
`set_active_editor_contents`.

## Cross-refs
- **98 race** (parallel) · **99 logic**
- 150 duplicate · 145 payment verification
```