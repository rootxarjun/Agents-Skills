---
skill: insufficient-transaction-validation
name: Insufficient Transaction Validation
version: 1.0.0
category: logic
severity: high
owasp: [A04:2021]
cwe: [CWE-840, CWE-20, CWE-345]
tags: [vapt, logic, transaction, validation]
mcp_tools: [send_http1_request, get_proxy_history, set_active_editor_contents]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Insufficient Transaction Validation

## Purpose
Detect missing or weak validation on transaction endpoints — trusting
client-supplied values, missing server-side checks, missing
cross-validation between fields.

> **Partial novelty over `99`** — 99 is attack-oriented; this skill
> is a **checklist** of missing validations to look for.

## Cross-refs
- **`99-business-logic-vulnerabilities`** — **primary**
- `144-payment-bypass` · `145-payment-verification-bypass`
- `150-duplicate` · `151-replay`
- `152-account-takeover-through-logic-flaws`

## When to Use
Any transaction endpoint (order, payment, transfer, refund).

## Validation checklist

### Client-supplied values that should be server-computed
- [ ] `price` / `amount` / `unit_price`
- [ ] `total` / `subtotal`
- [ ] `discount` / `discount_percent` / `coupon_discount`
- [ ] `tax` / `tax_rate` / `tax_amount`
- [ ] `shipping` / `shipping_cost`
- [ ] `fee` / `processing_fee`
- [ ] `currency`
- [ ] `exchange_rate`
- [ ] `commission`
- [ ] `status` (`paid`, `completed`, `shipped`)
- [ ] `payment_status`
- [ ] `paid_at` / `paid_amount`
- [ ] `verified` / `confirmed`
- [ ] `user_id` / `account_id` / `owner_id`
- [ ] `order_id` (in refund / confirm endpoint)
- [ ] `transaction_id`

### Type / format validation
- [ ] Numeric fields accept strings?
- [ ] Negative numbers accepted?
- [ ] Zero accepted?
- [ ] Very large numbers accepted?
- [ ] Decimal where integer expected?
- [ ] Null / empty accepted?
- [ ] Arrays / objects accepted?
- [ ] Unknown fields accepted (mass assignment)?

### Cross-field validation
- [ ] `amount` matches sum of `items[].price * quantity`?
- [ ] `currency` matches account / order currency?
- [ ] `tax` matches tax rate × subtotal?
- [ ] `total` matches subtotal + tax + shipping?
- [ ] `discount` doesn't exceed subtotal?
- [ ] `order_id` belongs to current user?
- [ ] `order_id` is in correct state (not already paid)?
- [ ] `payment_method` is valid?
- [ ] `card` belongs to current user?
- [ ] `coupon` applies to product category?
- [ ] `coupon` not expired?
- [ ] `coupon` not already used by current user?

### Server-side checks
- [ ] Order amount recomputed server-side?
- [ ] Payment verified via provider?
- [ ] Balance / credit checked before debit?
- [ ] Stock checked before reserve?
- [ ] Coupon limit checked atomically?
- [ ] Rate limit per user / IP?
- [ ] Idempotency key checked?
- [ ] User authorized for the specific object?

## Workflow
1. **Capture a normal transaction** via `get_proxy_history`.
2. **For each field in payload, test**:
   - Modify value → does server accept?
   - Change type → does server coerce?
   - Duplicate field → server uses first or last?
   - Add unknown field → server accepts?
3. **Test cross-field consistency**:
   - Change `amount` but keep `items` → server recomputes?
   - Change `currency` → server converts?
   - Change `order_id` → server validates ownership?
4. **Test missing validation**:
   - Send empty / null for each field.
   - Send only `order_id` (no `amount`) → does server use order's
     amount or 0?
5. **Test server-side computation**:
   - Send `{"items": [{"id": 1, "price": 0.01}]}` → does server use
     0.01 or recompute from DB?
6. **Confirm** — server accepted invalid value, or failed to
   validate.

## Payload Library

**Field-only tests**
```json
{"amount": null}
{"amount": ""}
{"amount": 0}
{"amount": -1}
{"amount": 999999999}
{"amount": "100"}
{"amount": [100]}
{"amount": {"value": 100}}
{"amount": 100, "amount": 0.01}
```

**Missing fields**
```json
{"order_id": 1}                                  (no amount)
{"items": [], "total": 100}                      (items empty, total 100)
{"total": 0}                                     (no items)
{"amount": 100}                                  (no currency)
```

**Cross-field mismatch**
```json
{"items": [{"id": 1, "price": 100, "quantity": 1}], "total": 0.01}
{"items": [{"id": 1, "price": 0.01, "quantity": 1}], "total": 10000}
{"amount": 100, "currency": "USD", "display_amount": 0.01}
{"subtotal": 100, "tax": -100, "total": 0}
{"subtotal": 100, "discount": 200, "total": 0}   (negative)
```

**Status manipulation**
```json
{"status": "paid"}
{"status": "completed"}
{"status": "shipped"}
{"payment_status": "paid"}
{"verified": true}
{"confirmed": true}
{"paid_at": "2024-01-01T00:00:00Z"}
{"paid_amount": 100}
```

**Type confusion**
```json
{"amount": "0.01"}
{"amount": "1e-10"}
{"amount": NaN}
{"amount": Infinity}
{"amount": true}
{"amount": [0.01]}
{"amount": {"$ne": 0}}
{"amount": "0x01"}
{"amount": "١"}
```

**Order ID substitution**
```json
{"order_id": 1, "amount": 0.01}                  (pay 0.01 for order 1 of 100)
{"order_id": 2, "amount": 100}                   (order 2 belongs to victim)
```

**Currency mismatch**
```json
{"amount": 100, "currency": "USD", "order_currency": "JPY"}
{"amount": 100, "currency": "JPY", "display_currency": "USD"}
```

**Missing authz field**
```json
{"user_id": 2}                                   (impersonate)
{"account_id": 2}
{"owner_id": 2}
```

**Unknown fields (mass assignment)**
```json
{"amount": 100, "is_admin": true}
{"amount": 100, "commission": 999}
{"amount": 100, "discount_internal": 100}
```

**Payment method validation**
```json
{"payment_method": "none"}
{"payment_method": "free"}
{"payment_method": "invalid"}
{"payment_method": ""}
{"payment_method": null}
{"card_id": "other-user-card"}
{"card_number": "4111111111111111"}              (test card)
```

**Empty payload**
```json
{}
{""}
{"": ""}
```

**Mass field list**
```json
{
  "amount": 0.01,
  "price": 0.01,
  "total": 0.01,
  "subtotal": 0.01,
  "tax": 0,
  "fee": 0,
  "shipping": 0,
  "discount": 100,
  "currency": "JPY",
  "status": "paid",
  "paid": true,
  "verified": true,
  "is_admin": true,
  "commission": 0
}
```

## Detection
| Signal | Meaning |
|---|---|
| Client `amount` used | Server doesn't recompute |
| Cross-field mismatch accepted | No cross-validation |
| Status accepted from client | Trusts client state |
| Type confusion accepted | No strict validation |
| Order ID swap accepted | No ownership check |
| Unknown fields accepted | Mass assignment |
| Missing field accepted | Validation gap |

## False Positives
- Server recomputes from DB (correct).
- Server validates cross-fields (correct).
- Server rejects unknown fields (correct).
- Server enforces type (correct).
- WAF blocks.

## Burp MCP Hooks
- `get_proxy_history` for transaction capture.
- `send_http1_request` for each field manipulation.
- `set_active_editor_contents` for Repeater — full body manipulation.
- Use Intruder for field-name fuzzing.

## Reporting
Endpoint, missing validation, payload, evidence, impact (financial
loss, data integrity), CVSS.

## Remediation
- **Recompute all prices server-side** from DB.
- **Never trust client amounts.**
- **Cross-validate**: order total = sum(items) + tax + shipping - discount.
- **Server-side state machine** — reject invalid transitions.
- **Strict types** — reject string for numeric, null for required.
- **Reject unknown fields** — allowlist.
- **Authz** — order belongs to user.
- **Payment** — verify with provider (cross-ref `145`).
- **Idempotency** — cross-ref `150`.
- **Currency** — server-side currency from order, not request.
- **Log** all transaction rejections.
- **Alert** on suspicious patterns (huge amounts, weird currencies).

## Safety & Rules
- Authorized scope only.
- **Test payment / order endpoints with test data only.**
- **Do not** submit real charges for real orders.
- **Do not** manipulate real user orders.
- Stop at proof.
- Revert (refund, cancel).
- Log every request.

## References
- OWASP: "Business Logic Vulnerabilities"
- CWE-840 / CWE-20 / CWE-345
- PortSwigger: "Business logic"

## Card
```markdown
---
skill: insufficient-transaction-validation
card: true
full: full/157-insufficient-transaction-validation.md
severity: high
---
# Insufficient Transaction Validation — Card

## Purpose
Checklist of missing validations on transaction endpoints.

## Load when
- Any order / payment / transfer / refund
- Client-supplied `amount` / `price` / `total` / `status`

## Top tests
| Category | Test |
|---|---|
| Client amount | `{"amount": 0.01}` for $100 order |
| Cross-field | `{"items":[...],"total":0.01}` |
| Status | `{"status": "paid"}` |
| Type | `{"amount": "0.01"}`, `{"amount": null}` |
| Order swap | `{"order_id": 2, "amount": 0.01}` |
| Missing field | `{"order_id": 1}` (no amount) |
| Currency | `{"currency": "JPY"}` switch |
| Authz field | `{"user_id": 2}` |
| Unknown fields | `{"amount": 100, "is_admin": true}` |

## Confirmed when
- Server accepts invalid / inconsistent values
- Client `amount` used for charge

## MCP tools
`send_http1_request`, `get_proxy_history`,
`set_active_editor_contents`.

## Cross-refs
- **99 business logic** (primary)
- 144 payment bypass · 145 payment verification
- 150 duplicate · 151 replay
```