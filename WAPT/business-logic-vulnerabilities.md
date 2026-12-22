---
skill: business-logic-vulnerabilities
name: Business Logic Vulnerability Testing
version: 1.0.0
category: logic
severity: high
owasp: [A04:2021]
cwe: [CWE-840, CWE-841, CWE-799]
tags: [vapt, logic, business-logic, workflow, price, coupon]
mcp_tools: [send_http1_request, send_http2_request, get_proxy_history, get_sitemap, set_active_editor_contents, send_burp_collaborator, get_burp_collaborator_interactions]
inputs: [target, endpoints, workflows, test_user]
outputs: [findings.json, poc/, evidence/]
---

# Business Logic Vulnerabilities

## Purpose
Detect flaws in application logic that allow attackers to achieve
unintended outcomes without breaking a security boundary directly.
Covers price manipulation, discount/coupon abuse, workflow bypass,
quantity manipulation, currency attacks, trial abuse, referral abuse,
and more.

## When to Use
- **Any** application with business flows:
  - E-commerce: cart, checkout, payment, coupon, refund, shipping.
  - SaaS: subscription, trial, plan change, billing, invoices.
  - Fintech: transfer, withdrawal, deposit, currency exchange.
  - Social: post, follow, like, vote, share, referral.
  - Booking: reservation, cancellation, refund.
  - Education: enrollment, course, exam, certificate.
  - Healthcare: appointment, prescription, insurance.
  - Anywhere numbers, amounts, quantities, dates, sequences matter.

- **Any** multi-step workflow (registration → verification →
  onboarding, checkout → payment → fulfillment).
- **Any** rate-limited or quota-limited feature.
- **Any** tiered/plan-based feature.

## Preconditions & Signals
- Numbers in requests (price, quantity, discount, fee, tax).
- Multi-step workflows (steps have IDs / tokens).
- State transitions with checks.
- Coupons / promo codes.
- Referral / invite codes.
- Trials / free tiers.
- Currency fields.
- Negative value support?
- Decimal value support?
- Zero values accepted?
- Very large values accepted?
- Unicode / whitespace in numbers?
- Client-supplied price / amount?
- Client-supplied role / plan / tier?

## Agent Workflow

### Phase 0 — Map business flows
1. **Enumerate flows** via `get_proxy_history` + `get_sitemap`. List:
   - E-commerce: browse → cart → checkout → payment → confirm →
     fulfillment → refund.
   - SaaS: signup → trial → upgrade → billing → cancel → renew.
   - Fintech: account → transfer → withdrawal → deposit →
     exchange → fee.
   - Social: signup → post → like → follow → share → referral.
   - Booking: search → select → book → confirm → cancel → refund.
2. **Identify state-changing endpoints** per flow.
3. **Identify numeric / value parameters**:
   - Price, amount, total, subtotal, tax, fee, discount, coupon,
     credit, balance, quantity, count, limit, tier, plan, currency.
4. **Identify trust boundaries** — which values does the client
   supply that the server trusts?

### Phase 1 — Numeric manipulation
5. **Price / amount manipulation**:
   - Negative: `-100`, `-0.01`
   - Zero: `0`, `0.00`
   - Extremely small: `0.0001`, `0.000001`
   - Very large: `999999999`, `9999999999999`
   - Overflow: `2^31`, `2^63`
   - Float precision: `0.1 + 0.2 = 0.30000000000000004` (float
     precision)
   - Scientific notation: `1e10`, `1e-10`
   - NaN / Infinity: `NaN`, `Infinity`, `-Infinity`
   - Empty: `""`, `" "`, `null`, `undefined`
   - Type confusion: `"100"` (string) vs `100` (number) vs `[100]`
     vs `{"value": 100}`
   - Duplicate field: `{"price": 10, "price": 0}`
   - Unicode digits: `١٠٠` (Arabic), `一〇〇` (Chinese)
6. **Quantity manipulation**:
   - Negative quantity → subtracts from total
   - Very large quantity → exceeds stock, or int overflow
   - Decimal quantity (if integer expected) → rounding
   - Zero quantity → free item?
   - Multiple quantity fields (parameter pollution)
7. **Discount / coupon abuse**:
   - Coupon reuse (after use, still valid?)
   - Coupon stacking (apply multiple)
   - Coupon on sale items (excluded?)
   - Coupon with wrong user (coupon tied to user?)
   - Coupon to wrong product / category
   - Coupon after cancel
   - Coupon amount > cart total (negative order?)
   - Expired coupon
   - Coupon brute force (enumerate)
   - Coupon IDOR (access another user's coupon)
   - Coupon name manipulation (`SAVE10` → `SAVE100`)
   - Coupon case / whitespace
   - Coupon with `%` → server interprets as percentage
   - Coupon with `"100% off"`
   - Coupon stacking via race (cross-ref `98`)
8. **Tax / fee manipulation**:
   - Set tax = 0
   - Set fee = negative
   - Set currency to different
   - Set country to tax-haven
   - Send `tax_exempt: true`
9. **Currency manipulation**:
   - Different currency on each step (bypass FX)
   - Currency with 0 decimals (JPY) vs 2 decimals (USD) vs 3 (KWD)
   - Currency confusion (BTC vs USDT)
   - Currency switch after price is set
   - Currency switch after payment

### Phase 2 — Workflow manipulation
10. **Step skipping**:
    - Skip verification step (email, phone, KYC, captcha)
    - Skip payment step
    - Skip terms acceptance
    - Skip captcha
    - Skip MFA
    - Skip secondary approval
11. **Step reordering**:
    - Step 3 before step 1
    - Step 2 twice
    - Step 1 with step 3 params
12. **State manipulation**:
    - Modify state field (status, stage, step) in request
    - Modify state in cookie
    - Modify state in JWT
    - Modify state in URL
13. **Token manipulation**:
    - Modify step token
    - Reuse token across sessions
    - Predict token
    - Race token (cross-ref `98`)
14. **Resubmission**:
    - Re-submit step 1 after step 2 (undo payment?)
    - Re-submit completed step
    - Re-submit with changed params
15. **Cancellation**:
    - Cancel after fulfillment (refund + keep product?)
    - Cancel after shipping
    - Cancel after service consumed
    - Cancel after payout
16. **Plan / tier manipulation**:
    - Change plan without payment
    - Downgrade after consuming resources
    - Upgrade without billing
    - Stay on trial forever (extend trial)
    - Create new trial per email
    - Delete account, re-register for new trial
    - Trial → paid → refund → still pro
17. **Feature flag manipulation**:
    - `{"premium": true}` in profile
    - `{"is_pro": true}` in request
    - `{"subscription": "pro"}` in request
    - Feature flag header / cookie

### Phase 3 — Abuse scenarios
18. **Trial abuse**:
    - Re-register with new email
    - Use `+alias` email addresses (`user+1@x.com`)
    - Disposable email services
    - Delete account → re-register
    - Multiple accounts per user
    - Trial extension via support ticket
    - Trial extension via race (cross-ref `98`)
19. **Referral abuse**:
    - Self-referral (create new account, refer from main)
    - Referral code brute force
    - Referral code reuse (one code → many accounts)
    - Referral reward without qualifying action
    - Referral reward after refund
20. **Coupon abuse** (as above)
21. **Refund abuse**:
    - Refund + keep product
    - Refund + reorder with refunded money
    - Refund multiple times (race)
    - Refund different amount than paid
    - Refund to different account
    - Refund before fulfillment
    - Refund after cancel (double refund)
22. **Inventory abuse**:
    - Order last item, hold, cancel, reorder
    - Stock reserve forever
    - Buy 0 of item, keep reservation
    - Negative stock via negative quantity
23. **Rating / review abuse**:
    - Rate own product
    - Vote multiple times (race)
    - Delete review, re-review (unlimited)
    - Rate without purchase
    - Rate beyond limit
24. **Content abuse**:
    - Post unlimited (bypass limit)
    - Post after ban
    - Delete + recreate to extend
    - Bypass char limit via encoding
    - Bypass rate limit (race)
25. **Rate limit abuse**:
    - Bypass via race (cross-ref `98`)
    - Bypass via header (XFF, cross-ref `22`)
    - Bypass via method (GET vs POST)
    - Bypass via path (`/api/v1/` vs `/api/v2/`)
    - Bypass via encoding
    - Bypass via account variations
26. **Quota abuse**:
    - Exceed quota via race
    - Exceed quota via subaccount
    - Exceed quota via admin override
    - Exceed quota via negative increment
27. **Invitation abuse**:
    - Invite yourself as admin
    - Invite non-existent email → claim invite
    - Reuse invite code
    - Modify invite code (IDOR)
    - Modify role on invite
    - Race invite accept (cross-ref `98`)
28. **Support / ticket abuse**:
    - Priority escalation
    - Refund request via ticket (bypass business logic)
    - Discount via ticket
    - Manual account actions
29. **Notification / email abuse**:
    - Trigger email bomb (many notifications)
    - Change email to victim's email (cross-ref `21`)
    - Trigger password reset on victim (cross-ref `26`)
    - Trigger email verification spam
30. **Search / filter abuse**:
    - Bypass filter (access restricted items)
    - Filter to enumerate inventory
    - Search across tenants (cross-ref `58`)
31. **Cart manipulation**:
    - Add to cart, modify price (via param)
    - Add 0 quantity
    - Add negative quantity (refund)
    - Cart total manipulation
    - Cart currency manipulation
    - Cart item swap (cheap item at expensive price)
32. **Checkout abuse**:
    - Bypass payment (skip step)
    - Pay with zero
    - Pay with expired card (if not validated)
    - Pay with same card twice
    - Change price in last step
    - Change currency in last step
    - Change shipping address to victim's
    - Ship to unlocked address
33. **Payment manipulation**:
    - Client-supplied amount / currency
    - Client-supplied payment method
    - Payment confirmation without charge
    - Chargeback without refund
    - Payment race (cross-ref `98`)
    - Payment with victim's stored card
    - Payment via reuse of old payment token
34. **Subscription manipulation**:
    - Downgrade after consuming (pricing)
    - Upgrade without payment
    - Cancel after use
    - Reactivate without payment
    - Prorate manipulation
    - Billing cycle manipulation
    - Prepay → consume → refund
    - Apply coupon → upgrade → refund → still upgraded
35. **Account merge / transfer**:
    - Merge without consent
    - Transfer without auth (cross-ref `57`)
    - Transfer to self
    - Merge across tenants (cross-ref `58`)
36. **KYC / verification abuse**:
    - Skip verification
    - Fake verification (upload fake docs)
    - Verification race (cross-ref `98`)
    - Verification after ban
    - Verification on behalf of another user
37. **Moderation / ban abuse**:
    - Bypass ban (new account)
    - Bypass ban via recovery
    - Ban evasion via IP change
    - Ban evasion via username change
    - Ban evasion via appeal
38. **Order fulfillment**:
    - Fulfillment of unpaid order
    - Fulfillment of cancelled order
    - Fulfillment of refunded order
    - Fulfillment of duplicate order
    - Fulfillment to wrong address
    - Fulfillment of fraud order

### Phase 4 — Parameter pollution
39. **Duplicate fields**:
    ```json
    {"price": 100, "price": 0}
    ```
    Server uses first or last? Attacker can influence.
40. **Array values**:
    ```json
    {"price": [100, 0]}
    ```
    Server uses first or last?
41. **Parameter pollution (query)**:
    ```
    ?price=100&price=0
    ?id=1&id=2
    ```
42. **Type confusion**:
    ```json
    {"price": "100"}
    {"price": true}
    {"price": null}
    {"price": {"value": 100}}
    {"price": {"$ne": "100"}}
    ```
43. **Nested field injection**:
    ```json
    {"price": 100, "price.value": 0}
    {"amount": 100, "amount[value]": 0}
    ```

### Phase 5 — Combine with other skills
44. **Race + business logic** — cross-ref `98`.
45. **Mass assignment** — over-posting fields (cross-ref `59`).
46. **Authz bypass** — access admin pricing / discount (cross-ref
    `57`).
47. **IDOR** — access other users' orders (cross-ref `52`).
48. **MFA bypass** — skip MFA in flow (cross-ref `25`).
49. **XSS via coupon / review** — cross-ref `11`.
50. **SSRF via URL params** — cross-ref SSRF.

### Phase 6 — Consolidate
51. **One finding per root cause**.
52. **Classify impact**:
    - Financial loss (price manipulation, coupon abuse)
    - Free services (trial abuse, feature unlock)
    - Data disclosure (via flow bypass)
    - Account access (via flow bypass)
    - Privilege escalation (via workflow)
    - DoS (via race or quota abuse)
53. **Write `findings.json`, `poc/`, `evidence/`.**

## Payload Library

**Numeric — price / amount**
```
-100
-1
-0.01
0
0.00
0.0001
0.000001
999999999
9999999999999
2147483647     (2^31-1, int overflow)
2147483648     (2^31)
9223372036854775807   (2^63-1)
9223372036854775808   (2^63)
1e10
1e-10
NaN
Infinity
-Infinity
""
" "
null
"null"
"NaN"
"Infinity"
"1,000"        (comma)
"1.000,00"     (EU format)
"1.000,00"     (other format)
"1e10"
"0x10"         (hex)
"0b10"         (binary)
"0o10"         (octal)
"١٠٠"          (Arabic 100)
"一〇〇"        (Chinese 100)
```

**Numeric — as different types**
```json
{"price": 100}
{"price": "100"}
{"price": true}
{"price": false}
{"price": null}
{"price": []}
{"price": [100]}
{"price": [100, 0]}
{"price": [0, 100]}
{"price": {}}
{"price": {"value": 100}}
{"price": {"value": 0}}
{"price": {"$ne": 100}}
{"price": {"$gt": 0}}
{"price": 100, "price": 0}
{"price": 0, "price": 100}
```

**Numeric — in query string**
```
?price=100
?price=0
?price=-100
?price=100&price=0
?price=0&price=100
?price[]=100&price[]=0
?price[0]=0
```

**Currency manipulation**
```
{"currency": "USD"}
{"currency": "EUR"}
{"currency": "JPY"}         (0 decimals)
{"currency": "KWD"}         (3 decimals)
{"currency": "BTC"}
{"currency": "USDT"}
{"currency": "USD", "amount": 100, "display_currency": "EUR"}
{"currency": "EUR", "amount": 100, "display_currency": "USD"}
{"currency": "JPY", "amount": 0.5}      (0 decimals but .5)
```

**Currency switch after price**
```
Step 1: POST /cart {item: A, currency: USD} → price $100
Step 2: POST /checkout {currency: JPY} → price ¥100 (¥100 = $0.70)
```
(Currency switch after price set → massive discount.)

**Discount / coupon**
```
{"coupon": "SAVE10"}
{"coupon": "SAVE10"} ×100              (reuse)
{"coupon": "SAVE10", "coupon": "SAVE20"}  (stacking)
{"coupon": ["SAVE10", "SAVE20"]}        (stacking)
{"coupon": "SAVE10; SAVE20"}            (semicolon)
{"coupon": "SAVE10%0d%0aSAVE20"}        (CRLF)
{"coupon": "SAVE10, SAVE20"}            (comma)
{"coupon": "SAVE10 "}                   (trailing space)
{"coupon": " SAVE10"}                   (leading space)
{"coupon": "save10"}                    (case)
{"coupon": "SAVE100"}                   (modify name)
{"coupon": "SAVE999999"}                (brute force)
{"coupon": "%"}                          (percent sign)
{"coupon": "100%"}                       (100% off)
{"coupon": "100% off"}                   (with text)
{"discount": 100}
{"discount": -100}
{"discount": 999999}
{"discount_type": "percent", "discount": 100}
{"discount_type": "fixed", "discount": 999999}
```

**Coupon IDOR**
```
{"coupon_id": "coupon-of-another-user"}
{"coupon_id": "123"}                     (increment)
```

**Tax / fee**
```
{"tax": 0}
{"tax": -100}
{"tax_rate": 0}
{"tax_rate": -1}
{"tax_exempt": true}
{"fee": 0}
{"fee": -100}
{"shipping": 0}
{"shipping": -100}
{"country": "tax-haven"}
```

**Quantity**
```
{"quantity": -1}
{"quantity": -100}
{"quantity": 0}
{"quantity": 1.5}
{"quantity": 999999999}
{"quantity": 9999999999999}
{"quantity": "1"}
{"quantity": "1.5"}
{"quantity": "1e10"}
{"quantity": "0x10"}
{"quantity": "1 1"}        (space)
{"quantity": "1,000"}      (comma)
{"quantity": true}
{"quantity": null}
```

**Quantity pollution**
```
{"quantity": 1, "quantity": 0}
{"quantity": [1]}
{"quantity": [1, 0]}
{"quantity": [0, 1]}
```

**Workflow — step skipping**
```
POST /register {user, pass}
POST /complete-onboarding                  (skip email verify)
POST /verify-email {token: FAKE}          (skip email step)
POST /create-account {skip_verify: true}
POST /checkout {skip_payment: true}
POST /checkout {payment_method: "free"}
POST /premium/access {skip_payment: true}
```

**Workflow — state manipulation**
```
{"stage": "verified"}
{"step": 3}
{"status": "paid"}
{"status": "approved"}
{"verified": true}
{"is_verified": true}
{"email_verified": true}
{"kyc_verified": true}
{"mfa_verified": true}
{"payment_verified": true}
{"approved": true}
{"is_approved": true}
```

**Workflow — token manipulation**
```
{"step_token": "attacker-controlled"}
{"token": "step1-token-on-step3"}
{"continue_token": "already-completed-step"}
```

**Workflow — resubmission**
```
1. Complete step 1 (e.g., payment).
2. Re-submit step 1 with modified params.
   - Does step 1 accept new params after completion?
   - Does step 1 re-run (double charge / refund)?
```

**Plan / tier manipulation**
```
{"plan": "pro"}
{"plan": "enterprise"}
{"plan_id": 999}
{"tier": "premium"}
{"subscription": "pro"}
{"subscription_tier": "pro"}
{"subscription_status": "active"}
{"is_pro": true}
{"is_premium": true}
{"is_subscribed": true}
{"premium": true}
{"trial": false}
{"trial_ends_at": "2099-01-01"}
{"trial_ends_at": "1970-01-01"}
```

**Trial abuse**
```
1. Register with user@x.com → trial.
2. Register with user+1@x.com → trial.
3. Register with user+2@x.com → trial.
4. Delete account, re-register.
5. Support ticket: "extend trial"
6. Support ticket: "trial expired by mistake"
7. Change account email to new one → new trial?
```

**Referral abuse**
```
1. Register account A → get referral code A.
2. Register account B (new email) → use code A.
3. Redeem reward on A.
4. Register account C with code A → redeem again.
5. Register account D with code A → redeem again.
...
```

**Referral code brute force**
```
for code in common_codes:
  POST /referral/redeem {code}
  if success: record
```

**Refund abuse**
```
1. Pay $100.
2. POST /refund {order_id} → refund $100.
3. Order still delivered?
4. POST /refund {order_id} again → second refund?
5. Reorder with refund → get 2 items for 1 payment?
```

**Refund amount manipulation**
```
POST /refund {order_id, amount: 200}    (paid 100)
POST /refund {order_id, amount: -100}   (negative refund)
POST /refund {order_id, amount: 0.01}   (tiny refund — bypass?)
```

**Refund to different account**
```
POST /refund {order_id, refund_to: "attacker-account"}
POST /refund {order_id, refund_account_id: 999}
```

**Order manipulation**
```
POST /order {item: "cheap", quantity: 1, price: 0.01}
POST /order {item: "cheap", quantity: 1, price: -1}
POST /order {item: "expensive", price: 0.01}    (client-supplied price)
POST /order {item_id: 1, amount: 0.01}
POST /order {item_id: 1, total: 0}
```

**Cart manipulation**
```
POST /cart/add {item: "expensive", price: 0.01}
POST /cart/add {item: "expensive", price: -100}
POST /cart/add {item: "expensive", discount: 100}
POST /cart/add {item: "expensive", quantity: -1}
POST /cart/update {item_id: 1, price: 0.01}
POST /cart/update {item_id: 1, quantity: 0}
```

**Checkout manipulation**
```
POST /checkout {payment_method: "none"}
POST /checkout {payment_method: "free"}
POST /checkout {skip_payment: true}
POST /checkout {paid: true}
POST /checkout {paid_amount: 0}
POST /checkout {amount: 0}
POST /checkout {currency: "JPY"}                (currency switch)
POST /checkout {total: 0}
POST /checkout {total: -100}
POST /checkout {shipping: "pickup"}             (free shipping)
```

**Payment manipulation**
```
POST /payment/charge {amount: 0}
POST /payment/charge {amount: 0.01}
POST /payment/charge {amount: -100}
POST /payment/charge {card: "attacker-card"}
POST /payment/charge {card_token: "victim's-token"}
POST /payment/charge {payment_method: "cash"}
POST /payment/confirm {paid: true}              (fake confirm)
POST /payment/confirm {transaction_id: "fake"}
POST /payment/confirm {status: "success"}
```

**Stored card manipulation**
```
1. User A has stored card.
2. User B's request: {card_id: "user-a-card-id"}
3. Payment charged to user A's card.
```
(Cross-ref `52-horizontal-privilege-escalation`.)

**Payment token reuse**
```
1. Pay $100 → get payment token T.
2. Use T again to pay $100 → charged again? (reuse)
3. Change amount to $10000 with T → charged $10000?
```

**Subscription manipulation**
```
POST /subscribe {plan: "pro", amount: 0}
POST /subscribe {plan: "pro", coupon: "100% off"}
POST /subscribe {plan: "pro", trial: true}
POST /subscribe {plan: "pro", trial_days: 9999}
POST /subscribe {plan: "pro", billing_cycle: "free"}
POST /upgrade {plan: "pro"}             (no payment)
POST /downgrade {plan: "free"}          (after use)
POST /cancel {reason: "refund"}
POST /reactivate {skip_payment: true}
```

**Account merge**
```
POST /account/merge {other_user_id: victim}
POST /account/merge {other_email: victim@x.com}
POST /account/merge {target: victim}
POST /account/transfer {to: victim, amount: 100}
```

**KYC / verification**
```
POST /kyc/verify {document: "fake", document_type: "passport"}
POST /kyc/verify {skip: true}
POST /kyc/verify {verified: true}
POST /kyc/verify {status: "approved"}
```

**Moderation / ban**
```
POST /appeal {reason: "x"}              (after ban)
POST /unban {user_id: <attacker>}       (if allowed)
POST /new-account {email: victim@x.com} (after ban of same email)
```

**Feature flag manipulation**
```
{"premium": true}
{"is_pro": true}
{"subscription": "pro"}
{"plan": "enterprise"}
{"features": ["premium", "unlimited"]}
{"tier": 999}
```
(Cross-ref `59-mass-assignment`.)

**Parameter pollution — all of the above**
```
{"amount": 100, "amount": 0}
{"amount": [100, 0]}
{"amount": [0, 100]}
{"amount": {"value": 100, "value": 0}}
{"price": 100, "price": 0, "price": -100}
```

**JSON duplicate fields**
```json
{"amount": 100, "amount": 0}
{"price": 100, "price": 0}
{"quantity": 10, "quantity": 1}
```
(If server uses first vs last differently from validator, race the
JSON parser → potential.)

**Nested field injection**
```json
{"amount": 100, "amount.value": 0}
{"price": 100, "price.value": 0}
{"order": {"price": 100}, "order.price": 0}
{"cart": {"total": 100}, "cart.total": 0}
```

**Type confusion — server-side sorting**
```json
{"price": [100, 0], "price_sort": "min"}    (uses min → 0)
{"price": [100, 0], "price_sort": "max"}    (uses max → 100)
{"price": [100, 0], "amount_used": "min"}
```

**Encoding bypass**
```
{"price": "100"}
{"price": "100 "}         (trailing space)
{"price": " 100"}         (leading space)
{"price": "100%00"}       (null byte)
{"price": "100.00.00"}    (multiple dots)
{"price": "1,000.00"}     (comma)
{"price": "1.000,00"}     (EU)
{"price": "100\u0000"}    (null unicode)
{"price": "100\u00a0"}    (non-breaking space)
{"price": "100\r\n"}      (CRLF)
```

**NaN / Infinity**
```json
{"price": NaN}
{"price": Infinity}
{"price": -Infinity}
{"price": "NaN"}
{"price": "Infinity"}
{"price": "inf"}
{"price": "-inf"}
```
(If parsed by JS/Python → NaN/Infinity → bypass comparisons.)

**Scientific notation**
```json
{"price": 1e10}
{"price": 1e-10}
{"price": "1e10"}
{"price": "1e-10"}
{"price": 1E10}
```

**Hex / octal / binary**
```json
{"price": "0x10"}       (hex → 16)
{"price": "0b10"}       (binary → 2)
{"price": "0o10"}       (octal → 8)
```

**Bypass — trailing zeros**
```json
{"price": "100.00"}
{"price": "100.000000"}
{"price": "100.00000000000001"}
```

**Bypass — int overflow**
```json
{"quantity": 2147483648}
{"quantity": 9223372036854775808}
{"quantity": 9999999999999999999999999}
```
(May wrap to negative.)

**Bypass — float precision**
```json
{"price": 0.1 + 0.2}    (not valid JSON but as JS call → 0.30000000000000004)
{"price": 0.1}
{"price": 0.2}
```

**Bypass — Unicode digits**
```json
{"price": "١٠٠"}        (Arabic-Indic digits)
{"price": "一〇〇"}      (Chinese numerals)
{"price": "๑๐๐"}         (Thai digits)
```

## Detection & Validation
| Signal | Meaning |
|---|---|
| Negative quantity accepted | Price manipulation confirmed |
| Zero amount accepted | Business logic bypass |
| Currency switch after price set | Currency manipulation |
| Coupon reused | Coupon race / logic flaw |
| Coupon stacked | Stacking bypass |
| Trial extended | Trial abuse |
| Referral reward for self | Referral abuse |
| Refund + keep product | Refund abuse |
| Free plan after downgrade | Feature unlock bypass |
| Admin plan via mass assignment | Privilege escalation |
| Step skipped (no verify) | Workflow bypass |
| State field manipulated | Workflow bypass |
| 2+ successes in race | Race + logic (cross-ref `98`) |

## False Positives
- Endpoint is designed for negative values (e.g., adjustment).
- Test used test account with elevated privileges.
- Business logic is intentionally permissive (e.g., free trial
  designed to be extendable).
- WAF blocks.
- Race conditions not confirmed (cross-ref `98`).
- Coupon is designed for multi-use.
- Refund is designed to allow keeping product (rare).

## Burp MCP Hooks
- `get_proxy_history` for flow mapping (cart → checkout → confirm).
- `set_active_editor_contents` for Repeater to manipulate payloads.
- `send_http1_request` / `send_http2_request` for each probe.
- For race scenarios — cross-ref `98` (single-packet attack).
- `send_burp_collaborator` for OOB (unlikely but possible if flow
  triggers external call).
- `get_burp_collaborator_interactions` to confirm.
- **Use Intruder** via `set_active_editor_contents` +
  `set_task_execution_engine_state` for numeric fuzzing.

## Reporting
Endpoint, workflow stage, technique (numeric manipulation / step
skipping / coupon abuse / refund abuse / currency switch / etc.),
payload, evidence (successful state change, order / charge evidence),
impact (financial loss, free services, privilege escalation),
CVSS.

## Remediation
- **Never trust client-supplied** prices, amounts, currency,
  discounts, quantities, plan, tier, role, status.
- Server-side validation of all numeric inputs:
  - Range checks (positive, max value).
  - Type checks (integer, decimal).
  - Currency consistency.
- Server-side computation of:
  - Total = sum of items × price
  - Tax = computed from server-side tax table
  - Discount = server-side coupon lookup
  - Currency = server-side currency list
  - Price = server-side price table
- Recompute all derived values server-side (never trust client).
- Enforce workflow state machine server-side.
- One-time tokens for steps (atomic consumption).
- Reject out-of-order step transitions.
- Coupon atomic redemption (single-use in transaction).
- Trial tied to identity (email, phone, device, payment method).
- Trial rate limits.
- Referral abuse prevention (self-referral, disposable email,
  device fingerprint).
- Refund atomic (single refund per order).
- Idempotency keys for payment / refund.
- Atomic state transitions (compare-and-swap, locks).
- Feature flags server-side.
- Audit all business logic events.
- Test business logic in CI (contract tests).
- Rate limiting per flow.
- Currency switch → invalidate cart.
- Reject duplicate / unknown fields.
- Validate parameter types strictly.
- Log and alert on suspicious flows.

## Safety & Rules
- Authorized scope only.
- **Use test accounts and test data only.**
- **Do not** cause real financial loss (real charges, real refunds,
  real coupon abuse on production).
- Use test payment methods (or staging environment).
- **Do not** trigger real refunds / cancellations on real orders.
- **Do not** exceed quotas massively (DoS).
- Stop at proof of business logic flaw.
- Revert any state changes (refund test charges, cancel test
  orders).
- **Coordinate with client** for production flow testing —
  business logic abuse affects real users.
- Log every request.

## References
- OWASP: "Business Logic Vulnerabilities"
- CWE-840 / CWE-841 / CWE-799
- PortSwigger: "Business logic vulnerabilities"
- "The Web Application Hacker's Handbook" — business logic chapter
- HackerOne disclosures: business logic writeups

## Card

```markdown
---
skill: business-logic-vulnerabilities
card: true
full: full/99-business-logic-vulnerabilities.md
severity: high
---
# Business Logic Vulnerabilities — Card

## Purpose
Flaws in application logic — price / discount / workflow / quota /
currency abuse without breaking security boundaries.

## Load when
- E-commerce, SaaS, fintech, booking, social, education flows
- Numeric params (price, amount, coupon, quantity, currency)
- Multi-step workflows
- Rate-limited / quota-limited features
- Trial / referral / invite features
- Plan / tier / subscription

## Signals
- Client-supplied price / amount / quantity / currency
- Multi-step workflow (register → verify → checkout)
- Coupon / promo code
- Trial / referral / invite
- Numeric fields accepting negative / zero / large values
- Plan / tier / subscription field in request

## Top probes
| Category | Payload |
|---|---|
| Negative price | `{"price": -100}` |
| Zero | `{"price": 0}` |
| Very large | `{"quantity": 999999999}` |
| Int overflow | `{"quantity": 2147483648}` |
| NaN / Infinity | `{"price": "NaN"}` |
| Coupon reuse | POST coupon ×10 |
| Coupon stack | `{"coupon": ["A","B"]}` |
| Currency switch | Step 1 USD, step 2 JPY |
| Step skip | POST /complete-onboarding |
| State manip | `{"status": "paid"}` |
| Plan escal | `{"plan": "enterprise"}` |
| Referral abuse | self-refer via new email |
| Refund abuse | refund + keep product |
| Trial abuse | `user+1@x.com`, `user+2@x.com` |
| Feature flag | `{"premium": true}` |

## MCP tools
`send_http1_request`, `send_http2_request`, `set_active_editor_contents`,
`get_proxy_history`. Race scenarios → `98-race-conditions`.

## Confirmed when
- Negative / zero / large value accepted → manipulation
- Coupon reused / stacked → abuse
- Step skipped → workflow bypass
- Plan upgraded without payment → abuse
- Refund accepted twice → abuse
- Trial extended via re-register → abuse
- Referral reward without qualifying action → abuse

## Load full skill for
- Full numeric manipulation catalogue
- Per-flow scenarios (e-commerce, SaaS, fintech, booking, social)
- Currency manipulation chains
- Trial / referral / coupon / refund abuse
- Parameter pollution types
- Remediation per category

## Cross-refs
- Race → `98` · Mass assignment → `59`
- Authz → `51`/`52`/`57` · MFA bypass → `25`
- Rate limit → `22` · IDOR → `52`
- Tenant → `58` · Session → `61`/`69`
```