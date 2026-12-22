---
skill: otp-validation-logic-flaws
name: OTP Validation Logic Flaws
version: 1.0.0
category: logic
severity: high
owasp: [A04:2021, A07:2021]
cwe: [CWE-287, CWE-307, CWE-840]
tags: [vapt, otp, mfa, validation, logic]
mcp_tools: [send_http1_request, get_proxy_history, set_active_editor_contents]
inputs: [target, otp_endpoint, test_user]
outputs: [findings.json, poc/, evidence/]
---
# OTP Validation Logic Flaws

## Purpose
Detect flaws in OTP validation — reuse, binding, type confusion,
race, brute force, and state manipulation on OTP endpoints.

> **Partial novelty over `25`** — `25-mfa-bypass` covers bypass
> techniques; this skill focuses on **OTP validation logic** specifically.

## Cross-refs
- **`25-mfa-bypass`** — **primary** (bypass techniques)
- **`32-authentication-logic-flaws`** — type confusion, step skip
- **`98-race-conditions`** — OTP brute force via parallel
- **`150`** / **`151`** — replay

## When to Use
- 2FA TOTP / SMS / email OTP endpoint.
- Password reset OTP.
- Login OTP.
- Signup OTP.
- Any "enter 6-digit code" flow.

## Workflow

### Phase 1 — Reuse & binding
1. **OTP reuse**: submit same OTP twice → both succeed?
2. **OTP cross-session**: submit OTP in session A to validate session B?
3. **OTP cross-user**: submit OTP from user A's flow to user B?
4. **OTP after password change**: OTP works after password change?
5. **OTP after MFA re-enrollment**: old OTP works?

### Phase 2 — Type confusion
6. **Type confusion**:
   - `{"otp": 123456}` (number)
   - `{"otp": "123456"}` (string)
   - `{"otp": null}`
   - `{"otp": ""}`
   - `{"otp": true}`
   - `{"otp": 0}`
   - `{"otp": -123456}`
   - `{"otp": [123456]}`
   - `{"otp": {"$ne": ""}}`
   - `{"otp": "000000"}` (leading zeros?)
   - `{"otp": "12345"}` (5-digit — should reject)
   - `{"otp": "1234567"}` (7-digit)
   - `{"otp": "123456 "}` (trailing space)
   - `{"otp": " 123456"}` (leading space)
   - `{"otp": "١٢٣٤٥٦"}` (Arabic digits)
7. **Missing field**: `{}` (no OTP field) — does validation pass?
8. **Duplicate field**: `{"otp": "000000", "otp": "123456"}`

### Phase 3 — Race
9. **OTP brute force** (cross-ref `98`):
   - Send 100 OTPs in parallel.
   - Expected: rate limit.
   - If 100 accepted → brute force possible.
10. **OTP race**: submit correct OTP twice in parallel → both
    succeed?

### Phase 4 — State manipulation
11. **Step skip** (cross-ref `32`): direct navigation past OTP.
12. **State flag**: `{"mfa_verified": true}` in body / cookie.
13. **JWT claim**: `{"mfa": true}` in JWT (cross-ref `72`).

### Phase 5 — Predictability
14. **Predictable OTP**:
    - Sequential OTPs (000001, 000002).
    - Time-based (timestamp).
    - User-ID-based (`user_id` mod something).
15. **OTP leakage**:
    - Response includes OTP? (real; not sent to user.)
    - Logs? Error message?
    - OTP in response headers?
16. **Expiry**:
    - Does OTP expire after 5 min?
    - After 1 hour? After 1 day?

## Payload Library

**Reuse test**
```
1. POST /otp/request {"phone": "+91..."} → 200 (OTP sent)
2. POST /otp/verify {"otp": "123456"} → 200 (verified)
3. POST /otp/verify {"otp": "123456"} → 200?
   If yes → OTP reusable
```

**Binding test**
```
1. Get OTP for session A.
2. In session B: POST /otp/verify {"otp": "123456"}
   If B accepted → OTP not bound to session.
```

**Cross-user test**
```
1. User A: POST /otp/request → OTP_A
2. User B: POST /otp/verify {"otp": "OTP_A"}
   If accepted → OTP not bound to user.
```

**Type confusion payloads**
```json
{"otp": 123456}
{"otp": "123456"}
{"otp": null}
{"otp": ""}
{"otp": true}
{"otp": 0}
{"otp": -123456}
{"otp": [123456]}
{"otp": {"$ne": ""}}
{"otp": "000000"}
{"otp": "12345"}
{"otp": "1234567"}
{"otp": "123456 "}
{"otp": " 123456"}
{"otp": "١٢٣٤٥٦"}
```

**Missing / duplicate fields**
```json
{}
{"otp": "000000", "otp": "123456"}
```

**Parallel OTP brute force**
```
# 100 parallel OTPs (000000..000099)
for i in 0..99:
  POST /otp/verify {"otp": f"{i:06d}"}
# All in parallel (single-packet attack — cross-ref 98)
# Expected: rate limited after 5.
# If 100 accepted → brute force possible.
```

**Step skip**
```
1. POST /login step 1 → session
2. GET /dashboard (skip /otp/verify)
3. If dashboard loads → step skip
```

**State flag**
```json
{"mfa_verified": true}
```
```http
Cookie: mfa_verified=true
```
```json
// JWT
{"mfa": true}
```

**Predictability check**
```
1. Request 5 OTPs.
2. Compare: sequential? same? pattern?
3. Try OTP+1, OTP-1.
```

**Expiry check**
```
1. Request OTP at T0.
2. Try at T0+1s, T0+1m, T0+5m, T0+1h, T0+1d.
3. Report when it fails (expected: 5-15 min).
```

**Leak check**
```
Response includes OTP in body? headers? error message?
Log file accessible? cross-ref 88.
```

## Detection
| Signal | Meaning |
|---|---|
| OTP reused | Confirmed |
| Cross-session OTP accepted | Confirmed |
| Cross-user OTP accepted | Confirmed |
| Type confusion accepted | Confirmed |
| Missing OTP field accepted | Critical |
| Brute force without rate limit | Confirmed |
| Predictable OTP | Confirmed |
| Step skip works | Confirmed |
| OTP leaked in response | Critical |
| OTP never expires | Weak |

## False Positives
- OTP single-use enforced (correct).
- Rate limit enforced after 5 (correct).
- OTP bound to user (correct).
- OTP expires in 5 min (correct).
- Type strict (integer only, correct).
- WAF blocks.

## Burp MCP Hooks
- `send_http1_request` for each test.
- `set_active_editor_contents` for Repeater.
- For parallel OTP brute force, cross-ref `98` (single-packet
  attack) — this is the main use.
- `get_proxy_history` for OTP flow capture.

## Reporting
Endpoint, technique (reuse / binding / type confusion / brute force /
step skip / predictability), payload, evidence, impact (MFA bypass,
ATO), CVSS.

## Remediation
- OTP single-use (mark used).
- OTP bound to user + session + purpose.
- Short TTL (5-15 min).
- Rate limit (5 attempts per OTP, 10 OTPs/hour).
- Strict integer input validation (6 digits, numeric).
- Reject non-numeric / wrong length / null.
- Server-side state (never trust client flag).
- CSPRNG for OTP generation.
- No OTP leakage in response.
- Log OTP failures.
- Alert on suspicious pattern.

## Safety & Rules
- Authorized scope only.
- Use test account + test phone/email.
- **Do not** brute force real user OTPs.
- **Do not** exfiltrate OTP from real users.
- Cap parallel OTP attempts at 100 (per `98`).
- Revert state (logout).
- Log every request.

## References
- OWASP: "MFA Bypass"
- CWE-287 / CWE-307 / CWE-840
- PortSwigger: "2FA bypass"
- "OTP brute force" research

## Card
```markdown
---
skill: otp-validation-logic-flaws
card: true
full: full/155-otp-validation-logic-flaws.md
severity: high
---
# OTP Validation Logic Flaws — Card

## Purpose
Reuse, binding, type confusion, brute force, step skip.

## Load when
- 2FA / login / reset / signup OTP endpoint
- Any "enter 6-digit code" flow

## Top tests
| Test | Payload |
|---|---|
| Reuse | submit same OTP twice |
| Cross-session | OTP in wrong session |
| Type confusion | `{"otp": 123456}`, `{"otp": null}`, `{"otp": ""}`, `{"otp": true}` |
| Missing | `{}` |
| Duplicate | `{"otp":"x","otp":"y"}` |
| Brute force | 100 parallel (cross-ref 98) |
| Step skip | GET /dashboard post-login |
| State flag | `{"mfa_verified": true}` |
| Predictable | compare 5 OTPs |
| Expiry | test at T+5m, 1h, 1d |

## Confirmed when
- OTP reused / cross-session / type confusion / brute force
- Step skip works
- OTP leaked in response

## MCP tools
`send_http1_request`, `set_active_editor_contents`,
parallel via `98` single-packet attack.

## Cross-refs
- **25 MFA bypass** (primary) · **32 auth logic**
- **98 race** (brute force parallel)
- 150/151 duplicate/replay
```