---
skill: user-id-disclosure
name: User ID Disclosure Testing
version: 1.0.0
category: misconfig
severity: low-medium
owasp: [A01:2021]
cwe: [CWE-200, CWE-359]
tags: [vapt, disclosure, user-id, enumeration, pii]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# User ID Disclosure

## Purpose
Detect user IDs (database IDs, UUIDs, sequential IDs) exposed in
responses — enabling enumeration, IDOR, and account linking.

## Cross-refs
- `52-horizontal-privilege-escalation` (IDOR — direct object access)
- `139-predictable-resource-identifiers` (sequential IDs)
- `60-broken-object-property-level-authorization` (BOPLA)
- `21-username-enumeration`

## Workflow
1. **Response fields to check**:
   - `id`, `user_id`, `userid`, `uid`
   - `account_id`, `owner_id`, `created_by`, `updated_by`
   - `author_id`, `assigned_to`
   - Also nested: `user: { id: 1 }`, `owner: { id: 1 }`
2. **Endpoints that leak**:
   - User list endpoints
   - Comments / reviews (author ID)
   - Order history (order → user_id)
   - Public profiles
   - API responses (BOPLA on ID fields)
   - Export endpoints (CSV, JSON)
3. **Sequential vs UUID**:
   - Sequential (1, 2, 3...) → trivially enumerable.
   - UUIDv4 → not enumerable directly but still leaked.
   - UUIDv1 → timestamp-based → partially predictable.
   - Base64 / hash → not enumerable but often derivable.
4. **Chain** — user ID disclosure → try IDOR (cross-ref `52`).
5. **Report** — severity depends on whether IDs are:
   - Sequential + exposed → medium (IDOR prelude).
   - UUID + exposed → low (need leak to enumerate).
   - Internal ID in JS (not needed) → low.

## Payload Library

**BOPLA probe**
```http
GET /api/users/1 HTTP/1.1
Cookie: session=<low-priv>
```
Response includes `id`, `user_id`, `account_id` of other user.

**Sequential ID test**
```http
GET /api/users/1
GET /api/users/2
GET /api/users/3
```
(Enumerate as low-priv — if all 200, IDOR + enumeration.)

**ID enumeration pattern**
```http
GET /api/orders/1
GET /api/orders/2
...
```
(Cross-ref `52-horizontal-privilege-escalation`.)

**UUID leak**
```http
GET /api/users HTTP/1.1
Cookie: session=<low-priv>
```
Response:
```json
[{"id": "550e8400-e29b-41d4-a716-446655440000", "name": "Alice"}, ...]
```
(UUID leaked in list → still enumerable in future.)

**UUIDv1 detection**
- UUIDv1 format: `xxxxxxxx-xxxx-1xxx-xxxx-xxxxxxxxxxxx`
- Third group starts with `1` → version 1 (timestamp-based, predictable).
- UUIDv4: third group starts with `4`.

**ID leak in JWT** — cross-ref `71-jwt-misconfiguration` (JWT payload
often has `sub` with user ID).

**ID leak in URL** — cross-ref `63-session-token-leakage`.

**ID leak in error** — `"user 1234 not found"`.

**ID leak in comments** — HTML comments with user IDs.

**Chain to IDOR**
```
1. Leak user IDs from `/api/users`.
2. Try `/api/users/<leaked-id>` — IDOR?
```

## Detection
| Signal | Meaning |
|---|---|
| Sequential IDs in responses | Enumerable |
| UUIDs in responses | Leaked (not enumerable directly) |
| Other users' IDs visible to low-priv | BOPLA |
| IDs in JWT payload | Leaked |
| IDs in errors | Leaked |
| Enumeration via `?id=1,2,3` | Confirmed |

## Remediation
- Use UUIDv4 for public IDs.
- Never expose internal sequential IDs to clients.
- Enforce authz on every ID lookup (cross-ref `52`).
- Serialise with allowlist (cross-ref `60`).
- Do not return `id` for other users' objects in lists.
- Remove IDs from error messages.
- Do not include IDs in URLs where possible (session-derived).

## Card
```markdown
---
skill: user-id-disclosure
card: true
full: full/138-user-id-disclosure.md
severity: low-medium
---
# User ID Disclosure — Card

## Purpose
User IDs (sequential / UUID) leaked → IDOR prelude.

## Load when
- API returns user / order / object with `id` field
- Sequential IDs visible
- `?id=` param enumerable

## Signals
- `id: 1`, `user_id: 1`, `account_id: 1` in response
- Sequential IDs enumerable across users
- UUIDv1 (predictable) vs v4 (random)

## Confirmations
- Sequential ID + cross-user access → IDOR + enumeration

## Cross-refs
- **52 IDOR** (primary) · **139 predictable IDs**
- **60 BOPLA** · **21 enumeration**
```