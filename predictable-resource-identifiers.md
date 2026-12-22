---
skill: predictable-resource-identifiers
name: Predictable Resource Identifiers Testing
version: 1.0.0
category: misconfig
severity: high
owasp: [A01:2021]
cwe: [CWE-330, CWE-340, CWE-639]
tags: [vapt, disclosure, predictable, idor, enumeration]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints, sample_ids]
outputs: [findings.json, poc/, evidence/]
---
# Predictable Resource Identifiers

## Purpose
Detect resource IDs (users, orders, files, invitations) that are
predictable — sequential, timestamp-based, weak hash, or otherwise
enumerable — enabling mass IDOR and enumeration.

## Cross-refs
- `52-horizontal-privilege-escalation` (IDOR)
- `138-user-id-disclosure` (leak + enumerate)
- `28-predictable-session-tokens` (token predictability analog)
- `62-session-prediction`

## When to Use
Any endpoint with an object ID parameter. Especially:
- File IDs (`/files/1234`)
- Order IDs (`/orders/1234`)
- User IDs (`/users/1234`)
- Invite tokens (`/invite/abc123`)
- Document IDs (`/docs/1234`)
- Any numeric/sequential parameter

## Workflow

### Phase 0 — Identify
1. **Enumerate endpoints with IDs** — `get_proxy_history` +
   `get_sitemap`. Look for `?id=`, `?file_id=`, `?order_id=`,
   `/files/1234`, `/orders/1234`, `/invite/<token>`.
2. **Create sample objects**:
   - Register → capture user ID.
   - Create order → capture order ID.
   - Upload file → capture file ID.
   - Share / invite → capture token.
3. **Sample collection** — create 5-10 objects to see ID pattern.

### Phase 1 — Classify ID type
4. **Sequential** — 1, 2, 3, 4, 5 → trivially enumerable.
5. **Timestamp-based** — 1700000000, 1700000001 → enumerable near-time.
6. **UUIDv1** — `550e8400-...-1xxx-...` → timestamp component.
7. **UUIDv4** — random, not enumerable but still need authz.
8. **Base64 / hex of counter** — decode → sequence.
9. **Hash of predictable input** — `md5(user_id)`, `sha1(email)` →
   compute for other users.
10. **JWT-based** — cross-ref `71`.

### Phase 2 — Test enumeration
11. **Sequential test** — `for id in 1..1000`:
    - Count 200 vs 403 vs 404.
    - 200 for other users' IDs → mass IDOR.
12. **Timestamp test** — predict next ID based on observed.
13. **Hash test** — compute `md5("other@x.com")` → try as ID.
14. **Base64 decode** — `MTIzNA==` → `1234` → sequential.
15. **Confirm** — enumerate N objects successfully, capture cross-user
    data.

### Phase 3 — Impact
16. **Mass enumeration** — record count of accessible objects.
17. **Sensitivity** — order data? PII? files? tokens?
18. **Chain** — enumeration + IDOR + authz bypass.

## Payload Library

**Sequential enumeration**
```
for id in 1..100:
  GET /api/orders/{id}
  if 200: record data, count += 1
```
(Cap at 100 for safety; if 100 succeed, confirmed.)

**Sequential test via Intruder**
```
GET /api/users/§1§ HTTP/1.1
Cookie: session=<low-priv>

Payload list: 1-1000
(Filter: 200 responses)
```

**Timestamp-based prediction**
```
Observed: 1700000001, 1700000002, 1700000003
Predict:  1700000004, 1700000005
```
(Base64 encode or add user_id if composite.)

**UUIDv1 prediction**
- UUIDv1 contains 60-bit timestamp (100-ns intervals since 1582).
- Extract timestamp from observed UUID.
- Predict next UUID by incrementing timestamp.
- Use `uuid-afl` / `python-uuidv1-predict` tools.

**Hash-based ID prediction**
```python
import hashlib
candidate = hashlib.md5(b"other@x.com").hexdigest()
# Send candidate as id → does it work?
```

**Base64 decode**
```bash
echo "MTIzNA==" | base64 -d  # "1234" — sequential
echo "dXNlcjoxMjM0" | base64 -d  # "user:1234"
```

**Composite ID**
```
user:1234             (user ID 1234)
1234-5678             (two IDs)
2024-01-01-001        (date + counter)
```

**JWT-based resource ID**
```
GET /files/<jwt-payload-with-id>
```
(Decode JWT, extract resource ID, forge with alg:none or weak secret — cross-ref `72`.)

**Invite token enumeration**
```
/invite/1
/invite/2
/invite/abc
/invite/abc123
```
- Sequential tokens → brute force possible.

**File name enumeration**
```
/files/1.jpg, /files/2.jpg, /files/3.jpg
```
- Sequential file names → enumeration.

**Order ID enumeration**
```
GET /orders/1001
GET /orders/1002
```
- If 200 → IDOR (cross-ref `52`).

**Range enumeration**
```
GET /api/users?id[]=1&id[]=2&id[]=3
GET /api/users?ids=1,2,3
GET /api/users?from=1&to=100
```
- Bulk endpoint returning data for range.

**Pagination enumeration**
```
GET /api/users?page=1&limit=100
GET /api/users?page=2&limit=100
```
- If returns all users (no authz) → enumeration.

## Detection
| Signal | Meaning |
|---|---|
| Sequential IDs | Predictable |
| Sequential IDs readable across users | Confirmed (IDOR) |
| UUIDv1 | Partially predictable |
| Hash of predictable input | Predictable |
| Base64 of sequential | Decodable |
| `?from=1&to=100` returns all | Mass enumeration |
| Bulk endpoint returns all | Mass enumeration |

## False Positives
- IDs are UUIDv4 (not enumerable).
- IDs are hash of secret (not predictable).
- IDs are JWT-signed (authz enforced).
- IDOR authz enforced server-side (200 return is safe).
- Enumeration returns 403/404 for other users' IDs (authz works).

## Burp MCP Hooks
- `get_proxy_history` for candidate endpoints.
- `send_http1_request` for enumeration loops.
- `set_active_editor_contents` for Intruder — use
  `set_task_execution_engine_state` for range enumeration (1..1000).
- `base64_encode` / `base64_decode` for decode/encode.
- `get_proxy_history` to compare 200 vs 403 counts.

## Reporting
Endpoint, ID pattern (sequential / timestamp / hash), enumeration
count, cross-user access proof, impact (mass IDOR, PII disclosure),
CVSS.

## Remediation
- Use UUIDv4 (or higher entropy identifiers) for external IDs.
- Do not expose sequential database IDs in URLs.
- Enforce authz on every object access (cross-ref `52`).
- Rate limit enumeration.
- Return 404 (not 403) for unauthorized access (avoids confirmation).
- Use signed tokens for resource access.
- Consider KSUID / ULID (sortable + high entropy).
- Monitor for enumeration patterns (many 404s from same IP).
- Do not include IDs in URLs where session-derived.

## Card
```markdown
---
skill: predictable-resource-identifiers
card: true
full: full/139-predictable-resource-identifiers.md
severity: high
---
# Predictable Resource IDs — Card

## Purpose
Sequential / timestamp / hash IDs → mass IDOR + enumeration.

## Load when
- Any endpoint with object ID param
- `?id=`, `?file_id=`, `/files/1234`, `/orders/1234`

## Signals
- IDs increment across objects (`1, 2, 3, ...`)
- UUIDv1 (timestamp-based)
- Base64 decode → sequential (`MTIzNA==` = `1234`)
- Hash of email/user_id

## Top probes
| Type | Test |
|---|---|
| Sequential | `GET /orders/1..100` — count 200s |
| Timestamp | Predict next from observed |
| Base64 | `base64 -d` → see if sequential |
| Hash | `md5("other@x.com")` → try as ID |
| UUIDv1 | Extract timestamp, predict |
| Range | `?from=1&to=100` returns all? |
| Bulk | `?ids=1,2,3` returns all? |

## Confirmed when
- Sequential IDs across users → mass IDOR
- 100+ IDs accessible → confirmed

## Cross-refs
- **52 IDOR** (primary) · **138 user ID disclosure**
- **62 session prediction** · **28 predictable tokens**
```