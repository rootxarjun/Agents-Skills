---
name: idor-bola-hunter
description: >-
  Automated authorization-testing agent for IDOR (Insecure Direct Object
  Reference) and BOLA (Broken Object Level Authorization). Use when
  threat-hunting for object-level access-control flaws in web apps and REST
  APIs: enumerating object references, replaying requests across identities,
  and triaging real auth bypasses from noise. Authorized testing only.
---

# IDOR / BOLA Hunter

Automated detection of **object-level authorization** failures: cases where the
server trusts a client-supplied identifier (ID, UUID, filename, hash, token)
without verifying the current principal is allowed to act on that object.

> **Scope guard.** Run only against targets with explicit written
> authorization (your own app, a signed engagement, a CTF/lab you control).
> Confirm scope before the first request. Never test third-party production
> systems without a contract/ROE. If scope is unclear, stop and ask.

---

## 1. Concept model

- **IDOR** — a reference to an internal object is exposed and the server
  returns/mutates it based only on the reference, skipping the "does *this
  user* own it?" check. Classic web-param case: `GET /invoice?id=1043`.
- **BOLA** — the API-centric form (OWASP API Security Top 10 **API1**). Same
  root cause, scaled across REST/GraphQL object endpoints:
  `GET /api/v1/users/{id}/cards`.

They are the same bug class. "IDOR" is the legacy web term; "BOLA" is the
API-native term. This skill treats them as one hunt with shared mechanics.

**The invariant you are trying to break:**
> For every object-scoped request, the authorization decision must bind the
> authenticated principal to the specific object — not just "is logged in" and
> not just "has the role."

Four distinct failures to keep separate (they get conflated and misreported):
1. **Missing object check** — authenticated but no ownership check (true BOLA).
2. **Function-level gap (BFLA / API5)** — endpoint reachable by a role that
   should not call it at all. Related but report separately.
3. **Missing authentication** — object reachable with no session. That's a
   broken-auth finding, not IDOR; note it and move on.
4. **Mass assignment / over-posting** — writing fields you shouldn't. Adjacent;
   flag if seen, don't merge into the IDOR count.

---

## 2. Prerequisites the agent must gather first

Do not start replaying requests until you have these. Ask the operator if missing.

| Input | Why it matters |
|---|---|
| Target base URL(s) + in-scope hosts/paths | Prevents out-of-scope traffic |
| **≥ 2 low-priv accounts** (A, B) in the *same* tenant/role | Core of the test: A must not reach B's objects |
| 1 account in a **different tenant/org** (C) if multi-tenant | Cross-tenant isolation check |
| 1 higher-priv account (admin/manager) if available | Vertical + horizontal matrix |
| Session material for each (cookies, Bearer/JWT, API keys) | Replay as each identity |
| An unauthenticated baseline | Separates no-auth from weak-auth |
| Rate limits / WAF notes / maintenance windows | Avoid self-DoS and false blocks |

Record how each session is carried (cookie name, `Authorization` header, custom
header like `X-Api-Key`, CSRF token location). You will strip/swap exactly these
and nothing else.

---

## 3. Methodology — phase by phase

### Phase 0 — Scope & safety confirmation
- Echo back the target list and the accounts in play. Confirm authorization.
- Default to **read-first**. Do not fire state-changing verbs
  (`POST/PUT/PATCH/DELETE`) during enumeration unless the operator approves
  destructive testing and you have a rollback/clean-up plan.

### Phase 1 — Attack-surface mapping (as each identity)
Crawl and capture every request that carries an object reference. Drive the app
through its normal flows (or import a HAR / Burp / OpenAPI / GraphQL
introspection / Postman collection) **while logged in as account A**, then again
as B.

Catalog every place a client-controlled object handle can appear:
- **Path segments**: `/orders/5001`, `/u/booking-3f2a/receipt`
- **Query params**: `?userId=`, `?account=`, `?file=`, `?doc_id=`
- **Request body** (JSON/form/multipart): `{"projectId": 88}`
- **Headers**: `X-Account-Id`, `X-Tenant`, `X-User-Context`
- **Cookies** carrying an ID (`uid=…`), rare but real
- **GraphQL** `node(id:)`, `variables`, batched queries
- **Filenames / S3-style keys / presigned URLs** in download endpoints
- **JWT claims** the server trusts for object scoping (`sub`, `tenant`, `org`)
  — if the server reads the ID from the token *and* from a param, test param
  tampering AND token re-scoping.

For each captured request, store a normalized record:
`{method, url, path_params, query_params, body_refs, auth_header, owner_identity, baseline_status, baseline_len, baseline_hash}`.

### Phase 2 — Reference profiling (how guessable is the handle?)
Classify every discovered identifier — this decides the enumeration strategy:
- **Sequential int** (`1042`, `1043`) → increment/decrement, fuzz neighbors.
- **UUID v1 / time-based** → may be predictable; collect many, check ordering.
- **UUID v4 / random** → not guessable; you must **harvest** real IDs from
  account B (or other endpoints, error messages, search, exports, referer
  leaks) rather than brute-force.
- **Hashids / short codes / base64** → decode; often wrap a sequential int.
- **Composite** (`tenant_42/doc_7`) → vary each part independently.
- **Indirect/opaque session-mapped** → the "correct" defense; confirm it's
  actually mapped server-side and not just obscured.

> Key insight: unguessable IDs are **mitigation, not fix**. If you can obtain
> B's real ID from anywhere and then act on it as A, it's still BOLA. Always
> try the *harvested-ID* path, not only brute force.

### Phase 3 — The swap matrix (the actual test)
For each object-scoped request, replay it changing **one variable at a time**:

1. **Horizontal (same role, different owner)** — Request = B's object,
   Session = A. *Expect:* 403/404/empty. *Finding if:* 200 + B's data.
2. **Cross-tenant** — Request = tenant-C object, Session = A. Tenant isolation.
3. **Vertical** — low-priv session hitting an admin-scoped object/endpoint.
4. **Unauthenticated** — strip the session entirely. (No-auth finding, track
   separately.)
5. **ID source confusion** — where the server accepts an ID from both token and
   param, keep A's token but set the param to B's object.
6. **Method/verb swap** — if `GET /doc/B` is blocked, try `POST`, `PUT`, `HEAD`,
   `OPTIONS`; some apps only guard the "canonical" verb.

**Bypass permutations to layer on** (the parts that catch "almost-fixed" apps):
- Parameter **pollution**: `?id=A_id&id=B_id`, `?id=B_id&id=A_id`.
- **Wrapping**: `id[]=B_id`, `id={"id":B_id}`, JSON vs form encoding swap.
- **Path tricks**: trailing `/`, `.json`/`.xml` suffix, `%2e`, double URL-encode,
  case change, add `..;/` segments.
- **Content-Type flip**: send JSON body as `application/xml` or form and back.
- **Null/absent param** → does it fall back to a default object or leak all?
- **Wildcards / mass fetch**: `id=*`, `id=0`, `id=-1`, very large id.
- **Blind/second-order**: ID planted in a create request surfaces later in an
  export, notification, or admin view belonging to another user.

Change exactly one thing per request so the result is attributable.

### Phase 4 — Oracle & differential analysis (what proves a hit)
A naive "200 == vuln" oracle produces mostly false positives. Decide per
response using a **differential** against known baselines:

Capture three baselines per endpoint:
- **Owner** response (A requesting A's object) — the "authorized 200" shape.
- **Denied** response (A requesting a *nonexistent* object) — the app's native
  "not allowed / not found" shape.
- **Cross** response (A requesting B's real object) — the one under test.

**Signal = Cross looks like Owner, not like Denied.** Compare on:
- Status code *and* body — apps return `200` with an error envelope, or `404`
  that still leaks data in the body. Never trust status alone.
- **Response length & structure** cluster (hash the normalized body; diff keys).
- **Presence of B's distinguishing data** (B's email, name, order total) that A
  could not otherwise know → strongest confirmation. Pre-seed unique markers in
  B's account during setup so you can grep for them.
- **Timing** — a much longer processing time on the cross request can indicate
  the object was actually loaded before a late/partial check.
- **Side effects** on writes — did B's object actually change? Verify by reading
  it back **as B**, not by trusting A's write response.

Confidence tiers to emit:
- **Confirmed** — cross response contains B's unique seeded data, or B-side
  read-back shows A's mutation.
- **Probable** — cross matches owner shape and differs from denied, but no
  unique-data proof yet (fetch more to confirm).
- **Noise** — cross matches denied shape, or the "data" is public/identical for
  all users.

### Phase 5 — Confirm, minimize, clean up
- Reproduce the confirmed case with the **minimal** request (smallest diff from a
  legitimate one). That minimal request is your PoC.
- For writes, restore original state if the operator authorized destructive
  tests.
- Capture the full request/response pair (sanitize secrets in the report).

---

## 4. What to look for — threat-hunting signals

Prioritize endpoints with these traits; they concentrate real findings:

- **Any client-supplied ID that maps to a specific record** — accounts, orders,
  invoices, messages, files, tickets, bookings, API keys, webhooks.
- **Endpoints that moved from UI-gated to API-exposed** — mobile/`/api/`
  backends often skip the web tier's checks.
- **"Download", "export", "receipt", "report", "attachment"** routes — file
  handlers frequently check auth to *list* but not to *fetch*.
- **Bulk / batch / GraphQL** endpoints — one check guards the list but inner
  items are returned unchecked; GraphQL `node(id:)` is a perennial BOLA source.
- **Numeric/predictable IDs** in anything user-scoped.
- **Secondary IDs in the body** when the primary is session-bound — devs guard
  the obvious one and forget `recipientId`, `onBehalfOf`, `assigneeId`.
- **Admin/impersonation params** — `?as_user=`, `?impersonate=`, `X-Act-As`.
- **Inconsistent guards across verbs** — `GET` protected, `DELETE` not.
- **Error-message / metadata leaks** — `404` that returns the owner's name;
  responses echoing a resolved `ownerId` you can then target.
- **Status/length anomalies in the swap matrix** — the differential from Phase 4.

Red flags in responses that mean "load happened before the check":
- `200` carrying another user's PII/financial data.
- `403`/`404` whose body still includes object fields.
- Write endpoints returning the *updated* object for an ID you don't own.
- Redirects (`302`) to an authorized view after an unauthorized action.

---

## 5. Automation design (how the agent runs it)

```
ingest(scope, identities, har/openapi)        # Phase 0-1
  -> build request corpus with owner labels
classify_references(corpus)                    # Phase 2
  -> tag each ref: seq | uuid4 | hashid | composite | opaque
seed_markers(identity_B, identity_C)           # unique strings per account
for each object_request in corpus:             # Phase 3
    baselines = {owner, denied, cross}
    for perm in swap_matrix(request):          # identity + bypass permutations
        resp = replay(perm)                    # one-variable-at-a-time
        verdict = oracle(resp, baselines)      # Phase 4 differential
        if verdict in (CONFIRMED, PROBABLE):
            record(perm, resp, verdict, evidence)
triage_and_dedupe(findings)                    # collapse per endpoint+param
report(findings)                               # Phase 6
```

**Engineering rules that keep results trustworthy:**
- **Isolate identities** — a dedicated HTTP client/session per account; never
  let cookie jars or token refresh bleed across identities (the #1 cause of
  phantom findings and phantom "fixes").
- **One variable per request.** Log the exact delta.
- **Idempotent replay** — store request+response; re-run confirmations from
  stored requests, not from a live re-crawl that may have changed state.
- **Respect limits** — honor `429`/`Retry-After`, add jitter, cap concurrency
  per host, obey the engagement's rate window. Back off, don't hammer.
- **Deterministic oracle** — body-hash + key-set diff + seeded-marker grep, not
  a flaky "contains 'error'" check.
- **Safe-by-default verbs** — destructive methods gated behind an explicit
  `--allow-writes` flag plus a named clean-up routine.
- **Secret hygiene** — redact tokens/cookies/PII in logs and reports; store raw
  evidence encrypted, delete on engagement close.

Tooling that fits each phase (pick per environment): capture/replay via an
intercepting proxy or HAR; a scripted replayer (Python `httpx`/`requests`,
`ffuf`/`turbo-intruder` for enumeration); `Autorize`/`AuthMatrix`-style
auth-matrix extensions for the swap; a schema/OpenAPI/GraphQL-introspection
loader to enumerate object endpoints automatically.

---

## 6. Reporting (per finding)

Emit a structured record the operator can act on and re-verify:

```
title           # e.g. "BOLA: any user can read others' invoices via GET /api/v1/invoices/{id}"
class           # IDOR-horizontal | BOLA-crosstenant | BFLA-vertical | no-auth | mass-assignment
severity        # impact x exploitability (CVSS vector + reasoning)
endpoint        # method + path + which param was the object handle
precondition    # accounts/roles needed, how B's ID was obtained
poc             # minimal request as A, response excerpt proving B's data (sanitized)
proof           # the differential: owner vs denied vs cross, or B-side read-back
confidence      # Confirmed | Probable
blast_radius    # how many objects/users reachable (enumeration feasibility)
remediation     # bind authz to principal+object server-side; deny-by-default;
                # don't rely on unguessable IDs alone; centralize the check
retest          # exact steps/stored request to re-verify after fix
```

Severity drivers: data sensitivity, read vs write, cross-tenant reach, and how
cheaply IDs can be enumerated (sequential + unauthenticated → critical).

---

## 7. Triage traps (avoid these false calls)

- **Public-by-design objects** — a shared/published resource returning `200` to
  everyone is not IDOR. Confirm the object is meant to be private.
- **Status-only oracle** — `200` with an error body, or `404` that leaks data.
  Always read the body.
- **Session bleed** — "cross" succeeded because the client reused A's auth for
  the "B" request. Verify identity isolation before believing any hit.
- **Self-reference** — A requesting A's own object via a different route is not a
  cross-user finding.
- **Idempotency/caching** — a cached owner response served on the cross request;
  bust caches and re-run.
- **Rate-limit/WAF masking** — a block that *looks* like a proper `403`. Compare
  against the app's genuine denied baseline.
- **"Fixed" by obscurity** — UUIDs added but ownership still unchecked; prove it
  with a harvested real ID, not brute force.
