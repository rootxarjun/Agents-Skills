---
skill: rest-api-misconfiguration
name: REST API Misconfiguration Testing
version: 1.0.0
category: api
severity: medium
owasp: [API8:2023, A05:2021]
cwe: [CWE-16, CWE-650, CWE-209]
tags: [vapt, api, rest, misconfig]
mcp_tools: [send_http1_request, send_http2_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# REST API Misconfiguration

## Purpose
Detect REST-specific misconfigurations — wrong HTTP methods accepted,
missing CORS on API, permissive Content-Type, response shape leaks,
pagination abuse, overly permissive error responses, missing
versioning, no rate limit per method.

## Cross-refs
- **`20-weak-authentication-mechanism`** — method-based authz bypass
- **`43-cors-misconfiguration`** — API CORS
- **`113-unnecessary-http-methods-enabled`** — method checks
- **`100-missing-security-headers`** — headers on API
- **`104-verbose-error-messages`** — error shapes
- **`157-insufficient-transaction-validation`** — validation
- **`170-unrestricted-resource-consumption`** — pagination abuse
- **`175-insecure-api-caching`** — API cache

## When to Use
Any REST API endpoint. Any OpenAPI/Swagger documented API. Any
JSON-over-HTTP API.

## Workflow

### Phase 0 — Discover the API
1. **Enumerate endpoints** via `get_sitemap` + `get_proxy_history` +
   `/swagger.json` · `/openapi.json` · `/api-docs` · `/v2/api-docs`.
2. **Build a matrix** — for each endpoint:
   - Path
   - Documented methods (GET/POST/PUT/PATCH/DELETE)
   - Auth required (yes/no/role)
   - Content-Type accepted
   - Response shape

### Phase 1 — Method misconfiguration
3. **Method bypass** — try every method on every endpoint:
   ```
   GET /api/users/1  → 200?
   POST /api/users/1 → 200?
   PUT /api/users/1  → 200?
   PATCH /api/users/1 → 200?
   DELETE /api/users/1 → 200?
   HEAD /api/users/1 → 200?
   OPTIONS /api/users/1 → 200?
   ```
   - If a method should require admin but allows low-priv → BFLA (54).
   - If a method is undocumented but works → shadow API (172).
4. **Method override** — some APIs honor `_method` / `X-HTTP-Method-Override`:
   ```http
   POST /api/users/1 HTTP/1.1
   X-HTTP-Method-Override: DELETE
   ```
5. **Method + path combination** — `GET /api/users` (list) vs
   `POST /api/users` (create) — authz may differ (cross-ref 20).

### Phase 2 — Content-Type misconfiguration
6. **Accept unintended Content-Type**:
   - `application/json` (documented)
   - `application/x-www-form-urlencoded` (form)
   - `multipart/form-data`
   - `application/xml` (XXE — cross-ref 01)
   - `text/plain`
   - `application/json-patch+json` (JSON Patch)
7. **Charset variants** — `application/json; charset=utf-8` vs no charset.
8. **Missing Content-Type** — server defaults to JSON?
9. **Content-Type mismatch** — `Content-Type: application/json` with form body.
10. **Polyglot** — XML body in JSON Content-Type.

### Phase 3 — CORS for API
11. **API CORS** — cross-ref `43-cors-misconfiguration`:
    - `Access-Control-Allow-Origin: *`
    - ACAO reflects `Origin` + ACAC: `true`
    - `Origin: null` accepted
12. **Preflight** — `OPTIONS /api/*` — what's allowed?
    - `Access-Control-Allow-Methods`
    - `Access-Control-Allow-Headers`
    - `Access-Control-Allow-Credentials`
    - `Access-Control-Max-Age`

### Phase 4 — Error / response shape
13. **Error responses** — cross-ref `104-verbose-error-messages`:
    - Stack trace
    - Internal paths
    - SQL
    - Internal IP
14. **`Accept` header handling**:
    ```http
    Accept: application/json   → JSON
    Accept: application/xml    → XML? (may leak more)
    Accept: */*                → ?
    Accept: text/html          → HTML error (leaks)
    ```
15. **Error format inconsistency** — 200 vs 4xx vs 5xx with different
    shapes; enables oracle attacks.
16. **`200 OK` with error body** — `{"error": "..."}` with 200 →
    ambiguous for clients.
17. **Response compression** — `Accept-Encoding: gzip` (BREACH for
    CSRF tokens).

### Phase 5 — Pagination / filter abuse
18. **Pagination limits** — cross-ref `170`:
    - `?limit=1000`, `?per_page=10000`, `?page_size=999999`.
    - `?offset=0&limit=1000000`.
    - `?page=1&page=1000`.
19. **Unbounded enumeration** — `GET /api/users` returns all users
    without pagination → data exposure.
20. **Filter bypass** — `?filter=*`, `?q=*`, `?search=`.
21. **Sort injection** — `?sort=password`, `?sort=admin`, `?order=DESC`.
22. **Field expansion** — `?expand=*`, `?include=*`, `?fields=*`
    (cross-ref 60).

### Phase 6 — Versioning misconfiguration
23. **API version** — cross-ref `169-api-version-disclosure`:
    - `/api/v1/` vs `/api/v2/` — authz same?
    - `Accept: application/vnd.api+json; version=1` vs `v2`.
    - `?version=1` in query.
    - Deprecated version still accepts? (shadow API)
24. **Version downgrade** — same endpoint, different version →
    different authz (cross-ref 20).

### Phase 7 — GraphQL-specific
25. **Introspection** — `{__schema { types { name } }}`.
26. **Field suggestions** — invalid field suggestion leaks valid fields.
27. **Batching** — `[{query1}, {query2}]` — rate-limit bypass
    (cross-ref 22).
28. **Aliases** — `query { a: user(id:1){email} b: user(id:2){email} }`
    — batching bypass.
29. **Depth / complexity** — deeply nested query → DoS (cross-ref 170).
30. **`@include` / `@skip`** — always-include directives.
31. **Directive injection** — `@customDirective`.

### Phase 8 — Data exposure
32. **Pagination dump** — `GET /api/users?limit=1000` returns all
    (cross-ref 170).
33. **Undocumented endpoints** — GraphQL mutations without schema.
34. **Bulk endpoints** — `POST /api/batch` — authz per item? (cross-ref
    54).
35. **`GET /api/users` returns all fields** — cross-ref 60 BOPLA.

### Phase 9 — Consolidate
36. **One finding per root cause** (e.g., "CORS wildcard on /api/*",
    "Method override bypasses authz", "Pagination limit unbounded").
37. **Write `findings.json`, `poc/`, `evidence/`.**

## Payload Library

**Method matrix**
```
GET    /api/users
POST   /api/users
PUT    /api/users/1
PATCH  /api/users/1
DELETE /api/users/1
HEAD   /api/users
OPTIONS /api/users
TRACE  /api/users
```

**Method override**
```http
POST /api/users/1 HTTP/1.1
X-HTTP-Method-Override: DELETE
```
```http
POST /api/users/1 HTTP/1.1
_method=DELETE
```
```http
POST /api/users/1 HTTP/1.1
X-Method-Override: DELETE
```

**Content-Type variants**
```http
POST /api/users HTTP/1.1
Content-Type: application/json

{"name":"x"}
```
```http
POST /api/users HTTP/1.1
Content-Type: application/x-www-form-urlencoded

name=x
```
```http
POST /api/users HTTP/1.1
Content-Type: multipart/form-data; boundary=x
```
```http
POST /api/users HTTP/1.1
Content-Type: text/plain

{"name":"x"}
```
```http
POST /api/users HTTP/1.1
Content-Type: application/xml

<user><name>x</name></user>
```

**Accept header variants**
```http
GET /api/users HTTP/1.1
Accept: application/json
```
```http
GET /api/users HTTP/1.1
Accept: application/xml
```
```http
GET /api/users HTTP/1.1
Accept: text/html
```

**CORS preflight**
```http
OPTIONS /api/users HTTP/1.1
Origin: https://attacker.example
Access-Control-Request-Method: POST
Access-Control-Request-Headers: authorization,content-type
```

**Pagination abuse**
```
GET /api/users?limit=100000
GET /api/users?per_page=100000
GET /api/users?page_size=100000
GET /api/users?offset=0&limit=1000000
GET /api/users?page=1&pageSize=999999
GET /api/users?count=100000
GET /api/users?max_results=100000
```

**Filter / sort injection**
```
GET /api/users?sort=password
GET /api/users?sort=password_hash
GET /api/users?sort=admin
GET /api/users?order=DESC&sort=id
GET /api/users?filter=*
GET /api/users?q=*
GET /api/users?search=*
GET /api/users?where=*
GET /api/users?query=*
```

**Field expansion**
```
GET /api/users?fields=*
GET /api/users?fields=password_hash,ssn
GET /api/users?include=*
GET /api/users?include=password_hash
GET /api/users?expand=*
GET /api/users?expand=user.password_hash
GET /api/users?select=*
GET /api/users?select=password_hash
GET /api/users?projection=*
GET /api/users?view=full
GET /api/users?view=admin
GET /api/users?debug=true
```

**GraphQL introspection**
```graphql
query { __schema { types { name } } }
query { __type(name: "User") { fields { name } } }
query { __schema { queryType { fields { name } } } }
query { __schema { mutationType { fields { name } } } }
```

**GraphQL batching**
```json
[
  {"query": "query { user(id:1) { email } }"},
  {"query": "query { user(id:2) { email } }"},
  {"query": "query { user(id:3) { email } }"}
]
```

**GraphQL alias**
```graphql
query {
  a: user(id: 1) { email }
  b: user(id: 2) { email }
  c: user(id: 3) { email }
}
```

**GraphQL field suggestion**
```graphql
query { user(id: 1) { passwrod } }     (typo → suggests password?)
```

**GraphQL depth bomb**
```graphql
query {
  user(id: 1) {
    friends { friends { friends { friends { friends {
      friends { friends { friends { friends { friends {
        email
      }}}
    }}}}}
  }}
}
```

**Version manipulation**
```
GET /api/v1/users/1
GET /api/v2/users/1
GET /api/v3/users/1
GET /api/latest/users/1
GET /api/beta/users/1
GET /api/dev/users/1
GET /api/internal/users/1
```
```http
GET /api/users/1 HTTP/1.1
Accept: application/vnd.api.v1+json
```
```http
GET /api/users/1?version=1 HTTP/1.1
GET /api/users/1?api-version=1 HTTP/1.1
GET /api/users/1?apiversion=1 HTTP/1.1
```

**Error format probe**
```http
GET /api/users/999999999 HTTP/1.1
```
(Response may include `{"error":"...", "trace":"...", "internal_ip":"10.0.1.5"}`)

**Trace header**
```http
GET /api/users HTTP/1.1
X-Trace: 1
X-Debug: 1
X-Debug-Token: <token>
```

## Detection & Validation
| Signal | Meaning |
|---|---|
| Method accepted but not documented | Method misconfiguration |
| Method override changes response | Override bypass |
| Content-Type `application/xml` accepted → XXE | Content-type misconfig |
| CORS `*` on `/api/*` | CORS on API (cross-ref 43) |
| `Accept: application/xml` returns XML with more fields | Format leak |
| `?limit=100000` returns 100k rows | Pagination abuse (cross-ref 170) |
| `?sort=password_hash` accepted | Sort injection |
| `?fields=*` returns all fields | Field expansion (cross-ref 60) |
| GraphQL introspection enabled | Schema disclosure |
| GraphQL aliases bypass rate limit | Batching bypass |
| `/api/v1/` vs `/api/v2/` authz differ | Version bypass |
| Error includes trace | Verbose errors (cross-ref 104) |

## False Positives
- Endpoint correctly rejects wrong methods (`405`).
- CORS wildcard on truly public API (no cookies) — still report.
- `?fields=*` rejected by validation.
- GraphQL introspection disabled (defense).
- Versioning consistent across paths.
- WAF blocks unusual Content-Type.

## Burp MCP Hooks
- `get_sitemap` + `get_proxy_history` for endpoint enumeration.
- `send_http1_request` / `send_http2_request` for each probe.
- `set_active_editor_contents` for Repeater (raw bodies for XML etc.).
- Use Intruder via `set_active_editor_contents` for method matrix.
- `url_encode` for query param fuzzing.

## Reporting
Endpoint, misconfiguration class (method / content-type / CORS /
error / pagination / version / GraphQL), payload, evidence, impact
(data disclosure, authz bypass, DoS), CVSS.

## Remediation
- **Enforce methods per endpoint** — return `405 Method Not Allowed`.
- **Ignore `_method` / `X-HTTP-Method-Override`** in production.
- **Strict Content-Type** — reject unexpected formats.
- **Strict CORS allowlist** — no `*` on auth endpoints (cross-ref 43).
- **Consistent error responses** — generic message + correlation ID.
- **Pagination caps** — `limit` max 100, `page_size` max 100.
- **Field allowlist** — no `?fields=*`.
- **Sort allowlist** — reject `password_hash`, `admin`.
- **API versioning** — same authz across versions; deprecate v1
  properly.
- **GraphQL** — disable introspection in prod; depth/complexity limits;
  disable batching.
- **No stack traces** in error responses.
- **No debug headers**.
- **Rate limit per method** — cross-ref 22.

## Safety & Rules
- Authorized scope only.
- Use test account.
- Do not cause DoS via pagination abuse — cap at reasonable N (e.g.,
  `?limit=1000` for proof, not 1M).
- Do not exploit GraphQL depth bomb beyond proof.
- Do not extract PII via `?fields=*`.
- Stop at proof.
- Log every request.

## References
- OWASP API Security Top 10 2023: API8
- CWE-16 / CWE-650 / CWE-209
- OWASP: "REST Security Cheat Sheet"
- "API Security" research

## Card

```markdown
---
skill: rest-api-misconfiguration
card: true
full: full/167-rest-api-misconfiguration.md
severity: medium
---
# REST API Misconfiguration — Card

## Purpose
REST-specific misconfigs — methods, Content-Type, CORS, errors,
pagination, versions, GraphQL.

## Load when
- Any REST API
- OpenAPI / Swagger discovered
- JSON-over-HTTP API

## Signals
- Undocumented methods accepted (405 → 200)
- `Content-Type: application/xml` accepted
- CORS `*` on `/api/*`
- `?limit=100000` returns rows
- `?sort=password_hash` accepted
- `?fields=*` returns all
- GraphQL introspection enabled
- `/api/v1/` vs `/api/v2/` authz differs

## Top payloads
| Category | Payload |
|---|---|
| Method matrix | GET/POST/PUT/PATCH/DELETE on each |
| Override | `X-HTTP-Method-Override: DELETE` |
| Content-Type | `application/xml`, `text/plain` |
| Pagination | `?limit=100000`, `?page_size=999999` |
| Sort | `?sort=password_hash` |
| Fields | `?fields=*`, `?include=*` |
| GraphQL introspection | `{__schema { types { name } }}` |
| GraphQL alias | `a: user(id:1){email} b: user(id:2){email}` |
| Version bypass | `/api/v1/` vs `/api/v2/` |

## MCP tools
`send_http1_request` / `send_http2_request`,
`set_active_editor_contents` (raw XML), `get_sitemap`, `get_proxy_history`.

## Confirmed when
- Method / Content-Type / CORS / error / pagination / version
  misconfiguration confirmed

## Cross-refs
- 20 authz bypass · 43 CORS · 113 methods
- 60 field-level · 100 headers · 104 errors
- 170 resource consumption · 175 API caching
```