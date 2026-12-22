---
skill: insecure-api-caching
name: Insecure API Caching Testing
version: 1.0.0
category: api
severity: high
owasp: [API8:2023, A05:2021]
cwe: [CWE-524, CWE-525, CWE-200]
tags: [vapt, api, cache, cdn, misconfig]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints, cdn_urls]
outputs: [findings.json, poc/, evidence/]
---
# Insecure API Caching

## Purpose
Detect API caching misconfigurations — authenticated responses cached
by CDN / proxy / browser; cross-user cache leak; cache key missing
variables; cache poisoning via headers.

## Cross-refs
- **`124-improper-cache-control`** — cache headers (general)
- **`38-http-header-injection-v2`** — cache poisoning via Host / XFH
- **`91-http-response-splitting-v3`** — cache poisoning via split
- **`43-cors-misconfiguration`** — API CORS + cache
- **`58-multi-tenant-isolation-failure`** — cross-tenant cache leak

## When to Use
Any API behind a CDN (Cloudflare, Akamai, Fastly, CloudFront) or
reverse proxy (Varnish, nginx proxy_cache, Squid).

## Preconditions & Signals
- Cache headers (`Age`, `X-Cache`, `CF-Cache-Status`, `X-Varnish`,
  `Via`).
- Cache-Control: public, max-age=..., s-maxage=...
- Missing `Vary` header.
- Cache key doesn't include all auth-relevant headers.
- Same response served to different users.
- Authenticated endpoint cached.
- Cache poisoning via headers.

## Workflow

### Phase 0 — Detect caching layer
1. **Identify CDN / cache** via `get_proxy_history`:
   - Cloudflare: `CF-Cache-Status`, `CF-Ray`
   - Akamai: `X-Akamai-*`
   - Fastly: `X-Served-By`, `X-Cache-Hits`
   - CloudFront: `X-Amz-Cf-Id`, `Via`
   - Varnish: `X-Varnish`, `Age`
   - nginx: `X-Cache`
   - Squid: `X-Cache`

### Phase 1 — Test authenticated caching
2. **Request authenticated endpoint** with user A cookie → note
   `X-Cache: MISS` → note `Cache-Control`.
3. **Repeat request** — `X-Cache: HIT`? → response cached.
4. **Request from clean client** (no cookie, or different cookie) —
   does it get user A's cached response?
   - If yes → cache leak (cross-user).
5. **Test user B** — request same endpoint with B's cookie.
   - Does it get A's data?
   - Does B see cache HIT with A's response?
6. **Confirm** — cross-user cache leak.

### Phase 2 — Cache key analysis
7. **Identify what's in the cache key**:
   - URL (path + query)
   - Host
   - Headers (Cookie, Authorization, X-*)
   - Method
   - Body (rare — only for POST with `Cache-Control`)
8. **Test missing vars**:
   - **Cookie not in cache key** — request with different cookie
     returns same (cached) response.
   - **Authorization header not in cache key** — same.
   - **Host not in cache key** — `Host: target-a` vs `target-b` →
     same cache.
   - **X-Forwarded-Host not in cache key** — poison via XFH.
   - **X-Tenant-Id not in cache key** — cross-tenant leak.
   - **Vary header missing** — Vary says what's in cache key.
9. **Test `Vary` header**:
   - `Vary: Cookie` → cache keyed by cookie (good).
   - `Vary: Accept-Encoding` → keyed by AE.
   - `Vary: Origin` → keyed by Origin (CORS-safe).
   - `Vary: *` → never cached.
   - `Vary` absent → default key (URL + Host).
10. **Test cache poisoning**:
    - `X-Forwarded-Host: evil.example` → response with evil URL cached.
    - `X-Forwarded-For: 1.1.1.1` → response reflecting IP cached.
    - `X-Original-URL: /admin` → admin content cached.
    - `X-Rewrite-URL: /admin`.
    - `Host: evil.example`.

### Phase 3 — Cache key header manipulation
11. **`Host` header**:
    - `Host: evil.example` → cached under evil host?
    - Different tenant?
12. **`X-Forwarded-Host`** — cached under forwarded host.
13. **`X-Original-URL`** — cached under original URL (admin content).
14. **Cache key confusion**:
    - `GET /page HTTP/1.1` + `X-Forwarded-Host: evil.example`
    - Then `GET /page HTTP/1.1` (no header) → gets cached response
      with evil content.

### Phase 4 — Cache poisoning variants
15. **Unkeyed query**:
    - `?utm_source=evil` → cached.
    - `?fbclid=evil` → cached.
    - `?_=random` → bypass? (If cache ignores query, `?_=random`
      returns cached.)
16. **Unkeyed cookie**:
    - `Cookie: tracking=evil` → cached (unkeyed).
17. **Cache poisoning via response splitting**:
    - Cross-ref `91-http-response-splitting-v3`.
    - Split response → cached under another URL.

### Phase 5 — Consolidate
18. **One finding per root cause** (e.g., "Authenticated response
    cached by CDN", "X-Forwarded-Host not in cache key", "Vary
    missing Cookie").
19. **Write `findings.json`, `poc/`, `evidence/`.**

## Payload Library

**Detect caching**
```http
GET /api/me HTTP/1.1
Host: target
Cookie: session=<user-A>
```
Response headers:
```
X-Cache: MISS
Age: 0
CF-Cache-Status: MISS
Cache-Control: max-age=3600
```

**Second request — cache hit**
```http
GET /api/me HTTP/1.1
Host: target
Cookie: session=<user-A>
```
Response headers:
```
X-Cache: HIT
Age: 30
```

**Cross-user cache leak**
```http
# First request — user A
GET /api/me HTTP/1.1
Cookie: session=<user-A>

# Second request — user B (or no cookie)
GET /api/me HTTP/1.1
Cookie: session=<user-B>
```
(If response is user A's data → leak.)

**Cache key analysis — Cookie not in key**
```http
GET /api/users/1 HTTP/1.1
Cookie: session=<user-A>
```
```http
GET /api/users/1 HTTP/1.1
Cookie: session=<user-B>
```
(If same response → cache ignores Cookie.)

**Cache key — Host not in key**
```http
GET /page HTTP/1.1
Host: tenant-a.target.example
```
```http
GET /page HTTP/1.1
Host: tenant-b.target.example
```
(If same → Host not in cache key.)

**Cache poisoning — X-Forwarded-Host**
```http
GET /page HTTP/1.1
Host: target
X-Forwarded-Host: evil.example
```
(Response contains `https://evil.example/...` → cached → subsequent
clean request gets evil URLs.)

**Cache poisoning — X-Forwarded-For**
```http
GET /page HTTP/1.1
Host: target
X-Forwarded-For: 1.1.1.1
```
(Response reflects `1.1.1.1` → cached → clean request gets it.)

**Cache poisoning — X-Original-URL**
```http
GET /page HTTP/1.1
Host: target
X-Original-URL: /admin
```
(If cached response is admin content → poison.)

**Cache poisoning — X-Rewrite-URL**
```http
GET /page HTTP/1.1
Host: target
X-Rewrite-URL: /admin
```

**Cache poisoning — Host**
```http
GET /page HTTP/1.1
Host: evil.example
```
(If content reflects `evil.example` and cached under /page →
poison.)

**Vary header check**
```http
GET /api/me HTTP/1.1
Cookie: session=<user-A>
```
Response headers:
```
Vary: Cookie                    (good — keyed by cookie)
Vary: Accept-Encoding           (okay — keyed by AE)
Vary: Origin                    (good for CORS)
Vary: *                         (never cached — safe)
(absent)                        (default key — vuln if auth varies)
```

**Cache-Control check**
```
Cache-Control: public, max-age=3600         (auth page — bad)
Cache-Control: private, max-age=3600        (browser cache — back-button risk)
Cache-Control: no-store                     (safe)
Cache-Control: no-cache, must-revalidate    (revalidate)
```

**Cache key bypass — unkeyed query**
```http
GET /page?utm_source=evil HTTP/1.1
Host: target
```
(If cached under /page regardless of query → query not in key.)

**Cache key bypass — vary cookie**
```http
GET /page HTTP/1.1
Host: target
Cookie: tracking=evil
```
(If cookie not in Vary → unkeyed.)

**Cache poisoning via response split**
- Cross-ref `91-http-response-splitting-v3`.

**Cache poisoning via smuggled request**
- Cross-ref `90-http-request-smuggling`.

**Cache timing attack**
```
1. GET /page HTTP/1.1 (cache MISS → slow)
2. GET /page HTTP/1.1 (cache HIT → fast)
3. Compare response time.
```

**Cache hit via `Age` header**
```
Age: 0      → just cached
Age: 3600   → cached 1h ago
Age: 86400  → cached 1 day ago
```
(Old `Age` → cache TTL high.)

**Cache bypass via method**
```http
POST /api/me HTTP/1.1
```
(POST not cached → bypass.)

**Cache bypass via case**
```http
GET /API/me HTTP/1.1
```
(Case-sensitive cache key → bypass.)

**Cache bypass via query**
```http
GET /api/me?cb=123 HTTP/1.1
```
(Cache-bust → bypasses cache.)

**Cache bypass via header**
```http
GET /api/me HTTP/1.1
Cache-Control: no-cache
```
(Forces revalidation.)

**Cache bypass via Pragma**
```http
GET /api/me HTTP/1.1
Pragma: no-cache
```

**CDN-specific headers**
```
CF-Cache-Status: HIT / MISS / EXPIRED / BYPASS / DYNAMIC
X-Cache: HIT / MISS
X-Varnish: 12345 67890
X-Served-By: cache-xyz
X-Amz-Cf-Id: ...
```

## Detection & Validation
| Signal | Meaning |
|---|---|
| Authenticated response cached (`Cache-Control: public`) | Cache leak |
| Cross-user cache leak | Critical |
| `Vary` missing Cookie on auth endpoint | Cache leak risk |
| `Vary` missing Origin on CORS endpoint | CORS cache risk |
| `X-Cache: HIT` on auth endpoint | Confirmed |
| `X-Forwarded-Host` reflected + cached | Cache poisoning |
| `X-Original-URL` reflected + cached | Cache poisoning |
| `Host` not in cache key | Cross-tenant leak |
| `Age` high on auth endpoint | TTL high |
| `Vary: *` | Safe |
| `Cache-Control: no-store` | Safe |

## False Positives
- `Cache-Control: no-store` (safe).
- CDN configured to bypass auth URLs (defense).
- `Vary: Cookie` present (correct).
- Cache-busting on auth endpoints.
- `X-Cache: DYNAMIC` (bypassed).
- Endpoint is public (no auth).
- WAF blocks malformed headers.

## Burp MCP Hooks
- `get_proxy_history` for cache headers.
- `send_http1_request` for each probe (cache-bust to force MISS first).
- `set_active_editor_contents` for Repeater.
- `get_sitemap` for cacheable endpoints.
- **Use cache-buster** (`?cb=<random>`) on first request to avoid
  HIT; then clean request to test HIT.

## Reporting
Endpoint, cache layer (CDN / proxy / browser), technique (auth
cached / cross-user / Vary missing / cache poisoning via header),
payload, evidence (X-Cache: HIT + cross-user data), impact (data
disclosure, cache poisoning), CVSS.

## Remediation
- **`Cache-Control: no-store`** on authenticated endpoints.
- **`Cache-Control: private`** for user-specific (no shared cache).
- **`Vary: Cookie`** (or `Authorization`, `Origin`, `Accept-Encoding`)
  on cached endpoints.
- **Never cache authenticated responses** in CDN.
- **Cache key includes** — URL + Host + Vary headers + method.
- **Ignore X-Forwarded-Host** in cache key (or validate).
- **Do not reflect headers** into response body when cached.
- **CDN rules** — bypass cache for authenticated paths.
- **Cache-buster** for sensitive endpoints.
- **Test in CI** — header audit.
- **Monitor** — alert on cache HIT for auth endpoints.

## Safety & Rules
- Authorized scope only.
- Use test accounts (A + B).
- **Do not** poison production CDN cache — use disposable path
  (`/test-cache-<random>`).
- Revert cache poisoning immediately (or wait TTL).
- **Do not** access other users' data beyond proof.
- **Do not** trigger cache poisoning on real users.
- Log every request.

## References
- OWASP: "Web Cache Poisoning"
- CWE-524 / CWE-525 / CWE-200
- PortSwigger: "Web cache poisoning"
- James Kettle: "Practical Web Cache Poisoning"

## Card

```markdown
---
skill: insecure-api-caching
card: true
full: full/175-insecure-api-caching.md
severity: high
---
# Insecure API Caching — Card

## Purpose
Authenticated responses cached; cross-user / cross-tenant leak;
cache poisoning via headers.

## Load when
- CDN detected (`CF-Cache-Status`, `X-Cache`, `Age`, `Via`)
- `Cache-Control: public` on auth endpoint
- `Vary` missing Cookie
- X-Forwarded-Host reflected

## Signals
- `X-Cache: HIT` on authenticated endpoint
- `Cache-Control: public, max-age=3600` on `/api/me`
- `Vary` absent on auth response
- `Age: 3600` high
- `X-Forwarded-Host` reflected in body
- `Host` not in cache key (tenant leak)

## Top payloads
| Attack | Payload |
|---|---|
| Cross-user | user A req → user B req same URL → A's data? |
| Vary missing | `Vary` absent → check |
| XFH poison | `X-Forwarded-Host: evil.example` |
| Host poison | `Host: evil.example` |
| Unkeyed query | `?utm_source=evil` |
| Unkeyed cookie | `Cookie: tracking=evil` |

## Comparison
| Cache-Control | Meaning |
|---|---|
| `no-store` | Safe |
| `private` | Browser cache — back-button risk |
| `public, max-age` | Shared cache — leak risk |
| `Vary: *` | Never cached |
| `Vary: Cookie` | Cache keyed by cookie — safe |

## MCP tools
`send_http1_request`, `set_active_editor_contents`, `get_proxy_history`.

## Confirmed when
- Cross-user cache leak → critical
- `X-Cache: HIT` on auth endpoint
- Cache poisoning via header + clean request gets poisoned

## Cross-refs
- 124 cache control · 38 header poisoning
- 91 response splitting · 43 CORS · 58 tenant
```