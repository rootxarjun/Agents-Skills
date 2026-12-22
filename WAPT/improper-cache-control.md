---
skill: improper-cache-control
name: Improper Cache Control Testing
version: 1.0.0
category: misconfig
severity: medium
owasp: [A05:2021]
cwe: [CWE-525, CWE-524]
tags: [vapt, cache, headers, misconfig]
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Improper Cache Control

## Purpose
Detect cache-control misconfigurations — sensitive pages cached by
browser or proxy — leaking authenticated data after logout or across
users.

## Cross-refs
- `49-improper-logout` (back-button cache)
- `125-sensitive-data-in-browser-cache`
- `04-header-injection` / `38` (cache poisoning)
- `91-http-response-splitting-v3` (cache poisoning via split)

## When to Use
- Any authenticated endpoint.
- Any endpoint returning sensitive data.
- Any page with PII or auth state.
- Any page with logout button (back-button risk).

## Workflow
1. **Capture response headers** on authenticated endpoints:
   - `Cache-Control`
   - `Pragma`
   - `Expires`
   - `Vary`
   - `ETag`
   - `Age`
   - `X-Cache`
2. **Classify**:
   - **Safe**: `Cache-Control: no-store` (and `no-cache` + `must-revalidate`).
   - **Unsafe**: `Cache-Control: public`, `Cache-Control: max-age=...` (no `private`/`no-store`), absent.
   - **Partial**: `Cache-Control: private` — browser cache only (no
     shared proxy) — okay for private content, but back-button may
     still leak.
   - **Dangerous**: `public` on authenticated page.
3. **Test back-button**:
   - Login → navigate → logout → browser back.
   - Does authenticated page render from cache?
4. **Test shared-cache**:
   - If `CDN` / `Varnish` present, does authenticated page get cached
     under shared key?
   - Send request A (user A) then request B (no cookie) — does B get
     A's content?
5. **Test `Vary` header**:
   - If `Vary: Cookie` absent and page uses cookie → shared cache
     risk.
6. **Report** — one finding per unsafe cache config.

## Payload Library

**Capture headers**
```http
GET /api/me HTTP/1.1
Host: target
Cookie: session=<session>
```
Response headers:
```
Cache-Control: private, max-age=3600
```

**Safe response headers**
```
Cache-Control: no-store
Cache-Control: no-cache, no-store, must-revalidate
Pragma: no-cache
Expires: 0
```

**Unsafe response headers**
```
Cache-Control: public, max-age=3600     (public auth page — bad)
Cache-Control: max-age=3600             (no private/no-store — leaky)
Cache-Control: (absent)                 (browser default — bad)
Cache-Control: private, max-age=86400   (browser cache — back-button)
```

**Back-button test**
```
1. GET /account/settings (as user)
2. Logout
3. Browser back → is page still visible?
```

**Shared cache test**
```
1. GET /api/me with cookie A
2. GET /api/me without cookie
3. Does response contain user A data?
```

**Vary test**
```
Response includes:
  Vary: Cookie
  Vary: Accept-Encoding
  Vary: Origin

If Vary: Cookie absent and page uses cookie → cache risk.
```

**Cache-header injection test**
```
Attempt to set Cache-Control via CRLF (cross-ref 05/06/91).
```

**Proxy cache check**
```http
GET /api/me HTTP/1.1
Host: target
Cookie: session=<session>
X-Cache: ?
```
(Response `X-Cache: HIT` after first request → cached.)

**Cloudflare check**
```
CF-Cache-Status: HIT / MISS / EXPIRED / DYNAMIC
```

## Detection
| Signal | Meaning |
|---|---|
| `Cache-Control: no-store` | Safe |
| `Cache-Control: private` | Browser-cached (back-button risk) |
| `Cache-Control: public` on auth page | Vulnerable |
| `Cache-Control` absent on auth page | Vulnerable |
| `Vary: Cookie` absent | Shared-cache risk |
| Back-button renders auth page | Vulnerable |
| Cross-user cache leak | Critical |

## Remediation
- `Cache-Control: no-store` on sensitive pages (account, payment,
  admin, session).
- `Pragma: no-cache` + `Expires: 0` for legacy.
- `Vary: Cookie` (or `Accept-Encoding`, `Origin`) on cached pages.
- Never cache authenticated responses publicly.
- Consider `no-store` for all authenticated APIs.
- CDN: cache only static / public; never auth pages.
- Logout: clear browser cache (via `no-store` — not `Cache-Control:
  no-cache`).

## Card
```markdown
---
skill: improper-cache-control
card: true
full: full/124-improper-cache-control.md
severity: medium
---
# Improper Cache Control — Card

## Purpose
Sensitive pages cached (browser / proxy) → data leak after logout or
cross-user.

## Load when
- Authenticated endpoint
- Any sensitive page
- Any page with logout button

## Signals
- `Cache-Control: public` on auth page
- `Cache-Control` absent
- `Vary: Cookie` absent
- Back-button renders auth page after logout

## Confirmed when
- Cache-Control weak → back-button leak
- Cross-user cache leak → critical

## Cross-refs
- 49 logout · 125 browser cache
- 04/38/91 cache poisoning
```