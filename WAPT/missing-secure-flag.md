---
skill: missing-secure-flag
name: Missing Secure Flag Testing
version: 1.0.0
category: session
severity: high
owasp: [A07:2021]
cwe: [CWE-614]
tags: [vapt, session, cookie, secure, tls]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, session_cookie_names]
outputs: [findings.json, poc/, evidence/]
---

# Missing Secure Flag

## Purpose
Detect session/auth cookies without `Secure` — allowing them to be
sent over HTTP, interceptable by network attackers.

## When to Use
- Any session cookie.
- Any auth cookie.
- Any cookie sent on HTTPS endpoints.
- Any app with HTTP-to-HTTPS redirect (downgrade window).

## Preconditions & Signals
- `Set-Cookie` without `Secure`.
- HTTP endpoint accessible (even if redirects to HTTPS).
- Cookie set on HTTP response.
- Mixed content pages.

## Agent Workflow
1. **Capture login response** — `Set-Cookie` headers.
2. **Inspect flags** — `Secure` present? If absent → finding.
3. **Test HTTP endpoint**:
   - Does the app accept HTTP at all?
   - Does HTTP request with cookie get accepted?
   - Does the app redirect HTTP→HTTPS? (Redirect may still leak cookie
     if cookie is not `Secure`.)
4. **Test cookie over HTTP**:
   - Send HTTP request with cookie.
   - Does it get accepted? (Should be rejected if `Secure`.)
5. **Test HTTP-to-HTTPS redirect leak**:
   - Send HTTP request with cookie.
   - Does redirect happen after cookie is sent?
   - Cookie is in plaintext on network.
6. **Test mixed content**:
   - HTTPS page loads HTTP resource.
   - Cookie not sent to HTTP resource (browser enforces for `Secure`).
   - If `Secure` absent, cookie may be sent.
7. **Test HSTS**:
   - `Strict-Transport-Security` header present?
   - HSTS mitigates but does not replace `Secure`.
8. **Confirm** — cookie sent over HTTP.
9. **Evidence** — `Set-Cookie` header, HTTP request/response showing
   cookie transmission.

## Payload Library

**Set-Cookie inspection**
```http
Set-Cookie: session=<value>; Path=/; HttpOnly; SameSite=Lax
```
(No `Secure` → finding.)

**Expected good**
```http
Set-Cookie: session=<value>; Path=/; HttpOnly; Secure; SameSite=Strict
```

**HTTP endpoint check**
```http
GET http://target.example/ HTTP/1.1
Host: target.example
```
Observe:
- 301/302 redirect to HTTPS? (Still leaks cookie if sent before
  redirect.)
- 200 over HTTP? (HTTP accepted.)
- `Set-Cookie` with or without `Secure`?

**HTTP with cookie**
```http
GET http://target.example/api/me HTTP/1.1
Host: target.example
Cookie: session=<value>
```
(If `Secure` present, browser wouldn't send this cookie over HTTP.
If absent, browser sends it — vulnerable.)

**Note: Burp's `send_http1_request` may not enforce browser Secure
semantics.** Use a real browser (Playwright) to confirm browser
behaviour, or reason from `Set-Cookie` directly.

**HTTP-to-HTTPS redirect leak**
```http
GET http://target.example/ HTTP/1.1
Cookie: session=<value>
```
Response:
```http
HTTP/1.1 301 Moved Permanently
Location: https://target.example/
```
The cookie was sent over HTTP in the request — leaked on network.

**HSTS check**
```http
GET https://target.example/ HTTP/1.1
```
Response:
```http
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
```
(HSTS mitigates but `Secure` still required for cookie.)

**Mixed content check**
```
HTTPS page loads:
  <script src="http://cdn.example.com/script.js"></script>
  <img src="http://cdn.example.com/pixel.png">
```
(Cookie with `Secure` not sent to HTTP resources; without `Secure`,
browser may send it.)

**Cookie on non-HTTPS subdomain**
```
https://app.target.example sets cookie without Secure
Cookie sent to:
  http://app.target.example (if HTTP endpoint exists)
  http://sub.target.example (if Domain=.target.example)
```

**HTTPS request with wrong Host**
```
GET https://target.example/ HTTP/1.1
Host: attacker.example
```
(Does cookie get sent? SNI-based routing might accept wrong Host.)

**Cookie scope check**
```
Domain=.target.example (broad) + Secure absent -> cookie leaks to
HTTP subdomains
```

## Detection & Validation
| Signal | Meaning |
|---|---|
| `Set-Cookie` lacks `Secure` | Finding |
| HTTP endpoint accepts cookie | Vulnerable |
| HTTP redirect leaks cookie | Vulnerable (downgrade window) |
| HSTS absent | Weak |
| HSTS present + Secure absent | Still report Secure gap |
| Cookie in mixed content | Vulnerable |

## False Positives
- Cookie is non-sensitive (theme, preference).
- App is HTTP-only (no HTTPS) — `Secure` would break it; report as
  architectural issue.
- HSTS preloaded (browser forces HTTPS) — mitigates but still
  report `Secure` gap.
- WAF.

## Burp MCP Hooks
- `get_proxy_history` to capture `Set-Cookie` headers.
- `send_http1_request` to test HTTP endpoint with cookie (note: Burp
  may not model browser Secure behaviour — confirm with browser).
- `set_active_editor_contents` for Repeater.
- For browser confirmation, use Playwright (which respects `Secure`).

## Reporting
Cookie name, missing `Secure`, evidence (`Set-Cookie` header, HTTP
request with cookie), impact (network interception, MITM), CVSS.

## Remediation
- `Secure` on all session/auth cookies.
- `__Host-` prefix (implies `Secure`).
- HSTS with `max-age=31536000; includeSubDomains; preload`.
- Redirect HTTP→HTTPS at the earliest layer.
- Disable HTTP entirely if possible.
- No mixed content.
- Short session lifetime to reduce leak window.

## Safety & Rules
- Authorized scope only.
- Use test accounts.
- Do not intercept real user cookies.
- Use canary tokens.
- Stop at proof.
- Log every request.

## References
- OWASP ASVS V3.4.2
- CWE-614
- OWASP: "Secure Cookie Attribute"
- RFC 6265bis (Secure)