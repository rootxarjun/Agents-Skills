---
skill: missing-https-enforcement
name: Missing HTTPS Enforcement Testing
version: 1.0.0
category: misconfig
severity: medium
owasp: [A02:2021]
cwe: [CWE-319, CWE-311]
tags: [vapt, https, redirect, tls]
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Missing HTTPS Enforcement

## Purpose
Detect apps that serve content over HTTP (without redirect to HTTPS)
or allow HTTP access to authenticated endpoints.

## Cross-refs
- `102-missing-hsts`
- `120-insecure-tls-configuration`
- `67-missing-secure-flag` (cookie secure)

## When to Use
Any HTTPS-capable endpoint.

## Workflow
1. **Test HTTP access**:
   ```
   GET http://target/ HTTP/1.1
   ```
   - Redirect 301/302 to HTTPS → enforced (good).
   - 200 over HTTP → not enforced (finding).
2. **Test authenticated HTTP**:
   - Send HTTP request with session cookie → does it accept?
   - If cookie is `Secure`, browser won't send — but a direct
     request from Burp can.
   - If server accepts the cookie over HTTP → vulnerable to MITM.
3. **Test mixed content**:
   - HTTPS page loads HTTP resource → browser may warn.
4. **Test HTTP→HTTPS redirect**:
   - Redirect leaks cookie if cookie is not `Secure` (cross-ref `67`).
5. **Test HSTS** — see `102`.
6. **Report** — one finding per exposed HTTP surface.

## Payload Library

**HTTP access**
```http
GET http://target/ HTTP/1.1
Host: target
```

**HTTP with cookie**
```http
GET http://target/api/me HTTP/1.1
Host: target
Cookie: session=<session>
```
(If 200 → session accepted over HTTP.)

**HTTP redirect test**
```http
GET http://target/ HTTP/1.1
Host: target
```
(Expected: 301 Location: https://target/)

**HTTP POST with credentials**
```http
POST http://target/login HTTP/1.1
Host: target
Content-Type: application/json

{"user":"x","pass":"y"}
```
(If 200 → login accepted over HTTP → critical.)

**Mixed content check**
```
https://target/ loads:
  <script src="http://cdn.example.com/x.js">
  <img src="http://cdn.example.com/x.png">
```
(Browser may block; user may get warning.)

**Cookie Secure attribute check**
```
Set-Cookie: session=<v>; HttpOnly; Secure; SameSite=Lax
```
(If `Secure` absent → cookie sent over HTTP.)

**HSTS preload check**
```
Is domain on hstspreload.org?
```

## Detection
| Signal | Meaning |
|---|---|
| HTTP 200 (no redirect) | HTTPS not enforced |
| HTTP → HTTPS 301 | Enforced |
| Login over HTTP works | Critical |
| Cookie sent over HTTP | Vulnerable |
| Mixed content | Medium |
| No HSTS | See 102 |

## Remediation
- Redirect HTTP → HTTPS (301).
- HSTS (see `102`).
- `Secure` on all session cookies (see `67`).
- Fix mixed content.
- Disable HTTP entirely if possible (port 80 closed).

## Card
```markdown
---
skill: missing-https-enforcement
card: true
full: full/123-missing-https-enforcement.md
severity: medium
---
# Missing HTTPS Enforcement — Card

## Purpose
HTTP serves content (no redirect to HTTPS).

## Load when
- Any HTTP endpoint
- Login page

## Quick test
```http
GET http://target/ HTTP/1.1
```
- 301 → HTTPS enforced
- 200 → NOT enforced

## Confirmed when
- HTTP 200 without redirect
- Login over HTTP accepted → critical

## Cross-refs
- 102 HSTS · 67 Secure cookie
- 120 TLS orchestrator
```