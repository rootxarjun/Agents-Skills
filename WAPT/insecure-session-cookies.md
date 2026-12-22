---
skill: insecure-session-cookies
name: Insecure Session Cookies (Orchestrator)
version: 1.0.0
category: session
severity: high
owasp: [A07:2021]
cwe: [CWE-614, CWE-1004, CWE-1275]
tags: [vapt, session, cookie, orchestrator]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, session_cookie_names]
outputs: [findings.json, poc/, evidence/]
---

# Insecure Session Cookies (Orchestrator)

## Purpose
Entry point for session cookie security flag assessment — dispatches
to specialist skills for `HttpOnly`, `Secure`, and `SameSite`.

## Cross-references
- `66-missing-httponly-flag` — JS-readable cookies
- `67-missing-secure-flag` — HTTP-transmissible cookies
- `68-missing-samesite-attribute` — CSRF / cross-origin leak
- `63-session-token-leakage` — leakage channels
- `43-cors-misconfiguration` — cross-origin read

## When to Use
- Any session cookie.
- Any auth cookie.
- Any cookie set after login.

## Preconditions & Signals
- Session cookie set via `Set-Cookie`.
- Cookie flags inspectable.
- Multiple cookies (session, CSRF, remember-me, tracking).

## Agent Workflow
1. **Enumerate all cookies** — `get_proxy_history` for `Set-Cookie`
   headers across the login flow.
   For each cookie, record:
   - Name
   - Value (length, format)
   - `HttpOnly` (present / absent)
   - `Secure` (present / absent)
   - `SameSite` (`Strict` / `Lax` / `None` / absent)
   - `Path`
   - `Domain`
   - `Max-Age` / `Expires`
   - `__Host-` / `__Secure-` prefix
2. **Classify each cookie** — session / auth / CSRF / preference /
   analytics / third-party.
3. **Dispatch**:
   - Session cookie missing `HttpOnly` → `66-missing-httponly-flag`
   - Session cookie missing `Secure` → `67-missing-secure-flag`
   - Session cookie missing `SameSite` → `68-missing-samesite-attribute`
4. **Cross-reference**: CORS misconfig, XSSI, CSWSH for cross-origin
   read implications.
5. **Consolidate** — one finding per missing flag per cookie (with
   combined impact).

## Payload Library (quick-reference)

**Cookie attribute inspection**
```http
Set-Cookie: session=<value>; Path=/; Domain=.target.example; Max-Age=86400; HttpOnly; Secure; SameSite=Lax
```

**Expected good cookie**
```http
Set-Cookie: __Host-session=<value>; Path=/; Secure; HttpOnly; SameSite=Strict
```
(`__Host-` prefix: forces `Secure`, `Path=/`, no `Domain`.)

**Common misconfigurations**
```
Set-Cookie: session=<v>; Path=/; HttpOnly                       (missing Secure, SameSite)
Set-Cookie: session=<v>; Path=/; Secure; HttpOnly               (missing SameSite — default Lax in modern browsers)
Set-Cookie: session=<v>; Path=/; HttpOnly; SameSite=None        (missing Secure → SameSite=None rejected by browsers)
Set-Cookie: session=<v>; Path=/; HttpOnly; Secure; SameSite=Lax (good)
Set-Cookie: session=<v>; Path=/; HttpOnly; Secure; SameSite=Strict (best)
Set-Cookie: session=<v>; Path=/; Domain=.target.example; ...    (broad domain)
Set-Cookie: session=<v>; Path=/; Max-Age=31536000; ...          (long lifetime)
```

**Flag presence checklist**
| Flag | Purpose | Risk if absent |
|---|---|---|
| `HttpOnly` | Prevent JS read | XSS session theft |
| `Secure` | HTTPS only | Network interception |
| `SameSite` | Cross-site control | CSRF / XS-Leak |
| `Path=/` | Scope | Over-broad |
| `Domain=...` | Host scope | Subdomain leak |
| `Max-Age` | Lifetime | Long hijack window |
| `__Host-` prefix | Forces Secure + Path + no Domain | Defense-in-depth |

## Detection & Validation
| Signal | Meaning |
|---|---|
| `HttpOnly` absent | XSS can steal cookie |
| `Secure` absent | HTTP interception possible |
| `SameSite` absent + browser default | Modern browsers default to Lax |
| `SameSite=None` without Secure | Browser rejects (may break app) |
| `Domain` too broad | Subdomain leak |
| `Max-Age` > 30d | Long hijack window |
| `__Host-` prefix absent | Hardening gap |

## False Positives
- Cookie is non-sensitive (preference, analytics).
- Cookie is set on HTTP endpoint (Secure must be absent for HTTP-only
  apps — still report).
- Browser default `SameSite=Lax` — still report as hardening gap.

## Burp MCP Hooks
- `get_proxy_history` to capture all `Set-Cookie` headers.
- `send_http1_request` to replay login and re-inspect.
- `set_active_editor_contents` for Repeater to keep the login request.

## Reporting
Cookie name, missing flag(s), evidence (raw `Set-Cookie` header),
impact, CVSS.

## Remediation
- `HttpOnly` on all session/auth cookies.
- `Secure` on all session/auth cookies.
- `SameSite=Lax` or `Strict` on session/auth cookies.
- `__Host-` prefix for session cookies.
- `Path=/`.
- No `Domain` (host-only) unless cross-subdomain required.
- Short `Max-Age` (≤24h for session; ≤30d for remember-me).
- Separate cookies for separate purposes.

## Safety & Rules
- Authorized scope only.
- Use test accounts.
- Do not exfiltrate real cookies.
- Stop at proof.
- Log every request.

## References
- OWASP ASVS V3.4
- CWE-614 / CWE-1004 / CWE-1275
- OWASP: "Session Management Cheat Sheet"
- RFC 6265bis (SameSite)