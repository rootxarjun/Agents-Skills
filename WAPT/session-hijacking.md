---
skill: session-hijacking
name: Session Hijacking Testing (Orchestrator)
version: 1.0.0
category: session
severity: critical
owasp: [A07:2021]
cwe: [CWE-384, CWE-613, CWE-1004]
tags: [vapt, session, hijacking, orchestrator]
mcp_tools: [send_http1_request, send_http2_request, get_proxy_history, get_sitemap, set_active_editor_contents]
inputs: [target, endpoints, test_user, session_cookie_names]
outputs: [findings.json, poc/, evidence/]
---

# Session Hijacking (Orchestrator)

## Purpose
Entry point for session hijacking assessment — enumerates session
surfaces, tests leakage channels, and dispatches to specialist skills.

## Cross-references
- `62-session-prediction` — token entropy / predictability
- `63-session-token-leakage` — leakage channels
- `64-session-timeout-misconfiguration` — idle / absolute timeout
- `65-insecure-session-cookies` — cookie flag orchestrator
- `66-missing-httponly-flag`, `67-missing-secure-flag`, `68-missing-samesite-attribute`
- `69-session-not-invalidated-after-password-change`
- `70-concurrent-session-management-issues`
- `49-improper-logout` — post-logout replay (earlier set)
- `48-session-fixation` — fixation (earlier set)
- `28-predictable-session-tokens` — token entropy (earlier set)

## When to Use
- Entry point for any session security assessment.
- When a client says "check session management" without specifics.
- After `19`–`32` (auth) and `47`–`50` (auth extras) are loaded.

## Preconditions & Signals
- Session cookie exists after login.
- Token (JWT / opaque / refresh) issued.
- Authenticated pages / APIs.
- Multiple sessions possible.
- Cross-origin / multi-domain / multi-subdomain.

## Agent Workflow

### Phase 0 — Inventory
1. **Enumerate session cookies** — `get_proxy_history` for `Set-Cookie`
   headers across the login flow. Note:
   - Cookie name(s)
   - Attributes (`HttpOnly`, `Secure`, `SameSite`, `Path`, `Domain`, `Max-Age`/`Expires`)
   - Value format (opaque, JWT, base64, UUID)
2. **Enumerate tokens** — Authorization headers, refresh tokens,
   `localStorage`/`sessionStorage` (via browser), `window.name`.
3. **Map session lifecycle** — login, refresh, logout, password change,
   MFA change, role change, "logout all".
4. **Record trust boundaries** — every client-visible session artifact.

### Phase 1 — Token strength
5. `62-session-prediction` — entropy analysis.
6. `28-predictable-session-tokens` — statistical analysis (if not
   already done in auth set).

### Phase 2 — Leakage
7. `63-session-token-leakage` — Referer, logs, XSS, URL, storage,
   third-party, cache.
8. Cookie in URL (URL rewriting) — `;jsessionid=` — Referer/history
   leak.
9. localStorage/sessionStorage — XSS exfil.
10. Token in error pages / stack traces.
11. Token in analytics / third-party scripts.

### Phase 3 — Cookie security
12. `65-insecure-session-cookies` (orchestrator) →
    `66-missing-httponly-flag`, `67-missing-secure-flag`,
    `68-missing-samesite-attribute`.

### Phase 4 — Lifecycle
13. `64-session-timeout-misconfiguration` — idle/absolute timeout.
14. `69-session-not-invalidated-after-password-change` — replay old
    session.
15. `49-improper-logout` — replay after logout.
16. `48-session-fixation` — fixation.
17. `70-concurrent-session-management-issues` — multi-device,
    "logout all", session revocation.

### Phase 5 — JWT
18. `71-jwt-misconfiguration` (orchestrator) →
    `72-weak-jwt-signing-configuration`, `73-insecure-token-storage`,
    `74-refresh-token-mismanagement`.
19. `20-weak-authentication-mechanism` — JWT algorithm confusion.

### Phase 6 — Cross-origin / browser
20. `43-cors-misconfiguration` — cross-origin cookie read.
21. `42-cross-site-script-inclusion` — XSSI.
22. `46-cross-site-websocket-hijacking` — WS session hijack.
23. `44-clickjacking` — UI redressing.

### Phase 7 — Consolidate
24. **Deduplicate** — same root cause across specialists → one finding.
25. **Prioritize** — critical: token predictability / leakage with
    cross-user access; high: missing flags + XSS chain; medium:
    timeout / concurrent sessions.
26. **Write `findings.json`**, `poc/`, `evidence/`.

## Payload Library (quick-reference)

**Cookie header inspection**
```http
Set-Cookie: session=<value>; Path=/; Domain=.target.example; Max-Age=86400; HttpOnly; Secure; SameSite=Lax
```

**Cookie flag checkpoints**
```
HttpOnly   — absent → JS-readable (see 66)
Secure     — absent → sent over HTTP (see 67)
SameSite   — absent / None → CSRF/XS-Leak (see 68)
Domain     — too broad → subdomain leak
Path       — too narrow → missed on some paths
Max-Age    — too long → persistent hijack window
Expires    — same
```

**Token format probes**
```
Opaque random   — length, charset, entropy
JWT             — 3 dot-separated parts, base64url
Base64          — base64-decode → JSON
UUID            — UUIDv1 (predictable), v4 (random)
Timestamp-based — decode, compare
```

**Leakage probes**
```
Referer: https://target/reset?token=<leak>
Logs:    token in error responses, stack traces
Storage: localStorage, sessionStorage, IndexedDB
URL:     token in query string, fragment, path
```

**Replay probes**
```
1. Capture cookie / token.
2. Replay after logout → see 49.
3. Replay after password change → see 69.
4. Replay after timeout → see 64.
5. Replay from different UA/IP → see 70.
```

**Concurrent session probes**
```
Login A → session A
Login B → session B
Logout A → does B still work?
Change password → do both sessions work?
"Logout all" → do both get revoked?
```

**JWT probes**
```
alg: none
RS256 → HS256 confusion
weak HMAC secret (wordlist)
kid injection
jku / x5u abuse
expiry bypass
claim tampering (role, sub, tid)
```

## Detection & Validation
| Signal | Meaning |
|---|---|
| Token predictable | Session prediction |
| Token in Referer / storage / logs | Session leakage |
| Cookie missing HttpOnly / Secure / SameSite | Cookie weakness |
| Session valid past timeout | Timeout misconfiguration |
| Session valid after password change | Not invalidated |
| Session valid after logout | Improper logout |
| Multi-session not revoked | Concurrent session issue |
| JWT alg:none accepted | Critical JWT misconfig |
| Refresh token reusable | Refresh token mismanagement |

## False Positives
- Session is short-lived (5-min) → lower impact even if leaky.
- Token is CSPRNG, short expiry, `SameSite=Strict`, `HttpOnly`,
  `Secure` → well-defended; report only hardening gaps.
- WAF blocks probe.
- Session invalidated server-side but cookie remains in browser —
  check server rejection.

## Burp MCP Hooks
- `get_proxy_history` to enumerate session cookies, tokens, and
  lifecycle events.
- `get_sitemap` to enumerate endpoints that use sessions.
- `send_http1_request` / `send_http2_request` for each probe.
- `set_active_editor_contents` for Repeater; use with Intruder for
  token replay / value fuzzing.
- Maintain separate cookie jars per session/user/role.
- Compare pre/post responses for lifecycle events.

## Reporting
Per finding: session artifact, weakness category, evidence, impact
(hijack, account takeover, cross-user access), CVSS. Cross-reference
specialist skill.

## Remediation
- CSPRNG session tokens (≥128 bits).
- `HttpOnly`, `Secure`, `SameSite=Lax`/`Strict` on session cookie.
- `__Host-` prefix for session cookie.
- Short idle timeout (≤30 min), absolute timeout (≤24h).
- Rotate session ID on login, privilege change, password change.
- Invalidate server-side on logout.
- Invalidate other sessions on password change (if "logout all"
  semantics).
- Rotate refresh tokens; one-time use.
- Short-lived access tokens (≤15 min); refresh tokens with rotation.
- JWT: strong algorithm, valid signature, short `exp`, no `alg:none`.
- Never put session in URL.
- Never log session tokens.
- CSP to mitigate XSS-driven session theft.
- `Referrer-Policy: no-referrer` on sensitive pages.

## Safety & Rules
- Authorized scope only.
- Use test accounts only.
- Do not hijack real user sessions.
- Do not exfiltrate real tokens.
- Stop at proof.
- Clean up.
- Log every request.

## References
- OWASP ASVS V3
- OWASP Top 10 A07:2021
- CWE-384 / CWE-613 / CWE-1004
- OWASP WSTG: "Session Management Testing"