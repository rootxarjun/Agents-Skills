---
skill: jwt-misconfiguration
name: JWT Misconfiguration Testing (Orchestrator)
version: 1.0.0
category: session
severity: critical
owasp: [A07:2021, A02:2021]
cwe: [CWE-345, CWE-347]
tags: [vapt, session, jwt, orchestrator]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap, base64_encode, set_active_editor_contents]
inputs: [target, jwt_locations, sample_jwts]
outputs: [findings.json, poc/, evidence/]
---

# JWT Misconfiguration (Orchestrator)

## Purpose
Entry point for JWT security assessment — dispatches to specialist
skills for signing, storage, and refresh-token issues.

## Cross-references
- `72-weak-jwt-signing-configuration` — alg:none, algorithm confusion,
  weak secret, kid/jku/x5u, exp bypass
- `73-insecure-token-storage` — localStorage, cookies, XSS exfil
- `74-refresh-token-mismanagement` — rotation, revocation, lifetime
- `20-weak-authentication-mechanism` — earlier auth-set JWT skill
- `63-session-token-leakage` — general token leakage

## When to Use
- Any JWT in cookie / header / body / storage.
- Any `Authorization: Bearer <JWT>`.
- Any `id_token` (OIDC).
- Any access / refresh token.
- Any "token" param.

## Preconditions & Signals
- JWT format: `header.payload.signature` (3 base64url parts).
- `Bearer` prefix.
- `id_token` in OIDC.
- Cookies with JWT value.
- `localStorage` with JWT.

## Agent Workflow

### Phase 0 — Inventory
1. **Enumerate JWTs** — `get_proxy_history` for:
   - `Authorization: Bearer <jwt>`
   - `Cookie: token=<jwt>` / `session=<jwt>`
   - `Set-Cookie: id_token=<jwt>` / `access_token=<jwt>`
   - Response body: `{"access_token": "<jwt>", "refresh_token": "<jwt>"}`
   - Query / body params named `token`, `jwt`, `id_token`
2. **Decode each JWT** — header, payload (do not touch signature).
   Record:
   - Header: `alg`, `typ`, `kid`, `jku`, `x5u`, `x5c`, `crit`
   - Payload: `sub`, `iss`, `aud`, `exp`, `iat`, `nbf`, `jti`,
     `scope`, `role`, `tenant`, `is_admin`, etc.
   - Signature: length, format (HS vs RS)
3. **Classify JWT purpose** — session, access, refresh, ID, other.

### Phase 1 — Signing
4. `72-weak-jwt-signing-configuration`:
   - `alg: none`
   - Algorithm confusion (RS256→HS256)
   - Weak HMAC secret (wordlist)
   - `kid` injection
   - `jku` / `x5u` abuse
   - `exp` bypass (missing / far future / NBF / IAT)
   - Claim tampering (role, sub, tid, is_admin)
   - `crit` header abuse
   - `zip` header abuse

### Phase 2 — Storage
5. `73-insecure-token-storage`:
   - localStorage / sessionStorage (XSS exfil)
   - Cookie (HttpOnly / Secure / SameSite)
   - URL (Referer, history, logs)
   - Response body vs header
   - Server-side session vs client-side JWT

### Phase 3 — Refresh tokens
6. `74-refresh-token-mismanagement`:
   - Rotation on use (or not)
   - Reuse of old refresh token
   - Lifetime
   - Revocation on logout / password change
   - Token binding (device / user)
   - Refresh token vs access token distinction

### Phase 4 — Cross-reference
7. `20-weak-authentication-mechanism` for full JWT attack set (if
   not already done).
8. `63-session-token-leakage` for leakage.
9. `43-cors-misconfiguration` for cross-origin JWT theft.
10. `42-cross-site-script-inclusion` for XSSI.

### Phase 5 — Consolidate
11. **Deduplicate** — same root cause across specialists.
12. **Prioritize** — critical: `alg:none` / weak secret / claim
    tampering; high: storage in localStorage + XSS; medium: refresh
    rotation.
13. **Write `findings.json`**, `poc/`, `evidence/`.

## Payload Library (quick-reference)

**Decode JWT**
```
echo '<jwt>' | cut -d. -f1 | base64 -d
echo '<jwt>' | cut -d. -f2 | base64 -d
```
(Pad with `=` to multiple of 4.)

**Common payload claims to inspect**
```
sub       — subject (user ID)
iss       — issuer
aud       — audience
exp       — expiry (Unix timestamp)
iat       — issued at
nbf       — not before
jti       — JWT ID
scope     — scope
role      — role
admin     — admin flag
is_admin  — admin flag
tid       — tenant ID
uid       — user ID
email     — email
```

**Weak JWT attack quick-reference**
```
alg:none                     — {"alg":"none","typ":"JWT"} + payload + ""
RS256 → HS256 confusion      — sign with public key as HMAC secret
weak HMAC secret             — wordlist (jwt.secrets, SecLists)
kid injection                — {"kid":"../../dev/null"} or SQLi/file
jku abuse                    — {"jku":"https://COLLAB/jwks.json"}
x5u abuse                    — {"x5u":"https://COLLAB/cert.pem"}
exp bypass                   — {"exp":9999999999}
nbf bypass                   — {"nbf":0}
claim tampering              — {"role":"admin"}, {"is_admin":true}
```

**Storage checks**
```
Cookie: token=<jwt>          — HttpOnly? Secure? SameSite?
localStorage.getItem('token') — XSS-readable
sessionStorage                — tab-scoped, still XSS-readable
URL: ?token=<jwt>            — Referer / history / logs
```

**Refresh checks**
```
- Rotation on refresh?
- Old refresh token invalidated?
- Refresh token lifetime?
- Refresh token revoked on logout / password change?
- Refresh token bound to device / user?
- Refresh token stored in HttpOnly cookie or localStorage?
```

## Detection & Validation
| Signal | Meaning |
|---|---|
| `alg:none` accepted | Critical |
| HMAC secret cracked | Critical |
| Claim tampered → accepted | Critical |
| `exp` bypass works | High |
| `kid` / `jku` / `x5u` injection works | Critical |
| JWT in localStorage | XSS exfil risk |
| Refresh token reusable | High |
| Refresh token never expires | Medium |
| Refresh token not revoked on logout | High |

## False Positives
- JWT is signed and signature verified (good).
- JWT is short-lived and rotated (good).
- JWT is in HttpOnly cookie (good).
- Refresh token rotation working (good).
- `exp` checked properly (good).
- WAF blocks.

## Burp MCP Hooks
- `get_proxy_history` for JWT capture.
- `send_http1_request` for each probe.
- `base64_encode` for JWT construction (remember base64url — no
  padding, `-` and `_`).
- `set_active_editor_contents` for Repeater.
- `send_burp_collaborator` for `jku` / `x5u` OOB.
- `get_burp_collaborator_interactions` to confirm.

## Reporting
JWT location, weakness, evidence, impact (auth bypass, account
takeover, data disclosure), CVSS. Cross-reference specialist skill.

## Remediation
- Strong algorithm (HS256 with strong secret, or RS256/ES256 with
  proper key management).
- Reject `alg:none` explicitly.
- Pin allowed algorithms; don't accept attacker-provided `alg`.
- Validate signature before parsing payload.
- Strong secret (≥256 bits) or asymmetric keys.
- `exp` short (≤15 min for access, ≤30 days for refresh).
- `nbf` and `iat` validated.
- `aud`, `iss`, `sub` validated.
- `kid` validated against allowlist.
- No `jku` / `x5u` unless trusted.
- Refresh token rotation on use.
- Refresh token revocation on logout / password change.
- Refresh token bound to session / device (if possible).
- HttpOnly cookie for tokens where possible (avoid localStorage).
- CSP to mitigate XSS.
- `SameSite` cookie attributes.

## Safety & Rules
- Authorized scope only.
- Use test accounts.
- Do not crack real secrets.
- Do not use forged JWTs against real user accounts.
- Stop at proof.
- Clean up.
- Log every request.

## References
- OWASP ASVS V2.10
- CWE-345 / CWE-347
- OWASP: "JSON Web Token for Java Cheat Sheet"
- Auth0: "JWT best practices"
- PortSwigger: "JWT attacks"