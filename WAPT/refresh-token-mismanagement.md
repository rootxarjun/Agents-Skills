---
skill: refresh-token-mismanagement
name: Refresh Token Mismanagement Testing
version: 1.0.0
category: session
severity: high
owasp: [A07:2021]
cwe: [CWE-613, CWE-522, CWE-384]
tags: [vapt, session, refresh-token, rotation, revocation]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap, set_active_editor_contents]
inputs: [target, refresh_endpoint, sample_refresh_token]
outputs: [findings.json, poc/, evidence/]
---

# Refresh Token Mismanagement

## Purpose
Detect refresh-token flaws — no rotation, indefinite lifetime, reuse
allowed, not revoked on logout / password change, stored insecurely,
not bound to session / device, refresh endpoint accepts access tokens,
token type confusion.

## When to Use
- Any OAuth/OIDC flow (authorization code + PKCE).
- Any custom access/refresh token system.
- Any app with "remember me" backed by refresh.
- Any SPA / mobile app with refresh token.

## Preconditions & Signals
- Refresh token endpoint (`/oauth/token`, `/api/token/refresh`,
  `/auth/refresh`).
- Access token + refresh token in response.
- Refresh token stored in cookie / localStorage.
- Refresh endpoint returns new access token.
- Access token `exp` short (e.g., 15 min).

## Agent Workflow
1. **Capture tokens** — login / OAuth flow; record access token and
   refresh token.
2. **Test rotation**:
   - Call refresh endpoint → new access token.
   - Did the refresh token also change? (rotation)
   - If refresh token unchanged → no rotation.
3. **Test reuse**:
   - Call refresh endpoint twice with same refresh token.
   - Both succeed → reuse allowed.
   - Second call fails → rotation enforced.
   - If second call returns different access token with same refresh
     token → no rotation.
4. **Test lifetime**:
   - How long does refresh token live?
   - Is there a max lifetime?
   - Can it be used indefinitely?
5. **Test revocation on logout**:
   - Login → refresh token.
   - Logout.
   - Use refresh token → should fail (revoked).
   - If succeeds → not revoked.
6. **Test revocation on password change**:
   - Login → refresh token.
   - Change password.
   - Use refresh token → should fail.
   - Cross-ref `69-session-not-invalidated-after-password-change`.
7. **Test revocation on "logout all"**:
   - Cross-ref `70-concurrent-session-management-issues`.
8. **Test refresh token binding**:
   - Capture refresh token from device A.
   - Use from device B → should fail (if device-bound).
   - If works → not bound (common for mobile; check policy).
9. **Test refresh token as access token**:
   - Send refresh token as `Authorization: Bearer <refresh>` to API.
   - Should fail (type confusion).
   - If works → type confusion.
10. **Test access token as refresh token**:
    - Send access token to refresh endpoint.
    - Should fail.
    - If works → type confusion.
11. **Test refresh token in cookie vs body**:
    - If cookie, is it HttpOnly? Secure? SameSite?
    - Cross-ref `73-insecure-token-storage`.
12. **Test refresh endpoint auth**:
    - Is refresh endpoint protected by client credentials?
    - Can any client use any refresh token?
    - If not → token theft means full compromise.
13. **Test token family / reuse detection**:
    - If rotation is implemented, does reusing an old refresh token
      invalidate the entire family? (OAuth 2.0 best practice.)
    - If reused token accepted → family revocation absent.
14. **Test refresh token theft simulation**:
    - Attacker steals refresh token.
    - User logs in again (new refresh token).
    - Does old refresh token still work? (should not — or should
      trigger family revocation.)
15. **Test scope expansion**:
    - Refresh token issued for `read` scope.
    - Can it be used to get `write` scope? (scope escalation.)
16. **Test client ID validation**:
    - Refresh token issued to client A.
    - Use from client B → should fail.
    - If works → client binding absent.
17. **Test refresh token in URL**:
    - Some APIs accept refresh token in query string.
    - Leakage risk.
18. **Confirm** — refresh token flaw.
19. **Evidence** — request/response, token rotation evidence,
    reuse evidence.

## Payload Library

**Login / OAuth flow — capture tokens**
```http
POST /oauth/token HTTP/1.1
Content-Type: application/x-www-form-urlencoded

grant_type=password&username=test@target.example&password=...&client_id=...
```
Response:
```json
{
  "access_token": "eyJ...",
  "refresh_token": "eyJ...",
  "token_type": "Bearer",
  "expires_in": 900
}
```

**Refresh endpoint call**
```http
POST /oauth/token HTTP/1.1
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&refresh_token=<REFRESH>&client_id=...
```
Response:
```json
{
  "access_token": "eyJ...",
  "refresh_token": "eyJ...",   // present if rotation
  "token_type": "Bearer",
  "expires_in": 900
}
```

**Test rotation**
```
1. Call refresh → new access token.
2. Response contains new refresh_token?
   - Yes and different → rotation.
   - Yes and identical → rotation not enforced.
   - No refresh_token → no rotation (reuse allowed).
```

**Test reuse**
```
1. Call refresh with REFRESH_1 → ACCESS_1, maybe REFRESH_2.
2. Call refresh with REFRESH_1 again → ACCESS_2.
3. If ACCESS_2 succeeds → reuse allowed.
4. If REFRESH_2 was issued and REFRESH_1 still works → rotation +
   reuse allowed (should not).
5. Correct: REFRESH_1 returns ACCESS_1; REFRESH_1 reused → error
   (and possibly entire family revoked).
```

**Test token reuse detection (family)**
```
1. Refresh REFRESH_1 → ACCESS_1, REFRESH_2.
2. Refresh REFRESH_1 again (attacker replay) → error.
3. Refresh REFRESH_2 → should now also fail (family revoked).
```
(Correct behaviour: reuse of old token invalidates family.)

**Test lifetime**
```
1. Get REFRESH at T0.
2. Wait 7d / 30d / 90d / 1y.
3. Use REFRESH → works?
```

**Test revocation on logout**
```http
POST /logout HTTP/1.1
Authorization: Bearer <ACCESS>
```
Then:
```http
POST /oauth/token HTTP/1.1
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&refresh_token=<REFRESH>&client_id=...
```
(If 200 → not revoked.)

**Test revocation on password change**
```http
POST /api/password/change HTTP/1.1
Authorization: Bearer <ACCESS>
Content-Type: application/json

{"current_password":"old","new_password":"new"}
```
Then:
```http
POST /oauth/token HTTP/1.1
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&refresh_token=<REFRESH>&client_id=...
```
(If 200 → not revoked.)

**Test revocation on "logout all"**
```
1. Login → REFRESH.
2. Call /logout_all.
3. Refresh REFRESH → should fail.
```

**Test refresh token as access token**
```http
GET /api/me HTTP/1.1
Authorization: Bearer <REFRESH>
```
(If 200 → type confusion.)

**Test access token as refresh token**
```http
POST /oauth/token HTTP/1.1
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&refresh_token=<ACCESS>&client_id=...
```
(If 200 → type confusion.)

**Test refresh token in cookie vs body**
```http
Set-Cookie: refresh_token=<jwt>; Path=/oauth; HttpOnly; Secure; SameSite=Strict
```
- HttpOnly → JS can't read (good).
- Secure → HTTPS only.
- SameSite → CSRF protection.

**Test client_id binding**
```http
POST /oauth/token HTTP/1.1
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&refresh_token=<REFRESH_FROM_CLIENT_A>&client_id=CLIENT_B
```
(Should fail; if 200 → client binding absent.)

**Test scope expansion**
```
1. Login with scope=read.
2. Refresh with scope=read write → server honours scope?
   (Should fail or downgrade; if grants write → escalation.)
```

**Test refresh token theft simulation**
```
1. Attacker steals REFRESH_1.
2. User logs in again → REFRESH_2, REFRESH_1 might be revoked.
3. Attacker tries REFRESH_1 → works?
```
(Correct: REFRESH_1 revoked on new login, or reuse triggers family
revocation.)

**Test refresh token in URL**
```
GET /oauth/token?grant_type=refresh_token&refresh_token=<REFRESH>
```
(Leakage risk.)

**Test rate limiting on refresh**
```
Send 100 refresh requests rapidly.
Rate limit? Or allow all?
```

**Test refresh endpoint CSRF**
```
If refresh token in cookie + no CSRF token →
  cross-site request can refresh token → not critical but risky.
```
(Cross-ref `68-missing-samesite-attribute`.)

**Test refresh token issued to user A usable by user B**
```
User A refresh token -> use as user B?
(should fail; if works -> cross-user token theft)
```

**Test refresh token scope**
```
If refresh token has scope field:
  {"scope":"read"}
  - Can it be modified to "write"? (should verify)
  - Does server check scope on refresh?
```

**Test refresh token in localStorage**
```
Cross-ref 73-insecure-token-storage.
```

**Test refresh endpoint error messages**
```
- Invalid refresh → "invalid_grant" or verbose error?
- Verbose error may reveal token existence / expiry.
```

**Test refresh token in response body**
```
- Login returns access_token + refresh_token in body.
- SPA stores in localStorage → XSS exfil.
- Better: refresh token in HttpOnly cookie, access token in memory.
```

**Test refresh token in HttpOnly cookie**
```
- Login sets refresh_token cookie HttpOnly.
- SPA calls /refresh -> server reads cookie, returns new access token.
- Good pattern.
```

**Test refresh endpoint accepts access token**
```
grant_type=refresh_token&refresh_token=<ACCESS> -> should fail.
```

**Test refresh endpoint auth bypass**
```
- Missing client_id → should fail.
- Missing client_secret (if confidential client) → should fail.
- Wrong client_id → should fail.
```

**Test refresh token with `jti` replay**
```
- If refresh token has jti, does server track used jti?
- Reuse of jti → should fail (rotation).
```

## Detection & Validation
| Signal | Meaning |
|---|---|
| Refresh token reusable after rotation | Rotation absent |
| Old refresh token works after new one issued | Reuse not blocked |
| Refresh token never expires | Lifetime unbounded |
| Refresh token valid after logout | Not revoked |
| Refresh token valid after password change | Not revoked |
| Refresh token valid after "logout all" | Not revoked |
| Access token accepted as refresh | Type confusion |
| Refresh token accepted as access | Type confusion |
| Refresh token works from different client | Client binding absent |
| Refresh token works from different user | User binding absent |
| Scope expandable | Scope not validated |
| Family revocation absent | OAuth best practice not followed |

## False Positives
- Rotation is intentional but old token grace period (e.g., 10s) —
  check timing.
- Refresh token is intentionally long-lived (some mobile apps).
- Refresh token is bound to device but device spoofed via header (not
  a real bypass).
- WAF blocks.
- Refresh token is encrypted and self-validating (server-side
  revocation not possible — architectural limitation, report as
  risk).

## Burp MCP Hooks
- `get_proxy_history` to capture login, refresh, logout, password
  change, and token responses.
- `send_http1_request` for each probe.
- `set_active_editor_contents` for Repeater; use with Intruder for
  reuse attempts.
- Compare access/refresh tokens across time.

## Reporting
Refresh endpoint, flaw (no rotation / no revocation / type confusion
/ scope expansion / client binding absent), payload, request/response,
impact (long-lived compromise, session hijack, scope escalation),
CVSS.

## Remediation
- Rotate refresh token on every use.
- Invalidate old refresh token after use.
- Reuse detection: if old refresh token reused → invalidate entire
  token family (OAuth 2.0 security BCP).
- Short access token lifetime (≤15 min).
- Refresh token lifetime ≤30 days (or user-defined).
- Revoke refresh token on logout / password change / "logout all" /
  MFA change.
- Bind refresh token to user + client + (optionally) device.
- Enforce type separation (access vs refresh tokens).
- Validate scope on refresh; disallow scope escalation.
- Store refresh token in `HttpOnly` `Secure` `SameSite=Strict` cookie
  (browser app) or secure storage (mobile / server).
- Refresh endpoint requires client authentication (client_id +
  client_secret for confidential clients).
- Rate limit refresh attempts.
- Log refresh events.
- Notify user on new refresh token issuance from unknown device.

## Safety & Rules
- Authorized scope only.
- Use test accounts.
- Do not use stolen refresh tokens against real users.
- Do not refresh real user tokens.
- Stop at proof.
- Clean up.
- Log every request.

## References
- OWASP ASVS V3.3 / V2.10
- CWE-613 / CWE-522 / CWE-384
- OAuth 2.0 Security Best Current Practice (RFC 9700)
- Auth0: "Refresh token rotation"
- PortSwigger: "OAuth and JWT"