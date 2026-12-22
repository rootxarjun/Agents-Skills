---
skill: insecure-remember-me
name: Insecure Remember-Me Functionality Testing
version: 1.0.0
category: authentication
severity: high
owasp: [A07:2021]
cwe: [CWE-539, CWE-613]
tags: [vapt, auth, remember-me, session]
mcp_tools: [send_http1_request, get_proxy_history, base64_encode, send_burp_collaborator]
inputs: [target, login_endpoint, remember_endpoint, test_user]
outputs: [findings.json, poc/, evidence/]
---

# Insecure Remember-Me

## Purpose
Detect flaws in "remember me" / "stay signed in" functionality —
insecure token storage, long-lived tokens, no rotation, not invalidated
on password change, token theft via XSS, persistent auth after logout.

## When to Use
- Login page has "Remember me" / "Stay signed in".
- Cookie persists after session.
- Token-based auto-login.
- Any long-lived authentication token.

## Preconditions & Signals
- `remember_me` / `stay_signed_in` checkbox.
- Long-lived cookie (e.g., `Max-Age=31536000`).
- Auto-login on visit with the cookie.
- No rotation on use.
- Not invalidated on password change / logout.

## Agent Workflow
1. **Capture remember-me token** — log in with "remember me", capture
   cookie/token.
2. **Inspect the token**:
   - Length, structure
   - Decode (base64, JWT, JSON)
   - Does it encode user ID, timestamp, password hash, or random?
3. **Test persistence**:
   - After logout — is token invalidated?
   - After password change — is token invalidated?
   - After email change — is token invalidated?
   - After MFA reset — is token invalidated?
   - After admin revoke — is token invalidated?
   - After session timeout — is token still valid?
4. **Test rotation**:
   - Use token → does the server issue a new token? (rotation)
   - Or does the old token still work? (no rotation)
5. **Test token reuse**:
   - Use token from device A on device B → works? (expected: yes)
   - Use token from device A on device B and then on device C → works?
     (expected: yes, but rotation should differ)
6. **Test theft impact**:
   - If token is stolen (via XSS, log, Referer), can attacker log in
     indefinitely? (yes if no rotation/invalidation)
7. **Test token forgery**:
   - If token encodes user_id + timestamp, can it be forged?
   - If token is predictable, forge a token for another user.
   - If token is `user_id:random`, test if random is validated.
8. **Test domain/path scope**:
   - Is the cookie scoped to a subpath where XSS lives? (leak risk)
   - Is it `HttpOnly`? `Secure`? `SameSite`?
9. **Test remember-me on shared device** — is the token tied to user
   agent/IP? (should not be strict, but should be reasonable)
10. **Confirm** — demonstrate an insecure property.
11. **Evidence** — cookie, decoded value, persistence proof,
    rotation proof.

## Payload Library

**Login with remember-me**
```http
POST /login HTTP/1.1
Content-Type: application/json

{"username":"test@target.example","password":"...","remember_me":true}
```

**Cookie inspection**
```
Set-Cookie: remember=<token>; Path=/; Max-Age=31536000; HttpOnly; Secure; SameSite=Strict
Check: HttpOnly, Secure, SameSite, Path, Domain, Max-Age
```

**Token decode**
```
base64_decode(token)
hex_decode(token)
JWT decode
JSON parse
```

**Logout test**
```
1. Login with remember-me -> capture remember cookie
2. Logout -> capture Set-Cookie (does it clear remember cookie?)
3. Reuse remember cookie -> auto-login?
```

**Password change test**
```
1. Login with remember-me
2. Change password
3. Reuse remember cookie -> auto-login?
   (expected: no; actual if yes -> vulnerable)
```

**Email change test**
```
Same as above
```

**MFA reset test**
```
Same as above
```

**Session timeout test**
```
1. Login with remember-me
2. Wait for session timeout
3. Reuse remember cookie -> auto-login?
```

**Rotation test**
```
1. Login with remember-me -> token A
2. Use token A -> does server issue token B?
3. Use token A again -> does it still work?
   (expected: no if rotation; yes if not)
```

**Theft simulation**
```
1. Login with remember-me on device A -> token A
2. Copy token A to device B
3. Use token A on device B -> auto-login
4. Logout on device B -> does token A remain valid on device A?
   (expected: yes, unless "log out everywhere")
```

**Forgery probes**
```
remember=user=admin&token=<random>
remember=123:abc
remember=<base64({"user":"admin","ts":0})>
```

**Scope checks**
```
Set-Cookie: remember=<token>; Path=/; Domain=target.example
Is Path=/ (all paths) or narrow?
Is Domain=target.example (parent) or specific?
```

**Attributes check**
```
HttpOnly: present? (if absent, JS can steal)
Secure: present? (if absent, sent over HTTP)
SameSite: Strict/Lax/None? (None requires Secure and risks CSRF)
```

## Detection & Validation
| Signal | Meaning |
|---|---|
| Token persists after logout | Insecure (not invalidated) |
| Token persists after password change | Insecure |
| Token not rotated | Insecure |
| Token forgeable | Critical |
| Token predictable | Critical |
| No `HttpOnly` | XSS theft risk |
| No `Secure` | HTTP downgrade risk |
| No `SameSite` | CSRF risk |
| Long `Max-Age` (> 30 days) | Weak |

## False Positives
- Server invalidates token on logout (correct).
- Token rotation implemented (correct).
- Token uses CSPRNG (correct).
- `HttpOnly`, `Secure`, `SameSite` set (correct).
- Token tied to device fingerprint (defence-in-depth, may be fragile).

## Burp MCP Hooks
- `send_http1_request` for each probe, maintaining two cookie jars
  (device A, device B) to test cross-device reuse.
- `get_proxy_history` to capture Set-Cookie headers and compare.
- `base64_encode` for token construction.
- `send_burp_collaborator` for XSS-theft simulation (if the app has XSS).

## Reporting
Endpoint, remember-me cookie, flaw (not invalidated, not rotated, weak
attributes, forgeable), payload, evidence (cross-device reuse,
post-password-change login), impact (account takeover), CVSS.

## Remediation
- Store remember-me tokens server-side with hashed random value.
- Rotate on use; invalidate old token on rotation.
- Invalidate on logout, password change, MFA reset, admin revoke.
- Use CSPRNG (≥128 bits).
- Bind to user agent and (lightly) IP.
- `HttpOnly`, `Secure`, `SameSite=Strict` (or `Lax`).
- Narrow `Path` and `Domain`.
- Max lifetime ≤ 30 days; re-auth on high-risk actions.
- Provide "log out everywhere" endpoint.

## Safety & Rules
- Authorized scope only.
- Test only on provided test accounts.
- Do not steal real user tokens.
- Do not persist remember-me tokens on real devices.
- Clean up tokens after test.
- Log every request.

## References
- OWASP ASVS V3.3
- CWE-539 / CWE-613
- OWASP WSTG: "Testing for Session Management"