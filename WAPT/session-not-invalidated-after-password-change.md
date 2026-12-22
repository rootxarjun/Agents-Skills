---
skill: session-not-invalidated-after-password-change
name: Session Not Invalidated After Password Change
version: 1.0.0
category: session
severity: high
owasp: [A07:2021]
cwe: [CWE-613, CWE-384]
tags: [vapt, session, password-change, session-invalidation]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap, set_active_editor_contents]
inputs: [target, login_endpoint, password_change_endpoint, test_user]
outputs: [findings.json, poc/, evidence/]
---

# Session Not Invalidated After Password Change

## Purpose
Detect sessions (current and other-device) that remain valid after a
password change — allowing stolen sessions to persist, defeating the
main reason users change passwords.

## When to Use
- Password change endpoint.
- Password reset endpoint.
- Any session lifecycle where the user changes credentials.
- Multi-device apps.
- Any app where "logout all" is expected.

## Preconditions & Signals
- Multiple sessions per user.
- Password change endpoint exists.
- Session cookie remains unchanged after password change.
- Other devices remain logged in.

## Agent Workflow
1. **Create multiple sessions**:
   - Session A (attacker's perspective) — login on device A.
   - Session B (victim's perspective) — login on device B.
2. **Baseline** — both sessions work.
3. **Change password from session B** (or from session A, depending
   on which you want to test):
   - If changing from B: A should be invalidated.
   - If changing from A: B should be invalidated.
4. **Test A's session after change**:
   - Replay A's cookie.
   - Does it still work? (200 vs 401/403)
   - If 200 → other sessions not invalidated.
5. **Test B's session after change**:
   - Does B still work?
   - Some apps keep current session valid (convenience) — this is
     acceptable; other sessions must be invalidated.
   - If B invalidated → "logout all" semantics — good.
   - If B kept valid → check A invalidated.
6. **Test refresh tokens**:
   - Does old refresh token work after password change?
   - If yes → refresh tokens not invalidated.
7. **Test "remember me"**:
   - Does remember-me cookie work after password change?
   - Cross-ref `29-insecure-remember-me`.
8. **Test API tokens**:
   - Personal access tokens — invalidated?
   - API keys — invalidated?
9. **Test sessions created after change**:
   - New session works? (should work.)
10. **Test concurrent sessions count**:
    - Are old sessions removed from session store?
    - Or just invalidated?
11. **Confirm** — old session works after password change.
12. **Evidence** — before/after request/response pairs, both sessions.

## Payload Library

**Setup — session A**
```http
POST /login HTTP/1.1
Content-Type: application/json

{"username":"test@target.example","password":"old_password"}
```
Response:
```http
Set-Cookie: session=SESSION_A; Path=/; HttpOnly; Secure
```

**Setup — session B**
```http
POST /login HTTP/1.1
Content-Type: application/json

{"username":"test@target.example","password":"old_password"}
```
Response:
```http
Set-Cookie: session=SESSION_B; Path=/; HttpOnly; Secure
```

**Change password (from session B)**
```http
POST /api/password/change HTTP/1.1
Cookie: session=SESSION_B
Content-Type: application/json

{"current_password":"old_password","new_password":"new_password"}
```

**Replay session A**
```http
GET /api/me HTTP/1.1
Cookie: session=SESSION_A
```
(If 200 → session A not invalidated.)

**Replay session B**
```http
GET /api/me HTTP/1.1
Cookie: session=SESSION_B
```
(If 200 → current session kept; acceptable.)
(If 401 → session B invalidated — stronger defense.)

**Test refresh token**
```http
POST /api/token/refresh HTTP/1.1
Content-Type: application/json

{"refresh_token":"<OLD_REFRESH_TOKEN>"}
```
(If 200 → refresh token not invalidated.)

**Test remember-me**
```http
GET / HTTP/1.1
Cookie: remember=<OLD_REMEMBER_TOKEN>
```
(If 200 with session → remember-me not invalidated.)

**Test API key**
```http
GET /api/me HTTP/1.1
X-API-Key: <OLD_API_KEY>
```
(If 200 → API key not invalidated.)

**Test personal access token**
```http
GET /api/me HTTP/1.1
Authorization: Bearer <OLD_PAT>
```
(If 200 → PAT not invalidated.)

**Test after password reset (via email link)**
```
1. Trigger reset via email.
2. Complete reset with new password.
3. Replay old session A → still works?
```
(Same as change; different trigger.)

**Test "logout all" feature**
```
1. Session A active.
2. Session B -> "Logout all devices".
3. Replay session A → should fail.
```

**Test session count limit**
```
1. Login 10 times -> 10 sessions.
2. Oldest sessions invalidated?
3. Or all kept?
```

**Password change without current password (if supported)**
```
1. If password change doesn't require current password -> weak.
2. Cross-ref 32-authentication-logic-flaws.
```

**Test MFA change**
```
1. Session A active.
2. Session B -> disable MFA.
3. Replay session A -> should fail? (some apps invalidate, some don't.)
```

**Test email change**
```
1. Session A active.
2. Session B -> change email.
3. Replay session A -> should fail? (informational.)
```

**Test session rotation on password change**
```
1. Session B before change -> SESSION_B_OLD
2. Change password -> new Set-Cookie?
3. Session B after change -> SESSION_B_NEW
4. If SESSION_B_OLD == SESSION_B_NEW -> no rotation
```

**Combined test — full lifecycle**
```
1. Login A -> session A
2. Login B -> session B
3. Change password from A -> new password
4. Replay session B -> ?
5. Replay session A -> ?
6. Login C with new password -> works?
7. Login D with old password -> fails?
```

## Detection & Validation
| Signal | Meaning |
|---|---|
| Session A works after B changes password | Other sessions not invalidated |
| Session A invalidated but B kept | Standard (acceptable) |
| Both A and B invalidated | Strong (best) |
| Old refresh token works | Refresh token not invalidated |
| Old remember-me works | Remember-me not invalidated |
| Old API key works | API key not invalidated |
| Old PAT works | PAT not invalidated |
| Session B cookie unchanged | No rotation on password change |

## False Positives
- Session A was already invalidated (check baseline).
- Session A expired by timeout (cross-ref `64`).
- Session A belongs to a different user (double-check test accounts).
- Server invalidates but cookie remains in browser — check server
  response (401 vs 200).
- WAF blocks.

## Burp MCP Hooks
- `get_proxy_history` to capture both sessions and password change
  request/response.
- `send_http1_request` for setup, change, and replay.
- `set_active_editor_contents` for Repeater to preserve sessions.
- Maintain separate cookie jars for session A and session B.

## Reporting
Endpoint, session A (old), session B (changer), replay result, other
tokens tested, evidence, impact (stolen session persists), CVSS.

## Remediation
- On password change: invalidate all sessions except current (or all).
- Rotate session ID on password change.
- Invalidate all refresh tokens.
- Invalidate all "remember me" tokens.
- Invalidate API keys / PATs (or mark for rotation).
- Notify user via email of password change.
- Prompt user: "Log out all other devices?"
- Consider re-auth requirement for password change.
- Logout all sessions on password reset.
- Audit and log session invalidations.

## Safety & Rules
- Authorized scope only.
- Use test accounts.
- Do not change real user passwords.
- Do not leave test sessions active.
- Stop at proof.
- Clean up (change password back if needed).
- Log every request.

## References
- OWASP ASVS V3.2.4
- CWE-613 / CWE-384
- OWASP: "Session Management Cheat Sheet"
- OWASP WSTG: "Session Management Testing"