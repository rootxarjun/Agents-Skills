---
skill: mfa-bypass
name: MFA Bypass Testing
version: 1.0.0
category: authentication
severity: critical
owasp: [A07:2021]
cwe: [CWE-287, CWE-304]
tags: [vapt, auth, mfa, bypass]
mcp_tools: [send_http1_request, get_proxy_history, set_active_editor_contents, send_burp_collaborator]
inputs: [target, login_endpoint, mfa_endpoint, valid_user, valid_password]
outputs: [findings.json, poc/, evidence/]
---

# MFA Bypass

## Purpose
Detect methods of bypassing MFA — response manipulation, direct
navigation, step skipping, code reuse, backup code abuse, and
protocol-level flaws.

## When to Use
- MFA challenge step exists (TOTP, SMS, email, push, WebAuthn).
- After login with valid username/password.
- Any MFA-protected flow.

## Preconditions & Signals
- Multi-step login (step 1: password → step 2: MFA).
- MFA state stored in client-side cookie/token.
- MFA code validated in a separate request.
- MFA "trusted device" cookie.
- Backup codes / recovery.
- Push notification approval.

## Agent Workflow
Test the following bypass categories in order, using MCP to send
crafted requests:

1. **Response manipulation**
   - Capture MFA-required response (`401`, `{"mfa_required":true}`).
   - Modify client-side response via Burp (not possible server-side; test
     client-side rendering assumptions by crafting a request that skips
     the step).
   - Try responding with `{"mfa_required":false,"success":true}` as a
     client — server should reject; test that it does.
2. **Direct navigation / step skipping**
   - After step 1, request a protected resource directly (skip step 2).
   - Request `/dashboard`, `/admin`, `/api/me` with the step-1 session
     cookie.
   - Try modifying a `step` or `mfa_required` cookie.
3. **State cookie manipulation**
   - Decode any client-side cookie (JWT, base64 JSON).
   - Modify `mfa_verified=true`, `mfa_passed=1`, `stage=complete`.
   - Re-encode and resend.
4. **Code reuse**
   - Reuse a previously valid OTP.
   - Reuse a backup code twice.
   - Reuse an OTP across sessions.
5. **Code brute force**
   - 6-digit OTP: brute force (see `22-brute-force-protection-bypass`
     for rate-limit bypass).
   - 4-digit OTP: trivial.
   - Timing attacks.
6. **Backup code abuse**
   - Backup code reuse.
   - Backup code enumeration.
   - Backup code brute force.
7. **Push notification abuse**
   - MFA fatigue (send many push prompts; only on test account).
   - Race: send push, approve, and also submit password — bypass?
8. **WebAuthn / FIDO bypass**
   - Skip origin check.
   - `userHandle` manipulation.
   - `signCount` replay.
9. **TOTP secret disclosure**
   - Is the TOTP secret exposed via API, QR code, or error?
   - Can the secret be reset without MFA?
10. **Recovery / fallback abuse**
    - Email fallback without MFA.
    - SMS fallback without MFA.
    - Support-bypass path.
11. **Protocol-level**
    - OTP delivered over HTTP.
    - OTP in URL/logs.
    - OTP reuse across accounts.
12. **Session fixation after MFA**
    - Does MFA rotate the session ID? (Compare pre- and post-MFA cookies.)

Confirm and document each successful bypass.

## Payload Library

**Step-skipping**
```http
GET /dashboard HTTP/1.1
Cookie: session=<step-1-session>
```
(Expected: redirect to MFA. Actual: 200 with dashboard.)

**State cookie manipulation**
```
Cookie: mfa_verified=true
Cookie: mfa_passed=1
Cookie: stage=complete
Cookie: mfa=done
Cookie: auth_level=2
```

**JWT claim manipulation (if session is JWT)**
```
{"sub":"user","mfa":true}
{"sub":"user","amr":["pwd","otp"]}
{"sub":"user","acr":"2"}
```

**Code reuse**
```
Submit same OTP twice in a row.
Submit OTP from session A in session B.
Submit OTP after password change.
```

**OTP brute force**
```
000000 .. 999999
```
(Limit to 100 attempts unless rate-limit bypass confirmed.)

**Backup code abuse**
```
Reuse a backup code.
Submit backup code with wrong format.
Submit backup code as OTP.
```

**Race condition**
```
Send password step and MFA step concurrently; observe if one skips the other.
```

**TOTP secret disclosure probes**
```
GET /api/mfa/secret
GET /api/mfa/setup
POST /api/mfa/reset   (without MFA)
```

**Session fixation check**
```
Compare Set-Cookie pre-MFA vs post-MFA.
If identical -> session fixation.
```

**Push fatigue (test account only)**
```
Trigger 20 push prompts; check if any auto-approves or if fatigue works.
```

**WebAuthn probes**
```
Modify origin in clientDataJSON.
Replay assertion.
Manipulate userHandle.
```

## Detection & Validation
| Signal | Meaning |
|---|---|
| Dashboard loads with step-1 cookie only | Step-skipping confirmed |
| Modified cookie bypasses MFA | State manipulation confirmed |
| OTP reuse accepted | Code reuse confirmed |
| Backup code reuse accepted | Backup abuse confirmed |
| Session unchanged after MFA | Session fixation confirmed |
| OTP secret exposed via API | Critical confirmed |
| Push auto-approves | MFA fatigue confirmed |

## False Positives
- Server redirects but the resource is public anyway.
- Cookie manipulation blocked by server-side session validation (defence works).
- Captcha re-challenges on suspicious requests.
- WAF blocks bypass probes.

## Burp MCP Hooks
- `send_http1_request` for each probe, maintaining and swapping cookie
  jars to test step-1 vs step-2 sessions.
- `get_proxy_history` to capture both steps and diff.
- `set_active_editor_contents` to construct cookie-manipulated requests.
- `send_burp_collaborator` for OTP/secret disclosure OOB checks.

## Reporting
Bypass category, payload, request/response, evidence of protected
resource access without MFA, impact (account takeover), CVSS (critical).

## Remediation
- Server-side session state must enforce MFA completion; never trust
  client-side flags.
- Rotate session ID after MFA.
- Bind OTP to session and user; one-time use with short TTL.
- Invalidate backup codes after use; bound attempts.
- Enforce push notification rate limits; require number matching.
- WebAuthn origin and challenge validation.
- Step-up re-auth for sensitive operations.
- Alert on MFA bypass attempts.

## Safety & Rules
- Authorized scope only.
- Test only on provided test accounts.
- Do not brute-force OTPs beyond 100 attempts unless rate-limit bypass
  is confirmed AND authorized.
- Do not spam push notifications to real users.
- Do not exfiltrate real TOTP secrets.
- Log every request.

## References
- OWASP ASVS V2.8
- CWE-287 / CWE-304
- PortSwigger: "2FA bypass" research
- NCC Group: "MFA bypass" research