---
skill: username-enumeration
name: Username Enumeration Testing
version: 1.0.0
category: authentication
severity: medium
owasp: [A07:2021]
cwe: [CWE-204, CWE-203]
tags: [vapt, auth, enumeration]
mcp_tools: [send_http1_request, get_proxy_history, send_burp_collaborator, get_burp_collaborator_interactions]
inputs: [target, login_endpoint, register_endpoint, reset_endpoint, valid_user, invalid_user]
outputs: [findings.json, poc/, evidence/]
---

# Username Enumeration

## Purpose
Determine whether the app reveals whether a username/email exists — via
login, registration, password reset, or other flows — enabling targeted
brute force and phishing.

## When to Use
- Login endpoint.
- Registration endpoint ("email already in use").
- Password reset endpoint ("email sent" vs "no such user").
- Anywhere a user identifier is submitted.

## Preconditions & Signals
- Different messages for existing vs non-existing users.
- Different HTTP status codes (200 vs 404).
- Different response lengths.
- Different response times.
- Different cookies/headers set.
- Different rate-limit behaviour.

## Agent Workflow
1. **Baseline** — capture login response for a known-valid user and a
   clearly-invalid user.
2. **Diff** — compare status, length, body, headers, cookies, timing.
3. **Test each endpoint**:
   - login: `{"user":"valid","pass":"wrong"}` vs `{"user":"invalid","pass":"wrong"}`
   - register: `{"user":"valid"}` vs `{"user":"new"}`
   - reset: `{"email":"valid"}` vs `{"email":"invalid"}`
   - forgot username: `{"email":"valid"}` vs `{"email":"invalid"}`
4. **Timing analysis** — send 20 requests per case, compute mean/median
   and standard deviation; a consistent delta indicates enumeration.
5. **Response length analysis** — compare `Content-Length`.
6. **Status code analysis** — 200 vs 404, 401 vs 403, etc.
7. **Rate-limit analysis** — does the valid user get rate-limited
   differently? (e.g., lockout only for valid users → oracle).
8. **Confirm** — consistent, reproducible difference = confirmed.
9. **Document** — endpoint, difference, false-positive analysis.

## Payload Library

**Test pairs (valid vs invalid)**
```
valid_user:    admin@target.example / known_test_account@target.example
invalid_user:  nonexistent_<random>@target.example
```

**Login probes**
```json
{"username":"admin@target.example","password":"wrongwrongwrong"}
{"username":"nonexistent_<rand>@target.example","password":"wrongwrongwrong"}
```

**Register probes**
```json
{"email":"admin@target.example"}
{"email":"nonexistent_<rand>@target.example"}
```

**Reset probes**
```json
{"email":"admin@target.example"}
{"email":"nonexistent_<rand>@target.example"}
```

**Forgot-username probes**
```json
{"email":"admin@target.example"}
{"email":"nonexistent_<rand>@target.example"}
```

**Header/cookie diffs to check**
```
Set-Cookie
X-RateLimit-*
X-Error-Code
WWW-Authenticate
Location
Content-Length
```

**Timing probes (run 20x each)**
```
valid user, wrong password   -> measure total time
invalid user, wrong password -> measure total time
```

**Rate-limit oracle**
```
Send N requests for valid user   -> does lockout trigger?
Send N requests for invalid user -> does lockout trigger?
```

## Detection & Validation
| Signal | Meaning |
|---|---|
| Different message | Enumerated |
| Different status | Enumerated |
| Consistent length delta | Enumerated |
| Consistent timing delta | Enumerated (blind) |
| Different rate-limit behaviour | Enumerated (via oracle) |
| Identical responses (message, status, length, timing) | Not enumerated |

## False Positives
- Difference from a captcha challenge (not user-related).
- Difference from caching (first request cold).
- Difference from WAF randomisation (repeat to confirm).
- Timing delta from network jitter (require statistical significance).

## Burp MCP Hooks
- `send_http1_request` for baseline captures.
- `get_proxy_history` to fetch prior responses for diffing.
- `send_burp_collaborator` if you need to test OOB effects of valid
  emails (e.g., reset emails that call back — rare, only in lab).
- `get_burp_collaborator_interactions` to verify.

## Reporting
Endpoint, difference (message/status/length/time), payloads, statistical
evidence for timing, CVSS.

## Remediation
- Uniform response for login ("Invalid credentials").
- Uniform response for register ("If the email is valid, you'll receive
  an email").
- Uniform response for reset.
- Add artificial delay / do work in background for both cases.
- Consistent rate limiting across valid/invalid users.
- Do not expose account existence via error codes.

## Safety & Rules
- Authorized scope only.
- Do not enumerate real users beyond the provided test accounts and
  clearly-invalid ones.
- Do not use enumerated lists to attack real accounts.
- Rate-limit your probes.
- Log every request.

## References
- OWASP: "Testing for Account Enumeration"
- CWE-204 / CWE-203
- PortSwigger: "Username enumeration"