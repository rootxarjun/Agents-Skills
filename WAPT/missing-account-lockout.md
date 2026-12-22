---
skill: missing-account-lockout
name: Missing Account Lockout Testing
version: 1.0.0
category: authentication
severity: medium
owasp: [A07:2021]
cwe: [CWE-307]
tags: [vapt, auth, lockout]
mcp_tools: [send_http1_request, get_proxy_history, set_active_editor_contents]
inputs: [target, login_endpoint, test_user, attempt_count]
outputs: [findings.json, poc/, evidence/]
---

# Missing Account Lockout

## Purpose
Determine whether the account is protected against sustained password
guessing — lockout, soft lockout, or exponential backoff — over a
sustained sequence of failures.

## When to Use
- Login endpoint (form or API).
- OTP / 2FA endpoints.
- Password-reset token endpoints.
- API auth endpoints.
- SSH/RDP/VPN forms (if in scope).

## Preconditions & Signals
- Login accepts unlimited failures.
- No `429 Too Many Requests`.
- No `423 Locked`.
- No captcha.
- No exponential backoff.
- No alert email after N failures.

## Agent Workflow
1. **Establish baseline** — capture normal login failure response.
2. **Fail N times** — send wrong password N times (start at 10, then 50,
   then 100 if no lockout) using a fixed test username.
3. **Watch for**:
   - status code change (`429`, `423`, `403`)
   - body message change ("account locked")
   - latency increase (backoff)
   - captcha challenge
   - `Retry-After` header
   - email to account owner (verify with test mailbox)
4. **Measure lockout threshold** — at which attempt did the state change?
5. **Test recovery** — does it unlock automatically? via password reset?
   via waiting?
6. **Test lockout DoS** — can you lock out *another* user (only test on
   your own test account, never on real users)?
7. **Evidence** — sequence of requests, responses, timing chart.

## Payload Library

**Failure sequence**
```
10 failed attempts  -> observe
50 failed attempts  -> observe
100 failed attempts -> observe
```

**Wrong passwords (varied, non-empty)**
```
wrong1
wrong2
wrong3
...
```

**Watch headers**
```
Retry-After
X-RateLimit-Limit
X-RateLimit-Remaining
X-RateLimit-Reset
```

**Watch status codes**
```
200 (accepts, fails normally)
401
403
429 Too Many Requests
423 Locked
```

**Backoff probe**
```
Send 10 requests quickly, then 1 request per second, then 1 per 10s;
measure per-request latency.
```

**Lockout DoS probe (test account only)**
```
Trigger lockout on test account; try to log in with correct password;
does it succeed? (should not)
```

**Recovery probes**
```
Wait 15 min / 1h / 24h -> retry
Reset password -> retry
Contact admin -> retry
```

## Detection & Validation
| Signal | Meaning |
|---|---|
| 100 failed attempts, no lockout | Lockout missing |
| No 429/423 | Lockout missing |
| No backoff | Lockout missing |
| No captcha | Lockout missing |
| Lockout after 5 attempts | Lockout present (good) |
| Lockout bypassable | Report as `22-brute-force-protection-bypass` |

## False Positives
- Lockout triggers at 1000+ attempts — still effectively missing for
  most threat models; report as weak.
- WAF blocks all failures — defence works (report WAF as compensating control).
- Captcha present but not shown in test — retry with realistic headers.

## Burp MCP Hooks
- `set_active_editor_contents` to place the request in Repeater.
- `send_http1_request` for each attempt; script a loop via Intruder or
  Turbo Intruder through the MCP `set_task_execution_engine_state` if
  available.
- `get_proxy_history` to collect all responses for analysis.

## Reporting
Endpoint, number of attempts before lockout, lockout mechanism observed,
recovery time, DoS potential on other accounts, CVSS.

## Remediation
- Lockout after N (e.g., 5) failures with progressive delay.
- Captcha after 3 failures.
- Alert user via email on suspicious login attempts.
- Rate-limit by account and IP.
- Do not allow lockout to become a DoS vector — use soft lockout,
  captcha, or backoff, not permanent lockout.
- Uniform error responses.

## Safety & Rules
- Authorized scope only.
- **Never** lock out real users.
- Use a dedicated test account.
- Cap attempts at 100 unless authorized for more.
- Do not test lockout DoS against real accounts.
- Clean up lockout state after.
- Log every request.

## References
- OWASP ASVS V2.2.1
- CWE-307
- NIST SP 800-63B