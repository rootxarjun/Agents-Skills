---
skill: credential-stuffing
name: Credential Stuffing Testing
version: 1.0.0
category: authentication
severity: high
owasp: [A07:2021]
cwe: [CWE-307, CWE-522]
tags: [vapt, auth, credential-stuffing, brute-force, breach]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap, set_active_editor_contents, generate_random_string]
inputs: [target, login_endpoint, test_accounts, breach_corpus_size]
outputs: [findings.json, poc/, evidence/]
---

# Credential Stuffing

## Purpose
Detect whether the application is vulnerable to credential stuffing —
the use of leaked username/password pairs from other breaches to gain
unauthorized access — and whether defensive controls (breach detection,
device fingerprinting, rate limiting, anomaly detection, MFA) are
effective.

## When to Use
- Login endpoint (web or API).
- Any credential-based authentication.
- Endpoint that accepts username + password.
- Mobile app login endpoints.
- SSO / OAuth password grant endpoints.
- Any endpoint where the client provides leaked-corpus data (only use
  authorized test corpora).

## Preconditions & Signals
- No rate limiting or weak rate limiting.
- No account lockout (see `23-missing-account-lockout`).
- No captcha or captcha bypassable (see `22-brute-force-protection-bypass`).
- No MFA (see `24-missing-mfa`).
- No breached-password detection at login.
- No device fingerprinting or IP reputation.
- No anomaly detection.
- Same error message for wrong password vs unknown user (see
  `21-username-enumeration`).

## Agent Workflow
1. **Establish baseline** — capture normal login response (status,
   length, body, timing).
2. **Determine attack surface** — `get_sitemap` + `get_proxy_history`
   for login endpoints (web, API, mobile, SSO).
3. **Check defensive controls** (each in isolation):
   - Rate limiting → see `22-brute-force-protection-bypass`
   - Lockout → see `23-missing-account-lockout`
   - MFA → see `24-missing-mfa`
   - Captcha → see `22-brute-force-protection-bypass`
   - Breach detection → send `Password123!`, `P@ssw0rd`, common
     breached passwords; check response.
   - Device fingerprinting → send requests from different
     `User-Agent` / `X-Forwarded-For` values.
   - IP reputation → send from different `X-Forwarded-For` values.
   - Anomaly detection → send credential pairs that look like
     breach data (e.g., `user@domain.com:Password123!`).
4. **Test with authorized test corpus** — use the provided test
   accounts only:
   - Small corpus (10–50 pairs) to gauge response.
   - Check for lockout, captcha, rate limiting.
   - Check for breach-detection warnings ("this password appeared in
     a breach, please change it").
5. **Test with known leaked passwords** (test accounts only) — send
   common breached passwords against a test account to see if the app
   detects them:
   - `Password123!`, `P@ssw0rd`, `123456`, `qwerty`, `letmein`,
     `welcome`, `admin`
   - Check whether the app rejects or warns.
6. **Test breach-detection API** — does the app call HIBP or similar
   at login? Look for callbacks (via collaborator) or timing.
7. **Test MFA enforcement** — even if credentials are valid, does MFA
   trigger? (see `24-missing-mfa` / `25-mfa-bypass`).
8. **Measure effective defense**:
   - N attempts → lockout after how many?
   - Rate limit → requests/minute?
   - Captcha → after how many attempts?
   - IP ban → after how many?
9. **Confirm stuffing is feasible** — demonstrate that a moderate
   number of attempts (e.g., 50) succeed without lockout, using
   test accounts.
10. **Evidence** — request/response sequence, defense measurements,
    breach-detection test results, MFA status.

## Payload Library

**Test corpus format (username:password)**
```
test1@target.example:Password123!
test2@target.example:P@ssw0rd
test3@target.example:Summer2023!
test4@target.example:Welcome@123
test5@target.example:Admin@123
```

**Common breached passwords (test against one account)**
```
123456
password
12345678
qwerty
123456789
12345
1234
111111
1234567
dragon
123123
baseball
abc123
football
monkey
letmein
696969
shadow
master
666666
qwertyuiop
123321
mustang
1234567890
michael
654321
superman
1qaz2wsx
7777777
121212
000000
qazwsx
123qwe
killer
trustno1
Password123!
P@ssw0rd
P@ssw0rd123
Summer2023!
Winter2024!
Welcome@123
Admin@123
Qwerty@123
Abcd@1234
```

**Breach-detection probe (check if app warns)**
```http
POST /login HTTP/1.1
Content-Type: application/json

{"username":"test@target.example","password":"Password123!"}
```
Observe: does the app respond with a breach warning, or just "invalid
credentials"? If it warns, breach detection is active.

**HIBP k-anonymity probe (check if app calls external API)**
```http
POST /login HTTP/1.1
Content-Type: application/json

{"username":"test@target.example","password":"Password123!"}
```
Via `send_burp_collaborator` — check if the app makes an outbound
request to `api.pwnedpasswords.com` or similar. If not, breach
detection is absent or server-side only.

**Rate-limit probe (measure)**
```
Send 10 requests at 1/second.
Send 10 requests at 10/second.
Send 10 requests concurrently.
```
Measure: status codes, latency, `Retry-After`.

**Device fingerprint probe**
```
Send same credentials from:
- User-Agent A
- User-Agent B
- User-Agent A with X-Forwarded-For: 1.1.1.1
- User-Agent A with X-Forwarded-For: 2.2.2.2
```
Observe if the app distinguishes.

**IP-reputation probe**
```
Send from different X-Forwarded-For values:
1.1.1.1, 8.8.8.8, 127.0.0.1, 10.0.0.1
```
Observe if the app blocks known-bad IPs or handles `X-Forwarded-For`.

**Anomaly-detection probe**
```
Send 50 random (username, password) pairs.
Send 50 pairs from the same username.
Send 50 pairs from the same IP (simulated via XFF).
Send 50 pairs with same User-Agent.
```
Observe: does the app flag, block, or throttle?

**MFA trigger probe**
```http
POST /login HTTP/1.1
Content-Type: application/json

{"username":"test@target.example","password":"<valid>"}
```
Observe: does the app return an MFA challenge, or issue a session?

**API vs web divergence**
```
POST /api/login  -> does it have same rate limiting?
POST /login      -> compare
```

**Mobile endpoint divergence**
```
POST /mobile/login  -> rate limiting?
POST /api/v2/login  -> rate limiting?
```

**Captcha probe**
```
Send 10 failed logins; observe if captcha appears.
If captcha appears, check if bypassable (see 22-brute-force-protection-bypass).
```

**Test corpus size calibration**
```
Start with 5 attempts -> observe defenses.
Then 10 attempts -> observe defenses.
Then 20 attempts -> observe defenses.
Cap at 50 unless authorized.
```

**Timing side-channel probe**
```
Send:
- valid user + wrong password  -> measure time
- invalid user + wrong password -> measure time
Delta > 100ms indicates enumeration oracle (see 21-username-enumeration).
```

**Login response diff**
```
Compare responses for:
- valid user + valid password   -> success
- valid user + wrong password   -> "invalid credentials"
- invalid user + valid password -> "invalid credentials"
- invalid user + wrong password -> "invalid credentials"
If all "invalid" are identical -> good enumeration defense.
```

**MFA enrolment at login (breach-triggered)**
```
After N attempts, does the app force MFA enrolment?
After N attempts from a new device, does it require email verification?
```

## Detection & Validation
| Signal | Meaning |
|---|---|
| 20+ attempts without lockout/rate limit | Credential stuffing feasible |
| Breach passwords accepted | No breach detection |
| No MFA on login | Credential stuffing high impact |
| API endpoint has no rate limit | Bypass via API |
| Mobile endpoint has no rate limit | Bypass via mobile |
| Breach detection warns | Defense present |
| Captcha after 5 attempts | Defense present |
| MFA always required | Defense present |
| Device fingerprint blocks | Defense present |

## False Positives
- WAF blocks all attempts (defense present — but verify bypass).
- Lockout triggers at 50 (verify bypass).
- Captcha present (verify bypass).
- Rate limit present but per-IP (verify XFF bypass).
- MFA present but bypassable (see `25-mfa-bypass`).
- Endpoint requires custom header (mobile app) — verify it's not a
  hardcoded secret in the app.

## Burp MCP Hooks
- `get_sitemap` + `get_proxy_history` to enumerate login endpoints
  (web, API, mobile).
- `set_active_editor_contents` to load the login request into Repeater.
- `send_http1_request` for each credential pair (rate-limit yourself —
  do NOT blast; 10–50 attempts max).
- `generate_random_string` for unique test usernames.
- For corpus testing, use Burp Intruder via `set_active_editor_contents`
  + `set_task_execution_engine_state` if available; but ensure the
  test corpus is authorized and limited.
- Use the collaborator for breach-detection API detection (if the app
  makes outbound calls).
- `get_burp_collaborator_interactions` to confirm any outbound call.

## Reporting
Login endpoint, defenses observed (rate limit / lockout / MFA / captcha /
breach detection), measured thresholds, API/mobile divergence, impact
(account takeover at scale), CVSS.

## Remediation
- Breached-password detection (HIBP k-anonymity API or internal breach
  corpus).
- Rate limiting by account + IP + device fingerprint.
- Account lockout with progressive backoff (see `23-missing-account-lockout`).
- Captcha after 3–5 failures (see `22-brute-force-protection-bypass`).
- MFA for all users (see `24-missing-mfa`).
- Device fingerprinting (fingerprintjs, TLS fingerprint).
- IP reputation / allowlist / blocklist.
- Anomaly detection (login from new geo/device).
- Consistent error messages (see `21-username-enumeration`).
- API and mobile endpoints must have same protections as web.
- Alert on suspicious patterns.

## Safety & Rules
- **Authorized scope only.**
- **Use only the provided test corpus / test accounts.**
- **Never use real leaked credential corpora** (HIBP dumps, COMB,
  Collection #1, etc.) unless the client provides an authorized corpus.
- **Cap attempts** at 50 unless explicitly authorized for more.
- **Do not** attempt to compromise real user accounts.
- **Do not** use breach corpora against production.
- **Do not** exfiltrate successful credentials.
- If you accidentally gain access to a real account, stop and report.
- Clean up test sessions and artifacts.
- Log every request.

## References
- OWASP: "Credential Stuffing"
- OWASP: "Credential Stuffing Prevention Cheat Sheet"
- CWE-307 / CWE-522
- NIST SP 800-63B
- Shape / Akamai / Cloudflare: credential stuffing defense research