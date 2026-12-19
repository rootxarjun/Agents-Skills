---
skill: header-injection
name: HTTP Header Injection Testing
version: 1.0.0
category: injection
severity: medium-high
owasp: [A03:2021]
cwe: [CWE-113, CWE-644]
tags: [vapt, injection, header, host-header, cache]
inputs: [target, endpoints, headers]
outputs: [findings.json, poc/, evidence/]
---

# Header Injection

## Purpose
Detect injection of attacker-controlled values into HTTP request/response
headers, including Host-header poisoning, `X-Forwarded-*` trust abuse, and
header-value injection that alters server behaviour (redirects, emails,
caching, logging).

## When to Use
- Endpoints reflect header values into the response (`Location`, `Set-Cookie`,
  `Content-Disposition`, custom headers).
- Password-reset / email-sending endpoints (Host header poisoning).
- Reverse-proxy / CDN setup trusting `X-Forwarded-Host`, `X-Forwarded-For`.
- Redirect endpoints using `Host` or `X-Forwarded-Host` to build `Location`.
- Any endpoint whose behaviour changes when `Host` changes.

## Preconditions & Signals
- Response `Location` contains the request `Host`.
- Emails/links generated from request headers.
- Cache keys that do not include `Host` or forwarded headers.
- Verbose error pages echoing headers.

## Agent Workflow
1. **Baseline** — send normal request, capture all response headers.
2. **Host probe** — replay with `Host: evil.example`; check `Location`,
   `Set-Cookie`, links in body, email triggers.
3. **Forwarded-header probe** — add/override:
   `X-Forwarded-Host`, `X-Forwarded-For`, `X-Forwarded-Proto`,
   `X-Original-URL`, `X-Rewrite-URL`, `Forwarded`.
4. **Header-value injection** — insert CRLF payloads into user-controlled
   headers (see CRLF skill) and observe new response headers.
5. **Cache-poisoning check** — if a cache exists, confirm the poisoned
   response is stored and served to a second unauthenticated client.
6. **Email-link check** — trigger password reset with spoofed `Host`;
   confirm the link in the email points to the attacker host.
7. **Evidence** — raw request/response, second-client response, email body.

## Payload Library

**Host header poisoning**
```http
Host: evil.example
X-Forwarded-Host: evil.example
X-Forwarded-Server: evil.example
Forwarded: host=evil.example
```

**Forwarded-header trust abuse**
```http
X-Forwarded-For: 127.0.0.1
X-Forwarded-Proto: https
X-Original-URL: /admin
X-Rewrite-URL: /admin
X-Custom-IP-Authorization: 127.0.0.1
```

**Header value injection (see CRLF skill for full set)**
```http
User-Agent: Mozilla/5.0%0d%0aSet-Cookie:%20session=attacker
Referer: https://x%0d%0aX-Injected:1
```

**Duplicate header**
```http
Host: good.example
Host: evil.example
```

**Cache-key poisoning**
```http
GET /home HTTP/1.1
Host: good.example
X-Forwarded-Host: evil.example
```
Then request `/home` from a clean client and check whether `evil.example`
appears in the response.

## Detection & Validation
| Signal | Meaning |
|---|---|
| `Location` uses `evil.example` | Host header injection confirmed |
| New header appears in response | Header injection confirmed |
| Password-reset link points to `evil.example` | Host poisoning confirmed |
| Second clean client receives poisoned content | Cache poisoning confirmed |

## False Positives
- `Host` accepted but overridden by the framework before use.
- No cache, no email, no redirect — no exploitable impact.
- WAF strips the injected header.

## Tooling
`curl -H`, `Burp Suite` (Repeater, Param Miner), `hostheader` checks,
`nuclei -t http/misconfiguration/host-header`, `interactsh`.

## Reporting
Endpoint, injected header, observed effect (redirect/email/cache), evidence,
impact (account takeover via reset link, cache poisoning, XSS).

## Remediation
- Validate `Host` against an allowlist.
- Do not trust `X-Forwarded-*` unless behind a trusted proxy.
- Use absolute URLs from configuration, not request headers.
- Include `Host` in cache keys; set `Vary` appropriately.
- Strip/validate user-controlled headers before reflecting them.

## Safety & Rules
- Authorized scope only.
- Use a test account for password-reset confirmation.
- Do not poison shared caches used by real users; use a disposable path.
- Log and revert any cache-poisoning test.

## References
- OWASP: "Host Header Injection"
- CWE-113 / CWE-644
- PortSwigger: "Host header attacks"