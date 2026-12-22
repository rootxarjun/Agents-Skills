---
skill: stack-trace-disclosure
name: Stack Trace Disclosure Testing (Consolidator)
version: 1.0.0
category: misconfig
severity: low-medium
owasp: [A05:2021]
cwe: [CWE-209, CWE-497]
tags: [vapt, disclosure, stack-trace, consolidator]
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Stack Trace Disclosure (Consolidator)

## Purpose
**Consolidator** — `104-verbose-error-messages` has full methodology;
`105-debug-mode-enabled` has interactive debugger tests. This file
is the taxonomy entry.

## Cross-refs
- `104-verbose-error-messages` — **primary**
- `105-debug-mode-enabled` — debugger
- `112-version-disclosure` — stack reveals version
- `131-internal-ip-disclosure` · `132-internal-network-info` — paths

## Workflow
1. **Load `104`** for methodology.
2. **Trigger error** (invalid input, malformed payload, missing field,
   wrong type) → check response body.
3. **Stack trace indicators**:
   - `at com.example.Class.method(Class.java:42)`
   - `File "/app/main.py", line 42`
   - `#0 /var/www/app.php(42)`
   - `System.NullReferenceException`
   - `Traceback (most recent call last):`
   - `panic: runtime error`
   - `goroutine 1 [running]:`
4. **Extract**:
   - Class / file paths (app source location)
   - Framework versions (chain with `112` CVEs)
   - Internal IPs (chain with `131`)
   - Internal hostnames (chain with `132`)
   - SQL queries (chain with SQLi)
   - Secret paths (chain with `83`)
5. **Report** — one finding per stack-trace endpoint.

## Detection
| Signal | Meaning |
|---|---|
| Full stack trace | Verbose error |
| Partial trace | Verbose |
| Generic "error" | Defence works |
| Correlation ID only | Good (SaaS-style) |
| Trace + env var | Critical |

## Remediation
- Custom error pages (4xx / 5xx).
- Never echo stack trace in production.
- Correlation ID for logs.
- Server-side logging only.
- Disable debug in prod.

## Card
```markdown
---
skill: stack-trace-disclosure
card: true
full: full/133-stack-trace-disclosure.md
severity: low-medium
---
# Stack Trace Disclosure — Card

## Purpose
Stack trace in error response. Cross-ref `104`.

## Load when
- Any error response

## Signals
`at com.example.Class.java:42`, `File "/app/main.py", line 42`,
`#0 /var/www/app.php(42)`, `Traceback`, `NullReferenceException`

## Confirmed when
- Stack trace / file paths / line numbers in response

## Cross-refs
- **104 verbose errors** (primary) · 105 debug
- 112 version · 131 IP · 132 network
```