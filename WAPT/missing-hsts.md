---
skill: missing-hsts
name: Missing HSTS Testing
version: 1.0.0
category: misconfig
severity: medium
owasp: [A05:2021]
cwe: [CWE-319, CWE-1021]
tags: [vapt, headers, hsts, tls, misconfig]
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Missing HSTS

## Purpose
Detect missing or weak `Strict-Transport-Security` header — leaves
users vulnerable to SSL-stripping attacks.

## Cross-refs
- `100-missing-security-headers` (orchestrator)
- `120-insecure-tls-configuration` (TLS family)
- `123-missing-https-enforcement` (HTTP→HTTPS redirect)

## When to Use
Any HTTPS endpoint. Especially login, auth, session-bearing pages.

## Workflow
1. Send request over HTTPS, capture `Strict-Transport-Security`.
2. Classify:
   - **Absent** → no HSTS.
   - **Weak** — `max-age` < 86400 (1 day), no `includeSubDomains`,
     no `preload`.
   - **Strong** — `max-age=31536000; includeSubDomains; preload`.
3. **Check `includeSubDomains`** — subdomains HTTPS-enforced?
4. **Check preload** — is domain on hstspreload.org? (Optional.)
5. **Check HTTP redirect** — see `123-missing-https-enforcement`.
6. **Report** — medium severity.

## Reference strong HSTS
```
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
```

## Detection
| Signal | Meaning |
|---|---|
| No HSTS header | Missing |
| `max-age=0` | Not enforced |
| `max-age=100` | Too short |
| No `includeSubDomains` | Subdomain gap |
| HTTP downgrade accepted | See 123 |
| Strong config | Pass |

## Remediation
- `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`
- Ensure all subdomains HTTPS first.
- Submit to hstspreload.org.
- Redirect HTTP→HTTPS at edge.

## Card
```markdown
---
skill: missing-hsts
card: true
full: full/102-missing-hsts.md
severity: medium
---
# Missing HSTS — Card

## Purpose
HSTS absent or weak → SSL-strip risk.

## Load when
- Any HTTPS endpoint

## Signals
- No `Strict-Transport-Security`
- `max-age` short
- No `includeSubDomains`

## Confirmed when
- Header absent OR weak

## MCP tools
`get_proxy_history`, `send_http1_request`.

## Cross-refs
- 100 headers · 120 TLS · 123 HTTPS enforcement
```