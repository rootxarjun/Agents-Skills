---
skill: missing-csp
name: Missing Content-Security-Policy (CSP) Testing
version: 1.0.0
category: misconfig
severity: medium
owasp: [A05:2021]
cwe: [CWE-693]
tags: [vapt, headers, csp, misconfig]
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Missing CSP

## Purpose
Detect missing or weak `Content-Security-Policy` — the primary
defence-in-depth against XSS.

## Cross-refs
- `100-missing-security-headers` (orchestrator)
- `10-reflected-xss` / `11-stored-xss` / `12-dom-xss` (CSP mitigates)
- `15-mutation-xss` (mXSS + weak CSP)

## When to Use
Any HTML response — especially pages that render user input.

## Workflow
1. Capture `Content-Security-Policy` header (and `Content-Security-Policy-Report-Only`).
2. Classify:
   - **Absent** → no CSP.
   - **Weak** — contains `'unsafe-inline'` / `'unsafe-eval'` / `*` / `http:` / `data:` without nonce/hash / missing `default-src` / missing `object-src 'none'` / missing `base-uri 'none'` / missing `frame-ancestors`.
   - **Strong** — `default-src 'self'`, nonces/hashes, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`.
3. **Weakness catalogue**:
   - `'unsafe-inline'` — inline scripts execute (XSS).
   - `'unsafe-eval'` — `eval()` works (XSS).
   - `*` — any origin allowed.
   - `http:` — mixed content.
   - `data:` in `script-src` — data URI scripts execute.
   - `default-src` missing — restrictive defaults not applied.
   - `object-src` missing — Flash-like exploit (legacy) or plugin bypass.
   - `base-uri` missing — `<base>` injection hijack.
   - `frame-ancestors` missing — clickjacking.
   - `form-action` missing — form exfil.
   - `script-src 'unsafe-inline'` — inline XSS.
   - `script-src 'self' https://cdn.example.com` — check CDN for
     JSONP / user content.
4. **Report** — one finding with severity based on classification:
   - Absent: medium (defence-in-depth gap).
   - Weak: medium-to-high (bypassability).
   - Strong: no finding.
5. **Chain** — if XSS exists (any of `10`–`15`), CSP absence is an
   *additional finding*, not the primary.

## Reference strong CSP (example)
```
Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-<random>' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; require-trusted-types-for 'script'; upgrade-insecure-requests
```

## Detection
| Signal | Meaning |
|---|---|
| No CSP header | Missing |
| CSP with `'unsafe-inline'` | Weak — XSS possible |
| CSP with `'unsafe-eval'` | Weak — eval XSS |
| CSP with `*` | Very weak |
| CSP without `frame-ancestors` | Clickjacking possible |
| CSP report-only only | Not enforced |
| Strong CSP | Pass |

## Remediation
- `default-src 'self'`.
- `script-src 'self' 'nonce-<random>' 'strict-dynamic'`.
- `object-src 'none'`.
- `base-uri 'none'`.
- `frame-ancestors 'none'` (or `'self'`).
- `form-action 'self'`.
- `require-trusted-types-for 'script'`.
- `upgrade-insecure-requests`.
- Start with `Content-Security-Policy-Report-Only`, then enforce.

## Card
```markdown
---
skill: missing-csp
card: true
full: full/101-missing-csp.md
severity: medium
---
# Missing CSP — Card

## Purpose
CSP header absent or weak.

## Load when
- Any HTML response with user input

## Signals
- No `Content-Security-Policy` header
- CSP with `'unsafe-inline'`, `'unsafe-eval'`, `*`
- Missing `frame-ancestors` or `base-uri`

## Confirmed when
- Header absent OR weak config

## MCP tools
`get_proxy_history`, `send_http1_request`.

## Cross-refs
- 100 headers · 44 clickjacking · 10/11/12 XSS
```