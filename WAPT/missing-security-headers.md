---
skill: missing-security-headers
name: Missing Security Headers Testing (Orchestrator)
version: 1.0.0
category: misconfig
severity: medium
owasp: [A05:2021]
cwe: [CWE-693, CWE-1021]
tags: [vapt, headers, misconfig, orchestrator]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Missing Security Headers (Orchestrator)

## Purpose
Orchestrator — collects response headers across the target, checks
each for the presence of security headers, dispatches to specialists.

## Cross-refs
- `101-missing-csp` · `102-missing-hsts` · `103-missing-x-frame-options`
- `44-clickjacking` (X-Frame-Options chains)
- `43-cors-misconfiguration` (CORS headers)
- `04-header-injection` / `38` (header injection — not to be confused)

## When to Use
Entry point for a header-security assessment. Run once per target.

## Workflow
1. `get_proxy_history` + `get_sitemap` → collect all responses.
2. For each distinct response (homepage, login, API, error page, static), record headers.
3. Check each of these headers and note present/absent/value:
   - `Content-Security-Policy` (→ `101`)
   - `Strict-Transport-Security` (→ `102`)
   - `X-Frame-Options` or `CSP frame-ancestors` (→ `103`)
   - `X-Content-Type-Options: nosniff`
   - `Referrer-Policy` (→ `63-session-token-leakage`)
   - `Permissions-Policy`
   - `Cross-Origin-Opener-Policy` (COOP)
   - `Cross-Origin-Embedder-Policy` (COEP)
   - `Cross-Origin-Resource-Policy` (CORP)
   - `X-Permitted-Cross-Domain-Policies`
   - `Cache-Control` (→ `124`)
4. **Classify** — one finding per missing header with the affected
   endpoints. Do not create a "missing all headers" mega-finding.
5. **Assess** — which headers are truly required vs defence-in-depth.
   - Required: `HSTS` (HTTPS-only), `X-Frame-Options` OR `CSP
     frame-ancestors` (state-changing pages).
   - Strongly recommended: `CSP`, `X-Content-Type-Options`.
   - Defense-in-depth: `Permissions-Policy`, `COOP`, `COEP`, `CORP`.

## Required-header matrix
| Header | State-changing pages | Read-only pages | APIs |
|---|---|---|---|
| `Strict-Transport-Security` | required | required | recommended |
| `X-Frame-Options` OR `CSP frame-ancestors` | required | recommended | N/A |
| `Content-Security-Policy` | strongly rec | strongly rec | N/A |
| `X-Content-Type-Options: nosniff` | required | required | recommended |
| `Referrer-Policy` | required | recommended | N/A |
| `Permissions-Policy` | recommended | recommended | N/A |
| `COOP` / `COEP` / `CORP` | recommended | optional | optional |
| `Cache-Control: no-store` | required (sensitive) | optional | recommended |

## Detection
| Header | Missing = impact |
|---|---|
| `Strict-Transport-Security` | HTTPS downgrade, cookie theft |
| `X-Frame-Options` / `CSP frame-ancestors` | Clickjacking |
| `Content-Security-Policy` | XSS mitigation absent |
| `X-Content-Type-Options` | MIME confusion |
| `Referrer-Policy` | Token leak via Referer |
| `Permissions-Policy` | Feature abuse (camera, mic) |
| `COOP` | XS-Leak via window ref |
| `Cache-Control: no-store` | Back-button data leak |

## Remediation
- Add all listed headers at the framework / reverse-proxy level.
- Test headers against `https://securityheaders.com` as reference.
- Start with report-only CSP, then enforce.

## Card
```markdown
---
skill: missing-security-headers
card: true
full: full/100-missing-security-headers.md
severity: medium
---
# Missing Security Headers — Card

## Purpose
Check responses for missing security headers.

## Load when
- Any HTTP response inspection
- Client asks "header security?"

## Signals
- Missing HSTS / CSP / XFO / XCTO / Referrer-Policy
- `Server` header present (usually implies headers missing)

## Top checks
| Header | Required on |
|---|---|
| `Strict-Transport-Security` | All HTTPS |
| `X-Frame-Options` OR `CSP frame-ancestors` | State-changing |
| `Content-Security-Policy` | HTML pages |
| `X-Content-Type-Options: nosniff` | All |
| `Referrer-Policy` | All HTML |

## MCP tools
`get_proxy_history`, `send_http1_request`.

## Confirmed when
- Header absent on any response

## Cross-refs
- 101 CSP · 102 HSTS · 103 XFO
- 44 clickjacking · 124 cache-control
```