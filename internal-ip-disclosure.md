---
skill: internal-ip-disclosure
name: Internal IP Disclosure Testing
version: 1.0.0
category: misconfig
severity: low-medium
owasp: [A05:2021, A01:2021]
cwe: [CWE-200, CWE-497]
tags: [vapt, disclosure, internal-ip, network]
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Internal IP Disclosure

## Purpose
Detect internal IPs (RFC1918, link-local, cloud metadata) leaked in
responses, headers, error messages, or JS.

## Cross-refs
- `104-verbose-error-messages` · `116-technology-stack-disclosure`
- `132-internal-network-info` (broader)
- `115-information-disclosure`

## Workflow
1. **Search responses for IP patterns**:
   - `10.x.x.x`, `172.16-31.x.x`, `192.168.x.x` (RFC1918)
   - `169.254.x.x` (link-local)
   - `127.x.x.x` (loopback)
   - `::1`, `fc00::/7`, `fe80::/10` (IPv6 internal)
   - `169.254.169.254` (AWS metadata — critical if reachable)
2. **Headers**:
   - `Server`, `X-Forwarded-For`, `X-Real-IP`, `Via`, `X-Backend-Server`
   - `X-Debug-*` headers
3. **Error messages** — stack traces reveal internal IPs.
4. **JS bundle** — hardcoded internal endpoints.
5. **HTML comments** — commented-out internal URLs.
6. **Report** — low severity (recon aid), medium if combined with SSRF.
7. **Chain** — internal IPs enable SSRF targeting (see separate SSRF
   skill).

## Detection patterns
```
10.0.0.0/8      (RFC1918)
172.16.0.0/12   (RFC1918)
192.168.0.0/16  (RFC1918)
169.254.0.0/16  (link-local)
127.0.0.0/8     (loopback)
::1
fc00::/7        (IPv6 unique local)
fe80::/10       (IPv6 link-local)
```

**Common leak locations**
```
X-Forwarded-For: 10.0.1.5
X-Backend-Server: 10.0.1.5
Via: 1.1 10.0.1.5 (squid)
Server: nginx/1.18.0 (internal-10.0.1.5)
Error: "Connection refused to 10.0.1.5:5432"
Stack trace: "at http://10.0.1.5:8080/api"
JS: "apiUrl": "http://10.0.1.5:8080"
```

## Detection
| Signal | Meaning |
|---|---|
| Internal IP in response | Disclosure |
| `X-Forwarded-For` reflecting internal | Disclosure |
| Internal IP in error | Disclosure |
| Internal IP in JS | Disclosure |
| `169.254.169.254` in response | Cloud metadata potential |

## Remediation
- Strip internal IPs from headers (`Server` header, `Via`).
- Custom error pages (cross-ref `104`).
- Do not include internal URLs in JS bundles.
- Remove internal endpoints from public API docs.
- `X-Forwarded-For` should not be reflected.
- Use internal DNS names (less leaky than IPs).

## Card
```markdown
---
skill: internal-ip-disclosure
card: true
full: full/131-internal-ip-disclosure.md
severity: low-medium
---
# Internal IP Disclosure — Card

## Purpose
Internal IPs in responses / headers / errors.

## Load when
- Any error response
- Headers show X-Forwarded-For
- JS bundle with URLs

## Top patterns
`10.x`, `172.16-31.x`, `192.168.x`, `169.254.x`, `127.x`, `::1`,
`169.254.169.254`

## Confirmed when
- Internal IP in response / header / error
- Cloud metadata IP (169.254.169.254) → chain with SSRF

## Cross-refs
- 104 verbose errors · 116 tech stack
- 132 network info · SSRF skill
```