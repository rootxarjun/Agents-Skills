---
skill: insecure-http-methods
name: Insecure HTTP Methods (Consolidator)
version: 1.0.0
category: misconfig
severity: medium-high
owasp: [A05:2021]
cwe: [CWE-650, CWE-16]
tags: [vapt, http-methods, dangerous, consolidator]
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Insecure HTTP Methods (Consolidator)

## Purpose
**Consolidator** — `113-unnecessary-http-methods-enabled` has the
method fuzzing methodology. This file is the taxonomy entry for
"dangerous / insecure HTTP methods" specifically (TRACE, TRACK, PUT,
DELETE, PROPFIND, etc.).

## Cross-refs
- `113-unnecessary-http-methods-enabled` — **primary skill** (load
  for full method tests)
- `20-weak-authentication-mechanism` — method-based authz bypass
- `84-arbitrary-file-write` — PUT abuse

## When to Use
- Client asks "dangerous HTTP methods enabled?"
- After `113` finds a suspicious method.

## Workflow
1. **Load `113`** for full method tests.
2. **Focus on dangerous methods**:
   - `TRACE` / `TRACK` — XST (cookie theft via XHR)
   - `PUT` — file upload / write
   - `DELETE` — file deletion
   - `PROPFIND` / `PROPPATCH` — WebDAV
   - `MKCOL` — make collection (dir)
   - `COPY` / `MOVE` — WebDAV
   - `CONNECT` — proxy tunneling
   - `DEBUG` — debug info
3. **Confirm exploitation**:
   - TRACE: response reflects `Cookie:` header → XST.
   - PUT: `PUT /test.txt` → `GET /test.txt` returns content.
   - DELETE: `DELETE /test.txt` → `GET` returns 404.
   - PROPFIND: `207 Multi-Status` with directory listing.
4. **Do not test DELETE on real data** — use `/tmp/test.txt` and
   clean up.
5. **Report** — one finding per dangerous method.

## Detection
| Signal | Meaning |
|---|---|
| TRACE 200 reflecting request | XST confirmed (medium) |
| PUT 200/201 | File write (high) |
| DELETE 200/204 | File delete (high) |
| PROPFIND 207 | WebDAV enabled (high) |
| CONNECT 200 | Proxy tunnel (medium) |
| DEBUG 200 | Debug (medium) |

## Remediation
- Disable dangerous methods (see `113`).
- Specifically: TRACE off (`TraceEnable Off`), PUT/DELETE off for
  non-API paths, WebDAV off.
- Enforce method-level authz.

## Card
```markdown
---
skill: insecure-http-methods
card: true
full: full/114-insecure-http-methods.md
severity: medium-high
---
# Insecure HTTP Methods — Card

## Purpose
Dangerous methods enabled. Cross-ref `113` for method tests.

## Load when
- Client asks "dangerous methods?"
- After 113 finds suspicious method

## Dangerous methods
`TRACE`, `TRACK`, `PUT`, `DELETE`, `PROPFIND`, `PROPPATCH`,
`MKCOL`, `COPY`, `MOVE`, `CONNECT`, `DEBUG`

## Confirmed when
- TRACE reflects request → XST
- PUT writes file
- PROPFIND 207 → WebDAV

## Cross-refs
- **113 unnecessary methods** (primary)
- 20 authz bypass · 84 file write
```