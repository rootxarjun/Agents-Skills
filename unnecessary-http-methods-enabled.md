---
skill: unnecessary-http-methods-enabled
name: Unnecessary HTTP Methods Testing
version: 1.0.0
category: misconfig
severity: low-medium
owasp: [A05:2021]
cwe: [CWE-650]
tags: [vapt, http-methods, misconfig]
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Unnecessary HTTP Methods

## Purpose
Detect HTTP methods enabled that shouldn't be — TRACE, TRACK,
PROPFIND, PUT, DELETE, CONNECT, DEBUG, OPTIONS. Unnecessary methods
expand attack surface (XST, WebDAV, file write).

## Cross-refs
- `114-insecure-http-methods` — dangerous methods (TRACE, PUT, DELETE)
- `20-weak-authentication-mechanism` — method-based authz bypass
- `112-version-disclosure` (OPTIONS reveals methods)

## When to Use
Any endpoint. Especially APIs and root paths.

## Workflow
1. **Baseline** — GET request.
2. **Probe each method**:
   ```
   OPTIONS
   HEAD
   TRACE
   TRACK
   PUT
   DELETE
   PATCH
   CONNECT
   PROPFIND
   PROPPATCH
   MKCOL
   COPY
   MOVE
   LOCK
   UNLOCK
   DEBUG
   ```
3. **Capture response** — status, `Allow` header, body.
4. **Classify**:
   - **OPTIONS** — reveals allowed methods (info leak, often fine).
   - **TRACE / TRACK** — reflected request (XST, cross-site tracing,
     cookie theft).
   - **PUT / DELETE** — file modification / deletion (dangerous).
   - **PROPFIND / PROPPATCH / MKCOL / COPY / MOVE** — WebDAV (dangerous
     if enabled).
   - **DEBUG** — debug info.
5. **Check `Allow` header** on OPTIONS response — reveals what's
   allowed.
6. **Test method-based authz bypass** — some endpoints check authz on
   GET but not PUT/DELETE (cross-ref `20`).
7. **Report** — one finding per unnecessary method.

## Payload Library

**Method fuzz**
```
OPTIONS / HTTP/1.1
HEAD / HTTP/1.1
TRACE / HTTP/1.1
TRACK / HTTP/1.1
PUT /test.txt HTTP/1.1
DELETE /test.txt HTTP/1.1
PATCH / HTTP/1.1
CONNECT / HTTP/1.1
PROPFIND / HTTP/1.1
PROPPATCH / HTTP/1.1
MKCOL /testdir HTTP/1.1
COPY /src HTTP/1.1
MOVE /src HTTP/1.1
LOCK /test.txt HTTP/1.1
UNLOCK /test.txt HTTP/1.1
DEBUG / HTTP/1.1
```

**OPTIONS Allow header check**
```
OPTIONS / HTTP/1.1
Host: target
```

**TRACE test (XST — Cross-Site Tracing)**
```
TRACE / HTTP/1.1
Host: target
Cookie: session=test
```
If response contains `Cookie: session=test` → TRACE reflects
request → XST (cookie theft via XHR).

**TRACK test (IIS)**
```
TRACK / HTTP/1.1
Host: target
```

**PUT test (write)**
```
PUT /test.txt HTTP/1.1
Host: target
Content-Type: text/plain

test content
```
If 201/200 → file written → test retrieve via GET.

**DELETE test**
```
DELETE /test.txt HTTP/1.1
Host: target
```
If 200/204 → file deleted. Do NOT test on real data.

**WebDAV methods test**
```
PROPFIND / HTTP/1.1
Host: target
Depth: 1
```
If 207 Multi-Status with file list → WebDAV enabled.

**WebDAV upload**
```
PUT /test.txt HTTP/1.1
Host: target
Content-Type: text/plain

test
```

**CONNECT test**
```
CONNECT target.example:443 HTTP/1.1
Host: target.example
```
(Proxy tunneling — rarely accepted.)

**Method-based authz bypass**
```
# Try PUT on protected path
PUT /admin/config HTTP/1.1
Host: target
Content-Type: application/json

{"debug": true}
```

**HEAD response check**
```
HEAD / HTTP/1.1
Host: target
```
(Confirms HEAD allowed — normal.)

## Detection
| Signal | Meaning |
|---|---|
| TRACE 200 with reflected request | XST confirmed |
| TRACK 200 | IIS TRACK enabled |
| PUT 200/201 | File write allowed |
| DELETE 200/204 | File delete allowed |
| PROPFIND 207 | WebDAV enabled |
| OPTIONS 200 with Allow header | Info leak (low) |
| DEBUG 200 | Debug endpoint |
| Method-based authz bypass | Critical (cross-ref 20) |

## Remediation
- Disable unnecessary methods in server config:
  - Apache: `<LimitExcept GET POST>` in `.htaccess`
  - nginx: `if ($request_method !~ ^(GET|POST|HEAD)$) { return 405; }`
  - IIS: configure `requestFiltering` to deny methods.
- Disable TRACE (`TraceEnable Off` in Apache).
- Disable WebDAV if not used.
- Disable PUT / DELETE if not needed.
- Enforce method-level authz.
- Ensure OPTIONS doesn't leak sensitive methods.

## Card
```markdown
---
skill: unnecessary-http-methods-enabled
card: true
full: full/113-unnecessary-http-methods-enabled.md
severity: low-medium
---
# Unnecessary HTTP Methods — Card

## Purpose
Unnecessary methods (TRACE, PUT, DELETE, WebDAV) enabled.

## Load when
- Any endpoint
- API root paths
- IIS / Apache / nginx default configs

## Signals
- `OPTIONS` returns `Allow: GET, POST, PUT, DELETE, TRACE`
- `TRACE` reflects request
- `PROPFIND` returns 207

## Top probes
| Method | Risk |
|---|---|
| TRACE | XST — cookie theft |
| PUT | File write |
| DELETE | File delete |
| PROPFIND | WebDAV listing |
| CONNECT | Proxy tunneling |
| DEBUG | Debug info |

## Confirmed when
- TRACE 200 reflecting request → XST
- PUT 200/201 → file write
- PROPFIND 207 → WebDAV

## MCP tools
`send_http1_request`, `get_proxy_history`.

## Cross-refs
- 114 insecure methods · 20 authz bypass
- 112 version (OPTIONS leak)
```