---
skill: verbose-error-messages
name: Verbose Error Message Testing
version: 1.0.0
category: misconfig
severity: medium
owasp: [A05:2021]
cwe: [CWE-209, CWE-200, CWE-497]
tags: [vapt, error, disclosure, stack-trace]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Verbose Error Messages

## Purpose
Detect error responses that leak stack traces, file paths, SQL,
framework versions, env vars, or internal logic.

## Cross-refs
- `115-information-disclosure` (orchestrator)
- `105-debug-mode-enabled` (chain)
- `112-version-disclosure` · `116-tech-stack-disclosure`

## When to Use
Any endpoint that produces 4xx/5xx errors. Any app with a
non-generic error page.

## Workflow
1. **Trigger error paths**:
   - Invalid input on every param (type, range, format).
   - Missing required fields.
   - Invalid JSON / XML / form.
   - SQL-ish payload → SQL error.
   - Path traversal payload → LFI error.
   - Unexpected Content-Type.
   - Oversized payload.
   - Wrong HTTP method.
   - Invalid headers.
   - Bad cookies / JWT.
   - ID with no record (`/api/users/999999999`).
2. **Capture response** — look for:
   - Stack trace (file paths, line numbers, class names).
   - SQL queries / errors.
   - Env vars / secrets.
   - Internal hostnames / IPs.
   - Framework versions.
   - Debug output.
   - Language-specific errors (`ORA-`, `MongoError`, `NullPointerException`, `PSQLException`, etc.).
3. **Classify** — verbose vs generic.
4. **Sensitive findings**:
   - Internal IPs / hostnames (SSRF path discovery).
   - File paths (path traversal).
   - SQL errors (SQLi oracle).
   - Framework versions (CVE targeting).
   - Stack traces (framework CVE targeting).
   - Env vars / secrets (critical).
5. **Confirm** — reproducer request, response excerpt.
6. **Report** — one finding per error surface. Severity:
   - Stack trace with paths: low/medium.
   - Env vars / secrets: critical.
   - SQL / DB errors: medium (oracles).
   - Internal IPs: medium.

## Common error probes
```
POST /api/users         {"age": "not-a-number"}
POST /api/users         {"missing": null}
POST /api/users         (empty body)
GET  /api/users/999999
GET  /api/users/0
GET  /api/users/-1
GET  /api/users/abc
GET  /api/users/' OR 1=1--
GET  /api/users/..%2f..%2fetc/passwd
POST /api/users         Content-Type: application/xml
POST /api/users         Content-Type: invalid
POST /api/users         huge body (1MB)
DELETE /api/users        (method not allowed)
GET  /api/users         invalid JWT
GET  /api/users         invalid session cookie
```

## Signals in error body
| Pattern | Meaning |
|---|---|
| `at com.example.Class.method(Class.java:42)` | Java stack |
| `File "/app/main.py", line 42` | Python stack |
| `#0 /var/www/app.php(42)` | PHP stack |
| `System.NullReferenceException` | .NET stack |
| `ORA-01756` | Oracle error |
| `mysql_fetch_assoc()` | PHP/MySQL |
| `SQLSTATE[42000]` | PDO/MySQL |
| `PSQLException` | PostgreSQL |
| `MongoError: ...` | MongoDB |
| `panic: runtime error` | Go stack |
| `Traceback (most recent call last)` | Python |
| `DEBUG=True` / `Debug Mode` | Debug enabled |
| `/var/www/html/...`, `C:\inetpub\...` | File paths |
| `10.x.x.x`, `172.x.x.x`, `192.168.x.x` | Internal IPs |
| `AWS_SECRET_ACCESS_KEY`, `DATABASE_URL` | Secrets |
| `Django Version:`, `Rails 7.0.4` | Version leak |

## Detection
| Signal | Meaning |
|---|---|
| Stack trace with paths | Verbose error |
| File paths / line numbers | Verbose error |
| SQL / DB errors | Verbose + oracle |
| Env vars / secrets | Critical |
| Internal IPs / hostnames | Verbose (SSRF discovery) |
| Generic "error" | Defence works |

## Remediation
- Custom error pages for all 4xx/5xx.
- Never echo stack traces in production.
- Framework debug flag off (`APP_DEBUG=false`,
  `NODE_ENV=production`, `DEBUG=False`).
- Suppress DB errors — log server-side only.
- Log detailed errors server-side with correlation ID.
- Return generic message + correlation ID to user.
- Suppress `Server` and `X-Powered-By` headers.

## Card
```markdown
---
skill: verbose-error-messages
card: true
full: full/104-verbose-error-messages.md
severity: medium
---
# Verbose Error Messages — Card

## Purpose
Stack traces / SQL / env leaks in error responses.

## Load when
- Any endpoint that can error
- Response shows detailed error

## Signals
- Stack trace patterns (see table in full)
- File paths, internal IPs, SQL errors
- `APP_DEBUG=true`, `NODE_ENV=development`

## Confirmed when
- Stack trace / file path / SQL error / env var in response

## MCP tools
`send_http1_request`, `get_proxy_history`, `get_sitemap`.

## Cross-refs
- 105 debug mode · 115 disclosure orchestrator
- 112 version · 116 tech stack
```