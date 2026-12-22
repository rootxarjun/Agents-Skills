---
skill: debug-mode-enabled
name: Debug Mode Enabled Testing
version: 1.0.0
category: misconfig
severity: high
owasp: [A05:2021]
cwe: [CWE-489, CWE-215]
tags: [vapt, debug, disclosure, rce]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Debug Mode Enabled

## Purpose
Detect production apps running in debug mode — exposes stack traces,
interactive debuggers, admin panels, secret values.

## Cross-refs
- `104-verbose-error-messages` (debug causes verbose)
- `115-information-disclosure` (orchestrator)
- `40-expression-language-injection` (Werkzeug console → RCE)
- `56-forced-browsing` (debug endpoints)

## When to Use
Any production app. Framework-specific debug endpoints.

## Workflow
1. **Trigger error** — any exception reveals debug mode:
   - Stack trace + `DEBUG=true`.
   - Interactive debugger (Werkzeug, Django debug, Rails better_errors).
2. **Check framework-specific debug endpoints**:
   - Django: `/__debug__/`, `?__debug__=yes`
   - Flask/Werkzeug: `?__debugger__=yes&cmd=...&frm=0&s=...`
   - Laravel: `/_ignition/health-check`, `/_ignition/execute-solution`
   - Symfony: `/_wdt`, `/_profiler`
   - Rails: `?debug=true`, `/rails/info/properties`
   - Spring Boot: `/actuator`, `/actuator/env`, `/actuator/beans`
   - Express: `?debug=true`, `/debug`
   - Node: `NODE_ENV=development` (no endpoint, but verbose)
3. **Check `DEBUG=true` in response** — direct disclosure.
4. **Check console access**:
   - Werkzeug console requires PIN → `?__debugger__=yes&cmd=...`
   - Laravel Ignition → `/execute-solution` (CVE-2021-3129 RCE).
5. **Confirm** — reproducer with debug artifact in response.
6. **Report** — severity high if RCE/debugger reachable, medium if
   just verbose errors.

## Framework-specific probes

**Werkzeug (Flask) console**
```
GET /console
GET /?__debugger__=yes&cmd=print(1)&frm=0&s=<secret>
```
The `s` secret is in HTML — grep for `SECRET`.

**Django debug**
```
GET /__debug__/
GET /?__debug__=yes
```
Also: `settings.DEBUG=True` → verbose errors on every 500.

**Laravel Ignition (CVE-2021-3129)**
```
POST /_ignition/execute-solution
Content-Type: application/json

{"solution":"Facade\\Ignition\\Solutions\\MakeViewVariableOptionalSolution",
 "parameters":{"variableName":"x","viewFile":"php://filter/convert.base64-encode/resource=/etc/passwd"}}
```

**Symfony profiler**
```
GET /_wdt/<token>
GET /_profiler/
GET /_profiler/phpinfo
GET /_profiler/latest
```

**Spring Boot actuator**
```
GET /actuator
GET /actuator/env
GET /actuator/beans
GET /actuator/heapdump
GET /actuator/threaddump
GET /actuator/mappings
GET /actuator/gateway/routes
```

**Rails better_errors**
```
GET /nonexistent         (trigger 500)
```
Response includes `better_errors` interactive console.

**Rails info**
```
GET /rails/info/properties
GET /rails/info/routes
```

**Express debug**
```
GET /?debug=true
GET /debug
```

**Node — `NODE_ENV=development`**
Error responses include stack traces with file paths.

**ASP.NET — `debug=true` in web.config**
```
GET /page.aspx          (trigger error)
```
Response includes yellow-screen-of-death with stack trace.

**PHP — `display_errors=On`**
```
GET /nonexistent.php
```
Response includes PHP warnings + stack trace.

**Common debug headers**
```
X-Debug: true
X-Debug-Token: <token>
X-Debug-Token-Link: /_profiler/<token>
```

## Detection
| Signal | Meaning |
|---|---|
| Stack trace in 500 error | Debug mode |
| Werkzeug console accessible | Critical (RCE) |
| Ignition execute-solution | Critical (RCE) |
| Spring actuator exposed | High |
| Symfony profiler | High |
| Rails better_errors | Medium-high |
| `DEBUG=true` in response | Debug mode |
| `X-Debug-Token` header | Debug |

## Remediation
- Disable debug in production (`APP_DEBUG=false`, `DEBUG=False`,
  `NODE_ENV=production`, `debug=false` in web.config).
- Custom error pages.
- Remove debug endpoints (actuator, profiler, ignition) from
  production.
- Restrict actuator to internal network.
- Remove `X-Debug-*` headers.
- Framework config in env, not code.
- Monitor for debug endpoint access.

## Card
```markdown
---
skill: debug-mode-enabled
card: true
full: full/105-debug-mode-enabled.md
severity: high
---
# Debug Mode Enabled — Card

## Purpose
Debug mode in prod → verbose errors, interactive debugger, RCE.

## Load when
- Trigger any 500 error
- Framework-specific debug endpoint suspected
- Werkzeug / Ignition / Symfony / Spring / Rails / ASP.NET

## Signals
- Stack trace in 500
- `X-Debug-Token` header
- `/actuator/env`, `/_profiler`, `/_ignition/health-check`
- `?__debugger__=yes`

## Top payloads
| Framework | Payload |
|---|---|
| Werkzeug | `GET /console` |
| Ignition | `POST /_ignition/execute-solution` (CVE-2021-3129) |
| Symfony | `GET /_profiler/latest` |
| Spring | `GET /actuator/env` |
| Rails | `GET /rails/info/properties` |

## Confirmed when
- Debugger accessible → critical (RCE possible)
- Verbose stack trace → medium
- Actuator/profiler exposed → high

## MCP tools
`send_http1_request`, `get_proxy_history`, `get_sitemap`.

## Cross-refs
- 104 verbose errors · 115 disclosure
- 40 EL injection (Werkzeug/Log4Shell)
- 56 forced browsing
```