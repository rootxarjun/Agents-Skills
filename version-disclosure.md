---
skill: version-disclosure
name: Version Disclosure Testing
version: 1.0.0
category: misconfig
severity: low
owasp: [A05:2021]
cwe: [CWE-200, CWE-497]
tags: [vapt, disclosure, version, banner]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Version Disclosure

## Purpose
Detect disclosed software versions in headers, error pages, or files —
enabling CVE targeting.

## Cross-refs
- `116-technology-stack-disclosure` (broader)
- `115-information-disclosure` (orchestrator)
- `104-verbose-error-messages`

## When to Use
Any response. Especially headers, error pages, HTML comments, static
files.

## Workflow
1. **Capture response headers** — `get_proxy_history`:
   - `Server`
   - `X-Powered-By`
   - `X-AspNet-Version`
   - `X-AspNetMvc-Version`
   - `X-Generator`
   - `X-Drupal-Cache`
   - `X-Jenkins`
   - `X-Varnish`
   - `X-Runtime`
2. **Check error pages** — `104-verbose-error-messages`:
   - Stack traces reveal framework versions.
3. **Check static files**:
   - `/readme.html`, `/CHANGELOG.txt`, `/license.txt`
   - `/wp-includes/js/wp-embed.min.js?ver=6.x`
   - `/static/js/app.js` with version query
4. **Check HTML comments** — `<!-- Version 1.2.3 -->`
5. **Check JS / CSS files** — `?ver=1.2.3`
6. **Check API docs** — `/swagger.json`, `/openapi.json` (often
   include version)
7. **Report** — low-severity finding (information leak) — combined
   with known CVEs → high.

## Version leak patterns

**Headers**
```
Server: Apache/2.4.49 (Unix) OpenSSL/1.0.1e
Server: nginx/1.18.0 (Ubuntu)
X-Powered-By: PHP/7.4.3
X-Powered-By: Express
X-AspNet-Version: 4.0.30319
X-AspNetMvc-Version: 5.2
X-Generator: WordPress 6.0.2
X-Jenkins: 2.303.1
X-Drupal-Cache: HIT
```

**HTML meta / comments**
```html
<meta name="generator" content="WordPress 6.0.2">
<!-- Version: 1.2.3 -->
```

**Static file version query**
```
/wp-includes/js/wp-embed.min.js?ver=6.0.2
/static/js/app.js?v=1.2.3
```

**Default files**
```
/CHANGELOG.txt          → WordPress, Drupal
/README.txt             → various
/license.txt            → WordPress
```

**Error pages**
```
Apache/2.4.49 (Unix) Server at example.com Port 443
nginx/1.18.0
```

**API docs**
```
/swagger.json           → {"info": {"version": "1.2.3"}}
/openapi.json           → {"info": {"version": "1.2.3"}}
```

## Detection
| Signal | Meaning |
|---|---|
| `Server` header with version | Version disclosed |
| `X-Powered-By` with version | Version disclosed |
| `X-Generator` meta | Version disclosed |
| Error page with version | Version disclosed |
| Static file `?ver=` | Version disclosed |
| Generic headers | Not disclosed |

## Remediation
- Strip version from headers:
  - Apache: `ServerTokens Prod`
  - nginx: `server_tokens off;`
  - IIS: remove `X-Powered-By` via `httpProtocol`
  - PHP: `expose_php = Off`
  - ASP.NET: `<httpRuntime enableVersionHeader="false" />`
- Remove `X-Generator`, `X-AspNet-Version`, `X-AspNetMvc-Version`.
- Rename / remove readme, changelog, license files.
- Minify JS / CSS without version query.
- Patch / update software promptly (version leak + known CVE =
  critical).

## Card
```markdown
---
skill: version-disclosure
card: true
full: full/112-version-disclosure.md
severity: low
---
# Version Disclosure — Card

## Purpose
Software version in headers / errors / files.

## Load when
- Any response header inspection
- Error page
- Static file with version

## Signals
- `Server: Apache/2.4.x` — disclosed
- `X-Powered-By: PHP/7.x` — disclosed
- `X-Generator: WordPress` — disclosed
- `?ver=6.0.2` in static URL

## Confirmed when
- Version visible in response

## Cross-refs
- 116 tech stack · 115 disclosure orchestrator
- 104 verbose errors · 110 default server config
```