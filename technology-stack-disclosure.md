---
skill: technology-stack-disclosure
name: Technology Stack Disclosure Testing
version: 1.0.0
category: misconfig
severity: low
owasp: [A05:2021]
cwe: [CWE-200, CWE-497]
tags: [vapt, disclosure, tech-stack, fingerprint]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Technology Stack Disclosure

## Purpose
Detect disclosure of the technology stack — server, language,
framework, CMS, database — enabling attacker targeting.

## Cross-refs
- `112-version-disclosure` (version specifically)
- `115-information-disclosure` (orchestrator)
- `104-verbose-error-messages`

## When to Use
Any response, especially headers and error pages.

## Workflow
1. **Headers**:
   - `Server`
   - `X-Powered-By`
   - `X-AspNet-Version` / `X-AspNetMvc-Version`
   - `X-Generator`
   - `X-Drupal-Cache` / `X-Jenkins` / `X-Runtime` / `X-Varnish`
2. **Path fingerprints**:
   - `/wp-login.php` → WordPress
   - `/administrator/` → Joomla
   - `/sites/default/` → Drupal
   - `/manager/html` → Tomcat
   - `/actuator/` → Spring Boot
   - `/rails/info/` → Rails
   - `/admin/` + Django styles → Django
   - `/static/admin/` → Django
3. **HTML fingerprints**:
   - `<meta name="generator" content="WordPress">`
   - `<meta name="generator" content="Drupal">`
   - JS paths (`/static/js/main.chunk.js` → React)
   - HTML comments
4. **Cookie names**:
   - `PHPSESSID` → PHP
   - `JSESSIONID` → Java
   - `ASP.NET_SessionId` → ASP.NET
   - `laravel_session` → Laravel
   - `symfony` → Symfony
   - `_rails_session` → Rails
   - `django_language` → Django
5. **Error pages** — stack traces reveal framework.
6. **Favicon hash** — compute MD5 of `/favicon.ico`, match to
   framework (Shodan-style fingerprinting).
7. **Report** — low-severity (tech stack) but combined with version
   → medium.

## Fingerprint matrix
| Indicator | Stack |
|---|---|
| `PHPSESSID` cookie | PHP |
| `JSESSIONID` cookie | Java |
| `ASP.NET_SessionId` | .NET |
| `laravel_session` | Laravel |
| `symfony` | Symfony |
| `_rails_session` | Rails |
| `/wp-json/` | WordPress |
| `/actuator/` | Spring Boot |
| `Server: nginx` | nginx |
| `X-Powered-By: Express` | Node/Express |

## Detection
| Signal | Meaning |
|---|---|
| `Server` header | Server disclosed |
| `X-Powered-By` | Language disclosed |
| Cookie names | Language disclosed |
| Path fingerprints | Framework disclosed |
| HTML meta | CMS disclosed |

## Remediation
- Strip version headers (see `112`).
- Generic cookie names (not `PHPSESSID`, use `session`).
- Remove framework-specific paths if possible.
- Use `X-Powered-By: removed` or remove entirely.
- Deny-by-default for non-essential paths.
- Note: tech stack disclosure is often *low* severity — focus on
  *version* disclosure (higher) and CVE targeting.

## Card
```markdown
---
skill: technology-stack-disclosure
card: true
full: full/116-technology-stack-disclosure.md
severity: low
---
# Tech Stack Disclosure — Card

## Purpose
Framework / language / server disclosed.

## Load when
- Any response header / cookie / path fingerprint

## Signals
- `Server`, `X-Powered-By`, `X-AspNet-Version`
- Cookie names (`PHPSESSID`, `JSESSIONID`, `ASP.NET_SessionId`)
- Path fingerprints (`/wp-json/`, `/actuator/`, `/rails/info/`)

## Confirmed when
- Tech stack identified via header / cookie / path

## Cross-refs
- 112 version · 115 disclosure
- 104 verbose errors
```