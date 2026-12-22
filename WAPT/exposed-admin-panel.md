---
skill: exposed-admin-panel
name: Exposed Admin Panel Testing (Consolidator)
version: 1.0.0
category: misconfig
severity: high
owasp: [A05:2021, A01:2021]
cwe: [CWE-200, CWE-425]
tags: [vapt, admin, exposure, consolidator]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Exposed Admin Panel (Consolidator)

## Purpose
**Consolidator** — `56-forced-browsing` has the discovery methodology;
`31-default-credentials` for the login; `53-vertical-privilege-escalation`
for authz testing. This file is the taxonomy entry.

## Cross-refs
- `56-forced-browsing` — discovery methodology (primary)
- `31-default-credentials` — try defaults
- `53-vertical-privilege-escalation` — authz testing
- `54-missing-function-level-access-control` — authz gap
- `100-missing-security-headers` — headers on admin panel

## When to Use
- Any admin interface, internal console, or privileged dashboard.
- "Admin" in URL, response body, JS bundle.

## Workflow
1. **Discover** — cross-ref `56-forced-browsing` paths:
   `/admin`, `/admin/`, `/administrator`, `/manage`, `/manager`,
   `/cpanel`, `/console`, `/wp-admin`, `/wp-login.php`,
   `/administrator/index.php`, `/admin/login`, `/admin/dashboard`,
   `/admin/users`.
2. **Fetch** — check status / content for admin login page or dashboard.
3. **Assess**:
   - **Auth required?** — 401/403/redirect-to-login → good.
   - **Public dashboard?** — critical.
   - **Default creds accepted?** — cross-ref `31`.
   - **Auth bypass?** — cross-ref `20`/`53`.
   - **Headers** — `X-Frame-Options`? `CSP`? — cross-ref `100`.
4. **Login page fingerprint** — framework (WordPress, Drupal,
   Joomla, Tomcat, JBoss, WebLogic, Jenkins, Spring Boot, Kubernetes
   Dashboard).
5. **Do not attempt to log in** without credentials unless authorized
   to test defaults.
6. **Report** — one finding per exposed panel.

## Common admin paths (cross-ref 56)
```
/admin/
/administrator/
/admin/login
/admin/dashboard
/manage/
/manager/html     (Tomcat)
/wp-admin/
/wp-login.php
/admin/login
/admin/system
/cpanel
/webmail
/console
/dashboard
/internal
```

## Framework fingerprints
| Path | Framework |
|---|---|
| `/wp-admin/` | WordPress |
| `/administrator/` | Joomla |
| `/admin/` + drupal.js | Drupal |
| `/manager/html` | Tomcat |
| `/console/login/LoginForm.jsp` | WebLogic |
| `/jmx-console/` | JBoss |
| `/jenkins/` | Jenkins |
| `/_k8s/` | Kubernetes Dashboard |
| `/admin/login` + Spring style | Spring Boot |
| `/admin` + Grafana style | Grafana |
| `/admin` + Kibana style | Kibana |

## Detection
| Signal | Meaning |
|---|---|
| Admin login page reachable | Exposed |
| Admin dashboard without auth | Critical |
| Admin panel with default creds | Critical |
| Admin panel behind auth | Acceptable |
| 403 / 404 | Not exposed |

## Remediation
- Restrict admin panel by IP allowlist at reverse proxy.
- Require strong auth + MFA.
- Do not expose admin paths publicly (VPN / jump host).
- Rename admin path (defense-in-depth, not primary).
- Use separate domain for admin (isolates from XSS).
- Monitor admin access.
- Remove unused admin panels.

## Card
```markdown
---
skill: exposed-admin-panel
card: true
full: full/107-exposed-admin-panel.md
severity: high
---
# Exposed Admin Panel — Card

## Purpose
Admin panels publicly reachable. Cross-ref `56` for discovery.

## Load when
- Client asks "admin panel exposed?"
- Discovery found admin path

## Signals
- `/admin`, `/wp-admin`, `/manager`, `/console` reachable
- Login page renders for admin path
- Dashboard reachable without auth

## Confirmed when
- Login page exposed (medium)
- Dashboard without auth (critical)
- Default creds accepted (critical, cross-ref 31)

## MCP tools
`send_http1_request`, `get_proxy_history`, `get_sitemap`.

## Cross-refs
- **56 forced browsing** (discovery)
- 31 default creds · 53 vertical escalation
- 100 headers
```