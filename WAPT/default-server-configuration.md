---
skill: default-server-configuration
name: Default Server Configuration Testing (Orchestrator)
version: 1.0.0
category: misconfig
severity: medium
owasp: [A05:2021]
cwe: [CWE-1188, CWE-1059]
tags: [vapt, misconfig, defaults, orchestrator]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Default Server Configuration (Orchestrator)

## Purpose
Detect apps / servers running with default configurations — default
pages, default endpoints, default admin paths, default directories,
default files.

## Cross-refs
- `31-default-credentials` — default login
- `112-version-disclosure` — server version
- `56-forced-browsing` — discovery
- `111-default-application-credentials`

## When to Use
Any app with identifiable server / framework. Fresh installs,
default directories, unmodified configs.

## Workflow
1. **Fingerprint server / framework** — headers, favicon, paths.
2. **Check default endpoints**:

   **Apache**:
   - `/server-status`, `/server-info`
   - `/icons/`, `/cgi-bin/`
   - `/.htaccess`, `/.htpasswd`

   **nginx**:
   - `/nginx_status`
   - `/50x.html`

   **IIS**:
   - `/iisstart.htm`, `/iisstart.png`
   - `/trace.axd`
   - `/_vti_bin/`

   **Tomcat**:
   - `/docs/`, `/examples/`
   - `/manager/html`, `/host-manager/html`
   - `/jmxproxy/`

   **Jenkins**:
   - `/jenkins/`, `/jenkins/script`
   - `/jenkins/cli`

   **Spring Boot**:
   - `/actuator`, `/actuator/env`, `/actuator/mappings`
   - `/actuator/heapdump`, `/actuator/beans`, `/actuator/health`

   **Django**:
   - `/admin/`, `/__debug__/`

   **Rails**:
   - `/rails/info/properties`, `/rails/info/routes`

   **Express**:
   - `/debug`

   **phpMyAdmin**:
   - `/phpmyadmin/`, `/phpmyadmin/index.php`
   - `/phpMyAdmin/`, `/pma/`

   **WordPress**:
   - `/wp-admin/`, `/wp-login.php`, `/wp-config.php.bak`
   - `/wp-json/wp/v2/users`
   - `/readme.html`, `/license.txt`
   - `/xmlrpc.php`

3. **Check default files / dirs**:
   - `/phpinfo.php`, `/info.php`, `/test.php`, `/phpinfo`
   - `/CHANGELOG.txt`, `/README.txt`
   - `/web.config`, `/.htaccess`, `/.htpasswd`
   - `/index.php.bak`, `/index.bak`
   - `/robots.txt`, `/sitemap.xml`
4. **Check default accounts** — cross-ref `31`.
5. **Report** — one finding per exposed default component.

## Detection
| Signal | Meaning |
|---|---|
| `/actuator/env` 200 | Spring Boot defaults exposed |
| `/manager/html` 200 | Tomcat manager exposed |
| `/wp-admin/` 200 | WordPress default |
| `/phpinfo.php` 200 | PHP info exposed |
| `/server-status` 200 | Apache status |
| `/nginx_status` 200 | nginx status |
| `/readme.txt` 200 | Default file exposed |

## Remediation
- Remove or restrict default endpoints in production.
- Disable unused modules (actuator, examples, docs, manager).
- Rename admin paths.
- IP-allowlist management endpoints.
- Remove default files (readme, changelog, phpinfo).
- Patch server / framework versions.
- Reduce server header disclosure (see `112`).

## Card
```markdown
---
skill: default-server-configuration
card: true
full: full/110-default-server-configuration.md
severity: medium
---
# Default Server Configuration — Card

## Purpose
Default endpoints / files / paths accessible.

## Load when
- Identifiable server / framework
- Fresh install / unmodified config

## Signals
- `/actuator/env`, `/manager/html`, `/wp-admin/`, `/phpinfo.php`
- `/server-status`, `/nginx_status`, `/docs/`, `/examples/`
- `/readme.txt`, `/CHANGELOG.txt`

## Top probes per server
| Server | Probes |
|---|---|
| Tomcat | `/manager/html`, `/docs/`, `/examples/` |
| Spring Boot | `/actuator`, `/actuator/env` |
| nginx | `/nginx_status`, `/50x.html` |
| Apache | `/server-status`, `/icons/` |
| WordPress | `/wp-admin/`, `/wp-json/wp/v2/users` |
| phpMyAdmin | `/phpmyadmin/` |

## Confirmed when
- Default endpoint 200 with content

## MCP tools
`send_http1_request`, `get_proxy_history`, `get_sitemap`.

## Cross-refs
- 31 default creds · 56 forced browsing · 112 version
```