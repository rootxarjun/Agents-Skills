---
skill: default-application-credentials
name: Default Application Credentials (Consolidator)
version: 1.0.0
category: misconfig
severity: critical
owasp: [A07:2021]
cwe: [CWE-1392, CWE-798]
tags: [vapt, default-creds, consolidator]
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Default Application Credentials (Consolidator)

## Purpose
**Consolidator** — `31-default-credentials` has the full credential
matrix (Tomcat, Jenkins, Grafana, WordPress, etc.). This file is the
taxonomy entry.

## Cross-refs
- `31-default-credentials` — **primary skill** (load for full matrix)
- `30-authentication-bypass` — other bypass vectors
- `110-default-server-configuration` — admin panel presence

## When to Use
- Admin panel reachable (cross-ref `107`).
- Newly deployed service.
- Vendor / product identifiable.

## Workflow
1. **Identify product / version** — headers, path fingerprints.
2. **Load `31`** for the credential matrix.
3. **Try defaults** against login endpoint (cross-ref `31` list).
4. **Confirm** — successful login, admin dashboard access.
5. **Do not modify state** — logout after proof, no persistence.
6. **Report** — one finding per default credential.

## Top default pairs (subset — see `31` for full)
| Product | Default creds |
|---|---|
| Tomcat | `tomcat:tomcat`, `admin:admin` |
| Jenkins | `admin:admin` |
| Grafana | `admin:admin` |
| Kibana | `elastic:changeme` |
| WordPress | `admin:admin` |
| phpMyAdmin | `root:` (empty), `root:root` |
| MongoDB | (no auth) |
| Redis | (no auth) |
| RabbitMQ | `guest:guest` |
| SonarQube | `admin:admin` |
| Nexus | `admin:admin123` |
| Artifactory | `admin:password` |

## Detection
| Signal | Meaning |
|---|---|
| Default creds → login works | Critical |
| Login page with default prompt | Medium |
| Default creds rejected | No finding |
| No login page | N/A |

## Remediation
- Force password change on first login.
- Generate unique credentials per install.
- No default accounts in shipped product.
- MFA for admin.
- IP allowlist admin panels.

## Card
```markdown
---
skill: default-application-credentials
card: true
full: full/111-default-application-credentials.md
severity: critical
---
# Default Application Credentials — Card

## Purpose
Default creds work on admin panel. Cross-ref `31`.

## Load when
- Admin panel reachable (cross-ref 107)
- Product identifiable (Tomcat, Jenkins, etc.)

## Top pairs
`admin:admin`, `tomcat:tomcat`, `elastic:changeme`, `guest:guest`,
`root:root`, `admin:password`, `admin:admin123`

## Confirmed when
- Login succeeds with default creds → critical

## Cross-refs
- **31 default credentials** (primary)
- 107 admin panel · 30 auth bypass
```