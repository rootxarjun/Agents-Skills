---
skill: exposed-configuration-files
name: Exposed Configuration Files (Consolidator)
version: 1.0.0
category: misconfig
severity: high
owasp: [A05:2021]
cwe: [CWE-538, CWE-200, CWE-540]
tags: [vapt, config, exposure, consolidator]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Exposed Configuration Files (Consolidator)

## Purpose
**Consolidator** — `88-sensitive-file-exposure` has the exhaustive
list. This file is the taxonomy entry for "config files exposed".

## Cross-refs
- `88-sensitive-file-exposure` — **primary skill** (load for full paths)
- `87-insecure-file-permissions` — permission context
- `115-information-disclosure` — orchestrator

## When to Use
- Client asks "config files exposed?"
- After `56` / `88` found config paths.

## Workflow
1. **Load `88-sensitive-file-exposure`** for the full path catalogue.
2. Quick check set (config-focused):
   ```
   /.env
   /.env.local
   /.env.production
   /config.json
   /config.yaml
   /config.yml
   /config.php
   /config.py
   /settings.py
   /settings.json
   /appsettings.json
   /appsettings.Production.json
   /web.config
   /application.yml
   /application.properties
   /credentials.json
   /secrets.json
   /service-account.json
   /composer.json
   /package.json
   /requirements.txt
   ```
3. **Do not duplicate findings** — cross-ref `88` finding if already
   reported.
4. **Consolidate** — one finding per exposed config file, with
   severity by content.

## Detection
| Signal | Meaning |
|---|---|
| Config file 200 + content | Exposed |
| Config 403 | Denied (defence works) |
| Config 404 | Not present |
| Config content has secrets | Critical |

## Remediation
- Deny `.env`, `config.*`, `settings.*` at web server.
- Use `.gitignore` + deploy exclusion.
- Store secrets in secret manager.
- Rotate any exposed secrets.

## Card
```markdown
---
skill: exposed-configuration-files
card: true
full: full/108-exposed-configuration-files.md
severity: high
---
# Exposed Config Files — Card

## Purpose
Config files publicly accessible. Cross-ref `88` for full list.

## Load when
- Client asks "config exposed?"
- After 56 or 88 finds candidates

## Top probes
`/.env`, `/config.json`, `/config.php`, `/settings.py`,
`/appsettings.json`, `/application.yml`

## Confirmed when
- Config file 200 with content

## Cross-refs
- **88 sensitive files** (primary)
- 87 permissions · 115 disclosure
```