---
skill: exposed-backup-files
name: Exposed Backup Files Testing (Consolidator)
version: 1.0.0
category: misconfig
severity: high
owasp: [A05:2021]
cwe: [CWE-538, CWE-530, CWE-200]
tags: [vapt, backup, exposure, consolidator]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Exposed Backup Files (Consolidator)

## Purpose
**Consolidator** — `88-sensitive-file-exposure` has the exhaustive
list. This file is the taxonomy entry.

## Cross-refs
- `88-sensitive-file-exposure` — **primary skill**
- `56-forced-browsing` — discovery
- `115-information-disclosure` — orchestrator

## When to Use
- Client asks "backup files exposed?"
- After `88` found backup paths.

## Workflow
1. **Load `88`** for full backup file list.
2. **Quick probes**:
   - `index.php.bak`, `index.php.old`, `index.php~`, `index.php.swp`
   - `backup.zip`, `backup.tar.gz`, `backup.sql`
   - `db.sql`, `dump.sql`, `database.sql`
   - `app.zip`, `source.zip`, `site.tar.gz`
   - `.git/config`, `.svn/entries`
3. **If found**, check content:
   - Source code (.bak) → source disclosure, secrets
   - DB dump (.sql) → PII, credentials (critical)
   - Archive (.zip) → full source / data
4. **Consolidate** — one finding per exposed file.
5. **Severity**:
   - Source .bak: medium (source leak)
   - SQL dump with PII: critical
   - Full source .zip: critical

## Detection
| Signal | Meaning |
|---|---|
| Backup file 200 + content | Exposed |
| Backup 403 | Denied |
| Backup 404 | Not present |
| SQL dump readable | Critical |

## Remediation
- Remove backup files from production.
- Deploy script excludes backups.
- `.gitignore` backups.
- Periodic scan for exposed backups.
- Rotate secrets if source exposed.

## Card
```markdown
---
skill: exposed-backup-files
card: true
full: full/109-exposed-backup-files.md
severity: high
---
# Exposed Backup Files — Card

## Purpose
Backup files publicly accessible. Cross-ref `88`.

## Load when
- Client asks "backups exposed?"

## Top probes
`index.php.bak`, `backup.zip`, `backup.sql`, `db.sql`, `dump.sql`,
`app.zip`, `site.tar.gz`, `index.php~`, `index.php.swp`

## Confirmed when
- Backup file 200 with content

## Cross-refs
- **88 sensitive files** (primary)
- 56 forced browsing · 115 disclosure
```