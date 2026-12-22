---
skill: backup-database-exposure
name: Backup Database Exposure Testing (Consolidator)
version: 1.0.0
category: misconfig
severity: critical
owasp: [A05:2021, A01:2021]
cwe: [CWE-530, CWE-200]
tags: [vapt, disclosure, backup, database, consolidator]
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Backup Database Exposure (Consolidator)

## Purpose
**Consolidator** — `88` / `109` cover backup files; this is the
DB-specific taxonomy entry (`.sql`, `.sqlite`, `.dump`, `.mdb`).

## Cross-refs
- `88-sensitive-file-exposure` — **primary**
- `109-exposed-backup-files` — backup taxonomy
- `130-password-disclosure` — dumped passwords

## Workflow
1. **Probe common DB backup paths**:
   - `/backup.sql`, `/db.sql`, `/dump.sql`, `/database.sql`
   - `/dump.sql.gz`, `/backup.sql.tar.gz`
   - `/db.sqlite`, `/db.sqlite3`, `/database.sqlite`
   - `/app.db`, `/data.db`, `/backup.db`
   - `/mysql.dump`, `/postgres.dump`
   - `/backup/mysql/`, `/backup/db/`
   - `/db_backup_2024.sql`
2. **Fetch** — `GET` each. Check `Content-Type` (`application/sql`,
   `application/octet-stream`, `application/x-sqlite3`).
3. **Analyse** (do not download full dump if huge — check size):
   - `mysqldump` format: `-- MySQL dump`, `CREATE TABLE`, `INSERT INTO`
   - `pg_dump` format: `-- PostgreSQL database dump`
   - SQLite binary: `SQLite format 3`
4. **Extract** (report only):
   - First ~5 lines to prove it's a dump.
   - `INSERT INTO users` line → confirms PII.
   - Password hash format → cross-ref `130`.
5. **Report** — critical (full DB disclosure).
6. **Do NOT exfiltrate full dump** — prove existence, redact contents.

## Detection
| Signal | Meaning |
|---|---|
| `.sql` 200 with `-- MySQL dump` | DB dump exposed |
| `.sqlite` 200 with `SQLite format 3` | SQLite DB |
| `.dump` 200 | Generic dump |
| `INSERT INTO users` in response | PII exposed |
| 403 / 404 | Denied / not present |

## Remediation
- Remove DB backups from webroot.
- Store backups in S3 / blob with access control.
- Encrypt backups.
- Deploy script excludes backups.
- Rotate secrets if exposed.
- Force password reset for leaked users.

## Card
```markdown
---
skill: backup-database-exposure
card: true
full: full/135-backup-database-exposure.md
severity: critical
---
# Backup DB Exposure — Card

## Purpose
`.sql` / `.sqlite` / `.dump` files accessible. Cross-ref `88`/`109`.

## Load when
- Backup files found
- DB-related URL paths

## Top probes
`/backup.sql`, `/db.sql`, `/dump.sql`, `/database.sql`,
`/db.sqlite`, `/app.db`, `/backup.sql.gz`

## Confirmed when
- `.sql` file 200 with `-- MySQL dump`
- `.sqlite` file 200 with `SQLite format 3`
- `INSERT INTO users` visible

## Cross-refs
- **88 files** · **109 backups**
- 130 passwords (in dump)
```