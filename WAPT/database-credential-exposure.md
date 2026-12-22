---
skill: database-credential-exposure
name: Database Credential Exposure Testing
version: 1.0.0
category: misconfig
severity: critical
owasp: [A01:2021, A05:2021]
cwe: [CWE-798, CWE-200]
tags: [vapt, disclosure, database, credentials]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Database Credential Exposure

## Purpose
Detect leaked DB credentials — host, port, user, password — in
`.env`, `config.*`, source code, error messages, git, or stack traces.

## Cross-refs
- `119-exposed-environment-files` (primary)
- `108-exposed-configuration-files` · `118-exposed-git-repository`
- `104-verbose-error-messages`

## Workflow
1. **Search responses for connection strings**:
   - `DATABASE_URL=postgres://user:pass@host/db`
   - `DB_HOST=`, `DB_USER=`, `DB_PASS=`, `DB_PASSWORD=`
   - `mysql://user:pass@host:3306/db`
   - `mongodb://user:pass@host:27017/db`
   - `redis://:pass@host:6379`
   - `jdbc:mysql://user:pass@host/db`
   - `Server=host;User Id=user;Password=pass;`
2. **Check `.env`** (cross-ref `119`), `config.json` (`108`),
   `application.yml` (Spring), `settings.py` (Django), `database.yml`
   (Rails), `wp-config.php` (WordPress).
3. **Check error messages** — SQL errors often leak DB user /
   connection string.
4. **Check git history** — old credentials may still be valid.
5. **Confirm** — do NOT connect to the database. Report credential
   presence + validity check via response (e.g., error message reflects
   auth failure with creds).
6. **Report** — critical (full DB access).

## Detection patterns
| Pattern | Type |
|---|---|
| `DATABASE_URL=.*://[^:]+:[^@]+@` | Any DB |
| `DB_PASS=`, `DB_PASSWORD=` | Generic |
| `MYSQL_ROOT_PASSWORD=` | MySQL |
| `POSTGRES_PASSWORD=` | Postgres |
| `MONGODB_URI=mongodb+srv://` | MongoDB |
| `REDIS_PASSWORD=` | Redis |
| `jdbc:.*://[^:]+:[^@]+@` | JDBC |
| `Data Source=.*;User Id=` | .NET |

## Severity impact
- Production DB + full creds → critical (data breach).
- Read-only creds → critical (data disclosure).
- Staging creds → high (pivot).
- Credentials from old commits → check if still valid, report as
  rotation issue.

## Remediation
- Rotate credentials immediately.
- Secret manager.
- Do not commit `.env`.
- Use IAM / managed identity where possible.
- Per-environment credentials.
- Least-privilege DB user.
- Network isolation (VPC).
- Rotate regularly.

## Card
```markdown
---
skill: database-credential-exposure
card: true
full: full/129-database-credential-exposure.md
severity: critical
---
# DB Credential Exposure — Card

## Purpose
DB creds in `.env`, config, source, errors.

## Load when
- `.env` exposed · config exposed · SQL error in response

## Top patterns
- `DATABASE_URL=postgres://user:pass@host/db`
- `DB_PASSWORD=`, `DB_PASS=`
- `jdbc:mysql://user:pass@host/`
- `MONGODB_URI=mongodb+srv://`

## Confirmed when
- Connection string with password in response
- DB error leaks user

## Cross-refs
- **119 .env** · **88 sensitive files** · 108 config
- 104 verbose errors
```