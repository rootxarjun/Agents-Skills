---
skill: sensitive-file-exposure
name: Sensitive File Exposure Testing
version: 1.0.0
category: file
severity: high
owasp: [A01:2021, A05:2021]
cwe: [CWE-538, CWE-200, CWE-540]
tags: [vapt, file, exposure, disclosure, sensitive]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap, set_active_editor_contents]
inputs: [target, endpoints, test_user]
outputs: [findings.json, poc/, evidence/]
---

# Sensitive File Exposure

## Purpose
Discover files exposed on the server that shouldn't be — config,
source, backups, secrets, logs, source maps, DB dumps, SSH keys,
`.env` files. Outcome-focused (like `83-arbitrary-file-read`).

> **Overlap note:** This skill overlaps `56-forced-browsing` and
> `87-insecure-file-permissions`. Use `56` for discovery and `87` for
> permissions-side view; use `88` when the client specifically asks
> "are sensitive files exposed?" — this consolidates.

## Cross-references
- `56-forced-browsing` — discovery-driven
- `87-insecure-file-permissions` — permissions
- `83-arbitrary-file-read` — traversal-driven
- `31-default-credentials` — for exposed admin configs

## When to Use
- Client asks "are sensitive files exposed?"
- After `56` or `87` finds candidates.
- When a single finding needs "here's what's exposed" summary.
- Compliance / audit context (SOC 2, ISO 27001).

## Preconditions & Signals
- Web server serves static files.
- Multiple file types accepted at URLs.
- `.git`, `.env`, `.bak` common.
- Backup / build artifacts in webroot.
- Log directories exposed.
- API docs / swagger exposed.
- Source maps present.

## Agent Workflow
1. **Enumerate endpoints / paths** via `get_proxy_history` +
   `get_sitemap`. Note common roots (`/static/`, `/uploads/`,
   `/assets/`, `/api/`, `/docs/`, `/backup/`).
2. **Test common sensitive paths** — see payload library.
3. **Check directory listing** at every discovered root.
4. **Check JS source maps** (`*.js.map`) for original source
   exposure.
5. **Check API documentation**:
   - `/swagger-ui.html`, `/swagger.json`, `/openapi.json`, `/api-docs`
   - `/graphql`, `/graphiql`
   - `/docs`, `/redoc`
6. **Check git / svn / hg** exposure.
7. **Check backup files** — `.bak`, `.old`, `.orig`, `.zip`,
   `.tar.gz`, `.sql`.
8. **Check log files** — `/logs/`, `/var/log/` (if served),
   `/application.log`, `/error.log`, `/debug.log`.
9. **Check config files** — `.env`, `config.json`, `settings.py`,
   `appsettings.json`, `web.config`, `application.properties`,
   `application.yml`.
10. **Check credential files** — `~/.aws/credentials`,
    `~/.ssh/id_rsa`, `service-account.json`, `credentials.json`.
11. **Check source code files** — `.py`, `.rb`, `.js`, `.java`
    served without execution (misconfigured MIME).
12. **Check DB dumps** — `.sql`, `.sqlite`, `.db`, `dump.sql`.
13. **Check test / staging files** — `test.py`, `debug.php`,
    `staging.json`.
14. **Check info-leak headers** — `Server`, `X-Powered-By`,
    `X-Debug-Token`, `X-Request-Id` (with debug data).
15. **Check error pages** — verbose stack traces with file paths,
    env vars.
16. **Confirm** — file content retrieved; classify sensitivity.
17. **Evidence** — request, response, redacted content.
18. **Consolidate findings** — one per file type (e.g., ".env
    exposure", ".git exposure", "backup.zip exposure").

## Payload Library

**Config / env files**
```
/.env
/.env.local
/.env.development
/.env.production
/.env.staging
/.env.bak
/.env.old
/.env.save
/.env.example
/config.json
/config.yaml
/config.yml
/config.php
/config.py
/config.rb
/config.ini
/config.toml
/config.xml
/settings.py
/settings.json
/settings.yaml
/appsettings.json
/appsettings.Production.json
/appsettings.Development.json
/web.config
/application.yml
/application.properties
/credentials.json
/secrets.json
/service-account.json
/auth.json
/database.yml
/database.json
```

**Git / SVN / HG**
```
/.git/
/.git/config
/.git/HEAD
/.git/index
/.git/logs/HEAD
/.git/logs/refs/heads/master
/.git/logs/refs/heads/main
/.git/refs/heads/master
/.git/refs/heads/main
/.git/packed-refs
/.git/COMMIT_EDITMSG
/.git/DESCRIPTION
/.git/objects/info/packs
/.svn/
/.svn/entries
/.svn/wc.db
/.svn/all-wcprops
/.hg/
/.hg/store
/.hg/requires
```

**Backup / archive files**
```
/backup.zip
/backup.tar.gz
/backup.tar
/backup.sql
/backup.rar
/backup.7z
/db.sql
/db.sqlite
/db.dump
/database.sql
/dump.sql
/dump.sql.gz
/site.zip
/site.tar.gz
/site.tar
/www.zip
/source.zip
/app.zip
/app.tar.gz
/index.zip
/index.tar.gz
```

**Backup extension variants of app files**
```
/index.php.bak
/index.php.old
/index.php.orig
/index.php~
/index.php.save
/index.php.swp
/index.php.1
/index.php.copy
/index.php.txt
/index.bak
/index.old
/app.bak
/app.old
/app.py.bak
/app.py.old
/app.js.bak
/config.php.bak
/config.py.bak
/.htaccess.bak
/.htaccess.old
```

**Database files**
```
/db.sqlite
/db.sqlite3
/data.sqlite
/database.sqlite
/mysql.sql
/postgres.sql
/backup.sqlite
/db.db
/app.db
```

**Log files**
```
/logs/
/logs/access.log
/logs/error.log
/logs/debug.log
/logs/app.log
/logs/application.log
/logs/audit.log
/logs/auth.log
/logs/server.log
/access.log
/error.log
/debug.log
/app.log
/application.log
/var/log/apache2/access.log     (if dir accessible)
/var/log/nginx/access.log
/var/log/httpd/access_log
```

**Source files (served as text, not executed)**
```
/app.py
/app.js
/app.js.map
/main.js.map
/app.ts
/index.php (if served as text)
/config.py
/settings.py
/manage.py
/wsgi.py
/asgi.py
/urls.py
/views.py
/models.py
```

**Source maps**
```
/static/js/main.js.map
/static/js/bundle.js.map
/static/css/main.css.map
/app.js.map
/main.js.map
/vendor.js.map
```

**API docs / swagger**
```
/swagger-ui.html
/swagger-ui/
/swagger.json
/swagger.yaml
/swagger/
/openapi.json
/openapi.yaml
/openapi/
/api-docs
/api-docs/
/v1/api-docs
/v2/api-docs
/v3/api-docs
/api/swagger.json
/api/openapi.json
/api/v1/swagger.json
/api/v2/swagger.json
/api/v3/api-docs
/graphql
/graphiql
/playground
/docs
/redoc
/api/docs
/api/reference
```

**Documentation / readme**
```
/README.md
/README.txt
/CHANGELOG.md
/CHANGELOG.txt
/LICENSE
/CONTRIBUTING.md
/TODO.md
/HISTORY.md
/INSTALL.md
```

**Dependency manifests**
```
/composer.json
/composer.lock
/package.json
/package-lock.json
/yarn.lock
/Gemfile
/Gemfile.lock
/requirements.txt
/Pipfile
/Pipfile.lock
/go.mod
/go.sum
/Cargo.toml
/Cargo.lock
/Dockerfile
/docker-compose.yml
/Makefile
/build.gradle
/pom.xml
/setup.py
```

**CI/CD / infra files**
```
/.github/workflows/
/.gitlab-ci.yml
/.travis.yml
/.circleci/config.yml
/Dockerfile
/docker-compose.yml
/kubernetes.yaml
/k8s/deployment.yaml
/helm/values.yaml
/terraform/main.tf
/ansible/playbook.yml
/Jenkinsfile
/.drone.yml
```

**Info leak headers**
```http
Server: Apache/2.4.49 (Unix) OpenSSL/1.0.1e
X-Powered-By: PHP/7.4.3
X-AspNet-Version: 4.0.30319
X-Generator: WordPress 5.8
X-Drupal-Cache: HIT
X-Jenkins: 2.303.1
X-Runtime: 0.012345
X-Request-Id: debug-12345
```

**Error pages (verbose)**
```
GET /nonexistent
→ 500 Internal Server Error
→ stack trace:
   File "/app/main.py", line 42, in handler
   ...
→ /app/main.py, /app/config.py

GET /api/v1/users/999999
→ {"error": "Record not found", "detail": "users.id=999999",
    "query": "SELECT * FROM users WHERE id = 999999"}
```

**`.DS_Store` (macOS)**
```
/.DS_Store
/subdir/.DS_Store
```
(Contains file listings.)

**`Thumbs.db` (Windows)**
```
/Thumbs.db
```

**Backup DB via common names**
```
/backup/db.sql
/backups/db.sql
/db_backup.sql
/database_backup.sql
/backup_2024.sql
/2024_backup.sql
```

**Test / debug files**
```
/test.php
/test.html
/debug.php
/debug.html
/phpinfo.php
/info.php
/status.php
/health.php
/healthcheck
/health
```

**Hidden / metadata**
```
/.htaccess
/.htpasswd
/.user.ini
/.well-known/security.txt
/.well-known/openid-configuration
/robots.txt
/sitemap.xml
/crossdomain.xml
/clientaccesspolicy.xml
```

## Detection & Validation
| Signal | Meaning |
|---|---|
| `.env` returned with secrets | Critical exposure |
| `.git/config` returned | Source control exposed |
| `backup.zip` returned | Full source/DB |
| `config.json` returned | Config leak |
| `db.sql` returned | DB dump |
| `js.map` returned | Source code leak |
| `/swagger.json` returned | API discovery |
| Directory listing at `/uploads/` | Enumeration |
| `Server` header with version | Info leak |
| Stack trace on error | Verbose error |

## False Positives
- File is public by design (robots.txt, sitemap).
- File returned is app's 404 page (SPA fallback) — check content.
- File is a decoy (rare).
- WAF blocks.
- Source map present but original source not included.
- Config file has no secrets (still report — hardening gap).

## Burp MCP Hooks
- `get_sitemap` + `get_proxy_history` for endpoint discovery.
- `send_http1_request` for each sensitive path.
- `set_active_editor_contents` for Repeater; combine with Intruder
  for large wordlist scans.
- `get_sitemap` also fetches static resources — check for `.map`
  files.
- Note: `send_http1_request` returns raw response — check status,
  headers, body.

## Reporting
One finding per sensitive-file type. Include:
- File path
- Content preview (redacted if secrets)
- Sensitivity classification (secret / source / config / log / DB)
- CVSS by impact

## Remediation
- Deny access to sensitive paths at web server (nginx / Apache
  config).
- Do not include `.git`, `.env`, `node_modules`, backup files in
  deploy.
- Use `.gitignore` + deploy script that excludes them.
- Disable directory listing.
- Disable verbose errors.
- Strip `Server` / `X-Powered-By` headers.
- Use a build process that minifies and removes source maps.
- Store secrets in secret manager, not in webroot.
- Rotate any exposed secrets immediately.
- Remove backup files from production.
- Use `robots.txt` to signal, but do not rely on it for security.
- Monitor for `/.env` and `/.git` access attempts.
- Periodic audit of exposed files.

## Safety & Rules
- Authorized scope only.
- Use test account.
- **Redact secrets** in report — show first 4 chars, mask rest.
- **Do not** exfiltrate full `.env`, `id_rsa`, `credentials.json`.
- **Do not** use secrets found.
- **Do not** download full DB dumps — show first line.
- **Do not** modify files.
- Stop at proof of exposure.
- Log every request.

## References
- OWASP: "Sensitive Data Exposure"
- CWE-538 / CWE-200 / CWE-540
- OWASP: "Sensitive Data Exposure Cheat Sheet"
- "Exposed `.git`" research
- HackerOne disclosures: exposed `.env`, `.git`

## Card

```markdown
---
skill: sensitive-file-exposure
card: true
full: full/88-sensitive-file-exposure.md
severity: high
---
# Sensitive File Exposure — Card

## Purpose
Find exposed sensitive files — `.env`, `.git`, backups, configs,
logs, DB dumps.

## Load when
- Client asks "are sensitive files exposed?"
- After `56` or `87` finds candidates

## Signals
- Direct path responds 200 with content
- `Server` / `X-Powered-By` headers leak versions
- Stack traces in error responses
- Directory listing on `/uploads/`

## Top probes
| File | Impact |
|---|---|
| `/.env` | Secrets (critical) |
| `/.git/config` | Source (high) |
| `/backup.zip` | Source/DB (critical) |
| `/config.json` | Config (high) |
| `/db.sql` | DB dump (critical) |
| `/js.map` | Source code (high) |
| `/swagger.json` | API surface (medium) |
| `/logs/access.log` | Logs (medium) |
| `/.DS_Store` | File listing |
| `/phpinfo.php` | Full info leak |

## MCP tools
`send_http1_request`, `set_active_editor_contents`,
`get_sitemap`, `get_proxy_history`.

## Confirmed when
- Sensitive file content returned
- Directory listing returned
- Config leak shows secrets

## Load full skill for
- Full path catalogue
- Info-leak header analysis
- Backup / source-map discovery

## Cross-refs
- Forced browsing → `56` · Permissions → `87`
- Arbitrary read → `83` · Upload → `75`
```