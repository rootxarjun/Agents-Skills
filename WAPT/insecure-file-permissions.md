---
skill: insecure-file-permissions
name: Insecure File Permissions Testing
version: 1.0.0
category: file
severity: high
owasp: [A01:2021, A05:2021]
cwe: [CWE-732, CWE-276, CWE-200]
tags: [vapt, file, permissions, upload, unix]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap, set_active_editor_contents]
inputs: [target, upload_endpoints, test_user]
outputs: [findings.json, poc/, evidence/]
---

# Insecure File Permissions

## Purpose
Detect files / directories with overly permissive permissions —
world-writable, world-readable, or executable-when-not-needed — leading
to info disclosure, tampering, or escalation.

## When to Use
- Upload endpoints (what permissions are set on uploaded files?).
- Sensitive files served by app (config, credentials, backups).
- Shared hosting / multi-tenant environments.
- SSH keys, `.env`, config files.
- Backup files.
- Temporary files.
- Log files.
- Cache / session files.

## Preconditions & Signals
- File content exposed via direct URL when it should be internal.
- Directory listing enabled.
- `444`, `644`, `777` permissions visible via server headers or
  response (rare — usually not visible directly).
- `X-Powered-By`, `Server` headers reveal stack.
- App or web server exposes files.

## Agent Workflow
1. **Identify file-exposing endpoints** — direct URLs, static paths,
   upload dirs.
2. **Test direct access to sensitive files** (without auth):
   - `/config.json`, `/config.php`, `/settings.py`, `/appsettings.json`
   - `/.env`, `/.env.local`, `/.env.production`
   - `/.git/`, `/.svn/`, `/.hg/`
   - `/backup.zip`, `/db.sql`, `/dump.sql`
   - `/logs/`, `/var/log/...`
   - `/uploads/` (directory listing)
   - `/files/`, `/static/`
3. **Test directory listing**:
   - `GET /uploads/` → 200 with listing?
   - `GET /files/` → 200 with listing?
4. **Test file read permission** — if server returns 403 on file but
   listing enabled, try alternative paths.
5. **Test write permission via upload** — upload file to shared dir;
   can other users read? Can other users overwrite?
6. **Test symlink handling** — upload symlink to sensitive file (via
   zip, `86`); if server follows → arbitrary read.
7. **Test `umask` behavior** — uploads get `0644` or `0600`?
   (Usually not visible — but if readable by other tenants, report.)
8. **Test multi-tenant isolation** — tenant A user can read tenant
   B's uploads? (Cross-ref `58-multi-tenant-isolation-failure`.)
9. **Test backup / temp files**:
   - `app.py.bak`, `app.py~`, `app.py.old`
   - `db.sql.bak`
   - `.git/index`
   - `composer.lock`
10. **Confirm** — sensitive file readable or directory listable.
11. **Evidence** — request, response, file content.

## Payload Library

**Sensitive file probes**
```
/.env
/.env.local
/.env.development
/.env.production
/.env.staging
/.env.bak
/.env.old
/config.json
/config.yaml
/config.yml
/config.php
/config.py
/config.json.bak
/settings.py
/settings.json
/appsettings.json
/appsettings.Production.json
/appsettings.Development.json
/web.config
/application.yml
/application.properties
/credentials.json
/secrets.json
/service-account.json
/.htpasswd
/.htaccess
/phpinfo.php
/info.php
/server-status
/server-info
/nginx_status
/stub_status
```

**Backup file probes**
```
/index.php.bak
/index.php.old
/index.php.orig
/index.php~
/index.php.save
/index.php.swp
/index.zip
/index.tar.gz
/backup.zip
/backup.tar.gz
/backup.sql
/db.sql
/database.sql
/dump.sql
/site.zip
/app.bak
/source.zip
```

**Git / SVN**
```
/.git/config
/.git/HEAD
/.git/index
/.git/logs/HEAD
/.git/refs/heads/master
/.git/refs/heads/main
/.svn/entries
/.svn/wc.db
/.hg/store
```

**Directory listing**
```
/uploads/
/uploads
/files/
/files
/static/
/static
/assets/
/assets
/logs/
/logs
/backup/
/backup
/tmp/
/tmp
```

**Dependency / build files**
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
```

**Log files**
```
/logs/access.log
/logs/error.log
/logs/debug.log
/logs/application.log
/var/log/apache2/access.log     (if accessible)
/var/log/nginx/access.log
```

**Source maps**
```
/static/js/main.js.map
/static/css/main.css.map
/app.js.map
/styles.css.map
```

**Temporary files**
```
/tmp/
/temp/
/upload.tmp
/upload_temp_*
/.tmp*
```

**Session files**
```
/tmp/sess_*
/var/lib/php/sessions/sess_*
```

**Well-known info leak endpoints**
```
/.well-known/security.txt
/.well-known/openid-configuration
/robots.txt
/sitemap.xml
/.DS_Store
/Thumbs.db
```

**Directory listing test**
```http
GET /uploads/ HTTP/1.1
Host: target.example
```
Response:
```http
HTTP/1.1 200 OK
<!DOCTYPE html>
<title>Index of /uploads</title>
<a href="file1.pdf">file1.pdf</a>
<a href="file2.jpg">file2.jpg</a>
```

**403 directory listing — try trailing variations**
```
/uploads
/uploads/
/uploads?
/uploads?x=1
/uploads#x
/uploads/.
/uploads/..
/uploads/./file
/uploads//file
```

**Umask check via upload**
```
1. Upload a file `test.txt`.
2. Fetch via URL.
3. If 200 without auth → publicly readable.
4. If 403 → maybe misconfigured (or auth required).

Not a direct way to see permission bits, but
readable-vs-not is the observable.
```

**Symlink follow via upload (with zip)**
```
1. Upload zip with symlink → /etc/passwd.
2. Access /uploads/link → /etc/passwd content.
```
(Cross-ref `86-zip-slip`.)

**Test case sensitivity / multi-path to same file**
```
/uploads/file.txt
/uploads/File.txt
/uploads/FILE.txt
/uploads/file.TXT
/uploads/file.txt
/uploads/file.txt.bak
/uploads/file.txt.old
```

**Content-Type / extension mismatch**
```
/uploads/file.txt (should be text/plain)
/uploads/file.php (should be text/plain — or executed)
/uploads/file.png (should be image/png)
```

**Check server denies execution of uploaded extensions**
```
/uploads/shell.php → 403? (php_flag engine off)
/uploads/shell.php → 200 with raw content? (not executable, safe)
/uploads/shell.php → 200 with "hello"? (executed, RCE)
```

**Cross-reference CORS**
```
If CORS misconfigured on `/uploads/`, cross-origin read possible.
Cross-ref 43-cors-misconfiguration.
```

## Detection & Validation
| Signal | Meaning |
|---|---|
| `/.env` readable | Secrets disclosed |
| `.git/config` readable | Source control exposed |
| `/config.json` readable | Config exposed |
| `/uploads/` listing | Directory listing |
| `/backup.zip` readable | Backup exposed |
| `.bak` file readable | Old code exposed |
| `/logs/` listing | Log exposure |
| Public upload without auth | Access control missing |
| Executable upload dir | RCE risk |

## False Positives
- File public by design (public asset).
- Direct URL blocked by auth (check with/without).
- Directory listing blocked by WAF.
- Config file has no secrets (rare — still report).

## Burp MCP Hooks
- `get_proxy_history` + `get_sitemap` for file paths.
- `send_http1_request` for each probe.
- `set_active_editor_contents` for Repeater.
- Note: permission bits themselves are not visible via HTTP —
  detect via readability / executability.

## Reporting
Path, content exposed, sensitivity (secrets / source / config),
technique (direct access / listing / upload), impact (info disclosure /
RCE if executable), CVSS.

## Remediation
- Run web server as non-root.
- Set file permissions correctly (`0644` files, `0755` dirs, `0600`
  for secrets).
- Uploads: `0600` or `0640`; non-executable.
- Web server config: deny `.git`, `.env`, `.bak`, `.old`, `.swp`.
- Disable directory listing.
- Use a build process that excludes sensitive files.
- Do not store backups in webroot.
- Store `.env` outside webroot.
- Use secrets manager.
- Restrict `/uploads/` directory: no PHP execution.
- Use `open_basedir` / `chroot` / container.
- Deny `.htaccess` in upload dir.
- Add `.gitignore` for `.env`, `backup.zip`, etc.
- Regular file-permission audits.
- Log file reads.

## Safety & Rules
- Authorized scope only.
- Use test account.
- Read only canary files; do not exfiltrate secrets.
- Report secrets found; do not use them.
- Do not modify files.
- Do not exploit directory listing to download PII en masse.
- Log every request.

## References
- OWASP: "Sensitive Data Exposure"
- CWE-732 / CWE-276 / CWE-200
- OWASP: "File Permission Cheat Sheet"
- "Exposed `.env`" research

## Card

```markdown
---
skill: insecure-file-permissions
card: true
full: full/87-insecure-file-permissions.md
severity: high
---
# Insecure File Permissions — Card

## Purpose
Overly permissive files/dirs — info disclosure, tampering, escalation.

## Load when
- Any sensitive file path
- Upload / static / log directories
- Multi-tenant filesystem

## Signals
- `/.env` readable without auth
- `/uploads/` listing enabled
- `.git/config` accessible
- Upload dir executes PHP

## Top probes
| File | Impact |
|---|---|
| `/.env` | Secrets (critical) |
| `/config.json` | Config (high) |
| `/.git/config` | Source (high) |
| `/backup.zip` | Source/DB (critical) |
| `/uploads/` | Enumeration |
| `/.htaccess` | Config (high) |
| `/phpinfo.php` | Info leak |

## MCP tools
`get_proxy_history`, `send_http1_request`, `set_active_editor_contents`.

## Confirmed when
- Sensitive file content returned
- Directory listing returned
- Executable upload dir

## Load full skill for
- Full sensitive-file probe list
- Multi-tenant file isolation
- Backup / source map enumeration

## Cross-refs
- Sensitive exposure → `88`
- Upload → `75` · Zip slip → `86`
- Multi-tenant → `58`
```