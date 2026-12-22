---
skill: password-disclosure
name: Password Disclosure Testing
version: 1.0.0
category: misconfig
severity: critical
owasp: [A01:2021, A02:2021]
cwe: [CWE-256, CWE-522, CWE-200]
tags: [vapt, disclosure, password, hash]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Password Disclosure

## Purpose
Detect password hashes or plaintext passwords leaked in API
responses, source, files, or logs.

## Cross-refs
- `88-sensitive-file-exposure` · `119-exposed-environment-files`
- `60-broken-object-property-level-authorization` (BOPLA — password
  field in response)
- `104-verbose-error-messages`

## Workflow
1. **Check API responses for password fields**:
   - `/api/users`, `/api/users/{id}`, `/api/me`
   - GraphQL `user { password_hash }`
   - `?fields=*`, `?include=*`, `?expand=*` (cross-ref `60`)
2. **Check error responses** — tracebacks can leak password variable.
3. **Check `.env` / config** — plaintext admin password, DB password.
4. **Check git history** — old commits with password.
5. **Check logs** — logs accessible via `88` may contain credentials.
6. **Check backup files** — `.sql` dumps contain password hashes.
7. **Check database exports** — CSV, `.xlsx`, `.json` exports.
8. **Confirm**:
   - Hash visible → report as hash disclosure (bcrypt/argon2 = still
     serious, MD5/SHA1 = critical).
   - Plaintext → critical.
   - Admin password hash from user endpoint → critical.
9. **Report** — severity by hash strength.

## Detection patterns
**In API response**
```json
{"id": 1, "email": "user@x.com", "password": "abc", "password_hash": "$2a$..."}
```

**In error / stack trace**
```
password = "..." in traceback
```

**In file**
- `.env`: `DB_PASSWORD=...`, `ADMIN_PASSWORD=...`
- `wp-config.php`: `DB_PASSWORD`
- `config/database.yml`: `password: ...`
- `.sql`: `INSERT INTO users ... VALUES (..., '$2a$...')`

**Hash format indicators**
| Prefix | Algorithm | Severity |
|---|---|---|
| `$2a$`, `$2b$`, `$2y$` | bcrypt | high |
| `$argon2` | Argon2 | high |
| `$pbkdf2` | PBKDF2 | high |
| `$6$` | SHA-512 crypt | medium |
| `$5$` | SHA-256 crypt | medium |
| `{SHA}` | SHA-1 | critical |
| 32 hex | MD5 | critical |
| 40 hex | SHA-1 | critical |
| Plain text | none | critical |

## Remediation
- Never return password hashes in API responses.
- Serialise with allowlist (cross-ref `60`).
- Use Argon2 / bcrypt / PBKDF2.
- Rotate passwords if hashes leaked.
- Force password reset for affected users.
- Log password changes.

## Card
```markdown
---
skill: password-disclosure
card: true
full: full/130-password-disclosure.md
severity: critical
---
# Password Disclosure — Card

## Purpose
Hashes or plaintext passwords in responses / files.

## Load when
- API returns user object
- `.env` exposed · SQL dump exposed · backup exposed
- Stack trace in error

## Signals
- `password` / `password_hash` / `pwd` in JSON
- `$2a$` / `$argon2` / 32-hex in response
- `INSERT INTO users ... password` in `.sql`

## Confirmations
- Hash visible → high (bcrypt) / critical (MD5/SHA1)
- Plaintext → critical

## Cross-refs
- **60 BOPLA** (field-level authz)
- **88 files** · **119 .env**
- 104 verbose errors
```