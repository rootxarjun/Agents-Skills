---
skill: exposed-environment-files
name: Exposed Environment Files Testing (Consolidator)
version: 1.0.0
category: misconfig
severity: critical
owasp: [A05:2021]
cwe: [CWE-538, CWE-200]
tags: [vapt, env, disclosure, consolidator]
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Exposed Environment Files (Consolidator)

## Purpose
**Consolidator** — `88-sensitive-file-exposure` covers `.env` and
variants. This is the taxonomy entry.

## Cross-refs
- `88-sensitive-file-exposure` — **primary**
- `108-exposed-configuration-files`

## When to Use
- Client asks ".env exposed?"
- After `88` finds `.env` accessible.

## Workflow
1. **Probe `.env` variants**:
   ```
   /.env
   /.env.local
   /.env.development
   /.env.production
   /.env.staging
   /.env.bak
   /.env.old
   /.env.example
   /api/.env
   /admin/.env
   /backend/.env
   /app/.env
   /.env.txt
   ```
2. **Confirm** — content contains `KEY=VALUE` pairs.
3. **Redact** — do NOT dump full file in report. Show first 4 chars
   of each value.
4. **Rotate** — assume any secret in `.env` is compromised. Report
   for rotation.
5. **Report** — critical severity (secrets exposure).

## Detection
| Signal | Meaning |
|---|---|
| `/.env` 200 with `KEY=VALUE` | Critical |
| `/.env` 403/404 | Denied / not present |
| `/.env` returns HTML | SPA fallback — not .env |
| `/.env` with secrets | Critical |

## Common secret keys in `.env`
```
AWS_ACCESS_KEY_ID
AWS_SECRET_ACCESS_KEY
DATABASE_URL
DB_PASSWORD
API_KEY
SECRET_KEY
JWT_SECRET
STRIPE_SECRET_KEY
SMTP_PASSWORD
GITHUB_TOKEN
```

## Remediation
- Deny `.env*` at web server.
- Move secrets to secret manager.
- Rotate all secrets immediately.
- `.gitignore` + deploy exclusion.
- Scan CI for `.env` in build artifacts.

## Card
```markdown
---
skill: exposed-environment-files
card: true
full: full/119-exposed-environment-files.md
severity: critical
---
# Exposed Environment Files — Card

## Purpose
`.env` files publicly accessible. Cross-ref `88`.

## Load when
- Client asks ".env exposed?"

## Top probes
`/.env`, `/.env.local`, `/.env.production`, `/.env.bak`,
`/api/.env`, `/backend/.env`

## Confirmed when
- `.env` returns `KEY=VALUE` pairs

## Cross-refs
- **88 sensitive files** (primary)
- 108 config files
```