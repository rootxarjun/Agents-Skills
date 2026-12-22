---
skill: secret-key-exposure
name: Secret Key Exposure Testing
version: 1.0.0
category: misconfig
severity: critical
owasp: [A01:2021, A05:2021]
cwe: [CWE-798, CWE-200]
tags: [vapt, disclosure, secret, hmac, jwt-secret]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Secret Key Exposure

## Purpose
Detect leaked signing secrets — JWT secrets, HMAC keys, encryption
keys, session secrets, cookie-signing secrets.

## Cross-refs
- `88`, `119` (file exposure)
- `72-weak-jwt-signing-configuration` (JWT secret cracking)
- `115-information-disclosure`

## Workflow
1. **Search responses for secret patterns**:
   - `JWT_SECRET=`, `SECRET_KEY=`, `SIGNING_KEY=`, `HMAC_SECRET=`
   - `APP_KEY=base64:...` (Laravel)
   - `SECRET_KEY_BASE=` (Rails)
   - `DJANGO_SECRET_KEY=`
   - Base64 32+ char strings in config context
2. **Check `.env`** — cross-ref `119`.
3. **Check `config.json`, `config.php`, `settings.py`** — cross-ref
   `108`.
4. **Check JS bundle** — `window.JWT_SECRET = '...'`.
5. **Check error responses** — stack traces.
6. **Confirm** — try using the secret:
   - JWT secret → sign new JWT with elevated role (cross-ref `72`).
   - Laravel `APP_KEY` → forge Laravel session cookie.
   - Rails `SECRET_KEY_BASE` → forge Rails session cookie.
   - Django `SECRET_KEY` → sign Django session.
   - HMAC secret → forge signed URL / API request.
7. **Report** — critical (full auth bypass potential).

## Detection patterns
| Secret | Location |
|---|---|
| `JWT_SECRET=...` | `.env` |
| `SECRET_KEY=...` | `.env`, `settings.py` |
| `APP_KEY=base64:...` | Laravel `.env` |
| `SECRET_KEY_BASE=...` | Rails `.env` |
| `DJANGO_SECRET_KEY=...` | Django env |
| `HMAC_SECRET=...` | `.env` |
| `COOKIE_SECRET=...` | `.env` |
| `SIGNING_KEY=...` | `.env` |

## Confirmations
**JWT secret** → sign new JWT with `alg:HS256`, tampered claims.
**Laravel APP_KEY** → forge `laravel_session` cookie via Laravel
decrypt. **Rails SECRET_KEY_BASE** → forge signed cookie via
`ActiveSupport::MessageVerifier`. **Django SECRET_KEY** → sign
session cookie.

## Remediation
- Rotate all exposed secrets.
- Secret manager (Vault, AWS Secrets Manager).
- Never commit `.env` to git.
- Rotate on any exposure.
- Different secret per environment.
- Long random secrets (32+ bytes, base64).
- Secret scanning in CI.

## Card
```markdown
---
skill: secret-key-exposure
card: true
full: full/128-secret-key-exposure.md
severity: critical
---
# Secret Key Exposure — Card

## Purpose
JWT secrets, HMAC keys, framework secrets leaked.

## Load when
- `.env` exposed · config file exposed
- JWT secret cracking failed on common wordlist (may be leaked)

## Top patterns (grep)
`JWT_SECRET=`, `SECRET_KEY=`, `APP_KEY=base64:`,
`SECRET_KEY_BASE=`, `DJANGO_SECRET_KEY=`, `HMAC_SECRET=`

## Confirmations
- JWT secret → sign new JWT (cross-ref 72)
- Laravel APP_KEY → forge cookie
- Rails SECRET_KEY_BASE → forge cookie
- Django SECRET_KEY → sign session

## Cross-refs
- **119 .env** (primary) · **72 JWT signing**
- 88 files · 108 config
```