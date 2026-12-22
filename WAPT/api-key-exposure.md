---
skill: api-key-exposure
name: API Key Exposure Testing
version: 1.0.0
category: misconfig
severity: critical
owasp: [A01:2021, A05:2021]
cwe: [CWE-798, CWE-200]
tags: [vapt, disclosure, api-key, secret]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# API Key Exposure

## Purpose
Detect API keys leaked in responses, source code, JS bundles, `.env`,
git history, or error messages.

## Cross-refs
- `88-sensitive-file-exposure` (primary)
- `119-exposed-environment-files` · `118-exposed-git-repository`
- `134-source-map-exposure` · `115-information-disclosure`

## Workflow
1. **Search responses for API-key patterns**:
   ```
   AIza[0-9A-Za-z\-_]{35}                    → Google
   sk_live_[0-9a-zA-Z]{24,}                   → Stripe
   sk_test_[0-9a-zA-Z]{24,}                   → Stripe test
   sq0atp-[0-9A-Za-z\-_]{22}                  → Square
   AKIA[0-9A-Z]{16}                            → AWS access key
   xox[baprs]-[0-9a-zA-Z]{10,48}               → Slack
   gh[pousr]_[A-Za-z0-9]{36}                   → GitHub
   AIza[0-9A-Za-z\-_]{35}                      → Google
   ya29\.[0-9A-Za-z\-_]+                       → Google OAuth
   EAACEdEose0cBA[0-9A-Za-z]+                  → Facebook
   [0-9a-f]{32}-us[0-9]{12}                    → Mailchimp
   ```
2. **Check JS bundles** — grep all `.js` for keys, tokens.
3. **Check source maps** — original source may contain test keys.
4. **Check `.env`, `config.json`** — cross-ref `119`, `108`.
5. **Check git history** — cross-ref `118`; old commits may have
   rotated keys still valid.
6. **Check error responses** — stack traces may include keys.
7. **Confirm key validity** (only if authorized):
   - Use key against API to check if still active.
   - For AWS: `aws sts get-caller-identity --access-key ...`.
   - For Stripe: `curl -u sk_live_...: https://api.stripe.com/v1/...`.
   - **Only check identity, never perform destructive operations.**
8. **Rotate** — report for immediate rotation.

## Detection patterns
| Key type | Regex | Severity |
|---|---|---|
| AWS Access Key | `AKIA[0-9A-Z]{16}` | Critical |
| Google API | `AIza[0-9A-Za-z\-_]{35}` | Critical |
| Stripe live | `sk_live_[0-9a-zA-Z]{24,}` | Critical |
| GitHub PAT | `ghp_[A-Za-z0-9]{36}` | Critical |
| Slack token | `xox[baprs]-[0-9a-zA-Z]{10,}` | Critical |
| SendGrid | `SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}` | Critical |
| Twilio | `SK[0-9a-f]{32}` | Critical |
| Firebase | `AIza...` | Medium |
| Mailgun | `key-[0-9a-zA-Z]{32}` | Critical |

## Remediation
- Rotate all exposed keys immediately.
- Move to secret manager.
- Never commit keys to git.
- Pre-commit hooks (gitleaks, trufflehog).
- Short-lived tokens over static keys.
- Restrict key scope (IP, origin, permissions).
- Monitor key usage.

## Card
```markdown
---
skill: api-key-exposure
card: true
full: full/127-api-key-exposure.md
severity: critical
---
# API Key Exposure — Card

## Purpose
API keys in responses, JS, `.env`, git.

## Load when
- Any response has key-like string
- `.env` exposed · source code exposed · git exposed

## Top patterns (grep)
| Type | Regex |
|---|---|
| AWS | `AKIA[0-9A-Z]{16}` |
| Google | `AIza[0-9A-Za-z\-_]{35}` |
| Stripe | `sk_live_[0-9a-zA-Z]{24,}` |
| GitHub | `ghp_[A-Za-z0-9]{36}` |
| Slack | `xox[baprs]-[0-9a-zA-Z]{10,}` |

## Confirmed when
- Key visible in response/JS/file
- Key valid against its API

## Cross-refs
- **88 sensitive files** · **119 .env**
- 118 git · 134 source maps
```