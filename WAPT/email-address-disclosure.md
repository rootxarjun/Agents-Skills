---
skill: email-address-disclosure
name: Email Address Disclosure Testing
version: 1.0.0
category: misconfig
severity: medium
owasp: [A01:2021]
cwe: [CWE-200, CWE-359]
tags: [vapt, disclosure, email, pii, enumeration]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Email Address Disclosure

## Purpose
Detect email addresses exposed via API responses, error messages,
user enumeration endpoints, or directory listings — enabling phishing
and credential stuffing.

## Cross-refs
- `21-username-enumeration` (enumeration)
- `52-horizontal-privilege-escalation` (IDOR on user objects)
- `60-broken-object-property-level-authorization` (BOPLA — email in
  response)
- `88-sensitive-file-exposure`

## Workflow
1. **API endpoints returning user objects**:
   - `GET /api/users`, `/api/users/{id}`, `/api/me`
   - GraphQL `user { email }`
   - `?fields=*`, `?include=*` (cross-ref `60`)
2. **Response fields**:
   - `email`, `user_email`, `e-mail`, `mail`, `contact_email`,
     `admin_email`, `support_email`
   - Also `creator`, `owner`, `author`, `assigned_to` — often emails
   - `from`, `to`, `cc`, `bcc` — in message / email APIs
3. **Endpoints that leak emails**:
   - User list (admin-only, but BOPLA can return)
   - Comments / reviews showing author email
   - Order history (order → user → email)
   - Public profile
   - Team members
   - Export endpoints (CSV, JSON, Excel)
4. **Error messages** — "user user@x.com not found" or "email
   already registered" (enumeration).
5. **Enumeration endpoints**:
   - `/api/users/check?email=...` — returns valid/invalid
   - `/register` — email exists / doesn't
   - `/forgot-password` — sends email or says "not found"
6. **HTML pages** — contact page, about page, team page (often
   legitimate public emails — not a finding unless PII).
7. **Report** — one finding per endpoint leaking emails of *other*
   users.
8. **PII considerations** — mass email disclosure is GDPR / CCPA
   relevant.

## Payload Library

**BOPLA probe — email in response**
```http
GET /api/users/1 HTTP/1.1
Cookie: session=<low-priv>
```
Response:
```json
{"id": 1, "username": "admin", "email": "admin@x.com"}
```
(If low-priv sees admin email → BOPLA / IDOR.)

**Fields probe**
```
?fields=email
?fields=*
?include=email
?include=*
?expand=email
?expand=*
?select=email
?select=*
```

**Enumeration probe**
```http
POST /api/users/check-email HTTP/1.1
Content-Type: application/json

{"email":"user@x.com"}
```
- Response: `{"valid": true}` (registered) vs `{"valid": false}` → enumeration.

**Forgot password enumeration**
```http
POST /password/forgot HTTP/1.1
Content-Type: application/json

{"email":"user@x.com"}
```
- Compare response for valid vs invalid email:
  - Same message: "If account exists, email sent" → good.
  - Different message: "no account found" → enumeration.

**Registration enumeration**
```http
POST /register HTTP/1.1
Content-Type: application/json

{"email":"user@x.com"}
```
- "email already registered" vs success → enumeration.

**List endpoint response**
```http
GET /api/team/members HTTP/1.1
```
Response:
```json
[{"id": 1, "email": "ceo@x.com"}, {"id": 2, ...}]
```
(If low-priv user sees team emails → disclosure.)

**Export endpoints**
```
GET /api/users/export?format=csv
GET /api/reports/users.csv
GET /api/users/export?fields=email,name
```

## Detection
| Signal | Meaning |
|---|---|
| Low-priv sees other users' emails | BOPLA / IDOR |
| List endpoint leaks emails | Disclosure |
| Enumeration oracle | Username enumeration |
| Export returns emails | Disclosure |
| Public contact page email | Not a finding |

## Remediation
- Serialise user objects with allowlist (no email for non-admin).
- BOPLA — field-level authz (cross-ref `60`).
- Enumeration — uniform responses (cross-ref `21`).
- Export endpoints — require admin + log.
- Masking (`u***@x.com`) for display contexts.

## Card
```markdown
---
skill: email-address-disclosure
card: true
full: full/137-email-address-disclosure.md
severity: medium
---
# Email Address Disclosure — Card

## Purpose
Emails of other users leaked via API / enumeration / export.

## Load when
- API returns user objects
- Enumeration endpoint suspected
- Team / member list endpoints

## Signals
- `email`, `user_email`, `from`, `to` in response
- "email already registered" / "no account" messages
- `?fields=*` / `?include=*` — cross-ref 60

## Confirmed when
- Low-priv user sees another user's email
- Enumeration oracle works

## Cross-refs
- **60 BOPLA** (email field authz)
- **21 username enumeration**
- 52 IDOR · 88 files
```