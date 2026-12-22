---
skill: arbitrary-file-read
name: Arbitrary File Read Testing
version: 1.0.0
category: file
severity: high
owasp: [A01:2021, A03:2021]
cwe: [CWE-22, CWE-23, CWE-200]
tags: [vapt, file, read, traversal, outcome]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap, url_encode, set_active_editor_contents]
inputs: [target, endpoints, test_user]
outputs: [findings.json, poc/, evidence/]
---

# Arbitrary File Read

## Purpose
Outcome-focused — demonstrate you can read arbitrary files on the
server via **any** technique (traversal, LFI, download param,
path-injection, API). Report the *outcome* once per root cause.

> **Overlap note:** This skill is a meta-skill. It does not introduce
> new payloads — it consolidates findings from `79`–`82`, `85`, `86`.
> Load it when you have **multiple** file-read findings and need to
> write them up consistently, OR when a client asks "can you read
> arbitrary files" (outcome, not technique).

## Cross-references
- `79-path-traversal` — orchestrator
- `80-directory-traversal` — traversal
- `81-local-file-inclusion` — include (read + exec)
- `85-insecure-file-download` — download endpoint
- `88-sensitive-file-exposure` — exposed files
- `86-zip-slip` — zip extraction

## When to Use
- After running `80` / `81` / `85` — you may have read files via
  multiple techniques.
- When a report needs "arbitrary file read" as a single outcome.
- When testing a download endpoint with `?file=` and multiple
  encodings.

## Preconditions & Signals
- Any endpoint that returns file content based on a param.
- Multiple techniques yield file content.
- File can be read even if the technique differs.

## Agent Workflow
1. **Identify all file-reading surfaces** — `get_sitemap` +
   `get_proxy_history`. Look for:
   - Download endpoints (`?file=`, `?download=`, `?doc=`, `?attachment=`)
   - Viewer / preview endpoints (`?view=`, `?preview=`)
   - Include endpoints (`?page=`, `?lang=`, `?template=`)
   - Static asset endpoints (`/static/`, `/assets/`, `/uploads/`)
   - Export endpoints (`?export=`, `?format=`)
   - Log viewers (authorized)
   - Backup download endpoints
2. **For each endpoint, test read techniques**:
   - **Traversal** → `80`
   - **Include (read source)** → `81`
   - **Download** → `85`
   - **Zip slip** → `86` (if extract + read)
   - **URL scheme** (`file://`, `data://`) → `81`/`82`
   - **Path in body** → request body `{"path": "../../etc/passwd"}`
   - **Header** → `X-File: ../../etc/passwd`
   - **Cookie** → `Cookie: file=../../etc/passwd`
3. **For each file you read**, record:
   - Technique used
   - Endpoint + param
   - File read
   - Evidence (request/response)
   - Impact category (PII, credentials, source, config, secrets)
4. **Consolidate findings** — one finding per root cause (not per
   payload). If both `80` and `81` read `/etc/passwd`, that's one
   "arbitrary file read" finding (with two techniques demonstrated).
   If `85` also reads `/etc/passwd`, same finding.
5. **Assess impact** — what file was read? Was it sensitive?
   - `/etc/passwd` → low impact (Linux user list)
   - `application.yml` → high (may contain DB creds)
   - `.env` → critical (secrets)
   - `/etc/shadow` → critical (hashes — do NOT dump fully; read
     first line only as proof)
   - `/proc/self/environ` → critical (env vars)
   - `~/.ssh/id_rsa` → critical (SSH private key — do NOT use)
   - Application source → high (logic / keys)
   - Customer data files → critical (PII)
6. **Confirm** — demonstrate read of `/etc/passwd` (or win.ini) plus
   one more sensitive file (safe canary).
7. **Evidence** — file content (redact if needed), request/response.
8. **Write `findings.json`** — consolidate with cross-reference to
   `poc/` files.

## Payload Library

This skill does not introduce new payloads. Instead, it references
canonical payloads from `80` (traversal), `81` (include), `85`
(download), `86` (zip). Use them.

**Minimal test set** (sufficient to confirm arbitrary file read)
```
../../../../etc/passwd
../../../../etc/hostname
../../../../etc/hosts
../../../../proc/self/environ
../../../../var/log/apache2/access.log
..\..\..\..\Windows\win.ini
```

**Canary files (safe to read)**
```
Linux:
  /etc/passwd          (user list — low sensitivity, canary)
  /etc/hostname        (machine name — canary)
  /etc/hosts           (host list — canary)
  /etc/issue           (distro banner)
  /proc/version        (kernel version)
  /proc/self/cmdline   (process cmdline)
  /proc/self/environ   (env vars — contains secrets, do NOT dump
                        in full; redact)

Windows:
  C:\Windows\win.ini                (canary)
  C:\Windows\System32\drivers\etc\hosts
  C:\Windows\System32\license.rtf
```

**Sensitive files (do NOT read in full — read first line only, redact)**
```
~/.ssh/id_rsa
~/.ssh/id_rsa.pub
/etc/shadow (Linux password hashes)
/etc/gshadow (group hashes)
application.yml / application.properties (may have DB creds)
.env / .env.production (secrets)
config.json / config.yaml
~/.aws/credentials (AWS keys)
~/.kube/config (k8s)
```

**Consolidation template for `findings.json`**
```json
{
  "finding_id": "AFR-001",
  "title": "Arbitrary File Read via path parameter",
  "endpoints": [
    {"url": "https://target/download?file=", "param": "file", "technique": "traversal"},
    {"url": "https://target/view?page=", "param": "page", "technique": "include"}
  ],
  "proof": [
    {"file": "/etc/passwd", "endpoint": "https://target/download?file=../../../../etc/passwd", "content_preview": "root:x:0:0:..."},
    {"file": "/etc/hostname", "endpoint": "https://target/download?file=../../../../etc/hostname", "content_preview": "web-prod-01"}
  ],
  "impact": "Arbitrary file read; source code, config, and secrets accessible",
  "cvss": 7.5
}
```

## Detection & Validation
| Signal | Meaning |
|---|---|
| `/etc/passwd` content returned | Arbitrary file read confirmed |
| `/etc/hostname` returned | Same, safer proof |
| `win.ini` returned (Windows) | Confirmed |
| Application source read (via `php://filter`) | Source disclosure |
| `.env` readable | Secrets disclosure |
| `/etc/shadow` readable (first line) | Critical |

## False Positives
- `/etc/passwd` returned but from client-side rendering (e.g., XSS
  reflection) — check it's actual file content (not the string
  rendered as text).
- Response is app's placeholder.
- WAF blocks.

## Burp MCP Hooks
- `get_proxy_history` to enumerate file-read endpoints.
- `send_http1_request` for each probe.
- `set_active_editor_contents` for Repeater.

## Reporting
One finding per root cause. Include:
- Multiple endpoints / techniques that yield read.
- Proof files (canary, redacted if sensitive).
- Impact classification (PII, source, secrets, creds).
- CVSS by file sensitivity.

## Remediation
- Allowlist filenames.
- Reject traversal sequences.
- Resolve path against base dir.
- Use file IDs, not paths.
- Restrict filesystem permissions (app user cannot read `/etc/shadow`).
- Encrypt secrets at rest.
- Use secret managers.
- Disable `php://filter`, `file://` if not needed.
- Log file-read events.

## Safety & Rules
- Authorized scope only.
- Read canary files only (`/etc/passwd` first line, `win.ini`,
  `hostname`).
- **Do not** read `/etc/shadow` in full. Read first line, redact.
- **Do not** read `~/.ssh/id_rsa` in full. Read first line, redact.
- **Do not** use secrets found (do not authenticate with them).
- Stop at proof of read.
- Log every request.

## References
- OWASP: "Path Traversal"
- CWE-22 / CWE-23 / CWE-200
- PortSwigger: "Path traversal"
- "Arbitrary File Read" case studies (HackerOne disclosures)

## Card

```markdown
---
skill: arbitrary-file-read
card: true
full: full/83-arbitrary-file-read.md
severity: high
---
# Arbitrary File Read — Card

## Purpose
Outcome-focused — consolidate arbitrary file read findings from any
technique (traversal, LFI, download).

## Load when
- After `80` / `81` / `85` — you have multiple read findings
- Client wants "can you read arbitrary files" as one outcome

## Signals
- Any file content returned via user-controlled param
- Multiple techniques read the same file

## Payloads
See `80` (traversal), `81` (LFI), `85` (download). Do not duplicate.

## MCP tools
`send_http1_request`, `set_active_editor_contents`.

## Confirmed when
- `/etc/passwd` or `win.ini` content returned
- Any canary file content returned

## Load full skill for
- Consolidation template (findings.json)
- Impact classification by file sensitivity
- Safe canary file list

## Cross-refs
- Traversal → `80` · LFI → `81` · Download → `85`
- Sensitive exposure → `88` · Zip slip → `86`
```