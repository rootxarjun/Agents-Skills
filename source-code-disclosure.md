---
skill: source-code-disclosure
name: Source Code Disclosure (Consolidator)
version: 1.0.0
category: misconfig
severity: high
owasp: [A05:2021]
cwe: [CWE-538, CWE-540]
tags: [vapt, source, disclosure, consolidator]
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Source Code Disclosure (Consolidator)

## Purpose
**Consolidator** — `88-sensitive-file-exposure` has exhaustive list.
This is the taxonomy entry for source code exposure.

## Cross-refs
- `88-sensitive-file-exposure` — **primary**
- `108-exposed-configuration-files`
- `81-local-file-inclusion` (php://filter source read)
- `41-code-injection` · `40-expression-language-injection` (source
  triggers new findings)

## When to Use
- Server returns source instead of executing it.
- Source maps (`.js.map`) present.
- `.bak` files.
- `php://filter` LFI.

## Workflow
1. **Load `88`** for full probe list.
2. **Quick source probes**:
   - `/index.php.bak`, `/index.php.old`, `/index.php~`, `/index.php.swp`
   - `/app.py.bak`, `/main.py.bak`
   - `/static/js/main.js.map` — source maps
   - `/php://filter/convert.base64-encode/resource=index.php` (via LFI)
3. **Confirm** — content shows source (not rendered HTML).
4. **Assess** — what's in source?
   - Credentials / API keys (critical).
   - Comments with secrets.
   - Vulnerable code (chains to new findings).
   - Business logic.
5. **Report** — one finding per source-exposure surface.

## Detection
| Signal | Meaning |
|---|---|
| Source returned instead of executed | Source disclosure |
| `.js.map` returned | Source map exposure |
| `.bak` file | Source backup |
| `php://filter` → base64 | Source read via LFI |

## Remediation
- Deny `.bak`, `.old`, `.map`, `~`, `.swp` at web server.
- Configure server to execute `.php` on all paths.
- Disable source map generation in production, or serve only to
  authorized internal.
- Remove backups from production.
- Restrict `php://filter` via `open_basedir`.

## Card
```markdown
---
skill: source-code-disclosure
card: true
full: full/117-source-code-disclosure.md
severity: high
---
# Source Code Disclosure — Card

## Purpose
Source code exposed instead of executed. Cross-ref `88`.

## Load when
- Server returns raw source
- `.bak`, `.map`, `~` files

## Top probes
`index.php.bak`, `.js.map`, `php://filter/convert.base64-encode/resource=index.php`

## Confirmed when
- Source content in response

## Cross-refs
- **88 sensitive files** (primary)
- 81 LFI · 40 EL · 41 code injection
```