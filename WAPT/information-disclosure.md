---
skill: information-disclosure
name: Information Disclosure Testing (Orchestrator)
version: 1.0.0
category: misconfig
severity: medium
owasp: [A01:2021, A05:2021]
cwe: [CWE-200]
tags: [vapt, disclosure, information, orchestrator]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Information Disclosure (Orchestrator)

## Purpose
Orchestrator — maps information-disclosure surfaces across the target
and dispatches to specialists.

## Cross-refs
- `104-verbose-error-messages`
- `105-debug-mode-enabled`
- `106-directory-listing-enabled`
- `112-version-disclosure`
- `116-technology-stack-disclosure`
- `117-source-code-disclosure`
- `118-exposed-git-repository`
- `119-exposed-environment-files`
- `108-exposed-configuration-files` · `109-exposed-backup-files`
- `87-insecure-file-permissions` · `88-sensitive-file-exposure`
- `56-forced-browsing`

## When to Use
- Client asks "information disclosure?"
- General recon phase of an assessment.

## Workflow
1. **Collect all response headers + bodies** via `get_proxy_history`
   + `get_sitemap`.
2. **Dispatch**:
   - Version strings → `112`
   - Tech stack (framework, language, server) → `116`
   - Stack traces / SQL / errors → `104`, `105`
   - Directory listings → `106`
   - Config files → `108`
   - Backup files → `109`
   - Git repos → `118`
   - `.env` files → `119`
   - Source code → `117`
   - Admin panels → `107`
   - Default endpoints → `110`
3. **Consolidate** — one finding per disclosed item class.
4. **Severity**:
   - Low: version, tech stack, admin path.
   - Medium: stack trace, directory listing, source code leak.
   - High: config file, backup, git, `.env`.
   - Critical: secrets in disclosed files.

## Detection
| Signal | Meaning |
|---|---|
| Any of the specialist findings | Information disclosure |
| Multiple low-severity leaks | Combined finding |

## Remediation
- Per specialist skill.
- General: deny-by-default error pages, strip version headers,
  exclude sensitive files from webroot, disable debug.

## Card
```markdown
---
skill: information-disclosure
card: true
full: full/115-information-disclosure.md
severity: medium
---
# Information Disclosure — Card

## Purpose
Orchestrator for all disclosure findings.

## Load when
- Client asks "information disclosure?"
- General recon phase

## Dispatch
| Found | Skill |
|---|---|
| Version in headers | 112 |
| Tech stack | 116 |
| Stack trace | 104 |
| Debug endpoint | 105 |
| Directory listing | 106 |
| Config file | 108 |
| Backup file | 109 |
| Git repo | 118 |
| .env file | 119 |
| Source code | 117 |
| Admin panel | 107 |

## MCP tools
`get_proxy_history`, `send_http1_request`, `get_sitemap`.

## Cross-refs
- All 104–119, 87, 88
```