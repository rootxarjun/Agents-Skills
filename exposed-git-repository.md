---
skill: exposed-git-repository
name: Exposed Git Repository Testing (Consolidator)
version: 1.0.0
category: misconfig
severity: high
owasp: [A05:2021]
cwe: [CWE-538, CWE-527]
tags: [vapt, git, disclosure, consolidator]
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Exposed Git Repository (Consolidator)

## Purpose
**Consolidator** — `88-sensitive-file-exposure` covers `.git/`
exposure. This is the taxonomy entry.

## Cross-refs
- `88-sensitive-file-exposure` — **primary**
- `108-exposed-configuration-files`

## When to Use
- Client asks ".git exposed?"
- After `88` finds `.git/` accessible.

## Workflow
1. **Probe `.git/` paths**:
   - `/.git/config`
   - `/.git/HEAD`
   - `/.git/index`
   - `/.git/logs/HEAD`
   - `/.git/refs/heads/master`
   - `/.git/refs/heads/main`
   - `/.git/packed-refs`
   - `/.git/COMMIT_EDITMSG`
   - `/.git/description`
2. **Confirm** — `/.git/config` contains:
   ```
   [core]
     repositoryformatversion = 0
     filemode = true
     bare = false
     logallrefupdates = true
   [remote "origin"]
     url = https://github.com/...
   ```
3. **Reconstruct repo** — if `.git/` exposed:
   ```
   git-dumper https://target/.git /tmp/repo
   git-dumper https://target/.git ./recovered
   ```
   (Dumps all refs, objects, commits.)
4. **Extract**:
   - Credentials / secrets in commits.
   - Source code.
   - Config files from history.
   - Deleted files.
5. **Report** — severity high (source + secrets + commit history).

## Detection
| Signal | Meaning |
|---|---|
| `/.git/config` 200 | Exposed git |
| `/.git/HEAD` 200 | Exposed git |
| `/.git/index` 200 | Full exposure |
| `/.git/` 403/404 | Denied / not present |
| `.git/config` returns HTML | SPA fallback — not git |

## Remediation
- Deny `.git/` at web server:
  ```nginx
  location ~ /\.git { deny all; }
  ```
  ```apache
  <DirectoryMatch "^\.git">
    Require all denied
  </DirectoryMatch>
  ```
- Deploy via `.gitignore` + deploy script that excludes `.git`.
- Rotate any secrets found in history.

## Card
```markdown
---
skill: exposed-git-repository
card: true
full: full/118-exposed-git-repository.md
severity: high
---
# Exposed Git Repository — Card

## Purpose
`.git/` directory publicly accessible. Cross-ref `88`.

## Load when
- Client asks ".git exposed?"

## Top probes
`/.git/config`, `/.git/HEAD`, `/.git/index`, `/.git/logs/HEAD`,
`/.git/refs/heads/master`

## Tools
`git-dumper https://target/.git ./recovered`

## Confirmed when
- `.git/config` returns git config content

## Cross-refs
- **88 sensitive files** (primary)
- 108 config files
```