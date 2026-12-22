---
skill: directory-listing-enabled
name: Directory Listing Enabled Testing
version: 1.0.0
category: misconfig
severity: low-medium
owasp: [A05:2021]
cwe: [CWE-548, CWE-200]
tags: [vapt, misconfig, directory-listing]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints, dirs_to_test]
outputs: [findings.json, evidence/]
---
# Directory Listing Enabled

## Purpose
Detect web servers returning directory indexes (`Index of /path`).

## Cross-refs
- `87-insecure-file-permissions` (permissions & listing)
- `56-forced-browsing` (discovery)
- `88-sensitive-file-exposure` (files inside)

## When to Use
Any directory served statically. Common paths: `/uploads/`,
`/files/`, `/static/`, `/assets/`, `/backup/`, `/logs/`,
`/uploads/users/`, `/public/`.

## Workflow
1. Enumerate directories via `get_proxy_history` + `get_sitemap`.
2. Send `GET /uploads/` (with trailing slash).
3. Look for `Index of /uploads`, `Directory listing for`,
   `<title>Index of`, `<pre>...</pre>` file list.
4. Also test `GET /uploads` (no trailing slash) — may 301→`/uploads/`.
5. **Query variations** — some servers bypass listing restriction:
   ```
   /uploads/
   /uploads
   /uploads?
   /uploads?x=1
   /uploads#x
   /uploads/.
   /uploads/..
   /uploads/./file
   /uploads//file
   ```
6. **If found**, cross-ref `88-sensitive-file-exposure` — what files
   are exposed?
7. **Test upload dir** — does listing of uploads show other users'
   files?

## Payload Library
```
GET /uploads/ HTTP/1.1
GET /files/ HTTP/1.1
GET /static/ HTTP/1.1
GET /assets/ HTTP/1.1
GET /backup/ HTTP/1.1
GET /logs/ HTTP/1.1
GET /uploads/users/ HTTP/1.1
GET /admin/uploads/ HTTP/1.1
GET /private/ HTTP/1.1
GET /uploads/users/ HTTP/1.1
```

**Apache detection patterns**
```
<title>Index of /uploads</title>
<h1>Index of /uploads</h1>
<pre><a href="...">...</a></pre>
```

**nginx detection patterns**
```
<html><head><title>Index of /uploads</title>
<a href="file.txt">file.txt</a>
```

**IIS detection patterns**
```
<html><head><title>localhost - /uploads/</title>
<A HREF="/uploads/file.txt">file.txt</A>
```

**Weak bypass**
```
/uploads/.htaccess (if exists and 403 → listing still on for other files)
/uploads/. (dot)
/uploads/../
/uploads/;/
/uploads/%
/uploads/%2e/
/uploads/%2e%2e/
```

## Detection
| Signal | Meaning |
|---|---|
| `Index of /path` | Listing enabled |
| `<pre>` with file list | Listing enabled |
| `Directory listing for` | Listing enabled |
| 403 / 404 | Listing blocked |
| 200 with app's 404 page | Not listing |

## Remediation
- Disable listing in server config:
  - Apache: `Options -Indexes` in `.htaccess` or vhost.
  - nginx: `autoindex off;`.
  - IIS: disable directory browsing.
- Add index file (`index.html`, `index.php`) in each dir.
- Store uploads outside webroot.
- Set correct permissions (see `87`).

## Card
```markdown
---
skill: directory-listing-enabled
card: true
full: full/106-directory-listing-enabled.md
severity: low-medium
---
# Directory Listing Enabled — Card

## Purpose
Web server returns directory indexes.

## Load when
- Static directories served
- `/uploads/`, `/files/`, `/static/`, `/logs/`

## Signals
- `Index of /path` in body
- `<pre>` file list
- `Directory listing for`

## Quick test
```
GET /uploads/ → 200 with list?
GET /uploads  → 301 to /uploads/?
GET /uploads?. → 200 with list?
```

## Confirmed when
- 200 with `Index of` or file list

## MCP tools
`send_http1_request`, `get_proxy_history`, `get_sitemap`.

## Cross-refs
- 87 permissions · 88 sensitive files
- 56 forced browsing
```