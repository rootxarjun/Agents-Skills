---
skill: metadata-exposure
name: Metadata Exposure Testing
version: 1.0.0
category: misconfig
severity: low-medium
owasp: [A05:2021]
cwe: [CWE-200]
tags: [vapt, disclosure, metadata, exif]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Metadata Exposure

## Purpose
Detect files with sensitive metadata — EXIF (images), Office metadata
(authors, usernames), PDF metadata, `.DS_Store`, `Thumbs.db`.

## Cross-refs
- `88-sensitive-file-exposure` (file discovery)
- `75-unrestricted-file-upload` (uploaded files metadata)
- `112-version-disclosure` (metadata version)

## Workflow
1. **Image upload endpoints** → download uploaded image → extract
   EXIF.
   - `exiftool image.jpg`
   - GPS coordinates, camera serial, software version, author.
2. **Downloadable docs** (PDF, DOCX, XLSX, PPTX) →
   - `exiftool document.pdf`
   - Author, company, software, revision history.
   - Office: `docProps/core.xml`, `docProps/app.xml` (author, last
     modified by, company).
3. **`.DS_Store`** — macOS file listing.
   - `/.DS_Store`, `/uploads/.DS_Store`, `/static/.DS_Store`.
   - Parse with `dsstore` or `strings` — reveals filenames.
4. **`Thumbs.db`** — Windows thumbnails.
5. **Source maps** — cross-ref `134` (metadata about original source).
6. **Public uploads** — images uploaded by users may retain EXIF
   with personal data → privacy issue.
7. **Report** — low severity (privacy), medium if GPS / PII in
   customer-uploaded files.

## Payload Library

**EXIF extraction**
```bash
exiftool uploaded-image.jpg
exiftool -a -G1 uploaded-image.jpg   # verbose with groups
```

**GPS extraction**
```bash
exiftool -GPS* uploaded-image.jpg
```

**Office metadata**
```bash
exiftool document.docx
unzip -p document.docx docProps/core.xml
unzip -p document.docx docProps/app.xml
```

**PDF metadata**
```bash
exiftool document.pdf
pdfinfo document.pdf
```

**`.DS_Store` parse**
```bash
curl https://target/.DS_Store -o ds_store
dsstore ds_store  # or strings
```

**`.DS_Store` probe**
```
GET /.DS_Store HTTP/1.1
GET /uploads/.DS_Store
GET /static/.DS_Store
GET /assets/.DS_Store
GET /files/.DS_Store
```

**`Thumbs.db` probe**
```
GET /Thumbs.db
GET /uploads/Thumbs.db
```

**Image metadata strip check** — upload image → download → exiftool:
- If EXIF stripped → good (application strips metadata).
- If EXIF preserved → privacy issue for user data.

## Detection
| Signal | Meaning |
|---|---|
| EXIF with GPS | Privacy leak |
| EXIF with author / software | Info leak |
| PDF metadata with author | Info leak |
| Office metadata with username | Info leak |
| `.DS_Store` 200 | File listing leak |
| `Thumbs.db` 200 | File listing leak |
| Metadata stripped by app | Good |

## Remediation
- Strip EXIF on upload (`exiftool -all=`, ImageMagick
  `-strip`).
- Strip metadata from office docs (or don't generate from templates).
- Deny `.DS_Store`, `Thumbs.db` at server.
- Do not include author / company metadata in public files.
- Use `.gitignore` to exclude from git.

## Card
```markdown
---
skill: metadata-exposure
card: true
full: full/136-metadata-exposure.md
severity: low-medium
---
# Metadata Exposure — Card

## Purpose
EXIF, Office, PDF metadata; `.DS_Store`; `Thumbs.db`.

## Load when
- Image / document upload or download
- Static directory discovered

## Top probes
| File | Tool |
|---|---|
| JPEG EXIF | `exiftool image.jpg` |
| PDF | `exiftool document.pdf` |
| DOCX | `unzip -p doc.docx docProps/core.xml` |
| `.DS_Store` | `curl /.DS_Store` + `strings` |
| `Thumbs.db` | `curl /Thumbs.db` |

## Confirmed when
- GPS / author / username / internal path in metadata
- `.DS_Store` / `Thumbs.db` 200 with content

## Cross-refs
- 88 files · 75 upload · 112 version
```