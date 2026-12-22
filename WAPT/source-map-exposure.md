---
skill: source-map-exposure
name: Source Map Exposure Testing (Consolidator)
version: 1.0.0
category: misconfig
severity: medium
owasp: [A05:2021]
cwe: [CWE-540, CWE-200]
tags: [vapt, disclosure, source-map, consolidator]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Source Map Exposure (Consolidator)

## Purpose
**Consolidator** — `88-sensitive-file-exposure` covers general source
disclosure; `117-source-code-disclosure` covers source code. This is
the `.map`-specific taxonomy entry.

## Cross-refs
- `88-sensitive-file-exposure` — **primary**
- `117-source-code-disclosure` — broader source
- `127-api-key-exposure` (source maps may have keys)

## Workflow
1. **Find `.map` files**:
   - `app.js.map`, `main.js.map`, `bundle.js.map`
   - `main.css.map`, `styles.css.map`
   - `<script src="...">` → check `...js.map`
   - `//# sourceMappingURL=...` comment at end of JS file
2. **Fetch** — `GET /static/js/main.js.map`.
3. **Parse** — JSON with `sources` array, `sourcesContent` (original
   source), `mappings`.
4. **Extract**:
   - Original source (readable, not minified).
   - Source paths (`src/components/UserForm.tsx`).
   - Comments (may include TODOs, internal URLs).
   - Hardcoded secrets / API keys (cross-ref `127`).
   - Internal API paths (cross-ref `132`).
5. **Report** — medium severity (source exposure).
6. **Chain** — original source reveals routes, security-relevant logic,
   hardcoded secrets.

## Detection patterns
```bash
# Probe .map files
curl https://target/static/js/main.js.map
curl https://target/static/js/app.1234.js.map
curl https://target/assets/bundle.js.map
```

**Source map signals**
- JSON with `version`, `sources`, `sourcesContent`, `mappings`.
- `//# sourceMappingURL=main.js.map` in JS.
- `Content-Type: application/json` for `.map` URL.

**Extract secrets from source map**
```bash
curl https://target/app.js.map | jq -r '.sourcesContent[]'
```

## Detection
| Signal | Meaning |
|---|---|
| `.map` returns 200 with JSON | Source map exposed |
| `sourcesContent` present | Original source exposed |
| `//# sourceMappingURL` present | Source map reference |
| `.map` returns 404 | Not exposed |
| `Content-Type: application/octet-stream` | May still be map |

## Remediation
- Disable source map generation in production (`devtool: false` in
  webpack; `build.sourcemap: false` in Vite).
- If maps needed for debugging, restrict access (auth, internal
  network, upload to Sentry instead of serving).
- Remove `//# sourceMappingURL` comment in production.
- Delete `.map` files from production builds.

## Card
```markdown
---
skill: source-map-exposure
card: true
full: full/134-source-map-exposure.md
severity: medium
---
# Source Map Exposure — Card

## Purpose
`.js.map` / `.css.map` files accessible → original source.

## Load when
- JS/CSS URLs discovered
- `//# sourceMappingURL=` in JS
- `.map` file probe

## Quick test
```bash
curl https://target/static/js/main.js.map
curl https://target/app.js.map
```

## Confirmed when
- `.map` 200 with JSON containing `sourcesContent`
- Original source readable

## Cross-refs
- **88 sensitive files** · **117 source code**
- 127 API keys (may be in source)
```