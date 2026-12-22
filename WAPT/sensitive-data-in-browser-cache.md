---
skill: sensitive-data-in-browser-cache
name: Sensitive Data in Browser Cache Testing
version: 1.0.0
category: misconfig
severity: medium
owasp: [A05:2021]
cwe: [CWE-525, CWE-200]
tags: [vapt, cache, browser, back-button]
mcp_tools: [send_http1_request, get_proxy_history]
inputs: [target, endpoints]
outputs: [findings.json, evidence/]
---
# Sensitive Data in Browser Cache

## Purpose
Detect sensitive content cached by the browser — visible after logout
via back-button, browser history, or local storage.

## Cross-refs
- `124-improper-cache-control` (orchestrator)
- `49-improper-logout` (back-button)
- `73-insecure-token-storage` (localStorage)

## When to Use
- Any authenticated page.
- Any page with PII (account, payment, orders).
- Any page with logout button.

## Workflow
1. **Login**, navigate to sensitive page (account settings, orders,
   payment, PII).
2. **Logout**.
3. **Browser back** → is page still rendered?
4. **Check cache headers**:
   - `Cache-Control: no-store` → not cached (good).
   - `Cache-Control: private, max-age=...` → cached in browser.
   - `Cache-Control: no-cache, must-revalidate` → revalidated.
   - Absent → likely cached.
5. **Check `Pragma: no-cache`** (legacy) — helps old browsers.
6. **Check localStorage / sessionStorage** — sensitive data left?
   (cross-ref `73`).
7. **Check IndexedDB** — caching of user data (PWA).
8. **Check Service Worker cache** — PWA caches.
9. **Test shared device**: logout → new user logs in → back-button
   → sees previous user's data?
10. **Test browser history**: sensitive data in URL? (cross-ref `63`.)
11. **Report** — one finding per cache artifact.

## Payload Library

**Cache-control capture**
```http
GET /account HTTP/1.1
Host: target
Cookie: session=<session>
```
Response headers:
```
Cache-Control: private, max-age=3600
```

**Back-button test**
```
1. Login → /account → capture
2. Logout
3. Browser back → does /account render?
```

**localStorage dump (after logout)**
```javascript
localStorage
sessionStorage
document.cookie
```

**IndexedDB dump**
```javascript
indexedDB.databases().then(console.log);
```

**Service Worker cache**
```javascript
caches.keys().then(ns => ns.forEach(n => caches.open(n).then(c =>
  c.matchAll().then(rs => console.log(rs))
)));
```

**Chrome history**
```
chrome://history
```
(Sensitive URLs in history.)

**Firefox history**
```
about:history
```

**Browser cache**
```
chrome://cache (deprecated)
```
(Modern Chrome: no simple view.)

**Playwright back-button test**
```javascript
await page.goto('/login');
await page.fill('input[name=user]', user);
await page.fill('input[name=pass]', pass);
await page.click('button[type=submit]');
await page.goto('/account');
const content = await page.content();
await page.click('button#logout');
await page.goBack();
const afterBack = await page.content();
// Compare: is `content` visible in `afterBack`?
```

**Cookie persistence check**
```
After logout:
  document.cookie — is session still present?
  (Should be cleared.)
```

**Playwright storage check**
```javascript
await page.evaluate(() => ({
  cookies: document.cookie,
  localStorage: {...localStorage},
  sessionStorage: {...sessionStorage}
}));
```

## Detection
| Signal | Meaning |
|---|---|
| Back-button shows auth page | Browser cache |
| `Cache-Control` weak | Cache risk |
| localStorage has PII after logout | Data persists |
| IndexedDB has PII | PWA cache |
| Service Worker cached PII | PWA cache |
| History has sensitive URLs | History leak |
| Cache cleared on logout | Good |

## False Positives
- Back-button shows empty template (data not loaded) — not a leak.
- Cache-Control absent but page renders with `text/html` — still
  cached.
- `no-cache, must-revalidate` → cache revalidates, may still show
  content briefly.
- Local storage has only preference (theme) — low.
- WAF blocks.

## Remediation
- `Cache-Control: no-store` on all sensitive pages.
- `Pragma: no-cache` (legacy).
- Clear localStorage / sessionStorage on logout.
- Clear Service Worker caches on logout.
- Invalidate session cookie on logout (see `49`).
- Redirect to login on back-button (via JS `pageshow` event
  `event.persisted`).
- SameSite cookies.
- Consider `SameSite=Strict` (see `68`).
- Delete data from browser on logout (JS cleanup).
- Do not put PII in URL.

## Card
```markdown
---
skill: sensitive-data-in-browser-cache
card: true
full: full/125-sensitive-data-in-browser-cache.md
severity: medium
---
# Sensitive Data in Browser Cache — Card

## Purpose
Authenticated data visible after logout via back-button / history /
storage.

## Load when
- Any authenticated page
- Any page with PII
- Logout test

## Quick test
1. Login → navigate to /account
2. Logout
3. Browser back → auth page visible?

## Signals
- `Cache-Control: no-store` absent
- localStorage / sessionStorage / IndexedDB / SW cache has data
- History shows sensitive URLs

## Confirmed when
- Back-button renders auth page
- Storage contains PII after logout

## Cross-refs
- 124 cache control · 49 logout · 73 token storage
```