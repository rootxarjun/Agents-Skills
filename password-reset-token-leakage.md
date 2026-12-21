---
skill: password-reset-token-leakage
name: Password Reset Token Leakage Testing
version: 1.0.0
category: authentication
severity: high
owasp: [A07:2021, A01:2021]
cwe: [CWE-200, CWE-598, CWE-532]
tags: [vapt, auth, token, leakage]
mcp_tools: [send_http1_request, get_proxy_history, get_sitemap, send_burp_collaborator, get_burp_collaborator_interactions]
inputs: [target, reset_endpoint, test_email, test_user]
outputs: [findings.json, poc/, evidence/]
---

# Password Reset Token Leakage

## Purpose
Detect leakage of password reset tokens via Referer headers, logs,
client-side storage, URLs, third-party analytics, and open redirects.

## When to Use
- Reset link contains a token in the URL.
- Reset page loads third-party resources (analytics, fonts, pixels).
- Reset page has external links.
- Reset page stores token in localStorage/sessionStorage.
- Reset page makes XHR calls that include the token.
- Open redirect on the reset page.

## Preconditions & Signals
- Reset URL: `https://target/reset?token=<token>`
- Reset page loads external resources.
- Reset page includes links to external sites.
- `Referer` header sent to third parties with full URL.
- Token persisted in browser storage.
- Token in XHR to analytics endpoints.
- Token in browser history.

## Agent Workflow
1. **Trigger reset** for a test account; capture the reset link.
2. **Inspect the reset page**:
   - View source: list all external resources (scripts, images, fonts,
     analytics).
   - Check for `Referrer-Policy`.
   - Check `Content-Security-Policy` (does it allow external?).
3. **Capture requests from the reset page** in Burp (via browser through
   Burp proxy):
   - Which requests include the token? (URL, Referer, body)
   - Which go to third parties?
   - Any `Referer` with the full reset URL?
4. **Inspect client-side storage**:
   - `localStorage`, `sessionStorage`, cookies for the token.
   - IndexedDB.
5. **Check browser history** — token remains in history.
6. **Check open redirect / external link on reset page** — clicking it
   may leak `Referer`.
7. **Check analytics** — does the analytics script receive the URL?
8. **Check `X-Forwarded-*` / logs** — server logs may record token in URL.
9. **Check `POST` vs `GET`** — GET puts token in URL (leakable); POST
   with body may still leak via Referer if the page loads external
   resources.
10. **Evidence** — request log showing token leakage, storage dump,
    Referer evidence.

## Payload Library

**Inspect reset link**
```
https://target/reset?token=abc123...
https://target/reset?t=abc123...
https://target/reset#token=abc123...
```

**Referer leak probes**
```
Reset page loads: https://analytics.example.com/track.js
Check Referer header on that request: does it contain the reset URL?
```

**Referrer-Policy check**
```
Response headers: Referrer-Policy: no-referrer  (good)
                  Referrer-Policy: unsafe-url  (leaks full URL)
                  Referrer-Policy: strict-origin-when-cross-origin (leaks origin only — safe)
                  Referrer-Policy: absent (browser default — usually safe)
```

**LocalStorage / sessionStorage dump**
```javascript
// In browser console on reset page
localStorage; sessionStorage; document.cookie;
```

**IndexedDB dump**
```javascript
indexedDB.databases().then(console.log);
```

**XHR with token**
```
(Fetch/XHR from reset page that includes token in URL or body —
capture via Burp proxy)
```

**Open redirect on reset page**
```
https://target/reset?token=abc123&next=https://evil.example
(Click next -> Referer with token -> evil.example logs it)
```

**External link click**
```
<a href="https://help.example.com">Help</a>
(Click -> Referer with token if Referrer-Policy allows)
```

**Browser history**
```
Chrome: chrome://history
Firefox: about:history
```

**Third-party script leak**
```
<script src="https://third-party.example/analytics.js"></script>
(Does the script read location.href and send it?)
```

**CSP check**
```
Content-Security-Policy: ...  (does it allow third-party?)
```

**Cache leak**
```
GET reset page -> check Cache-Control, CDN caching
```

## Detection & Validation
| Signal | Meaning |
|---|---|
| Referer contains token to third party | Token leakage confirmed |
| Token in localStorage | Leakage via XSS/session hijack |
| Token in analytics XHR | Leakage confirmed |
| Token in browser history | Weak (low-impact) |
| Open redirect leaks Referer | Token leakage confirmed |
| Referrer-Policy: unsafe-url | Weak configuration |
| No Referrer-Policy + external resources | Likely leakage |

## False Positives
- External resource is same-origin (no leak).
- Referrer-Policy is `no-referrer` or `strict-origin-when-cross-origin`
  (safe).
- Token is POST-body only and page has no external resources (safe).
- Browser strips Referer on HTTPS→HTTP (usually).

## Burp MCP Hooks
- `get_proxy_history` to capture all requests from the reset page
  (you'll need to browse via Burp proxy).
- `send_http1_request` for manual checks.
- `send_burp_collaborator` for controlled external-resource simulation
  (e.g., a collaborator URL that the reset page loads — if you can
  control a resource; usually you inspect existing ones).
- `get_burp_collaborator_interactions` to confirm Referer leakage if you
  triggered it.

## Reporting
Reset endpoint, leakage channel (Referer, storage, XHR, redirect),
evidence (captured request showing token), impact (account takeover if
leaked token is valid), CVSS (high).

## Remediation
- Set `Referrer-Policy: no-referrer` or `strict-origin-when-cross-origin`
  on reset pages.
- Use POST for token submission; never PUT token in URL.
- Do not load third-party resources on reset pages.
- Do not store token in localStorage/sessionStorage.
- Bind token to session and user; short expiry; single-use.
- Avoid open redirects on reset pages.
- Do not log tokens.
- CSP with `default-src 'self'` on reset page.
- Avoid browser history persistence (use `history.replaceState` after
  reading token).

## Safety & Rules
- Authorized scope only.
- Test only with provided test accounts.
- Do not exfiltrate real user tokens.
- Do not use real user accounts for reset tests.
- Do not click external links that could compromise you.
- Clean up.
- Log every request.

## References
- OWASP ASVS V2.5.6
- CWE-200 / CWE-598 / CWE-532
- OWASP WSTG: "Testing for Password Reset"