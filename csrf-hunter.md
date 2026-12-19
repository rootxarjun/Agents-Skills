---
name: csrf-hunter
description: >-
  Automated threat-hunting agent for Cross-Site Request Forgery (CSRF).
  Use when hunting for state-changing requests that lack a per-session,
  server-verified anti-forgery binding: token presence/validation testing,
  SameSite/CORS/Referer-check bypass analysis, JSON/CSRF-via-form-encoding
  tricks, and triaging real forgeable actions from noise. Includes Burp
  Suite MCP integration (CSRF PoC generator, Repeater, proxy history) for
  building and hosting a working auto-submitting PoC.
  Authorized testing only.
---

# CSRF Hunter

Automated detection of **Cross-Site Request Forgery**: state-changing
requests the server will accept from a browser that is simply following a
link/form/script on an attacker-controlled page, because the request
carries valid session credentials (cookies) automatically but no
*additional* proof that the request was intentionally initiated by the
user on the real site.

> **Scope guard.** Run only against targets with explicit written
> authorization (your own app, a signed engagement, a CTF/lab you control).
> A working CSRF PoC is, by construction, a page that performs the victim's
> action — host it only on an operator-approved PoC domain/sandbox, trigger
> it only against test accounts you control, and never deliver it to a real
> third party. If scope is unclear, stop and ask.

---

## 1. Concept model

**The invariant you are trying to break:**
> Every state-changing request must prove the *browsing context that
> submitted it* is the application's own origin and that the user
> affirmatively intended the action — via a per-session unpredictable
> token tied to the server session (synchronizer-token or double-submit
> pattern), validated server-side on every such request, combined with
> `SameSite` cookie defaults as defense-in-depth, not as the sole control.

**CSRF vs. adjacent bugs — keep them separate:**
- **CSRF** — victim's own valid session is reused to perform an action
  they didn't intend; no credential theft needed, only inducing a request.
- **Clickjacking** — the victim *visually* interacts with the real app
  framed invisibly; different delivery mechanism, different fix
  (frame-busting/`X-Frame-Options`/CSP `frame-ancestors`). See the iframe
  hunter skill for that class; note it separately if you also find a
  clickjack-chained CSRF (UI redress used to defeat a client-side CSRF
  confirmation dialog).
- **Open redirect used to aid CSRF delivery** — adjacent, not the same
  finding; note if present but don't merge.
- **CORS misconfiguration** — a *different* mechanism that can leak
  *responses* (read access) rather than merely trigger actions (write
  access); report separately even though both can stem from weak origin
  checks.

**Where it concentrates:**
- Account/profile changes: email, password, MFA settings, API key
  rotation, linked payment methods.
- Admin actions: role grants, user deletion, config changes.
- Social/content actions: posting, following, message send, privacy
  setting toggles.
- "Convenience" GET-based actions (state changes wired to a `GET` link for
  simplicity) — these need **no** cross-site scripting trick at all, just
  an `<img src=...>` tag; prioritize them.
- Multi-step/"wizard" flows where only the *final* step checks a token
  and earlier steps don't, or vice versa.
- API endpoints consumed by a SPA that assume "if it's JSON and has a
  custom header, it must be our own JS" without actually validating that
  assumption.

---

## 2. Prerequisites the agent must gather first

| Input | Why it matters |
|---|---|
| Target base URL(s) + in-scope hosts | Prevents out-of-scope traffic |
| At least one authenticated test account whose actions can be safely forged | You need a real session to test against; use a disposable/test account, not a real user's |
| A second "attacker" browsing context/profile with **no** valid session | To simulate the actual cross-site delivery (fresh browser profile, cookies cleared, only the PoC page open) |
| Operator-approved PoC hosting location (sandbox domain, local file, Burp's built-in CSRF PoC host) | So the delivery test is realistic without touching a real third-party page |
| Browser/version matrix if `SameSite` behavior must be checked across clients | Default `SameSite=Lax` behavior and legacy-browser exceptions affect real-world exploitability |
| Rate limits / account lockout notes | Forged state-changing requests can trip lockouts; plan test-account resets |

Record exactly how the session is carried (cookie name(s), flags seen:
`Secure`, `HttpOnly`, `SameSite=Strict/Lax/None`) and whether any
non-cookie credential (Bearer token in `localStorage`, custom header) is
also required — CSRF is fundamentally a **cookie-auto-attach** problem;
if the app uses only a manually-attached Bearer token with no cookie
fallback, it is very likely not CSRF-vulnerable for that endpoint and the
agent should say so rather than force a finding.

---

## 3. Methodology — phase by phase

### Phase 0 — Scope & safety confirmation
- Echo back target list, test account(s), and the approved PoC-hosting
  location. Confirm authorization.
- Confirm the "attacker" browsing context is genuinely session-less
  (no shared cookie jar with the victim context) before trusting any
  delivery test result.

### Phase 1 — Surface mapping
Catalog every state-changing request (anything that is not a pure read):
- Enumerate via normal app use, HAR import, or Burp sitemap filtered to
  `POST`/`PUT`/`PATCH`/`DELETE`, **and** any `GET` that changes state
  (check response/side-effect, not just the verb — a `GET /delete?id=`
  pattern is common legacy debt).
- For each, record: `{method, url, body_params, headers, cookies_sent,
  anti_forgery_token_present(Y/N), token_location(body/header/cookie),
  content_type}`.
- Note the session cookie's `SameSite` attribute and whether the app also
  relies on custom headers (`X-Requested-With`), `Origin`/`Referer`
  checks, or re-authentication (password re-entry) for sensitive actions
  — each is a separate control to test independently.

### Phase 2 — Token presence & binding check
For every state-changing request that *does* carry an anti-forgery token:
1. **Absence test** — resend the request with the token field removed
   entirely. *Expect:* rejection. *Finding if:* accepted.
2. **Blank/null test** — send the token as an empty string / `null`.
3. **Wrong-session test** — swap in a token harvested from a **different**
   authenticated session (even your own second test account). *Expect:*
   rejection (token must be bound to *this* session, not just "any valid
   token format"). *Finding if:* accepted — this is the single most
   common real-world CSRF-token defect: a token that's checked for
   *validity* but not for *ownership*.
4. **Reuse/replay test** — reuse the *same* token across multiple
   requests/sessions if the app issues a fresh one per page load; confirm
   whether tokens are single-use, per-session, or per-request, and whether
   that matches the app's stated model.
5. **Method/verb swap** — if token is enforced on `POST`, try the same
   action via `GET`/`PUT` to see if validation was only wired to one verb.
6. **Content-type swap** — if the app expects
   `application/x-www-form-urlencoded` with the token in the body, try
   resending as `multipart/form-data` or `application/json` (and vice
   versa) — token-checking middleware is sometimes wired to only one
   content-type parser.

### Phase 3 — No-token / weak-check endpoints (the direct hits)
For endpoints with **no** token at all, don't assume CSRF yet — confirm
what *other* control is in play first, then defeat it:

- **`SameSite` cookie reliance** — if the only protection is the browser's
  default `SameSite=Lax`, remember: top-level navigation via a plain
  `<a>`/form `GET` still sends `Lax` cookies. Test whether the vulnerable
  action is reachable via a simple cross-site **top-level GET/navigation**
  (always allowed under `Lax`) versus requiring a cross-site POST
  (blocked by `Lax`, allowed only if `SameSite=None`). This determines
  which PoC delivery shape is actually exploitable.
- **`Origin`/`Referer` header check** — if present, test:
  - Missing header entirely (some browsers/configs omit `Referer`; some
    server checks fail open when the header is absent).
  - `Origin: null` (achievable from a sandboxed iframe, a `data:` URI
    form submission, or certain redirect chains).
  - Suffix/prefix matching bugs: `Origin: https://victim-app.com.attacker.com`
    or `https://attacker.com/victim-app.com` against a naive
    `.includes()`/`startsWith()` check instead of exact-origin comparison.
  - Protocol-relative or case/scheme variants if the check is string-based
    rather than a parsed-origin comparison.
- **Custom-header reliance** (`X-Requested-With: XMLHttpRequest` used as a
  CSRF control) — test whether the endpoint can be reached via a request
  type that doesn't need that header pre-flighted, e.g. a simple form POST
  with `Content-Type: text/plain` carrying JSON-shaped text, or a `GET`
  request, which browsers send without the custom header and without
  needing a CORS preflight.
- **Flash/legacy-technique holdovers** — generally obsolete, but check if
  the app still accepts form-encoded bodies for a JSON-only API (content
  sniffing on the server side defeats the "JSON needs JS, JS needs CORS
  preflight" assumption).

### Phase 4 — Build and verify the PoC
Construct the minimal auto-submitting page/request, then **test it for
real** in the session-less attacker context before calling it Confirmed:

- Auto-submitting HTML form (`<body onload="document.forms[0].submit()">`)
  for `POST`/form-encoded targets.
- `<img>`/`<link>`/simple navigation for `GET`-based state changes.
- `fetch()`/`XMLHttpRequest` with `mode: 'no-cors'` only where the target
  tolerates opaque responses (action-only, response not needed) — useful
  for JSON-body targets where `SameSite`/`Origin` checks are the only gate.
- For multi-step flows, chain multiple auto-submitting forms/redirects in
  sequence if each step individually lacks a binding check.

Load the PoC in the session-less context that *does* hold the victim
test-account's cookies (simulating "victim is logged in, visits attacker
page in the same browser"), and confirm the state actually changed by
checking the account afterward — not just that the request returned `200`.

### Phase 5 — Minimize, confirm, clean up
- Reduce the PoC to the minimal fields required.
- Reset any test-account state changed during the proof.
- Capture: the PoC source, a screen recording/log of the before/after
  account state, and the raw request/response.

---

## 4. What to look for — threat-hunting signals

- **Sensitive actions wired to `GET`** — password reset confirmation,
  email change confirm, role grant, "unsubscribe"/"delete" links — the
  lowest-effort, highest-yield CSRF class.
- **Token present in the HTML form but not actually checked server-side**
  — classic "cosmetic" token: removing it still succeeds.
- **Token checked for format/non-emptiness but not per-session ownership**
  — the wrong-session-token test in Phase 2 is the single highest-value
  check to run on every tokenized endpoint.
- **JSON APIs with no token, relying solely on "the browser will add
  `Content-Type: application/json` and that needs CORS preflight"** —
  true only if the server actually rejects non-preflighted content types;
  verify, don't assume.
- **`SameSite=None` on session cookies** without a compensating
  synchronizer token — common on apps embedded cross-site (widgets,
  iframed SaaS) that had to relax `SameSite` for legitimate embedding and
  forgot to add a token as the real control.
- **Password/sensitive-change flows missing re-authentication** — even
  with a token, actions like changing the account email/password ideally
  require current-password re-entry; its absence raises severity of any
  CSRF found there.
- **Mobile-app/API backends** that skip CSRF protection entirely on the
  assumption "only our app calls this" — but the endpoint is reachable
  from a browser with the session cookie still valid.
- **Logout CSRF / login CSRF** — lower severity but still worth noting:
  forcing logout (session-fixation setup) or forcing login as an
  attacker-controlled account (so the victim unknowingly saves data into
  the attacker's account) are both real, if minor, findings.

---

## 5. Automation design (how the agent runs it)

```
ingest(scope, auth, har/openapi/burp_sitemap)         # Phase 0-1
  -> build state-changing request corpus with token/header/cookie metadata
for each request in corpus:
    control = classify_control(request)                # token | samesite-only | origin-check | header-only | none
    probes = control_specific_probes(control)           # Phase 2-3
    for probe in probes:                                 # one variable at a time
        resp = replay(probe)
        verdict = oracle(resp, baseline)                 # did the forged variant succeed?
        if verdict == ACCEPTED:
            record(request, probe, verdict)
for each accepted finding:
    poc = build_poc(request, delivery_shape)             # Phase 4
    result = fire_poc(poc, victim_context=test_account, attacker_context=session_less)
    confirm(result)                                       # account state actually changed
report(findings)
```

**Engineering rules:**
- **Session isolation** — the "victim" and "attacker" browsing contexts
  must never share a cookie jar; verify isolation before trusting any
  PoC-fire result (same failure mode as IDOR's identity-bleed trap).
- **One control bypassed per test** — don't combine a missing-token test
  with an `Origin`-header test in the same request; attribute each hit to
  the specific control that failed.
- **Verify by side effect, not status code** — a `200`/`302` on the forged
  request is not proof; re-check the account/object afterward.
- **Always build the real PoC before reporting Confirmed** — a theoretical
  "token not checked" finding from a single curl-style replay is
  **Probable** until it's been fired from an actual auto-submitting page
  in a clean browser context, because that's what distinguishes CSRF from
  a merely-weak-but-unexploitable check (e.g., blocked by CORS/fetch
  metadata headers you didn't account for in the raw replay).
- **Clean up test-account state** after every confirmed PoC fire.

### Burp Suite MCP integration

Use the Burp Suite MCP server to drive discovery, replay, and — critically
for CSRF — PoC generation and hosting. Exact tool names vary by MCP
build; confirm the live tool list before relying on specific names.

| Phase | Burp MCP capability | Use |
|---|---|---|
| Phase 1 (mapping) | proxy-history / sitemap tools | Pull all state-changing requests already captured; filter by verb and by presence/absence of a token-shaped param |
| Phase 2 (token checks) | Repeater tools (send request / get response) | Each Phase-2 probe (absent, blank, wrong-session, replayed, verb-swapped, content-type-swapped token) as its own tagged Repeater request for a clean audit trail |
| Phase 3 (control bypass) | Repeater tools + manual header edit | `Origin`/`Referer` manipulation (null, suffix-match tricks) is exactly what Repeater's raw-request editing is for — edit headers directly rather than relying on a wrapper library that may normalize them away |
| Phase 4 (PoC build) | Burp's built-in "Generate CSRF PoC" tool, if exposed via MCP | This is the direct fit: feed it the captured request, let it emit the auto-submitting HTML form, and use it as the starting PoC rather than hand-writing one |
| Phase 4 (PoC delivery) | Burp's PoC-hosting feature (serves the generated page over HTTP for a live test), if exposed | Fire the PoC against the victim test-account's browser profile through Burp's own hosted copy — keeps the whole chain (capture → generate → host → fire) inside one auditable tool instead of juggling a separate static file server |
| Phase 5 (reporting) | export request/response / issue-creation tools, if exposed | Attach the generated PoC HTML plus the before/after account-state evidence as the finding's artifact |

Practical notes:
- When using Burp's CSRF PoC generator, always **re-check the generated
  form against the actual Phase-3 findings** — the generator typically
  reproduces the request as captured (with its token, if any); you must
  manually strip/alter the token field in the generated HTML to test the
  "absence" and "wrong-session" variants, since the generator alone won't
  know which control you're trying to defeat.
- If the MCP server exposes scope-restriction tools, confirm the PoC's
  hosting origin itself is clearly an operator-controlled sandbox domain,
  not something that could be mistaken for the real target's origin — this
  matters for `Origin`-check testing, where you want an unambiguous
  cross-origin page, not an accidental same-site one.
- Treat the generated PoC's behavior as something to verify, not trust —
  confirm post-fire account state directly (via a separate authenticated
  check), not by reading Burp's own "request sent" confirmation alone.

---

## 6. Reporting (per finding)

```
title           # e.g. "CSRF: email-change confirmation accepted with no anti-forgery token (GET)"
class           # no-token | token-not-session-bound | samesite-bypass | origin-check-bypass | login-csrf | logout-csrf
severity        # impact x exploitability (CVSS vector + reasoning)
endpoint        # method + path + which control (if any) was defeated
delivery_shape  # auto-submit-form | img/get | fetch-no-cors | multi-step-chain
poc             # the minimized PoC source (sanitized), plus how it was fired and against what context
proof           # before/after account-state diff confirming the forged action actually executed
confidence      # Confirmed (PoC fired successfully in session-isolated context) | Probable (control defeated in Repeater, PoC not yet fired)
blast_radius    # what the forged action can do (single field change vs. account takeover vs. admin-scope action)
remediation     # per-session synchronizer token (or signed double-submit) validated server-side on every
                # state-changing request; SameSite=Lax/Strict as defense-in-depth; re-authentication for
                # sensitive actions; exact-origin comparison (not substring match) if Origin/Referer is used
retest          # exact stored request/PoC to re-verify after fix
```

Severity drivers: whether the action is reachable via plain `GET`
(lowest effort to exploit), whether the token defect is "absent" vs.
"present but not session-bound" (both exploitable, same severity in
practice), account-takeover potential (email/password/MFA changes rank
highest), and whether sensitive actions skip re-authentication entirely.

---

## 7. Triage traps (avoid these false calls)

- **Bearer-token-only APIs** — if the endpoint requires a token the
  browser does **not** auto-attach (e.g., only read from `localStorage`
  and manually set as an `Authorization` header by first-party JS, with
  no cookie fallback for auth), it is generally not forgeable via a plain
  cross-site form/image — don't report CSRF here without first proving
  the cookie-session path still works as an alternate auth route.
- **Pre-flighted JSON genuinely blocked** — if you only tested with a
  JSON `Content-Type` and got rejected, that's not proof of "no CSRF" —
  retest with `text/plain`/form-encoded bodies carrying equivalent data,
  which many servers still parse leniently.
- **CORS success mistaken for CSRF** — a permissive `Access-Control-Allow-Origin`
  lets a script *read* the response; that's a CORS finding (data
  exposure), not CSRF (forced action), even though both stem from weak
  origin trust — report them as separate findings even when found on the
  same endpoint.
- **Status 200 without side effect** — some apps return `200` even on
  internally-rejected requests (soft-fail for UX); always verify the
  actual state change, not the HTTP status.
- **Testing in a browser profile that still has leftover same-site
  context** (an open tab to the real app, a service worker, a shared
  profile) — this can make a vulnerable-looking flow pass or a safe flow
  look vulnerable; always use a clean, isolated profile for the PoC fire.
- **Modern browser default `SameSite=Lax` masking a real gap** — a `POST`
  based PoC failing due to `Lax` doesn't mean the endpoint is safe; retest
  via a `Lax`-compatible delivery shape (top-level GET navigation) if the
  action can be triggered that way, and note the cookie's actual
  `SameSite` value precisely in the report rather than assuming the
  browser default protects it.
