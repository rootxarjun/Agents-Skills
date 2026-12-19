---
name: iframe-clickjacking-hunter
description: >-
  Automated threat-hunting agent for iframe-based UI redress attacks:
  clickjacking (classic and double/cursorjacking), frame-ancestors /
  X-Frame-Options bypass analysis, nested-iframe and drag-and-drop /
  likejacking variants, and framing-driven CSRF/consent-bypass chains.
  Use when hunting for pages that can be embedded in an attacker-controlled
  frame and manipulated into performing unintended actions. Includes Burp
  Suite MCP integration for header analysis and building a working
  clickjacking PoC page. Authorized testing only.
---

# Iframe / Clickjacking Hunter

Automated detection of **UI-redress (clickjacking) vulnerabilities**: cases
where a sensitive page can be loaded inside an attacker's `<iframe>`
(visible, invisible, or partially obscured) and the victim is tricked into
clicking/dragging/typing on it while believing they're interacting with the
attacker's page.

> **Scope guard.** Run only against targets with explicit written
> authorization (your own app, a signed engagement, a CTF/lab you control).
> A working clickjacking PoC is a page designed to trick a real user —
> host it only on an operator-approved sandbox domain, trigger it only
> against test accounts you control, and never deliver it to a third
> party. If scope is unclear, stop and ask.

---

## 1. Concept model

**The invariant you are trying to break:**
> A page that performs a sensitive, one-click (or few-click) action for an
> authenticated user must declare — via `X-Frame-Options` and/or the CSP
> `frame-ancestors` directive, enforced server-side on every response that
> matters — which origins, if any, are allowed to frame it. Absent or
> permissive framing controls let an attacker overlay/hide the real page
> under their own UI and redirect the victim's clicks onto it.

**Variants to classify separately — they have different delivery
mechanics and sometimes different fixes:**
1. **Classic clickjacking** — the sensitive page is framed, made
   transparent (`opacity:0`) or visually covered by a decoy, and
   positioned so a single click the victim thinks lands on the decoy
   actually lands on a button in the real page (e.g., "Delete account",
   "Authorize app", "Change privacy setting").
2. **Cursorjacking** — CSS manipulates the apparent cursor position so the
   victim's perceived click location differs from the actual pointer
   location over the framed content.
3. **Likejacking / social-action jacking** — specifically targets
   one-click social/share/follow/subscribe buttons; same mechanic,
   lower-severity impact class, still worth noting.
4. **Drag-and-drop jacking** — tricks the victim into dragging content
   (text, a file, a token) across frame boundaries, exfiltrating data the
   victim didn't intend to move (relevant where the app supports
   drag-select of sensitive on-page content).
5. **Double-click / multi-step jacking** — chains two or more decoy
   interactions to walk the victim through a multi-step confirmation flow
   (e.g., a "are you sure?" dialog) one hidden click at a time.
6. **Framing-enabled CSRF/consent bypass** — the framed page is an
   OAuth/consent-grant screen, a payment confirmation, or an MFA-disable
   toggle; the clickjack *delivers* what is functionally a forced action,
   similar in impact to CSRF but via UI deception rather than a forged
   request — report as clickjacking (the root cause is the missing
   framing control) but cross-reference the CSRF hunter's findings if the
   same endpoint also lacks a token.

**Where it hides** (feature classes to prioritize):
- Account-destructive or privacy-destructive single-click actions:
  "Delete my account", "Make profile public", "Disable 2FA", "Revoke all
  sessions".
- OAuth/OIDC **consent/authorize** screens — framing an authorize page
  and tricking the victim into clicking "Allow" is one of the
  highest-impact clickjacking targets (silent third-party app grant).
- Payment/subscription confirmation pages.
- Admin panels embedded for "convenience" inside internal dashboards
  (internal clickjacking is still a real risk if the admin can be lured
  to an attacker-controlled internal page or a compromised partner site).
- "One-click" social actions: follow, like, retweet-equivalent, share.
- Any page explicitly designed to be embedded by **partners** —
  `frame-ancestors`/`X-Frame-Options` is often set permissively
  (`ALLOWALL` or a broad wildcard) to support legitimate embedding, which
  is exactly where this needs the tightest scrutiny (allowlist, not
  blanket allow).

---

## 2. Prerequisites the agent must gather first

| Input | Why it matters |
|---|---|
| Target base URL(s) + in-scope hosts | Prevents out-of-scope traffic |
| At least one authenticated test account for the sensitive actions under test | Needed to confirm the framed action actually fires, not just that framing is possible |
| Operator-approved PoC hosting location (sandbox domain) | Realistic framing test without touching a real third party |
| List of pages/endpoints the app *intends* to allow framing on (partner embeds, widgets) | Separates "intentional, allowlisted framing" from "accidental, unrestricted framing" |
| Browser matrix if legacy-header behavior matters (`X-Frame-Options` vs. CSP `frame-ancestors` support differs by browser/version) | Determines which header actually governs in the target audience's real browsers |
| Rate limits / account lockout notes | Confirmatory clicks can trip rate limits or state changes; plan test-account resets |

---

## 3. Methodology — phase by phase

### Phase 0 — Scope & safety confirmation
- Echo back target list, test account(s), and the approved PoC-hosting
  sandbox. Confirm authorization.
- Identify which pages are *supposed* to be frameable (partner widgets)
  before testing — don't report those as findings unless the allowlist
  itself is too broad.

### Phase 1 — Header & policy mapping
For every page that performs a sensitive action or displays sensitive
content, capture the response headers on the **actual rendered response**
(not just the landing page — check post-login/post-redirect responses,
since frame-control headers are sometimes set on the login page but
dropped after redirect):

- `X-Frame-Options`: absent | `DENY` | `SAMEORIGIN` | `ALLOW-FROM <uri>`
  (legacy, inconsistently supported — note if this is the *only* control).
- `Content-Security-Policy: frame-ancestors ...`: absent | `'none'` |
  `'self'` | explicit origin list | `*`.
- Note **which header wins** when both are present but disagree — modern
  browsers prioritize CSP `frame-ancestors` over `X-Frame-Options` when
  both are set; if the app relies on an outdated `X-Frame-Options`-only
  policy, that's a currency gap worth flagging even if not yet exploited
  (some embedding contexts, legacy browsers, or non-browser renderers
  (PDF exporters, Electron-based crawlers) may still honor only the older
  header).
- Record per-response, not per-app: frame-control headers can differ by
  route, by whether the user is authenticated, by CDN/edge-cache
  configuration overriding origin-set headers, or by A/B-tested response
  variants.

For each page, record:
`{url, requires_auth(Y/N), action_type, xfo_value, csp_frame_ancestors_value, effective_policy, intentionally_embeddable(Y/N/unknown)}`.

### Phase 2 — Framability confirmation
For every page where headers are absent, permissive, or ambiguous, confirm
*actual* framability (header analysis alone can be wrong — misconfigured
CDNs, header-stripping proxies, or environment-specific middleware can all
cause the deployed behavior to differ from what a single response showed):

1. Build a minimal test page: `<iframe src="https://target/sensitive-page"></iframe>`.
2. Load it in a real browser with a valid authenticated session for the
   target (cookies present, matching how a real victim would arrive —
   logged into the target in one tab, then visiting the attacker page).
3. Confirm the frame actually renders the target's authenticated content
   (not a frame-busted blank page, not a login redirect that breaks the
   intended UI redress).
4. If it renders: proceed to Phase 3 (build the actual redress attack).
   If it's blocked (blank frame, `about:blank`, visible "this page cannot
   be displayed in a frame" error, or JS frame-busting script fires):
   note *how* it was blocked (header-based vs. JS frame-busting) — JS-only
   frame-busting is weaker than header-based denial (see Phase 4) and
   still deserves a finding at lower severity.

### Phase 3 — Build the UI-redress PoC
Only after confirming framability, construct the actual attack page —
this is what separates "Confirmed, page is frameable" from "Confirmed,
clickjacking is practically exploitable":

- **Opacity/overlay technique** — position the framed sensitive page
  absolutely, set `opacity: 0` (or very low, e.g. `0.001`, since some
  older click-handling logic and bot-detection differ at true-zero vs.
  near-zero opacity — test both), and layer a decoy UI (a fake "Play
  video" / "Claim prize" button) directly behind/in front of the precise
  pixel coordinates of the real page's sensitive action button.
- **Coordinate alignment** — inspect the target page's DOM to find the
  exact pixel position/size of the sensitive button at a known viewport
  size, then position the decoy to overlap it exactly. This is the fiddly
  but essential step that makes the PoC *demonstrative* rather than
  theoretical.
- **Cursorjacking variant** — use custom CSS cursor images offset from the
  true pointer position, or `pointer-events` tricks, to further disconnect
  perceived vs. actual click location, if the classic overlay alone
  doesn't convincingly redirect the click.
- **Multi-step/double-click variant** — if the sensitive action requires
  a confirmation dialog, chain two overlapping iframes/decoys (one for the
  initial action trigger, one positioned for the confirm button that
  appears after), or use rapid sequential navigation of the same iframe
  to present each step's button at the decoy's click coordinates in turn.
- **Drag-and-drop variant** — if applicable, craft a decoy drag target
  that lures the victim into dragging a UI element from within the framed
  page (e.g., selecting and dragging revealed text/a token) onto an
  attacker-controlled drop zone outside the frame.

### Phase 4 — Distinguish header-based vs. JS-based protection
If Phase 2 showed the page *was* blocked from framing, don't close the
finding yet — classify *how*:

- **Header-based denial** (`X-Frame-Options: DENY/SAMEORIGIN` or CSP
  `frame-ancestors`) enforced by the browser before any page JS runs —
  robust, browser-enforced, not bypassable by disabling JS. This is the
  correct fix; no further action needed beyond confirming it's applied
  consistently (Phase 5).
- **JS-based frame-busting only** (`if (top !== self) top.location = self.location;`
  or similar) — this is **not equivalent** to a header-based control and
  should be reported as a weaker/legacy mitigation, because it is
  bypassable:
  - **`sandbox` attribute bypass**: `<iframe sandbox="allow-forms allow-scripts" src="...">`
    without `allow-top-navigation` prevents the framed page's
    frame-busting script from being able to navigate the top window away,
    while still allowing forms/clicks to function inside the frame —
    defeating the busting logic while preserving exploitability.
  - **`onbeforeunload` double-framing / navigation-cancel tricks** —
    historically used to intercept and cancel the frame-buster's
    top-navigation attempt.
  - Confirm the bypass by re-running Phase 3's redress PoC with the
    sandboxed iframe wrapper and verifying the sensitive action still
    fires despite the page's own busting script being present.

### Phase 5 — Consistency sweep
Headers are often set correctly on the main page but missed elsewhere:
- Check the policy on **every** sensitive route individually, not just
  the site's homepage/login page — a global security-headers middleware
  applied inconsistently (e.g., only on server-rendered routes, missed on
  a separate API-gateway-fronted subpath) is a common real-world gap.
- Check **error pages, redirects, and intermediate OAuth hops** in a
  multi-step flow — a consent screen's *final* confirmation page might be
  protected while an *earlier* step (e.g., a pre-auth redirect) isn't.
- Check behind a CDN/WAF — confirm the header observed by the agent is
  what actually reaches the browser (some CDNs strip or rewrite security
  headers at the edge); compare direct-origin response vs. through-CDN
  response if both are reachable in scope.

### Phase 6 — Minimize, confirm, clean up
- Reduce the PoC to the minimal decoy needed to demonstrate the click
  lands on the real action.
- Fire the PoC against the test account in a clean browser profile;
  confirm the sensitive action actually executed (check account state
  afterward, not just that the click landed).
- Reset any test-account state changed during the proof.
- Capture: the PoC source, a screenshot/recording of the overlay
  alignment, and the header evidence from Phase 1.

---

## 4. What to look for — threat-hunting signals

- **Missing `X-Frame-Options` and missing CSP `frame-ancestors`** on any
  authenticated, action-performing page — the baseline gap to check first
  on every in-scope route.
- **`frame-ancestors *` or `ALLOWALL`-equivalent** set broadly "to be
  safe for embedding" rather than scoped to the specific partner
  origin(s) that actually need it.
- **OAuth/OIDC consent screens** — always test framability here first;
  highest-impact target class.
- **JS-only frame-busting as the sole control** — a strong signal the app
  recognized the risk but implemented an outdated/bypassable mitigation;
  escalate straight to the `sandbox`-attribute bypass test.
- **Inconsistent headers across routes** — present on `/login`, absent on
  `/account/delete`; middleware applied selectively is a frequent root
  cause.
- **CDN/edge configuration stripping origin-set headers** — compare
  direct-to-origin vs. through-CDN responses when both are reachable.
- **Single-click, no-confirmation destructive/privacy-affecting actions**
  — the lower the number of interactions needed, the more exploitable a
  framing gap is; multi-step confirmations raise the bar (though not
  eliminate it, per the double-click variant).
- **Pages that intentionally allow framing for widgets** but use a
  wildcard instead of an explicit allowlisted origin — the "intentional
  but too broad" variant that still deserves a finding.

---

## 5. Automation design (how the agent runs it)

```
ingest(scope, auth, har/openapi/burp_sitemap)          # Phase 0-1
  -> build sensitive-action-page corpus
for each page in corpus:
    headers = fetch_headers(page, authenticated=True)   # Phase 1
    policy = classify_policy(headers)                    # absent | self | explicit-list | wildcard | legacy-xfo-only
    if policy in (ABSENT, WILDCARD, LEGACY_XFO_ONLY):
        framable = test_frame_render(page)                # Phase 2 (real browser load)
        if framable:
            poc = build_redress_poc(page, action_coords)   # Phase 3
            result = fire_poc(poc, victim_context=test_account)
            confirm(result)                                 # side-effect check
            record(page, policy, poc, result)
        elif blocked_by == JS_FRAMEBUSTER:
            bypass_poc = wrap_sandboxed_iframe(poc)          # Phase 4
            result = fire_poc(bypass_poc, victim_context=test_account)
            record(page, policy, bypass_poc, result)
consistency_sweep(all_sensitive_routes, via_cdn=True, via_origin=True)  # Phase 5
report(findings)
```

**Engineering rules:**
- **Real-browser confirmation required** — a header-only "ABSENT" finding
  is **Probable** until Phase 2/3 actually renders and manipulates the
  frame in a real browser; header presence/absence alone can be
  misleading (CDN rewrites, environment differences).
- **Pixel-accurate overlay alignment** — a sloppy PoC that doesn't
  actually line up the decoy with the real button proves nothing; invest
  the setup time here before calling a finding Confirmed.
- **Session isolation for the fire test** — same rule as CSRF: the
  "victim" browser context must hold a genuine authenticated session,
  loaded as a real user would (logged in first, then visiting the decoy),
  not a synthetic request replay.
- **Verify by side effect** — confirm the account state changed, not just
  that the click event fired in the DOM.
- **Clean up test-account state** after every confirmed PoC fire.

### Burp Suite MCP integration

Use the Burp Suite MCP server for header analysis and request capture;
hand off to an actual browser-automation/PoC-hosting step for the
rendering/overlay work, since framing/overlay verification requires a
real rendering engine, not just HTTP replay. Exact tool names vary by
MCP build; confirm the live tool list before relying on specific names.

| Phase | Burp MCP capability | Use |
|---|---|---|
| Phase 1 (header mapping) | proxy-history / sitemap tools, or direct send-request tools | Pull `X-Frame-Options`/`Content-Security-Policy` headers from every captured response across every sensitive route in one pass, rather than checking page by page by hand |
| Phase 1 (consistency) | Repeater tools, sending the same request through and around the CDN/edge if both paths are in scope | Diff origin-direct vs. through-CDN header sets to catch edge-stripped headers |
| Phase 2 (framability) | Burp's embedded browser / "render in browser" tool, if exposed via MCP | Confirms actual rendering inside a frame-equivalent context, closer to real victim behavior than a raw HTTP check |
| Phase 3/4 (PoC build) | Repeater/export tools to pull exact response HTML | Use the captured DOM/response to compute the sensitive button's markup and approximate position before building the overlay page externally (Burp itself doesn't render a live pixel-aligned overlay PoC — treat it as the evidence/capture layer, and build+host the actual clickjacking HTML page outside Burp on the approved sandbox domain, or via Burp's static-content hosting feature if available) |
| Phase 5 (reporting) | export request/response / issue-creation tools, if exposed | Attach the captured header evidence, the PoC HTML, and a screenshot/recording of the aligned overlay as the finding's artifact |

Practical notes:
- Burp is primarily the **header-and-request evidence layer** here, not
  the rendering/overlay layer — clickjacking proof fundamentally requires
  a real browser rendering a real frame with real pixel coordinates, so
  plan for a browser-automation step (or manual verification) alongside
  whatever Burp MCP tools are available, rather than expecting Burp alone
  to produce the final visual PoC.
- When comparing origin-direct vs. through-CDN responses, send both
  through Repeater with otherwise identical requests so the diff is
  attributable purely to the network path, not to incidental request
  differences.
- If the MCP server exposes a static-content-hosting or PoC-hosting
  feature, host the overlay PoC there rather than on an ad hoc file
  server — keeps the whole evidence chain inside one auditable tool.

---

## 6. Reporting (per finding)

```
title           # e.g. "Clickjacking: OAuth consent page frameable, no X-Frame-Options/CSP frame-ancestors"
class           # classic-overlay | cursorjacking | likejacking | drag-drop | multi-step | js-framebust-bypass
severity        # impact x exploitability (CVSS vector + reasoning)
endpoint        # the framed page's URL + the sensitive action it exposes
policy_observed # X-Frame-Options value, CSP frame-ancestors value, effective (winning) policy, and where it differed (CDN vs. origin, route vs. route)
poc             # the overlay/decoy PoC source (sanitized), how pixel alignment was achieved, how it was fired and against what context
proof           # confirmed account-state change after firing the PoC in a session-isolated browser, or screenshot/recording of the alignment if side-effect-free action
confidence      # Confirmed (PoC fired successfully) | Probable (frameable, PoC not yet built/fired) | Weak-mitigation (JS-framebuster present but bypassed via sandbox attribute)
blast_radius    # what the redressed click can do (single toggle vs. OAuth grant vs. account-destructive action); number of clicks required
remediation     # set X-Frame-Options: DENY or SAMEORIGIN AND Content-Security-Policy: frame-ancestors 'self' (or explicit partner allowlist) on every
                # authenticated/action-performing response; never rely on JS frame-busting alone; apply consistently across CDN/edge and across all routes, not just the landing page
retest          # exact stored PoC + header check to re-verify after fix
```

Severity drivers: number of clicks required (single-click highest),
whether the action is destructive/irreversible or grants persistent
access (OAuth scope grant, MFA disable), whether only a weak JS-based
mitigation exists (raises severity of the underlying gap even if a naive
automated scanner would report "protected"), and header inconsistency
across routes/edge layers (suggests the whole app, not just one page, is
at risk).

---

## 7. Triage traps (avoid these false calls)

- **Header present but never actually verified live** — don't mark
  "Confirmed-protected" purely from a header value; a CDN/proxy can strip
  it in production even when the origin sets it correctly. Spot-check a
  few routes through the real delivery path.
- **`SAMEORIGIN` mistaken for sufficient** when the app itself frames
  user-controlled content on the same origin (e.g., a user-uploadable
  HTML preview, a rich-text iframe) — same-origin framing can still be
  abused if an attacker can get *their* content rendered same-origin
  (stored XSS-adjacent framing chains); note this as a distinct, deeper
  finding rather than dismissing because the header technically matches.
- **JS frame-busting mistaken for a real fix** — always attempt the
  `sandbox` attribute bypass before closing a finding as "protected";
  busting scripts routinely fail to account for sandboxed iframes.
- **Testing without a real authenticated session in the frame** — an
  empty/logged-out frame proves nothing about the actual attack surface;
  always load the frame with a genuine victim-equivalent session present.
- **Overlay built at the wrong viewport/zoom** — a PoC that only aligns at
  one specific window size may wrongly read as "not exploitable" when
  tested at a different size; note the tested viewport and, time
  permitting, confirm at common real-world sizes (desktop default,
  common mobile viewport) rather than generalizing from one.
- **Confusing "intentional embeddability" with vulnerability** — a widget
  deliberately designed to be embedded everywhere (`frame-ancestors *`)
  by product requirement is not automatically a finding; the finding is
  specifically when a *sensitive, state-changing* page shares that same
  broad policy, or when the allowlist is broader than the actual partner
  list requires.
- **Rate-limit/lockout masking a real gap** — a PoC fire that appears to
  "fail" because the test account got locked out from unrelated prior
  testing; reset state and retest cleanly before concluding "not
  exploitable."
