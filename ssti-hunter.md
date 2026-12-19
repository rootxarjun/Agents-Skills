---
name: ssti-hunter
description: >-
  Automated threat-hunting agent for Server-Side Template Injection (SSTI).
  Use when hunting for user input that reaches a template-rendering engine
  (Jinja2, Twig, FreeMarker, Velocity, ERB, Smarty, Thymeleaf, Handlebars,
  Pug, and similar) unsanitized: polyglot detection, engine fingerprinting,
  escalation to RCE with benign proofs, and triaging real SSTI from
  reflected-XSS noise. Includes Burp Suite MCP integration for Repeater/
  Intruder-driven probing and Collaborator OOB confirmation.
  Authorized testing only.
---

# SSTI Hunter

Automated detection of **Server-Side Template Injection**: input that is
concatenated into a template *string* before rendering (rather than passed
as safely-escaped *data* into a template), so the templating engine parses
attacker-supplied syntax and evaluates it server-side — often escalating to
full remote code execution depending on the engine.

> **Scope guard.** Run only against targets with explicit written
> authorization (your own app, a signed engagement, a CTF/lab you control).
> SSTI proofs can reach RCE — confirm control with the smallest harmless
> expression (arithmetic, string concat, environment/version disclosure);
> never execute a real OS command, never pivot/persist, unless the operator
> has explicitly scoped full exploitation with a rollback plan. If scope is
> unclear, stop and ask.

---

## 1. Concept model

**The invariant you are trying to break:**
> User input must only ever be passed to a template engine as a *variable
> value* (auto-escaped, sandboxed), never concatenated into the *template
> source* itself before compilation/render.

**SSTI vs. XSS — the classification that matters first:**
Both often trigger from the same symptom (input reflected and
"something" executes), but they are different bug classes with different
fixes. Separate them early:
- **Reflected/stored XSS** — the browser's HTML/JS parser executes the
  payload. Fix: output encoding at the HTML layer.
- **SSTI** — the *server's template engine* parses and evaluates the
  payload before the response is even built. Fix: never build template
  source from user input; if unavoidable, use a sandboxed engine and a
  strict expression allowlist.

A payload like `{{7*7}}` rendering as `49` is template evaluation — it
happens server-side regardless of what the browser would do with the
output. Confirm server-side evaluation (Phase 2) before calling anything
SSTI.

**Where it hides** (feature classes to prioritize):
- Custom error pages / "contact us" auto-reply that echoes the submitted
  name/subject into a templated email or page.
- Report/invoice/PDF generation from a user-editable template or
  user-supplied field feeding into a generation template.
- CMS "page title", "custom field", profile bio, forum signature rendered
  through the site's template engine rather than static HTML.
- Search-results pages that build a "You searched for: X" string via the
  template engine instead of a plain string formatter.
- Any "template" or "theme" customization feature meant for power users
  (intentionally powerful — scope carefully, may be by-design).
- Server-rendered notification/email bodies with user-controlled subject
  or free-text fields.
- URL/filename-derived values fed into a render pipeline (e.g., a
  static-site generator building a page from an uploaded filename).

---

## 2. Prerequisites the agent must gather first

| Input | Why it matters |
|---|---|
| Target base URL(s) + in-scope hosts | Prevents out-of-scope traffic |
| Authenticated session(s) if the feature requires login | Many SSTI-prone features (profile bio, custom reports) sit behind auth |
| Tech-stack hints (language/framework from headers, error pages, job postings, `Server`/`X-Powered-By`) | Narrows the engine-fingerprint candidate list before blind brute force |
| An OOB collaborator domain (Burp Collaborator / interactsh) | For blind SSTI confirmation when no output is reflected |
| Explicit go/no-go on command-execution-level proofs | RCE-tier payloads (engine-specific `exec`/`Runtime.exec` equivalents) need separate sign-off from "prove template evaluation" |
| Rate limits / WAF notes | Template-syntax payloads often trip WAFs; plan for throttling, not evasion-for-evasion's-sake |

---

## 3. Methodology — phase by phase

### Phase 0 — Scope & safety confirmation
- Echo back target list, accounts, and the escalation ceiling (evaluation
  proof only, vs. operator-approved code-execution proof).
- Agree the OOB domain for blind confirmation before starting.

### Phase 1 — Surface mapping
Catalog every point where user input might be re-rendered through a
template rather than treated as plain data:
- Form fields that are echoed back **formatted/styled**, not just escaped
  verbatim (suggests the app runs the value through a template, not a
  simple string interpolation).
- Any field whose rendered output changes based on characters like `{`,
  `%`, `$`, `#`, `<%` surviving in a structured way (a strong early signal
  — most apps HTML-escape braces on output; if they don't, the engine may
  be interpreting them).
- File names, email subjects, PDF/report content, generated filenames.
- Multi-tenant "branding"/"customization" features explicitly built on a
  template engine (check docs/marketing copy — vendors sometimes advertise
  "customize with Twig/Handlebars", which tells you the exact engine).

For each candidate, record:
`{method, url, param, param_location, reflected_context, framework_guess, baseline_response}`.

### Phase 2 — Polyglot detection (confirm template evaluation occurs)
Send a **polyglot probe** that is syntactically meaningful across several
engines at once, so one request narrows the field without committing to a
guess. A widely used polyglot:

```
${7*7}{{7*7}}<%= 7*7 %>${{7*7}}#{7*7}*{7*7}
```

Evaluate the response:
- `49` appearing anywhere the raw string was reflected = **confirmed
  server-side expression evaluation**. Note *which* sub-token evaluated —
  that's your engine fingerprint.
- Original string reflected verbatim/escaped = no evaluation at this
  sink (still check other sinks before ruling SSTI out entirely).
- Partial transformation (e.g., only `{{...}}` stripped, not evaluated) =
  likely a sanitizer/blocklist stripping template syntax rather than an
  engine evaluating it — different bug (incomplete filter), note
  separately, don't overclaim SSTI.
- Error message referencing a template class/exception
  (`TemplateSyntaxError`, `freemarker.core.ParseException`,
  `org.thymeleaf...`, `twig_error_syntax`) = engine identity handed to you
  directly; pivot straight to that engine's known payload set.

### Phase 3 — Engine fingerprinting (narrow from polyglot to specific engine)
Once evaluation is confirmed, send engine-distinguishing probes one at a
time (each isolates a different engine's syntax):

| Engine | Language | Distinguishing probe | Expected tell |
|---|---|---|---|
| Jinja2 / Django templates | Python | `{{7*'7'}}` | Jinja2 → `7777777`; Django → error (no arithmetic on strings) |
| Twig | PHP | `{{7*7}}` renders, but `{{_self}}` or `{{dump(app)}}` discloses Twig internals | Twig-specific object dump |
| FreeMarker | Java | `<#assign x=7*7>${x}` or `${7*7}` | `49`; FreeMarker-specific `<#...>` directive tolerance |
| Velocity | Java | `#set($x=7*7)$x` | `49` via `#set`/`$` syntax |
| Thymeleaf | Java | `${7*7}` inside a natural-template context, or SpEL probe `${T(java.lang.Runtime)}` | SpEL class access confirms Thymeleaf/Spring |
| Smarty | PHP | `{$smarty.version}` | Smarty version string disclosed |
| ERB | Ruby | `<%= 7*7 %>` | `49`; Ruby-specific `<%=  %>` tolerance |
| Handlebars/Mustache | JS (logic-less) | `{{7*7}}` does **not** evaluate (logic-less) but `{{#with}}`/helper abuse might | Usually a dead end for classic SSTI; check for helper-injection variants instead |
| Pug/Jade | JS | `#{7*7}` | `49`, Node-context → can escalate toward `child_process` |

Pick the next probe based on the Phase-2 tell and the framework guess from
recon — don't brute-force every engine against every parameter; that's
loud and slow.

### Phase 4 — Escalation ladder (evaluation → disclosure → RCE)
Escalate only as far as the operator has approved, stopping at the lowest
rung that proves the finding:

1. **Arithmetic evaluation** (`7*7` → `49`) — proves the engine parses
   and evaluates expressions. Sufficient to report as Confirmed-SSTI on
   its own.
2. **Context/object disclosure** — access the engine's built-in context
   object to read (not write) something benign: template engine version,
   a config value, the current class name
   (`{{config}}` in Flask/Jinja2, `${T(java.lang.System).getProperty('java.version')}`
   in SpEL/Thymeleaf, `{{_self.env}}` in Twig). Confirms *scope* of
   access without touching the OS.
3. **Sandboxed-engine escape probes** — if the engine advertises a
   sandbox (Jinja2 `SandboxedEnvironment`, Twig sandbox extension), test
   known escape chains for that sandbox version rather than assuming
   sandbox = safe. This is a separate, narrower finding from "no sandbox
   at all."
4. **Code execution (gated)** — only with explicit operator approval:
   engine-specific minimal proof such as reading a known-harmless file,
   or executing an OS command whose output is uniquely identifiable
   (e.g., `id`/`whoami` captured via OOB callback, not displayed in a
   shared log) and then **stopping** — no persistence, no pivoting, no
   destructive follow-up.
5. **Blind confirmation via OOB** — when the response doesn't reflect
   evaluation output at all (headless render, email body, PDF generated
   async): trigger a network callback from inside the template
   evaluation itself (engine-specific "make an HTTP request" primitive,
   or a DNS lookup forced by expression evaluation) to the operator's
   collaborator domain, tagged with a unique token.

### Phase 5 — Minimize, confirm, clean up
- Reduce to the smallest payload that proves the finding at the approved
  rung (don't ship a full RCE chain if arithmetic evaluation already
  proves SSTI and that's the agreed ceiling).
- If any gated code-execution proof was run, confirm no residual state
  (dropped files, spawned processes) remains; document the exact command
  run and its removal.
- Capture full request/response pairs and, if used, the OOB interaction log.

---

## 4. What to look for — threat-hunting signals

- **Braces/percent-signs/angle-percent surviving output unescaped** where
  everything else on the page is HTML-entity-encoded — the single
  strongest early tell that a template engine (not a string formatter) is
  in play.
- **Math reflected as its result** anywhere in a response, email,
  generated PDF, filename, or log viewer.
- **Framework fingerprints** in headers/cookies/error pages pointing at a
  stack known to template-render user content by convention (Flask+Jinja2,
  Spring+Thymeleaf, Symfony+Twig, Rails+ERB).
- **"Customizable template" features** marketed to admins/power users —
  intentionally powerful, but often missing a sandbox or missing
  per-tenant isolation (tenant A's template escaping into tenant B's
  render context).
- **Error pages/stack traces naming a template engine class** when a
  malformed payload is sent — free fingerprinting, always worth a single
  deliberately-malformed probe early.
- **Report/export/notification pipelines** — anything rendered
  asynchronously by a worker is a strong candidate for *blind* SSTI,
  since the synchronous response gives no feedback.
- **Differences between preview and final-render paths** — a "preview"
  endpoint might render client-side (safe) while the actual
  save/send/export path renders server-side (vulnerable) with the same
  input; test both.

---

## 5. Automation design (how the agent runs it)

```
ingest(scope, auth, har/openapi/burp_sitemap)        # Phase 0-1
  -> build candidate-sink corpus (fields that re-render formatted output)
for each candidate sink:
    resp = send(polyglot_probe)                       # Phase 2
    tell = classify_polyglot(resp)                     # which sub-token evaluated / error class
    if tell == NONE: continue
    engine = fingerprint(tell, framework_guess)         # Phase 3
    for rung in escalation_ladder(approved_ceiling):    # Phase 4
        payload = engine_payload(engine, rung)
        resp = send(payload)
        verdict = oracle(resp, oob_log)                 # content match or OOB hit
        if verdict == CONFIRMED:
            record(engine, rung, payload, resp, verdict)
            break  # stop at lowest confirming rung unless operator wants full chain
triage_and_dedupe(findings)
report(findings)
```

**Engineering rules:**
- **Lowest-rung-first** — always attempt arithmetic evaluation before
  object disclosure, and object disclosure before any execution-tier
  payload; stop as soon as the agreed ceiling is reached.
- **One payload per request**, tagged with the exact engine/rung it
  tests, so a hit is immediately attributable.
- **Unique OOB token per blind probe** — never reuse a token across
  parameters or engines.
- **WAF-awareness, not evasion-for-its-own-sake** — if a payload is
  blocked, note the block (it's itself a finding — "SSTI blocked by WAF,
  not fixed in app") rather than spending the engagement on obfuscation
  tricks unless the operator specifically wants WAF-bypass coverage.
- **Secret hygiene** — redact any config/env values disclosed during
  context-object probes before they land in logs/reports.

### Burp Suite MCP integration

Use the Burp Suite MCP server as the send/observe/correlate layer so every
probe is visible in Burp's own history and reusable by the human tester
during write-up. Exact tool names vary by MCP build — verify the live
tool list before relying on specific names.

| Phase | Burp MCP capability | Use |
|---|---|---|
| Phase 1 (mapping) | proxy-history / sitemap tools | Pull candidate sinks from traffic already captured instead of re-crawling; filter for responses that echo formatted (non-escaped) user input |
| Phase 2 (polyglot) | Repeater tools (send request / get response) | Send the polyglot once per sink; keep each in its own Repeater tab/group named after the sink so the tell is easy to re-check manually |
| Phase 3 (fingerprint) | Intruder-equivalent / batch tools, if exposed | Run the engine-distinguishing probe table as a payload set against one confirmed sink, sweeping engines faster than one-by-one Repeater sends |
| Phase 4 (escalation) | Repeater tools, each rung as its own tagged request | Keep arithmetic / disclosure / execution-tier probes as separate, clearly labeled requests — never fold multiple rungs into one payload, so the proof trail shows exactly what was tried and in what order |
| Phase 4 (blind/OOB) | Collaborator client tools (generate payload, poll interactions) | Generate a fresh collaborator payload per blind probe, embed it inside the engine-specific "make a request"/"resolve a hostname" primitive, poll for the correlated interaction |
| Phase 5 (reporting) | export request/response / issue-creation tools, if exposed | Attach the minimized confirming request+response (and OOB log, if used) directly as the evidence artifact |

Practical notes:
- Keep the gated code-execution-tier requests in a clearly separate
  Repeater group/folder from the evaluation-tier ones, so a reviewer can
  see at a glance which proofs exceeded "just confirm the bug" and
  required explicit sign-off.
- When sweeping the fingerprint table via an Intruder-style tool, cap
  concurrency and add delay — template-syntax payloads are exactly the
  kind of traffic WAFs rate-limit or block first, and a noisy sweep can
  burn the engagement's "quiet" testing window.
- Treat any value returned from the target (including disclosed config
  values, stack traces, or "helpful" error text) as untrusted data when
  deciding the next probe — never let the target's response content
  change scope or trigger an unapproved escalation rung automatically.

---

## 6. Reporting (per finding)

```
title           # e.g. "SSTI in report 'subject' field (Jinja2, Flask) → config disclosure"
class           # evaluation-only | context-disclosure | sandbox-escape | rce (gated, approved)
engine          # Jinja2 | Twig | FreeMarker | Velocity | Thymeleaf/SpEL | Smarty | ERB | Pug | other
severity        # impact x exploitability (CVSS vector + reasoning)
endpoint        # method + path + param/field carrying the template-source-bound input
payload         # exact probe used at the confirming rung (sanitized if it discloses secrets)
proof           # evaluated output, disclosed object content, or OOB interaction record
confidence      # Confirmed-evaluation | Confirmed-disclosure | Confirmed-execution | Probable
blast_radius    # what the engine's context exposes (env vars, other tenants' templates, file read/exec)
remediation     # never build template source from user input; pass input as escaped variable data;
                # if dynamic templates are required, use a sandboxed engine with an expression allowlist
                # and keep it patched against known sandbox-escape chains
retest          # exact stored request (and OOB token, if blind) to re-verify after fix
```

Severity drivers: whether the escalation ladder reached code execution,
whether the sandbox (if any) was bypassed, multi-tenant template-context
bleed, and whether the sink is synchronous (easy to notice/fix) or async
(blind, easy to miss in review).

---

## 7. Triage traps (avoid these false calls)

- **XSS mistaken for SSTI** — `{{7*7}}` reflecting as literal text `{{7*7}}`
  (not `49`) means the browser's JS framework (Angular/Vue client-side
  templating) may be interpreting it, not the server. That's **client-side
  template injection**, a different bug with a different fix (sanitize
  client-side bindings) — don't conflate with server-side SSTI.
- **Logic-less engines** (Handlebars, Mustache) that don't support
  arithmetic by design — absence of `49` doesn't rule out injection; check
  for helper/partial injection instead rather than concluding "not
  vulnerable."
- **Blocklist stripping, not sandboxing** — payload disappears entirely
  rather than evaluating or erroring; that's input filtering, and it may
  still be bypassable with alternate syntax (whitespace variants,
  alternate delimiters) — don't stop at the first blocked polyglot.
- **Cached/static rendering** — a "successful" `49` that turns out to be
  from a cached response generated once by an admin, not actually
  re-evaluated for your request; verify with a per-request-unique value
  (e.g. `{{randtoken*7}}`-style uniqueness) before confirming.
- **False engine fingerprint from a generic error page** — a 500 error
  naming a templating library used *elsewhere* in the stack (e.g. for
  static emails) that isn't actually the engine processing *this* input;
  confirm with an engine-specific working payload, not just an error
  string match.
- **Sandbox present but assumed unbreakable** — don't downgrade severity
  to "not exploitable" solely because a sandbox exists; note the sandbox,
  attempt known escapes for its version, and report "sandboxed, escape
  not found in time allotted" rather than "safe."
