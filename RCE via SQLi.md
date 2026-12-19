---
name: rce-injection-hunter
description: >-
  Automated threat-hunting agent for injection-to-RCE chains, centered on a
  MongoDB + Redis stack. Covers MongoDB NoSQL injection (operator/JS injection,
  auth bypass, blind extraction), Redis abuse leading to code execution, and
  classic relational SQL injection escalation. Use to enumerate injectable
  surfaces, confirm execution with benign proofs, and triage real findings from
  noise. Authorized testing only.
---

# RCE / Injection Hunter (MongoDB + Redis)

Automated detection of **injection flaws that escalate to remote code
execution**. The agent finds the injectable surface, confirms *control* with the
smallest harmless proof, measures blast radius, and reports with remediation —
it does not deliver live payloads against systems outside scope.

> **Scope guard.** Run only against targets with explicit written authorization
> (your own app, a signed engagement, a CTF/lab you control). Confirm scope and
> the in-scope host list before the first request. RCE proofs touch the OS —
> never cross from "prove control" to "run a real payload" on anything you don't
> own, and never pivot/persist. If scope is unclear, stop and ask.

---

## 1. Concept model — three chains, one goal

The agent hunts three independent paths to execution. Keep them separate in
findings; they have different root causes and fixes.

1. **MongoDB NoSQL injection** — user input reaches a query/filter object
   unsanitized. Primary impact is **auth bypass + data extraction**; execution
   comes only through server-side JavaScript evaluation (`$where`, `mapReduce`,
   `$function`, `$accumulator`) when the deployment allows it. "RCE" here is
   usually *JS execution inside the DB engine*, sometimes app-layer RCE when the
   injected object poisons downstream logic.
2. **Redis abuse → RCE** — Redis exposed (unauthenticated, weak auth, or reached
   via SSRF/injection) lets an attacker use legitimate commands to write files
   or load code. This is **command abuse, not query injection**: the escalation
   is `CONFIG`-driven file writes, the scripting engine, or module loading.
3. **Relational SQL injection → RCE** — classic SQLi where the DBMS exposes a
   file-write or command primitive (MySQL `INTO OUTFILE`/UDF, PostgreSQL
   `COPY ... PROGRAM`/extensions, MSSQL `xp_cmdshell`). Included because the
   stack may still front a SQL store or legacy service.

**The invariant you are trying to break (all three):**
> Untrusted input must never reach a query builder, a scripting/eval context, a
> config-mutation command, or a file/command primitive without
> structure-preserving separation (typed parameters, allowlists, disabled
> eval/modules, least-privilege DB accounts).

---

## 2. Prerequisites the agent gathers first

Do not fuzz until these exist. Ask the operator if missing.

| Input | Why |
|---|---|
| In-scope hosts/URLs, API base paths | Prevents out-of-scope traffic |
| App accounts (≥1 low-priv; admin if available) | Authenticated surface + privilege context |
| Session material per identity | Replay as the right principal |
| **OOB interaction endpoint** (own DNS/HTTP canary / Collaborator-style) | Blind + execution confirmation channel |
| Known-safe write path & cleanup plan | RCE proof must be reversible |
| Network reachability notes (is Redis port in scope / reachable?) | Redis path depends on exposure |
| Rate limits / WAF / maintenance window | Avoid self-DoS and false blocks |
| DB engine + version hints (if known) | Selects the escalation primitive |

Stand up the **OOB canary first** — most reliable injection and execution
oracles are out-of-band (the DB/host calls home), not in-band string matching.

---

## 3. Methodology — phase by phase

### Phase 0 — Scope, safety, canary
Echo targets + accounts, confirm authorization, start the OOB listener. Default
to **read/detect-first**; gate any file-write or command proof behind an
explicit `--allow-rce-proof` flag plus a named cleanup routine.

### Phase 1 — Surface mapping
Catalog every sink where client input can reach a query, eval, config command,
or file primitive. Import HAR / OpenAPI / Postman / proxy capture as each
identity. Record for each request:
`{method, url, params(query/body/headers/cookies), content_type, auth_identity, baseline_status, baseline_len, baseline_hash, baseline_time}`.

Flag inputs that look like they feed a datastore: search/filter/sort params,
login forms, JSON bodies with operators, IDs, `limit`/`sort`/`where`-style
fields, anything proxied to an internal service.

### Phase 2 — Injection detection (per engine, below)
Fuzz each input with engine-specific probes. Use a **differential + OOB** oracle,
never status-code alone.

### Phase 3 — Confirmation (prove control, minimally)
Escalate a *confirmed injection* to a *confirmed execution* using the smallest
harmless proof: an OOB callback, `id`/`whoami` echoed back, or a timestamped
marker file in a safe path. Stop at proof. Record the exact primitive.

### Phase 4 — Blast radius + cleanup
Measure reachable data/hosts and enumeration cost. Remove any marker files,
restore config, close the proof. Verify cleanup by reading back as a legitimate
user/path.

### Phase 5 — Report
Structured finding with minimal PoC, the differential/OOB proof, severity,
blast radius, remediation, and retest steps.

---

## 4. MongoDB NoSQL injection — detail

### Where it injects
- **Operator injection in filters** — input placed into a query object lets an
  attacker inject operators: turning `{user: input}` into
  `{user: {"$ne": null}}`, `{"$gt": ""}`, `{"$regex": ...}`. Delivered via JSON
  body, or via query-string array/object syntax (`user[$ne]=`), or a param
  parser that builds nested objects (`qs`/`body-parser` quirks).
- **Authentication bypass** — login filters that compare a supplied
  password/username become always-true with `$ne`/`$gt`/`$regex`.
- **Server-side JS** — `$where`, `mapReduce`, `$function`, `$accumulator`, or
  `db.eval` (legacy) evaluate JavaScript; input reaching these is the execution
  surface. Many hardened deployments disable JS (`--noscripting` /
  `security.javascriptEnabled: false`) — detect, don't assume.
- **Aggregation pipeline injection** — user-controlled `$lookup`, `$merge`,
  `$out`, pipeline stages → data movement/overwrite, SSRF-ish `$lookup` in some
  setups.

### Detection probes (threat-hunting signals)
- **Operator smuggling:** compare responses for `field=value` vs `field[$ne]=x`
  vs `field[$regex]=.*` vs `field[$gt]=` — a change in result set (login
  succeeds, more rows, different length) signals the filter is attacker-shaped.
- **Boolean differential:** `{"$where":"1==1"}` vs `{"$where":"1==2"}` style
  (and their body/array encodings) producing a true/false split.
- **Time-based blind:** inject a JS sleep in a `$where` context and watch
  response time rise (engine-dependent `sleep()`/busy-loop). Confirms JS eval.
- **Error signatures:** BSON/Mongo driver errors, `$where` syntax errors,
  `unknown operator` leaking the backend is Mongo and how input is parsed.
- **OOB:** where JS eval is present, trigger an outbound DNS/HTTP from the JS
  context to your canary — strongest confirmation of server-side execution.

### Blind extraction logic (for the oracle, not for bulk theft in a test)
Use `$regex`/boolean/time oracles to confirm you *can* read arbitrary fields
(e.g., prove you can distinguish the first char of an admin hash). Prove
capability on a single seeded marker record you planted; do not exfiltrate real
user data wholesale during a test — capability proof is enough for the finding.

### Confirming "RCE"
- **JS execution confirmed** = OOB callback or time-delay from a `$where`/
  `$function` context. Report as *server-side JS execution in MongoDB*.
- **App-layer RCE** = the injected object poisons downstream code (e.g., object
  reaches a template, `eval`, or a shell call in the app). Trace the sink;
  report against the app, not Mongo.

---

## 5. Redis abuse → RCE — detail

Redis "RCE" is almost never query injection; it is **reaching Redis and issuing
legitimate commands**. Hunt the *reachability* first, then the *primitive*.

### Reachability signals (what to look for)
- Redis port reachable from the app tier or (worse) externally.
- **Unauthenticated** access, or `requirepass` weak/default; `AUTH` not enforced.
- **SSRF / injection that can speak to Redis** — an app feature that fetches a
  URL or builds a connection where you can smuggle Redis commands (gopher-style,
  CRLF injection into a cache/queue client, user-controlled host:port).
- Protected-mode disabled; bound to `0.0.0.0`.
- Low-priv OS user but writable, predictable paths (webroot, home dir,
  cron/startup locations).

### Detection (safe)
- Send `PING` / `INFO` (read-only) through the reachable channel; a Redis banner
  or `+PONG`/`# Server` block confirms you're talking to Redis.
- `CONFIG GET dir` / `CONFIG GET dbfilename` (read) reveals whether the
  config-write primitive is available **without changing anything**.
- `ACL WHOAMI` / `ACL LIST` to understand the privilege you have.

### Escalation primitives (document the path; prove minimally)
These are the known chains — the agent identifies *which are reachable* and
proves control with a benign marker, not a live shell:
- **File write via persistence config** — mutate `dir` + `dbfilename`, set a key,
  `SAVE`, so RDB content lands at a chosen path. On a hunt, prove it by writing a
  **benign marker file** to a safe, non-executable path and reading it back,
  then delete it. Do **not** drop a webshell, authorized_keys, or cron entry on
  anything you don't own.
- **Scripting engine** — `EVAL` runs Lua; historically abused via sandbox
  escapes/`os.execute`-style gadgets depending on version. Prove with an OOB
  callback from Lua, not a payload.
- **Module loading** — `MODULE LOAD` of an attacker-supplied `.so` is direct
  native code exec; confirm only whether `MODULE LOAD` is permitted (it usually
  isn't / is blocked by ACL) — treat "permitted" as the critical finding itself.
- **Replication abuse** — forcing the target to replicate from an attacker master
  to pull a malicious module. In a hunt, confirm `REPLICAOF`/`SLAVEOF` is
  accepted; stop there.

### Confirming
Confirmed Redis RCE primitive = you demonstrated a controlled file write to a
chosen path (benign marker) **or** an OOB callback from the scripting engine
**or** that `MODULE LOAD`/`REPLICAOF` is accepted. Each is report-worthy on its
own; you need not chain to a shell to prove the risk.

---

## 6. Relational SQLi → RCE — detail (for any SQL store in scope)

Confirm SQLi first (boolean, error, time, OOB — same oracle discipline), then
check whether the engine exposes an execution primitive. Identify which is
reachable; prove with a benign command/OOB, not a payload.

- **MySQL/MariaDB** — `INTO OUTFILE`/`DUMPFILE` file write (needs `FILE` priv +
  `secure_file_priv` permitting it); UDF-based command exec via a writable
  plugin dir. Hunt: can you write a benign marker to a readable path? Is `FILE`
  granted? Is `secure_file_priv` empty?
- **PostgreSQL** — `COPY ... TO/FROM PROGRAM` runs OS commands for superusers;
  large-object file writes; untrusted-language/extension creation. Hunt: is the
  DB user superuser? Prove with `COPY (SELECT 1) TO PROGRAM` calling your OOB
  canary — nothing destructive.
- **MSSQL** — `xp_cmdshell` (if enabled / re-enablable via `sp_configure` with
  sufficient rights), OLE automation, CLR assemblies. Hunt: is `xp_cmdshell`
  on/enablable? Prove with `whoami` echoed via OOB.
- **Oracle** — Java stored procs / `DBMS_SCHEDULER` / `UTL_HTTP` OOB. Hunt:
  outbound call to canary.

Driver of severity everywhere: **DB account privilege**. Least-privilege app
accounts neuter most of these — note the privilege level in every finding.

---

## 7. The oracle — what proves a finding (and kills false positives)

Capture baselines per sink (owner/true/false/denied) and decide on a
**differential + OOB** basis:

- **In-band differential:** status *and* body hash *and* length *and* key-set
  diff *and* response time — never status alone (apps return `200` error
  envelopes and `500`s that still prove injection).
- **Boolean oracle:** a true-condition probe and a false-condition probe that
  cleanly split the response. One-off `200`s are noise.
- **Time oracle:** injected delay vs baseline, repeated to beat jitter; require
  N consistent trials before believing it.
- **OOB oracle (strongest):** the DB/host calls your canary. An interaction tied
  to a unique per-request token = confirmed server-side execution/injection with
  near-zero false-positive rate.
- **Execution proof:** benign marker file you can read back, or `id`/`whoami`
  returned via OOB. That — not a reverse shell — is the bar for "RCE confirmed."

Confidence tiers: **Confirmed** (OOB callback / read-back marker / enabled
primitive demonstrated) · **Probable** (consistent boolean/time differential, no
execution proof yet) · **Noise** (matches denied baseline, or "data" is public).

---

## 8. Automation design (how the agent runs it)

```
ingest(scope, identities, har/openapi)         # Phase 0-1
start_oob_canary()                             # unique token per request
corpus = map_injection_sinks()
for sink in corpus:
    engine = fingerprint(sink)                 # mongo | redis-reachable | sql:<type> | unknown
    probes = probe_set(engine)                 # operator-smuggle | $where | redis PING/CONFIG GET | sqli
    for p in probes:
        resp = replay(sink, p)                 # ONE variable per request
        verdict = oracle(resp, baselines, oob_hits)
        if verdict == INJECTION_CONFIRMED and allow_rce_proof:
            proof = minimal_exec_proof(engine)  # OOB / benign marker / enabled-primitive check
            if proof: record(sink, engine, proof, CONFIRMED)
        elif verdict in (CONFIRMED, PROBABLE):
            record(sink, engine, verdict)
cleanup()                                       # delete markers, restore config
triage_and_dedupe(); report()
```

**Engineering rules that keep results trustworthy & safe:**
- **Detect-first, prove-minimally.** Separate the injection finding from the
  execution proof; gate execution behind a flag + cleanup.
- **OOB over in-band** for anything blind.
- **One variable per request**, logged with the exact delta.
- **Idempotent replay** from stored requests, not a live re-crawl.
- **Isolate identities**; never let sessions bleed across accounts.
- **Respect limits** — honor `429`/`Retry-After`, jitter, cap concurrency, obey
  the window. Time-based tests are easy self-DoS; throttle.
- **No persistence/pivoting** in a hunt — no webshells, keys, cron, modules, or
  lateral movement. Prove capability, then stop.
- **Reversible proofs only** — benign markers in safe paths, deleted after.
- **Secret/PII hygiene** — redact in logs/reports; don't bulk-exfiltrate real
  data to prove read capability — a single seeded marker record suffices.
- **Cleanup is a required phase**, not optional.

Tooling that fits: an OOB interaction server (own DNS/HTTP canary); an
intercepting proxy / HAR loader; a scripted replayer (`httpx`/`requests`) with
per-identity sessions; engine clients for confirmation; array/object param
encoders for Mongo operator smuggling.

---

## 9. What to look for — consolidated threat-hunting signals

- JSON/body params that accept **operators** (`$ne`, `$gt`, `$regex`, `$where`),
  or param parsers that build nested objects from `key[sub]=` syntax.
- Login/search/filter/sort fields whose result set **changes shape** under
  operator or boolean probes.
- **BSON/Mongo/driver error** strings; `$where` syntax errors; `unknown operator`.
- Server-side JS features reachable (`$where`, `mapReduce`, `$function`) — and
  whether scripting is disabled.
- **Redis reachable** from app tier or externally; unauth / weak `requirepass`;
  protected-mode off; bound to `0.0.0.0`; `CONFIG`/`MODULE`/`REPLICAOF`
  permitted; writable predictable paths.
- Any app feature that **fetches a URL or opens a connection** with
  user-controlled host/port/scheme (SSRF → Redis/DB).
- SQL error leakage, time/boolean differentials, and **high DB privilege**
  (`FILE`, superuser, `xp_cmdshell` enabled).
- OOB interactions tied to your per-request tokens — the clearest signal of all.

---

## 10. Reporting (per finding)

```
title          # e.g. "MongoDB NoSQLi auth bypass on POST /api/login via $ne operator"
class          # mongo-nosqli-authbypass | mongo-js-exec | redis-fileewrite | redis-script-exec
               # | sqli-rce:<engine> | ssrf-to-redis | nosqli-blind-read
severity       # impact x exploitability (CVSS vector + reasoning); privilege level noted
surface        # method + path + exact param/sink + content-type
precondition   # identity/role, reachability, engine/version, privilege
poc            # minimal request + the proof (OOB token hit / read-back marker / enabled primitive)
proof          # differential (true/false/denied) and/or OOB interaction log
confidence     # Confirmed | Probable
blast_radius   # data reachable, hosts reachable, enumeration cost, auth-bypass reach
remediation    # see below, specific to the class
cleanup        # markers removed / config restored — confirmed
retest         # stored request to re-verify after fix
```

### Remediation anchors
- **MongoDB:** validate/cast input types; reject objects where scalars are
  expected (block `$`-prefixed keys / operator smuggling); use typed query
  builders; **disable server-side JS** (`--noscripting`); least-privilege DB
  users; sanitize before `$where`/`mapReduce` (ideally never pass input there).
- **Redis:** require strong `AUTH` + ACLs; enable protected-mode; bind to
  loopback/private; firewall the port; `rename-command` for `CONFIG`/`MODULE`/
  `SLAVEOF`/`EVAL` where unused; run as low-priv user with no writable
  web/cron/ssh paths; never expose to untrusted networks or SSRF-reachable
  fetchers.
- **Relational:** parameterized queries only; least-privilege DB account (no
  `FILE`/superuser); disable `xp_cmdshell`/`COPY PROGRAM`/UDF where unneeded;
  set `secure_file_priv`.
- **Cross-cutting:** input allowlists, WAF as defense-in-depth (not the fix),
  egress filtering to kill OOB channels, and monitoring for anomalous
  `CONFIG`/file-write/outbound-from-DB events.

---

## 11. Triage traps (avoid false calls)

- **Status-only oracle** — `200` error envelopes and `500`s mislead; use the
  full differential.
- **Scripting disabled** — a `$where` probe that "errors" may mean JS is off,
  not that you have exec. Distinguish "injected but no eval" from "executed."
- **Redis you don't actually control** — a banner from a shared/managed Redis
  may be out of scope; confirm ownership before any write proof.
- **Public/identical data** — "leaked" data that is the same for all users isn't
  a read-access finding.
- **Session bleed / caching** — a "success" caused by reused auth or a cached
  response; isolate identities, bust caches, re-run.
- **Jitter as time-based** — one slow response is not a time oracle; require
  consistent repeated trials.
- **WAF block mimicking denial** — compare against the app's genuine denied
  baseline.
- **Proof left behind** — an undeleted marker or changed config is both a false
  "still vulnerable" on retest and bad hygiene. Cleanup phase is mandatory.
