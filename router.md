# VAPT Router — read this first

Entry point for the VAPT skill library. If you are an AI agent doing any
vulnerability assessment / pentest task, **start here** and **never open
all skill files**.

## Layout

```
/home/kali/
├── Desktop/
│   ├── router.md             <- this file: rules + how/when to use shortlist.py
│   ├── index.md              <- compact catalog (~3K tokens), grouped by category
│   ├── index.json            <- machine-readable catalog read by shortlist.py
│   └── shortlist.py          <- deterministic selector: signals -> top N skill paths
└── Agents-Skills/            <- THE SHELL: only skill .md files (166 files, ~1.24 MB ≈ 310K tokens)
    ├── sql-injection.md
    ├── jwt-misconfiguration.md
    └── ...
```

The skills folder is a **data store**. Do not `cat *.md`, do not read the
folder listing and open files at random, do not follow every cross-reference.
Use the router to pick a few files, then open only those.

`shortlist.py` auto-detects the skills folder (`~/Agents-Skills`, or
`VAPT Skills/` / `agent-skill/VAPT Skills/` next to the script). To point it
somewhere else, pass `--skills-dir "<path>"` or set `VAPT_SKILLS_DIR`.

## Golden rules

1. Load at most **1 orchestrator + 4 specialists** in main context per phase.
2. Never read more than **6 skill bodies** per phase; if more look relevant,
   split by phase/category or delegate to subagents.
3. Open a shortlisted skill **partially first** (frontmatter + `When to Use` +
   `Preconditions & Signals`, e.g. `sed -n '1,70p' "<path>"`). Read the rest
   only when the signal confirms the skill applies.
4. Cross-references inside skills are **lazy**: load a referenced skill only
   when the current step needs it. Ignore numeric prefixes in old references
   (`48-session-fixation.md` → `session-fixation.md`).
5. Files with `canonical:` in frontmatter are **stubs** — load the canonical
   slug instead. `shortlist.py` already skips them.
6. Prefer umbrella skills over variants (see "Variant families" below).

## When to use `shortlist.py` (and when not to)

| Situation | Do this |
|---|---|
| You have signals: tech stack, endpoints, parameters, headers, observed behavior, error text, a finding to confirm | **Run `shortlist.py "<signals>" --top 6`** — fastest, costs ~200 tokens |
| You know the area but not the exact skill (e.g. "auth stuff") | Run `shortlist.py` with a couple of keywords, or browse `index.md` |
| You want to see what exists in a category | `shortlist.py --categories`, then `shortlist.py --category <cat> --top 8`, or read the category section in `index.md` |
| No signals at all yet (recon phase) | Read `index.md` (or grep it) and pick by category; once recon yields stack/endpoints, switch to `shortlist.py` |
| Skills were added or edited | `shortlist.py --rebuild` — regenerates `index.json` + `index.md` |
| You already know the exact skill filename | Open `~/Agents-Skills/<name>.md` directly; no need to run anything |

Do **not** run `shortlist.py` to dump every skill (`--top 100`) — that defeats
the purpose. Use `--top 4`–`8`.

## How to use `shortlist.py`

Run from any directory (paths are resolved from the script location):

```bash
python3 /home/kali/Desktop/shortlist.py "php wordpress login jwt admin panel"
python3 /home/kali/Desktop/shortlist.py "reset token race condition" --top 4 --full
python3 /home/kali/Desktop/shortlist.py --category injection --top 8 --full
python3 /home/kali/Desktop/shortlist.py --categories
python3 /home/kali/Desktop/shortlist.py --rebuild
```

Flags:

- `--top N` — how many skills to return (default 6).
- `--category CAT` — restrict to one category (`authentication`, `session`,
  `authorization`, `injection`, `xss`, `client-side`, `api`, `file`, `logic`,
  `misconfig`, `misc`).
- `--full` — add a one-line "when to use" hint per skill.
- `--categories` — list categories with counts.
- `--rebuild` — re-parse the skills folder `*.md` and rewrite `index.json` + `index.md`.
- `--skills-dir PATH` — override the skills folder (default: auto-detected `~/Agents-Skills`).

Example output:

```
# top 4 of 41 candidates — open ONLY these

/home/kali/Agents-Skills/exposed-admin-panel.md  [misconfig | high | score 14]
/home/kali/Agents-Skills/jwt-misconfiguration.md  [session | orchestrator, critical | score 11]
/home/kali/Agents-Skills/weak-jwt-signing-configuration.md  [session | critical | score 10]
/home/kali/Agents-Skills/insecure-deserialization.md  [injection | critical | score 5]
```

How to read it:

- **Path** — the exact file to open next. Open only these.
- **`[category | flags | score]`** — `orchestrator` = category entry point
  (good first read, it orders the other skills); `critical/high/medium` =
  severity; **score** = signal overlap (higher = stronger match). Low-score
  tails of the list can be ignored if the top entries clearly fit.
- Sorted by score; ties go alphabetical by category then file.
- Exit codes: `0` ok, `1` bad usage (no signals/args), `2` no match
  (read `index.md` or broaden the keywords).

## Agent workflow

1. **Classify signals** from the request/target: stack, endpoints, params,
   auth mechanism, headers, error text, observed behavior.
2. **Shortlist** with `shortlist.py` (or `index.md` if no signals yet).
3. **Open** the returned paths with `sed -n '1,70p' "<path>"` — frontmatter,
   `When to Use`, `Preconditions & Signals`. Discard obvious non-matches.
4. **Confirm** a signal for the skill (e.g. saw a JWT, saw a `?id=` param),
   then read the rest of that one file and follow its workflow.
5. **Cross-reference lazily** — if the skill points to another skill that the
   current finding actually needs, load only that file.
6. **Subagents for breadth** — for independent categories/phases, spawn one
   subagent per skill/category: "In `/home/kali/Agents-Skills` read ONLY
   `<skill>.md` (plus listed cross-refs). Execute its workflow. Return findings
   JSON + evidence paths, not the skill text." The parent context never loads
   those bodies; categories run in parallel.
7. **Report** findings/evidence; the next phase may shortlist again with the
   new signals.

## Variant families — load the umbrella first

- SQLi: `sql-injection.md` → open `union-` / `boolean-` / `blind-` / `time-based-sql-injection.md` only when the first probe shows that flavor.
- XSS: umbrella → `stored-xss` / `blind-xss` / `dom-xss` only if needed.
- Hunters: `ssrf-hunter`, `ssti-hunter`, `csrf-hunter`, `idor-bola` are self-contained; load one at a time.
- Auth/session: start with the category orchestrator (`authentication-bypass.md`, `jwt-misconfiguration.md`, `insecure-session-cookies.md`).

## Refresh

After adding or editing skills in the skills folder, run:

```bash
python3 /home/kali/Desktop/shortlist.py --rebuild
```

This rewrites `index.json` and `index.md`. Keep frontmatter
`category` / `severity` / `tags` accurate — `shortlist.py` scores on them.
Skills without standard frontmatter (e.g. `*-hunter.md`) fall back to
filename matching and a default category.