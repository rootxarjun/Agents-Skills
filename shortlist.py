#!/usr/bin/env python3
"""VAPT skill shortlist â€” pick the 3-6 relevant skills instead of loading all 166.

Current layout:
  /home/kali/Desktop/          <- router.md, index.md, index.json, shortlist.py
  /home/kali/Agents-Skills/    <- all skill .md files (the shell)

Usage (run from anywhere):
  python3 shortlist.py "signals: stack, endpoints, params, headers, findings"
  python3 shortlist.py "jwt admin panel" --top 4 --full
  python3 shortlist.py --category injection --top 8
  python3 shortlist.py --categories
  python3 shortlist.py --rebuild          # after adding/editing skills

Skills folder is auto-detected (see _find_skills_dir) or pass --skills-dir PATH,
or set env VAPT_SKILLS_DIR.

Exit codes: 0 = ok, 1 = bad usage, 2 = no match.
"""
import argparse
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
INDEX_JSON = os.path.join(HERE, "index.json")
INDEX_MD = os.path.join(HERE, "index.md")


def _find_skills_dir():
    """Locate the skills folder regardless of where it was placed."""
    env = os.environ.get("VAPT_SKILLS_DIR")
    if env and os.path.isdir(env):
        return os.path.abspath(env)
    for cand in (
        os.path.join(HERE, "VAPT Skills"),
        os.path.join(HERE, "agent-skill", "VAPT Skills"),
        os.path.join(HERE, "Agents-Skills"),
        os.path.join(HERE, "..", "Agents-Skills"),
        os.path.join(HERE, "..", "agent-skill", "VAPT Skills"),
        os.path.expanduser("~/Agents-Skills"),
    ):
        if os.path.isdir(cand):
            return os.path.abspath(cand)
    return os.path.abspath(os.path.join(HERE, "VAPT Skills"))


DEFAULT_SKILLS_DIR = _find_skills_dir()

# Frontmatter-less "hunter" skills: infer category from filename.
ALT_CATEGORIES = {
    "csrf-hunter.md": "session",
    "iframe-clickjacking-hunter.md": "client-side",
    "idor-bola.md": "authorization",
    "ssrf-hunter.md": "injection",
    "ssti-hunter.md": "injection",
    "RCE via SQLi.md": "injection",
}

STOP = {"the", "a", "an", "and", "or", "of", "to", "in", "on", "for", "with", "via",
        "test", "testing", "issue", "issues", "check", "find", "skill"}

CATEGORY_ORDER = ["authentication", "session", "authorization", "injection", "xss",
                  "client-side", "api", "file", "logic", "misconfig", "misc"]


# --------------------------------------------------------------------------- #
# index building
# --------------------------------------------------------------------------- #
def parse_skill(path):
    base = os.path.basename(path)
    text = open(path, encoding="utf-8", errors="replace").read()
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    fm = m.group(1) if m else ""

    def one(key):
        mm = re.search(r"^%s:\s*(.+)$" % key, fm, re.M)
        return mm.group(1).strip().strip("\"'") if mm else None

    def lst(key):
        mm = re.search(r"^%s:\s*\[(.*?)\]" % key, fm, re.M)
        if not mm:
            return []
        return [x.strip().strip("\"'") for x in mm.group(1).split(",") if x.strip()]

    name = one("name") or os.path.splitext(base)[0]
    category = one("category") or ALT_CATEGORIES.get(base, "misc")
    tags = lst("tags")

    desc = ""
    dm = re.search(r"^description:\s*(?:>-?|\|)\s*\n((?:[ \t]+.*\n?)+)", fm, re.M)
    if dm:
        desc = " ".join(l.strip() for l in dm.group(1).splitlines()).strip()[:160]
    why = ""
    wm = re.search(r"^##\s*When to Use\s*\n(.*?)(?=^## |\Z)", text, re.S | re.M)
    if wm:
        why = " ".join(l.strip(" -*\t") for l in wm.group(1).strip().splitlines())[:140]

    canonical = one("canonical")
    orchestrator = ("orchestrator" in tags
                    or "orchestrator" in (one("name") or "").lower())
    return {
        "file": base,
        "name": name,
        "category": category,
        "severity": (one("severity") or "").lower(),
        "tags": tags,
        "owasp": lst("owasp"),
        "cwe": lst("cwe"),
        "orchestrator": orchestrator,
        "canonical": canonical,
        "stub": bool(canonical),
        "summary": desc or why or name,
    }


def rebuild(skills_dir):
    paths = sorted(glob.glob(os.path.join(skills_dir, "*.md")))
    entries = [parse_skill(p) for p in paths]
    with open(INDEX_JSON, "w", encoding="utf-8") as f:
        json.dump(entries, f, indent=1)

    bycat = {}
    for e in entries:
        bycat.setdefault(e["category"], []).append(e)
    lines = [
        "# VAPT Skills Index", "",
        "Compact catalog (route with `shortlist.py`, do NOT open every skill file).", "",
        "```",
        f"cd {HERE}",
        'python3 shortlist.py "wordpress php jwt admin panel" --top 6',
        "python3 shortlist.py --category injection --top 8",
        "```", "",
        "Flags: **[O]** orchestrator (entry point for the category) Â· "
        "**[-> name]** stub, load `name.md` instead Â· "
        f"skills dir: `{skills_dir}`", "",
        f"Total: {len(entries)} skills.", "",
    ]
    for cat in CATEGORY_ORDER + sorted(set(bycat) - set(CATEGORY_ORDER)):
        if cat not in bycat:
            continue
        lines += [f"## {cat} ({len(bycat[cat])})", ""]
        for e in sorted(bycat[cat], key=lambda x: (not x["orchestrator"], x["file"].lower())):
            if e["stub"]:
                target = e["canonical"]
                target = target.split("-", 1)[1] if target[:1].isdigit() else target
                mark = f" **[-> {target}]**"
            elif e["orchestrator"]:
                mark = " **[O]**"
            else:
                mark = ""
            sev = f" Â· {e['severity']}" if e["severity"] else ""
            tags = ", ".join(t for t in e["tags"] if t not in ("vapt", "orchestrator"))[:60]
            lines.append(f"- `{e['file']}`{sev}{mark} â€” {tags}")
        lines.append("")
    with open(INDEX_MD, "w", encoding="utf-8") as f:
        f.write("\n".join(lines).rstrip() + "\n")

    print(f"indexed {len(entries)} skills from {skills_dir} "
          f"({sum(e['stub'] for e in entries)} stubs, "
          f"{sum(e['orchestrator'] for e in entries)} orchestrators)")
    print(f"wrote {INDEX_JSON}")
    print(f"wrote {INDEX_MD}")


# --------------------------------------------------------------------------- #
# selection
# --------------------------------------------------------------------------- #
def tokens(text):
    return [t for t in re.split(r"[^a-z0-9]+", text.lower()) if t and t not in STOP]


def main():
    ap = argparse.ArgumentParser(
        description="Shortlist relevant VAPT skills from a compact index.",
        epilog='Example: python3 shortlist.py "php jwt admin panel reset token" --top 5 --full')
    ap.add_argument("signals", nargs="*", help="free text: stack, endpoints, params, headers, findings")
    ap.add_argument("--top", type=int, default=6, help="max skills to return (default 6)")
    ap.add_argument("--category", help="restrict to one category (see --categories)")
    ap.add_argument("--full", action="store_true", help="add one-line 'when to use' hint")
    ap.add_argument("--categories", action="store_true", help="list categories with counts")
    ap.add_argument("--rebuild", action="store_true", help="regenerate index.json and index.md")
    ap.add_argument("--skills-dir", default=DEFAULT_SKILLS_DIR, help="path to the skills folder")
    a = ap.parse_args()

    skills_dir = os.path.abspath(a.skills_dir)

    if a.rebuild:
        rebuild(skills_dir)
        return

    if not os.path.exists(INDEX_JSON):
        print("index.json missing â€” run: python3 shortlist.py --rebuild", file=sys.stderr)
        sys.exit(1)

    entries = json.load(open(INDEX_JSON, encoding="utf-8"))

    if a.categories:
        counts = {}
        for e in entries:
            if not e.get("stub"):
                counts[e["category"]] = counts.get(e["category"], 0) + 1
        for cat in CATEGORY_ORDER + sorted(set(counts) - set(CATEGORY_ORDER)):
            if cat in counts:
                print(f"{cat:15s} {counts[cat]}")
        return

    sig = set(tokens(" ".join(a.signals)))
    if not sig and not a.category:
        ap.print_help()
        sys.exit(1)

    scored = []
    for e in entries:
        if e.get("stub"):
            continue
        if a.category and e["category"] != a.category:
            continue
        slug_toks = set(tokens(e["file"][:-3] + " " + e["name"]))
        tag_toks = set(tokens(" ".join(e["tags"])))
        sum_toks = set(tokens(e.get("summary", "")))
        score = 0.0
        for s in sig:
            if s in tag_toks:
                score += 5
            if s in slug_toks:
                score += 4
            elif any(s in t or t in s for t in slug_toks if len(t) > 3):
                score += 2
            if s in sum_toks:
                score += 1
        if e.get("orchestrator") and (a.category or score > 0):
            score += 1
        if score > 0 or a.category:
            scored.append((score, e))

    scored.sort(key=lambda x: (-x[0], x[1]["category"], x[1]["file"]))
    if not scored:
        print("No match. Read index.md or try broader keywords.", file=sys.stderr)
        sys.exit(2)

    n = min(a.top, len(scored))
    print(f"# top {n} of {len(scored)} candidates â€” open ONLY these\n")
    for score, e in scored[:n]:
        flags = []
        if e.get("orchestrator"):
            flags.append("orchestrator")
        if e.get("severity"):
            flags.append(e["severity"])
        path = os.path.join(skills_dir, e["file"])
        print(f"{path}  [{e['category']} | {', '.join(flags)} | score {score:g}]")
        if a.full:
            print(f"    {e.get('summary', '')[:150]}")


if __name__ == "__main__":
    main()