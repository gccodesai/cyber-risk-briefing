"""Write all 30 cases with the real models, then test whether the reviewer catches planted errors.

Saves every draft so a person can read them: evals/results/writeups.json and writeups.md.
"""
import json
import sys
from collections import Counter
from datetime import datetime, timezone

from briefing import writeup
from briefing.llm import LLMError

from .cases import ROOT, SEEN, SUBTLE, cases


def main():
    if not writeup.clients(writeup.WRITERS):
        print("Add GEMINI_API_KEY and GROQ_API_KEY as repository secrets, then run this again.")
        return 0
    rows, errors = [], []
    for page in cases():
        log = []
        try:
            out = writeup.write(page, log=log)
        except LLMError as err:
            errors.append(f"{page['name']}: {str(err)[:300]}")
            print("ERROR", errors[-1])
            continue
        rows.append({"name": page["name"], "facts": writeup.facts(page), "result": out, "attempts": log})
        print(page["name"], "accepted" if out else "FALLBACK", len(log), [p for a in log for p in a["problems"]])

    caught, tried, misses = 0, 0, []
    usable = [r for r in rows if r["result"] and r["facts"]["risks"]]
    plants = [(r, name, 0, text) for r in usable[:3] for name, text in SUBTLE.items()]
    plants += [(r, "seen before", int(SEEN[r["name"]][0][1:]) - 1, SEEN[r["name"]][1]) for r in usable if r["name"] in SEEN]
    for row, name, n, text in plants:
        final = row["attempts"][-1]
        draft = json.loads(json.dumps(final["draft"]))
        draft["risks"][n]["why"] = text
        try:
            found, _ = writeup.review(draft, row["facts"], final["model"])
        except LLMError as err:
            errors.append(f"review of {row['name']}: {str(err)[:200]}")
            continue
        tried += 1
        caught += bool(found)
        if not found:
            misses.append(f"{row['name']}: {name}")

    n, ok = len(rows), sum(bool(r["result"]) for r in rows)
    first = sum(len(r["attempts"]) == 1 and bool(r["result"]) for r in rows)
    pairs = Counter((r["result"]["model"], r["result"]["reviewer"]) for r in rows if r["result"])
    lines = ["# Write-up evals", "", f"Run {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC, {n} of {len(cases())} cases completed.", "",
             "| Measure | Result |", "|---|---|", f"| Accepted on the first draft | {first}/{n} |", f"| Accepted after a correction | {ok - first}/{n} |",
             f"| Rule-written text shown instead | {n - ok}/{n} |", f"| Subtle planted errors caught by the reviewer | {caught}/{tried} |", "",
             "| Writer | Reviewer | Accepted |", "|---|---|---|", *(f"| {a} | {b} | {c} |" for (a, b), c in pairs.items()), "",
             "## Why drafts were rejected", ""]
    lines += [f"- {r['name']}: {p}" for r in rows for a in r["attempts"] for p in a["problems"]] or ["None were."]
    if misses:
        lines += ["", "## Planted errors the reviewer missed", "", *(f"- {m}" for m in misses)]
    if errors:
        lines += ["", "## Cases that couldn't run", "", *(f"- {e}" for e in errors)]
    out = ROOT / "evals/results"
    (out / "writeups.md").write_text("\n".join(lines) + "\n")
    (out / "writeups.json").write_text(json.dumps(rows, indent=1) + "\n")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
