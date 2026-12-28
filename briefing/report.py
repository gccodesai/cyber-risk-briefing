"""Phase 1 report in Markdown."""


def sev(vulns):
    return "/".join(str(sum((v["severity"] or "medium") == s for v in vulns))
                    for s in ("critical", "high", "medium", "low"))


def show(x):
    return "?" if x is None else f"{x:.0f}"


def write_report(out, details, path):
    rows, by_name = out["projects"], {d["name"]: d for d in details}
    ok = sum(r["confidence"] in ("High", "Medium") for r in rows)
    tests = out["sensitivity"]["tests"]
    worst = min(t["kept"] for t in tests)
    lines = [
        "# Phase 1: does the data support the score?", "",
        f"Scanned {out['scanned']} · KEV catalog {out['kev_version']}", "",
        f"- **Data gate:** {ok} of {len(rows)} projects reach Medium confidence or better "
        f"(needs 15): **{'pass' if ok >= 15 else 'fail'}**",
        f"- **Weight sensitivity:** at least {worst} of the top 5 stay when any weight moves by "
        f"10 points (needs 4): **{'pass' if worst >= 4 else 'fail'}**", "",
        "## Scores", "",
        "| Project | Score | Band | Confidence | Range | Vulns | Exploit | Practices | Maint. | Basis |",
        "|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        p = r["parts"]
        lines.append(f"| {r['name']} | {show(r['score'])} | {r['band']} | {r['confidence']} | "
                     f"{r['range'][0]}–{r['range'][1]} | {show(p['vulnerabilities'])} | "
                     f"{show(p['exploitation'])} | {show(p['practices'])} | {show(p['maintenance'])} | {r['basis']} |")
    lines += ["", "## Repo files compared with the released package", "",
              "Vulnerabilities are critical/high/medium/low.", "",
              "| Project | Repo: exact versions | Repo: vulns | Repo score | Package: deps | Package: vulns | Package score |",
              "|---|---|---|---|---|---|---|"]
    for r in rows:
        v = by_name[r["name"]]["views"]
        a, b = v.get("repo"), v.get("published")
        lines.append(f"| {r['name']} | " + (f"{a['exact']}/{a['dependencies']} | {sev(a['vulnerabilities'])} | {show(a['score'])}"
                                             if a else "– | – | –") + " | " +
                     (f"{b['dependencies']} | {sev(b['vulnerabilities'])} | {show(b['score'])}" if b else "– | – | –") + " |")
    lines += ["", "## Weight sensitivity", "", f"Top 5: {', '.join(out['sensitivity']['top5'])}", "",
              "| Weight moved | Change | Top 5 kept |", "|---|---|---|"]
    lines += [f"| {t['weight']} | {t['change']:+d} | {t['kept']} |" for t in tests]
    problems = [f"- {d['name']}: {e}" for d in details for e in d["errors"]]
    lines += ["", "## Collection problems", ""] + (problems or ["None."]) + [""]
    path.write_text("\n".join(lines))
