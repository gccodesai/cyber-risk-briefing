"""The scan report in Markdown."""


def sev(vulns):
    vulns = [v for v in vulns if v["status"] == "affected"]
    return "/".join(str(sum((v["severity"] or "medium") == s for v in vulns))
                    for s in ("critical", "high", "medium", "low"))


def show(x):
    return "?" if x is None else f"{x:.0f}"


def note(d):
    out = []
    if d["info"] and d["info"]["archived"]:
        out.append("archived")
    own = sum(v["own"] and v["status"] == "affected" for v in (d["views"].get("release") or {}).get("vulnerabilities", []))
    if own:
        out.append(f"{own} open in the project itself")
    if d["scorecard"] and d["scorecard"]["source"] == "own run":
        out.append("practices: own scan")
    if d["unconfirmed"]:
        out.append(f"{d['unconfirmed']} unconfirmed flaws, so a range")
    return ", ".join(out)


def write_report(out, details, path):
    rows, by_name = out["projects"], {d["name"]: d for d in details}
    ok = sum(r["confidence"] in ("High", "Medium") for r in rows)
    tests = out["sensitivity"]["tests"]
    worst = min(t["kept"] for t in tests)
    lines = [
        "# Latest scan", "",
        f"Scanned {out['scanned']} · KEV catalog {out['kev_version']}", "",
        f"- **Data gate:** {ok} of {len(rows)} projects reach Medium confidence or better "
        f"(needs 15): **{'pass' if ok >= 15 else 'fail'}**",
        f"- **Weight sensitivity:** at least {worst} of the top 5 stay when any weight moves by "
        f"10 points (needs 4): **{'pass' if worst >= 4 else 'fail'}**", "",
        "## Scores", "",
        "| Project | Score | Band | Confidence | Vulns | Exploit | Practices | Maint. | Release | Notes |",
        "|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        p = r["parts"]
        lines.append(f"| {r['name']} | {show(r['score']) if r['score'] is not None else '–'.join(map(str, r['range']))} | {r['band']} | {r['confidence']} | "
                     f"{show(p['vulnerabilities'])} | "
                     f"{show(p['exploitation'])} | {show(p['practices'])} | {show(p['maintenance'])} | {by_name[r['name']]['release_version'] or '?'} | {note(by_name[r['name']])} |")
    lines += ["", "## Flaws left out of the score", "",
              "The Go database marks every version as affected, but GitHub's advisory gives a range that "
              "excludes this release. *Fixed* means a fix is listed; *unconfirmed* means none is, so the project gets a range instead of a score.", "",
              "| Project | Flaw | Status |", "|---|---|---|"]
    lines += [f"| {d['name']} | [{v['id']}]({v['url']}) | {v['status']} |" for d in details
              for v in (d["views"].get("release") or {}).get("vulnerabilities", []) if v["status"] != "affected"]
    lines += ["", "## What the release installs, compared with everything in the repo", "",
              "Vulnerabilities are critical/high/medium/low.", "",
              "| Project | Repo: exact versions | Repo: vulns | Repo score | Release: deps | Release: vulns | Release score |",
              "|---|---|---|---|---|---|---|"]
    for r in rows:
        v = by_name[r["name"]]["views"]
        a, b = v.get("repo"), v.get("release")
        lines.append(f"| {r['name']} | " + (f"{a['exact']}/{a['dependencies']} | {sev(a['vulnerabilities'])} | {show(a['score'])}"
                                             if a else "– | – | –") + " | " +
                     (f"{b['dependencies']} | {sev(b['vulnerabilities'])} | {show(b['score'])}" if b else "– | – | –") + " |")
    lines += ["", "## Weight sensitivity", "", f"Top 5: {', '.join(out['sensitivity']['top5'])}", "",
              "| Weight moved | Change | Top 5 kept | Projects that change band |", "|---|---|---|---|"]
    lines += [f"| {t['weight']} | {t['change']:+d} | {t['kept']} | {', '.join(t['band_changes']) or 'none'} |" for t in tests]
    problems = [f"- {d['name']}: {e}" for d in details for e in d["errors"]]
    lines += ["", "## Collection problems", ""] + (problems or ["None."]) + [""]
    path.write_text("\n".join(lines))
