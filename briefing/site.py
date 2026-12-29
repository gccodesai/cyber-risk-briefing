"""Turn scan results into the small files the website reads.

All wording here is built from the findings by fixed rules, so every statement can be traced.
"""
import json
from datetime import date, timedelta
from pathlib import Path

from . import writeup
from .score import POINTS, WEIGHTS

CHECKS = {
    "Dangerous-Workflow": "Safe build automation", "Binary-Artifacts": "No unreviewable binary files",
    "Branch-Protection": "Main code protected from direct changes", "Code-Review": "Changes reviewed by a second person",
    "Signed-Releases": "Releases signed", "Token-Permissions": "Build access kept to a minimum",
    "Fuzzing": "Automated stress testing (fuzzing)", "Packaging": "Published through an automated process",
    "Pinned-Dependencies": "Build tools locked to exact versions", "SAST": "Automated code scanning",
    "Security-Policy": "Published way to report flaws", "CII-Best-Practices": "Best-practice badge from OpenSSF",
    "License": "Clear license",
}
SEVERITIES = ("critical", "high", "medium", "low")


def slug(repo):
    return repo.replace("/", "__").lower()


def count(n, one, many=None):
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def expected(v):
    """Severity points x chance of exploitation: orders the flaws and the top risks."""
    points = POINTS[v["severity"] or "medium"]
    return (bool(v["kev"]), points * (v["epss"] or 0), points)


def percent(x):
    return "under 1%" if x < 1 else f"about {x:.0f}%"


def tally(vulns):
    return {s: sum((v["severity"] or "medium") == s for v in vulns) for s in SEVERITIES}


def driver(d, vulns, view):
    """`view` is None when it couldn't be worked out what gets installed: unknown, never "no flaws"."""
    if d["info"] and d["info"]["archived"]:
        return "Archived by its owners"
    if d["unconfirmed"]:
        return f"{count(d['unconfirmed'], 'flaw')} not confirmed"
    if d["parts"].get("vulnerabilities") is None:
        return "Flaw data missing today"
    if not vulns:
        return "No known flaws"
    crit = tally(vulns)["critical"]
    return count(len(vulns), "known flaw") + (f", {crit} critical" if crit else "")


def summary(d, vulns, view):
    name, out = d["name"], []
    if d["score"] is None:
        lo, hi = d["range"]
        out.append(f"{name} falls between {lo} and {hi} out of 100, because the evidence doesn't settle on one score.")
    else:
        out.append(f"{name} scores {d['score']} out of 100, which is {d['band'].lower()} risk.")
    if d["parts"].get("vulnerabilities") is None:
        out.append("Its flaws couldn't be checked in the latest scan, so the range covers everything from none to many."
                   if not d.get("requested") else
                   "What it installs couldn't be worked out, so its flaws aren't checked and the range covers everything from none to many.")
    elif view:
        packages = count(view["dependencies"], "package")
        if d["release_version"]:
            text = f"Installing version {d['release_version'].lstrip('v')} brings in {packages}"
        else:
            text = f"Installing its latest code brings in {packages}"
        if vulns:
            t = tally(vulns)
            text += f" with {count(len(vulns), 'known flaw')}"
            if t["critical"]:
                text += f", {t['critical']} of them critical" if len(vulns) > 1 else ", rated critical"
            text += "."
            known = sum(bool(v["kev"]) for v in vulns)
            if known:
                text += f" Attackers are already exploiting {known} of them."
            else:
                text += (" None is on the US government's list of exploited flaws. The estimated chance that at least one "
                         f"is exploited somewhere in the next 30 days is {percent(d['parts']['exploitation'])}.")
        else:
            text += ", with no confirmed known flaws."
        out.append(text)
    if d["info"] and d["info"]["archived"]:
        out.append("Its owners have archived it, so future security fixes are unlikely. That alone puts it at high risk.")
    if d["unconfirmed"]:
        out.append(f"Sources disagree on whether {count(d['unconfirmed'], 'other flaw' if vulns else 'flaw')} "
                   f"{'affects' if d['unconfirmed'] == 1 else 'affect'} this version.")
    return out


def package_name(p):
    return p.rsplit("@", 1)[0]


def risks(d, vulns):
    out = []
    if d["info"] and d["info"]["archived"]:
        out.append({"kind": "archived", "title": "The project is archived", "detail": "Its code is read-only, so newly found flaws are unlikely to be fixed.",
                    "action": "Plan a move to a maintained alternative.", "url": f"https://github.com/{d['repo']}"})
    if d["unconfirmed"]:
        doubtful = [v for v in d["views"]["release"]["vulnerabilities"] if v["status"] == "unconfirmed"]
        out.append({"kind": "unconfirmed", "count": d["unconfirmed"], "title": f"{count(d['unconfirmed'], 'flaw')} may or may not affect this version",
                    "detail": "The Go database lists every version as affected. GitHub's advisories give a range that leaves this one out, but name no fix.",
                    "action": f"Ask the {d['name']} team, or test, before relying on it.", "url": max(doubtful, key=expected)["url"]})
    groups = {}
    for v in vulns:
        # The project's own flaws form one group; otherwise group by the first affected package.
        groups.setdefault(None if v["own"] else package_name(v["packages"][0]), []).append(v)
    for name, vs in sorted(groups.items(), key=lambda g: max(map(expected, g[1])), reverse=True):
        worst = max(vs, key=expected)
        t, fixed = tally(vs), sum(v["fix"] for v in vs)
        where = f"in {d['name']} itself" if name is None else f"in {name}, which it depends on"
        crit = f" ({t['critical']} critical)" if t["critical"] and len(vs) > 1 else " (critical)" if t["critical"] else ""
        if fixed == len(vs):
            action = ("A fixed version exists. Update to it." if name is None
                      else f"A fixed version of {name} exists. Check whether {d['name']} can use it yet.")
        elif fixed:
            action = f"Fixes exist for {fixed} of {len(vs)}. Limit network access until the rest are resolved."
        else:
            action = "No fix is listed. Limit network access and watch for an update."
        out.append({"kind": "flaws", "count": len(vs), "critical": t["critical"], "fixable": fixed,
                    "known_exploited": sum(bool(v["kev"]) for v in vs), "package": name or d["name"],
                    "title": f"{count(len(vs), 'known flaw')} {where}{crit}", "detail": worst["summary"].strip().rstrip(".") or worst["id"],
                    "about": worst.get("about", ""), "action": action, "url": worst["url"], "flaw": worst["id"]})
    if (d["parts"]["practices"] or 0) >= 50:
        zero = [CHECKS[c][0].lower() + CHECKS[c][1:] for c, s in d["scorecard"]["checks"].items() if c in CHECKS and s == 0]
        out.append({"kind": "practices", "title": "Weak security practices", "detail": "Scored 0 out of 10, so missing or very weak: " + ", ".join(zero[:3]) + "." if zero else "Several checks scored low.",
                    "action": "Ask the maintainers about their plans, or add your own checks before adopting updates.",
                    "url": f"https://scorecard.dev/viewer/?uri=github.com/{d['repo']}"})
    return out[:3]


def change(repo, row, history, today):
    """Difference from the latest scan that is 6 to 14 days old. None until there is one."""
    past = [d for d in history if today - timedelta(14) <= date.fromisoformat(d) <= today - timedelta(6)]
    before = history[max(past)].get(repo) if past else None
    return None if before is None or row["score"] is None else row["score"] - before


def build_page(d, r, moved=None):
    """One project's row in the portfolio, and its briefing page."""
    view = d["views"].get("release")
    every = sorted(view["vulnerabilities"], key=expected, reverse=True) if view else []
    vulns = [v for v in every if v["status"] == "affected"]
    row = {"slug": slug(r["repo"]), "name": r["name"], "repo": r["repo"], "group": r["group"], "score": r["score"],
           "range": r["range"], "band": r["band"], "confidence": r["confidence"], "driver": driver(d, vulns, view),
           "change": moved}
    card = d["scorecard"]
    page = {**row, "scanned": d["scanned"], "version": d["release_version"], "installs_from": d.get("installs_from"), "archived": bool(d["info"] and d["info"]["archived"]),
            "parts": d["parts"], "weights": WEIGHTS, "summary": summary(d, vulns, view), "risks": risks(d, vulns),
            "tally": tally(vulns), "packages": view and view["dependencies"], "known_exploited": sum(bool(v["kev"]) for v in vulns), "last_commit": d["info"] and d["info"]["last_commit"][:10],
            "practices": card and {"date": card["date"], "own_run": card["source"] == "own run", "checks": sorted(
                ({"name": CHECKS[c], "score": s} for c, s in card["checks"].items() if c in CHECKS), key=lambda c: (c["score"] < 0, c["score"], c["name"]))},
            "flaws": [{k: v[k] for k in ("id", "severity", "summary", "packages", "epss", "kev", "fix", "status", "url")}
                      for v in every if v["status"] != "fixed"]}
    return row, page


def export(root):
    root = Path(root)
    scores = json.loads((root / "data/scores.json").read_text())
    today = date.fromisoformat(scores["scanned"][:10])
    path = root / "data/history.json"
    history = json.loads(path.read_text()) if path.exists() else {}
    saved = writeup.load(root)
    history[today.isoformat()] = {r["repo"]: r["score"] for r in scores["projects"]}
    path.write_text(json.dumps(dict(sorted(history.items())), indent=0) + "\n")

    out = root / "site/data"
    (out / "projects").mkdir(parents=True, exist_ok=True)
    rows = []
    for r in scores["projects"]:
        d = json.loads((root / "data/repos" / f"{slug(r['repo'])}.json").read_text())
        row, page = build_page(d, r, change(r["repo"], r, history, today))
        rows.append(row)
        page["writeup"] = writeup.current(page, saved) or writeup.by_rules(page)
        (out / "projects" / f"{row['slug']}.json").write_text(json.dumps(page, separators=(",", ":")) + "\n")
    keep = {f"{r['slug']}.json" for r in rows}
    for old in (out / "projects").glob("*.json"):
        if old.name not in keep:
            old.unlink()
    moved = {n for t in scores["sensitivity"]["tests"] for n in t["band_changes"]}
    (out / "portfolio.json").write_text(json.dumps(
        {"scanned": scores["scanned"], "since": min(history), "unstable": sorted(moved),
         "projects": sorted(rows, key=lambda r: r["name"].lower())}, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    export(Path(__file__).resolve().parent.parent)
