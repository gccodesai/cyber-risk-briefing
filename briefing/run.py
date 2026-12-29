"""Scan the portfolio: collect, score, test the scoring, write JSON and a report."""
import json
import os
import re
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timezone
from pathlib import Path

from . import collect, resolve, score
from .http import NotFound
from .report import write_report
from .site import export

ROOT = Path(__file__).resolve().parent.parent
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$")


def attempt(errors, label, fn, *args):
    # Two tries: a passing network fault shouldn't leave a project without data for a day.
    try:
        try:
            return fn(*args)
        except NotFound:
            raise
        except Exception:
            time.sleep(20)
            return fn(*args)
    except NotFound:
        errors.append(f"{label}: not found")
    except Exception as err:
        errors.append(f"{label}: {type(err).__name__}: {err}"[:200])
    return None


def gather(item, token):
    if not NAME.match(item["repo"]):
        raise ValueError(f"bad repo name {item['repo']!r}")
    errors = []
    info = attempt(errors, "github", collect.repo_info, item["repo"], token)
    name = info["full_name"] if info else item["repo"]
    doc = attempt(errors, "sbom", collect.sbom, name, token)
    return {**item, "errors": errors, "info": info, "repo": name,
            "repo_deps": collect.parse_sbom(doc) if doc else [],
            "release": attempt(errors, "release", resolve.release, name, item["installs"], token),
            "scorecard": attempt(errors, "scorecard", collect.scorecard, name, item["repo"])}


KEEP_DAYS = 7


def reuse_release(raws, path, today):
    """Remember each project's package list. When today's can't be worked out (a registry fault, or a
    package caught mid-publish), use the last good one if it is recent. Flaws are still looked up fresh."""
    saved = json.loads(path.read_text()) if path.exists() else {}
    for raw in raws:
        if raw["release"] and raw["release"]["dependencies"]:
            saved[raw["repo"]] = {"date": today.isoformat(), **raw["release"]}
        elif (old := saved.get(raw["repo"])) and (today - date.fromisoformat(old["date"])).days <= KEEP_DAYS:
            raw["release"] = old
    path.write_text("{\n" + ",\n".join(f"{json.dumps(k)}: {json.dumps(v, separators=(',', ':'))}"
                                         for k, v in sorted(saved.items())) + "\n}\n")


def views(raw):
    """Two dependency lists: what the latest release installs (scored), and everything named
    in the repo's files, including examples, tests and demos (background only)."""
    out = {}
    if raw["repo_deps"]:
        exact = sum(d["version"] is not None for d in raw["repo_deps"])
        out["repo"] = {"deps": raw["repo_deps"], "total": len(raw["repo_deps"]), "exact": exact}
    rel = raw["release"]
    if rel and rel["dependencies"]:
        exact = sum(d["version"] is not None for d in rel["dependencies"])
        out["release"] = {"deps": rel["dependencies"], "total": len(rel["dependencies"]), "exact": exact}
    return out


def evaluate(raw, view, weights=score.WEIGHTS):
    share = view["exact"] / view["total"] if view else 0
    usable = view if view and share >= score.MIN_EXACT else None
    card, info = raw["scorecard"], raw["info"]

    def rate(statuses):
        vulns = [v for v in usable["vulns"] if v["status"] in statuses] if usable else None
        parts = {
            "vulnerabilities": None if vulns is None else score.vulnerabilities(vulns),
            "exploitation": None if vulns is None else score.exploitation(vulns),
            "practices": score.practices(card["checks"]) if card else None,
            "maintenance": score.maintenance(info["days_since_commit"], info["archived"]) if info else None,
        }
        return parts, score.combine(parts, kev=bool(vulns) and any(v["kev"] for v in vulns),
                                    archived=bool(info) and info["archived"], weights=weights)

    parts, result = rate({"affected"})
    unconfirmed = sum(v["status"] == "unconfirmed" for v in usable["vulns"]) if usable else 0
    if unconfirmed:
        # Best case: none of them apply. Worst case: all do. Not enough is known for one number.
        worst = rate({"affected", "unconfirmed"})[1]
        low, high = result["range"][0], worst["range"][1]
        if high != low:
            same = score.band(low) == score.band(high)
            result = {"score": None, "exact": None, "range": [low, high],
                      "band": score.band(low) if same else "Unknown"}
    points, level = score.confidence(share, card is not None, info is not None)
    return {**result, "parts": {k: None if v is None else round(v, 1) for k, v in parts.items()},
            "confidence": level, "confidence_points": points, "exact_share": round(share, 3),
            "unconfirmed": unconfirmed}


def choose(vs):
    return "release" if "release" in vs else None


def sensitivity(projects):
    """Does the picture change when any one weight moves by 10 points?"""
    def scan(weights):
        return {p["name"]: evaluate(p["raw"], p["views"].get(p["basis"]), weights) for p in projects}

    def top(rows):
        return sorted((n for n in rows if rows[n]["exact"] is not None), key=lambda n: (-rows[n]["exact"], n))[:5]
    base, tests = scan(score.WEIGHTS), []
    for k in score.WEIGHTS:
        for by in (10, -10):
            rows = scan(score.shifted_weights(k, by))
            tests.append({"weight": k, "change": by, "kept": len(set(top(base)) & set(top(rows))),
                          "band_changes": sorted(n for n in rows if rows[n]["band"] != base[n]["band"])})
    return {"top5": top(base), "tests": tests}


def find_flaws(raws):
    cache, projects = {}, []
    for raw in raws:
        vs = views(raw)
        for label in list(vs):
            hits = attempt(raw["errors"], f"osv ({label})", collect.osv_ids, vs[label]["deps"])
            if hits is None:
                del vs[label]  # unknown, never "no vulnerabilities"
                continue
            need = {v for ids in hits.values() for v in ids} - cache.keys()
            with ThreadPoolExecutor(8) as pool:
                list(pool.map(lambda v: collect.osv_record(v, cache), sorted(need)))
            vs[label]["vulns"] = collect.merge_vulns(vs[label]["deps"], hits, cache)
        raw["errors"] = list(dict.fromkeys(raw["errors"]))
        projects.append({"name": raw["name"], "raw": raw, "views": vs, "basis": choose(vs)})
        print(raw["repo"], {k: (v["exact"], v["total"], len(v["vulns"])) for k, v in vs.items()}, raw["errors"])
    return projects


def add_odds(projects):
    """Mark flaws known to be exploited, and add the chance of exploitation to the rest."""
    # KEV and EPSS are needed for every score, so a failure here stops the run.
    known, kev_version = collect.kev()
    every = [v for p in projects for view in p["views"].values() for v in view["vulns"]]
    cve_ids = lambda v: [i for i in v["ids"] if i.startswith("CVE-")]
    odds = collect.epss({c for v in every for c in cve_ids(v)})
    for v in every:
        v["kev"] = next((known[c] for c in cve_ids(v) if c in known), None)
        v["epss"] = max((odds[c] for c in cve_ids(v) if c in odds), default=None)
        v["rank"] = [bool(v["kev"]), v["epss"] or 0, collect.RANK[v["severity"]]]
    return kev_version


def describe(p, now):
    """Score one project. Returns its row in the overall list and everything behind it."""
    raw = p["raw"]
    results = {k: evaluate(raw, v) for k, v in p["views"].items()}
    main_result = results.get(p["basis"]) or evaluate(raw, None)
    row = {"name": p["name"], "repo": raw["repo"], "group": raw.get("group"), "basis": p["basis"],
           **{k: v for k, v in main_result.items() if k != "exact"}}
    detail = {**row, "scanned": now, "errors": raw["errors"], "info": raw["info"],
              "scorecard": raw["scorecard"], "installs": raw.get("installs"),
              "release_version": (raw["release"] or {}).get("version"),
              "installs_from": (raw["release"] or {}).get("date"),
              "source": (raw["release"] or {}).get("source"),
              "views": {k: {"score": results[k]["score"], "band": results[k]["band"],
                            "parts": results[k]["parts"], "confidence": results[k]["confidence"],
                            "dependencies": v["total"], "exact": v["exact"],
                            "vulnerabilities": [{a: b for a, b in x.items() if a != "rank" and not (a == "about" and k == "repo")} for x in
                                                sorted(v["vulns"], key=lambda x: x["rank"], reverse=True)]}
                        for k, v in p["views"].items()}}
    return row, detail


def main():
    token = os.environ.get("GITHUB_TOKEN")
    portfolio = json.loads((ROOT / "data/portfolio.json").read_text())
    with ThreadPoolExecutor(4) as pool:
        raws = list(pool.map(lambda i: gather(i, token), portfolio))
    reuse_release(raws, ROOT / "data/installs.json", datetime.now(timezone.utc).date())
    projects = find_flaws(raws)
    kev_version = add_odds(projects)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
    (ROOT / "data/repos").mkdir(exist_ok=True)
    (ROOT / "reports").mkdir(exist_ok=True)
    rows = []
    for p in projects:
        raw = p["raw"]
        row, detail = describe(p, now)
        rows.append(row)
        path = ROOT / "data/repos" / f"{raw['repo'].replace('/', '__').lower()}.json"
        path.write_text(json.dumps(detail, indent=1) + "\n")
        p["detail"] = detail
    rows.sort(key=lambda r: (-sum(r["range"]), r["name"]))
    out = {"scanned": now, "kev_version": kev_version, "weights": score.WEIGHTS,
           "projects": rows, "sensitivity": sensitivity(projects)}
    (ROOT / "data/scores.json").write_text(json.dumps(out, indent=1) + "\n")
    write_report(out, [p["detail"] for p in projects], ROOT / "reports/latest.md")
    export(ROOT)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        traceback.print_exc()
        sys.exit(1)
