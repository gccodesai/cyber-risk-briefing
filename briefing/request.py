"""Scan one repo that a visitor asked for, and write its briefing page to result.json."""
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import collect, detect, writeup
from .run import NAME, add_odds, attempt, choose, describe, find_flaws
from .site import build_page

MAX_FLAWS = 300


def scan(repo, token):
    if not NAME.fullmatch(repo):
        raise ValueError("not a repo name")
    collect.SCORECARD_TIMEOUT = 240
    errors = []
    info = collect.repo_info(repo, token)
    name = info["full_name"]
    release = attempt(errors, "release", detect.release, name, token, errors)
    raw = {"name": name.split("/")[1], "repo": name, "errors": errors, "info": info, "repo_deps": [],
           "release": release, "scorecard": attempt(errors, "scorecard", collect.scorecard, name)}
    projects = find_flaws([raw])
    add_odds(projects)
    row, detail = describe(projects[0], datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%MZ"))
    detail["requested"] = True
    _, page = build_page(detail, row)
    page["writeup"] = writeup.by_rules(page)
    page["requested"], page["source"] = True, detail["source"]
    page["flaws_total"] = len(page["flaws"])
    page["flaws"] = page["flaws"][:MAX_FLAWS]
    return page, errors


if __name__ == "__main__":
    page, errors = scan(os.environ["REPO"], os.environ.get("GITHUB_TOKEN"))
    Path("result.json").write_text(json.dumps(page, separators=(",", ":")))
    print(json.dumps({k: page[k] for k in ("repo", "version", "score", "range", "band", "confidence", "packages", "source", "summary")}, indent=1))
    print("Notes:", *errors, sep="\n  ")
    sys.exit(0)
