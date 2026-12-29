"""Collectors for the free public sources. Each returns plain data, no judgments."""
import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from urllib.parse import quote, unquote

from . import cvss
from .http import NotFound, fetch

SCORECARD_IMAGE = "ghcr.io/ossf/scorecard:v5.7.0"
SCORECARD_TIMEOUT = 900
GH = "https://api.github.com"
OSV = "https://api.osv.dev/v1"
KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)
# purl type -> OSV ecosystem name
ECOSYSTEMS = {"pypi": "PyPI", "npm": "npm", "golang": "Go", "cargo": "crates.io", "maven": "Maven",
              "gem": "RubyGems", "composer": "Packagist", "nuget": "NuGet", "pub": "Pub",
              "hex": "Hex", "swift": "SwiftURL"}
EXACT = re.compile(r"^v?\d+(\.\d+)*([.\-+_]?[0-9A-Za-z]+)*$")


def gh_headers(token):
    head = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    return {**head, "Authorization": f"Bearer {token}"} if token else head


# --- GitHub ---------------------------------------------------------------------------

def repo_info(repo, token, now=None):
    now = now or datetime.now(timezone.utc)
    _, meta = fetch(f"{GH}/repos/{repo}", headers=gh_headers(token))
    _, commits = fetch(f"{GH}/repos/{meta['full_name']}/commits?per_page=1", headers=gh_headers(token))
    last = commits[0]["commit"]["committer"]["date"]
    age = now - datetime.fromisoformat(last.replace("Z", "+00:00"))
    return {"full_name": meta["full_name"], "stars": meta["stargazers_count"],
            "archived": meta["archived"], "last_commit": last, "days_since_commit": max(0, age.days)}


def latest_release(repo, token):
    _, rel = fetch(f"{GH}/repos/{repo}/releases/latest", headers=gh_headers(token))
    return rel["tag_name"]


def sbom(repo, token, wait=300):
    """Ask GitHub to prepare the dependency list, then poll until it is ready."""
    _, job = fetch(f"{GH}/repos/{repo}/dependency-graph/sbom/generate-report", headers=gh_headers(token))
    url = job["sbom_url"]
    if not url.startswith(GH + "/"):
        raise ValueError("unexpected SBOM address")
    deadline = time.time() + wait
    while time.time() < deadline:
        # The finished report redirects to a signed address, which refuses extra credentials.
        status, doc = fetch_redirect(url, gh_headers(token))
        if status == 200 and doc:
            return doc.get("sbom", doc)
        time.sleep(5)
    raise TimeoutError(f"SBOM for {repo} not ready after {wait}s")


def fetch_redirect(url, headers):
    import urllib.error
    import urllib.request

    class NoFollow(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    try:
        with urllib.request.build_opener(NoFollow).open(
                urllib.request.Request(url, headers=headers), timeout=60) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw.strip() else None
    except urllib.error.HTTPError as err:
        if err.code in (301, 302, 303, 307, 308):
            return fetch(err.headers["Location"])
        if err.code == 404 or err.code < 500:
            raise
        return err.code, None


def parse_sbom(doc):
    """SBOM -> dependencies as {ecosystem, name, version or None}. Skips the repo itself
    and GitHub Actions, which run in the build and aren't part of the software."""
    found = {}
    for pkg in doc.get("packages", []):
        purl = next((r["referenceLocator"] for r in pkg.get("externalRefs", [])
                     if r.get("referenceType") == "purl"), "")
        m = re.match(r"pkg:([^/]+)/([^?#]+)", purl)
        if not m or m[1] not in ECOSYSTEMS:
            continue
        name = m[2]
        # The version follows the last "@", but npm scopes ("@babel/core") also use one.
        at = name.rfind("@")
        if at > 0 and "/" not in name[at:]:
            name = name[:at]
        name = unquote(name)
        if m[1] == "maven":
            name = name.replace("/", ":")
        version = (pkg.get("versionInfo") or "").strip()
        version = version if EXACT.match(version) else None
        found[(m[1], name, version)] = {"ecosystem": ECOSYSTEMS[m[1]], "name": name, "version": version}
    return sorted(found.values(), key=lambda d: (d["ecosystem"], d["name"], d["version"] or ""))


# --- OSV ------------------------------------------------------------------------------

def osv_ids(deps):
    """dependency index -> OSV IDs, for dependencies with an exact version."""
    hits = {}
    todo = [(i, {"package": {"ecosystem": d["ecosystem"], "name": d["name"]},
                 "version": d["version"].lstrip("v") if d["ecosystem"] == "Go" else d["version"]})
            for i, d in enumerate(deps) if d["version"]]
    while todo:
        batch, todo = todo[:1000], todo[1000:]
        _, out = fetch(f"{OSV}/querybatch", {"queries": [q for _, q in batch]})
        if len(out["results"]) != len(batch):
            raise ValueError("OSV returned a different number of results")
        for (i, query), result in zip(batch, out["results"]):
            hits.setdefault(i, set()).update(v["id"] for v in result.get("vulns", []))
            if result.get("next_page_token"):
                todo.append((i, {**query, "page_token": result["next_page_token"]}))
    return {i: ids for i, ids in hits.items() if ids}


def osv_record(vid, cache):
    if vid not in cache:
        try:
            _, cache[vid] = fetch(f"{OSV}/vulns/{quote(vid)}")
        except NotFound:
            cache[vid] = None
    return cache[vid]


def record_severity(rec):
    if rec["id"].startswith("MAL-"):
        return "critical"  # the package itself is malware
    named = str((rec.get("database_specific") or {}).get("severity") or "").lower()
    named = {"moderate": "medium"}.get(named, named)
    if named in ("critical", "high", "medium", "low"):
        return named
    scores = [s for s in (cvss.base_score(x.get("score", "")) for x in rec.get("severity", [])) if s]
    return cvss.level(max(scores)) if scores else None


RANK = {None: 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def is_notice(rec):
    """Rust advisories such as "no longer maintained" are notices, not vulnerabilities."""
    kinds = {(a.get("database_specific") or {}).get("informational") for a in rec.get("affected", [])}
    return bool(kinds) and kinds <= {"unmaintained", "notice"}


def events(rec, package):
    return [[e for e in r.get("events", [])] for a in rec.get("affected", [])
            if a.get("package", {}).get("name") == package for r in a.get("ranges", []) if r.get("type") != "GIT"]


def go_status(rec, twins, package):
    """The Go database can't express some projects' version numbers, so it marks every version
    as affected. When GitHub's advisory for the same flaw gives a real range that leaves this
    version out, return "fixed" or "unconfirmed" (no fix listed). None = the match stands."""
    mine = events(rec, package)
    if not rec["id"].startswith("GO-") or not any(r and "introduced" in r[-1] for r in mine):
        return None
    for twin in twins:
        ranges = events(twin, package)
        if ranges and all("fixed" in r[-1] or "last_affected" in r[-1] for r in ranges if r):
            return "fixed" if any("fixed" in e for r in ranges for e in r) else "unconfirmed"
    return None


def has_fix(rec, packages):
    """True when every affected range of these packages ends in a fixed version."""
    ranges = [r for p in packages for r in events(rec, p) if r]
    return bool(ranges) and all("fixed" in r[-1] for r in ranges)


def plain(text, limit=900):
    """An advisory's description as plain text: no code samples, links or headings. The part that says
    what the flaw does to you comes first when the advisory has one."""
    text = re.sub(r"```.*?(```|$)", " ", text or "", flags=re.S)
    impact = re.search(r"^#+\s*Impact\b.*?$(.*?)(?=^#+\s|\Z)", text, re.S | re.M | re.I)
    if impact and len(impact[1].strip()) > 40:
        text = impact[1] + "\n" + text.replace(impact[0], "")
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"https?://\S+|<[^>]+>|^#+.*$|[`*_|>]", " ", text, flags=re.M)
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + "..."


def merge_vulns(deps, hits, cache):
    """One entry per real-world vulnerability. The same flaw often has a GHSA, a CVE and a
    PyPI or Go ID; those are joined through their aliases."""
    parent = {}

    def root(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            x = parent[x]
        return x

    live = {}
    for i, ids in hits.items():
        for vid in ids:
            rec = osv_record(vid, cache)
            if rec is None or rec.get("withdrawn") or is_notice(rec):
                continue
            live.setdefault(vid, set()).add(i)
            for alias in rec.get("aliases", []):
                parent[root(alias)] = root(vid)
            root(vid)
    groups = {}
    for name in list(parent):
        groups.setdefault(root(name), set()).add(name)
    out = []
    for names in groups.values():
        hit = [n for n in names if n in live]
        if not hit:
            continue
        # Go and PyPI records often carry no severity, so also read their GHSA twins.
        recs = [r for r in (osv_record(n, cache) for n in sorted(names)
                            if n in live or n.startswith("GHSA-")) if r and not r.get("withdrawn")]
        severity = max((record_severity(r) for r in recs), key=RANK.get)
        users = sorted({i for n in hit for i in live[n]})
        twins = [r for r in recs if r["id"].startswith("GHSA-") and r["id"] not in live]
        doubts = {go_status(osv_record(n, cache), twins, deps[i]["name"]) for n in hit for i in live[n]}
        out.append({
            "status": "affected" if None in doubts else "unconfirmed" if "unconfirmed" in doubts else "fixed",
            "id": next((n for n in sorted(names) if n.startswith("CVE-")), sorted(hit)[0]),
            "ids": sorted(names), "severity": severity,
            "summary": next((r["summary"] for r in recs if r.get("summary")), ""),
            "about": plain(next((r["details"] for r in recs if r.get("details")), "")),
            "packages": sorted({f"{deps[i]['name']}@{deps[i]['version']}" for i in users}),
            "fix": any(has_fix(osv_record(n, cache), {deps[i]["name"] for i in live[n]}) for n in hit),
            "own": any(deps[i].get("self") for i in users),
            "url": f"https://osv.dev/vulnerability/{sorted(hit)[0]}",
        })
    return out


# --- KEV, EPSS, Scorecard -------------------------------------------------------------

def kev():
    for n, url in enumerate(KEV_URLS):
        try:
            _, doc = fetch(url, tries=2)
            return {v["cveID"]: v["dateAdded"] for v in doc["vulnerabilities"]}, doc["catalogVersion"]
        except Exception:
            if n == len(KEV_URLS) - 1:
                raise


def epss(cves):
    out, cves = {}, sorted(cves)
    for start in range(0, len(cves), 100):  # 100 IDs stays under the 2,000 character limit
        _, doc = fetch(f"https://api.first.org/data/v1/epss?limit=100&cve={','.join(cves[start:start + 100])}")
        out.update({r["cve"]: float(r["epss"]) for r in doc["data"]})
    return out


def scorecard(*names, max_age=60):
    """Published result, or our own run of the same tool when that is missing or old."""
    old = None
    for name in dict.fromkeys(names):
        try:
            _, doc = fetch(f"https://api.scorecard.dev/projects/github.com/{name}")
        except NotFound:
            continue
        old = card(doc, "published")
        if (datetime.now(timezone.utc).date() - datetime.fromisoformat(old["date"]).date()).days <= max_age:
            return old
    return run_scorecard(names[0])


def card(doc, source):
    return {"date": doc["date"][:10], "score": doc["score"], "source": source,
            "checks": {c["name"]: c["score"] for c in doc["checks"]}}


def run_scorecard(name):
    # The same checks as the weekly public scan, minus the two this score leaves out.
    checks = ("Binary-Artifacts,Branch-Protection,CII-Best-Practices,Code-Review,Dangerous-Workflow,Fuzzing,"
              "License,Packaging,Pinned-Dependencies,SAST,Security-Policy,Signed-Releases,Token-Permissions")
    out = subprocess.run(["docker", "run", "--rm", "-e", "GITHUB_AUTH_TOKEN", SCORECARD_IMAGE,
                          f"--repo=github.com/{name}", f"--checks={checks}", "--format=json"],
                         env={**os.environ, "GITHUB_AUTH_TOKEN": os.environ.get("GITHUB_TOKEN", "")},
                         capture_output=True, text=True, timeout=SCORECARD_TIMEOUT)
    try:
        return card(json.loads(out.stdout), "own run")
    except ValueError:
        raise RuntimeError(f"scorecard run failed: {out.stderr.strip()[-200:]}") from None
