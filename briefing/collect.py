"""Collectors for the free public sources. Each returns plain data, no judgments."""
import re
import time
from datetime import datetime, timezone
from urllib.parse import quote, unquote

from . import cvss
from .http import NotFound, fetch

GH = "https://api.github.com"
OSV = "https://api.osv.dev/v1"
DEPS = "https://api.deps.dev/v3"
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
            import json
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


# --- deps.dev -------------------------------------------------------------------------

DEPS_TO_OSV = {"PYPI": "PyPI", "NPM": "npm", "GO": "Go", "CARGO": "crates.io", "MAVEN": "Maven"}


def published(package):
    """What someone gets when they install the latest release: the package itself plus
    every dependency, with versions resolved by deps.dev."""
    system, name = package.split("/", 1)
    base = f"{DEPS}/systems/{system}/packages/{quote(name, safe='')}"
    _, info = fetch(base)
    versions = info["versions"]
    pick = next((v for v in versions if v.get("isDefault")), versions[-1])["versionKey"]["version"]
    _, graph = fetch(f"{base}/versions/{quote(pick, safe='')}:dependencies")
    deps = [{"ecosystem": DEPS_TO_OSV[n["versionKey"]["system"]], "name": n["versionKey"]["name"],
             "version": n["versionKey"]["version"], "direct": n.get("relation") == "DIRECT",
             "self": n.get("relation") == "SELF"} for n in graph.get("nodes", [])]
    return {"version": pick, "dependencies": deps, "error": graph.get("error") or None}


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
            if rec is None or rec.get("withdrawn"):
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
        out.append({
            "id": next((n for n in sorted(names) if n.startswith("CVE-")), sorted(hit)[0]),
            "ids": sorted(names), "severity": severity,
            "summary": next((r["summary"] for r in recs if r.get("summary")), ""),
            "packages": sorted({f"{deps[i]['name']}@{deps[i]['version']}" for i in users}),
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


def scorecard(*names):
    for name in dict.fromkeys(names):
        try:
            _, doc = fetch(f"https://api.scorecard.dev/projects/github.com/{name}")
            return {"date": doc["date"][:10], "score": doc["score"],
                    "checks": {c["name"]: c["score"] for c in doc["checks"]}}
        except NotFound:
            continue
    return None
