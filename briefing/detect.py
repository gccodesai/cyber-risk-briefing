"""For a repo nobody has set up by hand: work out what its latest release installs.

Tried in this order, stopping at the first that works:
1. its package on PyPI or npm, if that package links back to this repo
2. its own dependency file: Go, Rust, pnpm, npm or Python
If neither works, its flaws are left unknown and it gets a range. GitHub's list of everything named in a
repo's files is no substitute: it scored Linux as low risk from 12 helper scripts, and Excalidraw as
critical because of its test tools.
Files come from strangers: they are size-limited, only read, and never run.
"""
import json
import re
import tomllib
import urllib.error
import urllib.request
from urllib.parse import quote

import yaml

from . import collect, resolve
from .http import AGENT, NotFound, fetch

MAX_BYTES = 15_000_000
MAX_PACKAGES = 10_000


def read(repo, ref, path):
    """A file's text, or None if the repo doesn't have it."""
    url = f"https://raw.githubusercontent.com/{repo}/{quote(ref)}/{path}"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": AGENT}), timeout=60) as resp:
            raw = resp.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as err:
        if err.code == 404:
            return None
        raise
    if len(raw) > MAX_BYTES:
        raise ValueError(f"{path} is too large")
    return raw.decode("utf-8", "replace")


def links_to(repo, *texts):
    """True when a package's own page names this repo. Stops a look-alike name being scored instead."""
    pattern = re.compile(r"github\.com[/:]" + re.escape(repo) + r"(\.git)?/?($|[/#?\s])", re.I)
    return any(isinstance(t, str) and pattern.search(t) for t in texts)


def on_pypi(name, repo):
    if not re.fullmatch(r"[A-Za-z0-9][\w.-]{0,99}", name):
        return False
    try:
        info = fetch(f"https://pypi.org/pypi/{quote(name)}/json")[1]["info"]
    except NotFound:
        return False
    return links_to(repo, info.get("home_page"), *(info.get("project_urls") or {}).values())


def on_npm(name, repo):
    if not re.fullmatch(r"(@[a-z0-9._~-]+/)?[a-z0-9._~-]{1,200}", name):
        return False
    try:
        info = fetch(f"https://registry.npmjs.org/{quote(name, safe='')}/latest")[1]
    except NotFound:
        return False
    where = info.get("repository")
    where = where.get("url") if isinstance(where, dict) else where
    return links_to(repo, where, f"https://github.com/{where.removeprefix('github:')}" if isinstance(where, str) and ":" not in where.removeprefix("github:") else None)


def names(files):
    """Package names the repo gives itself: (PyPI, npm)."""
    py = js = None
    try:
        doc = tomllib.loads(files["pyproject.toml"] or "")
        py = doc.get("project", {}).get("name") or doc.get("tool", {}).get("poetry", {}).get("name")
    except (tomllib.TOMLDecodeError, AttributeError):
        pass
    try:
        doc = json.loads(files["package.json"] or "{}")
        js = None if doc.get("private") else doc.get("name")
    except (ValueError, AttributeError):
        pass
    return (py if isinstance(py, str) else None), (js if isinstance(js, str) else None)


def options(repo, tag, files, get):
    """Yield (kind, label, function returning (version, dependencies)), best first."""
    base = repo.split("/")[1]
    py, js = names(files)
    here = tag or "the latest code"

    def package(kind, name):
        lookup = resolve.pypi if kind == "PyPI" else resolve.npm
        return "package", f"the {name} package on {kind}", lambda: lookup(name)

    def file(path, parse):
        return "file", f"{path} in {here}", lambda: (tag, parse(get(path)))

    if py and on_pypi(py, repo):
        yield package("PyPI", py)
    if js and on_npm(js, repo):
        yield package("npm", js)
    if get("go.mod"):
        yield file("go.mod", lambda t: [d for d in resolve.parse_go_mod(t, tag) if d["version"] or not d["self"]])
    if get("Cargo.lock"):
        yield file("Cargo.lock", resolve.parse_cargo_lock)
    owner = repo.split("/")[0].lower()
    guesses = [(base, "PyPI", on_pypi), *((n, "npm", on_npm) for n in dict.fromkeys(
        (base.lower(), f"@{base.lower()}/{base.lower()}", f"@{owner}/{base.lower()}")))]
    for name, kind, check in guesses:
        if name not in (py, js) and check(name, repo):
            yield package(kind, name)
    if get("pnpm-lock.yaml"):
        yield file("pnpm-lock.yaml", lambda t: resolve.parse_pnpm_lock(t, list(yaml.load(
            t, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))["importers"])))
    if get("package-lock.json"):
        yield file("package-lock.json", lambda t: resolve.parse_npm_lock(json.loads(t)))
    if get("requirements.txt"):
        yield file("requirements.txt", lambda t: resolve.requirements(t.splitlines()))
    if py:
        yield file("pyproject.toml", lambda t: resolve.requirements(tomllib.loads(t)["project"]["dependencies"]))


def release(repo, token, errors):
    try:
        tag = collect.latest_release(repo, token)
    except NotFound:
        tag = None
    seen = {}

    def get(path):
        if path not in seen:
            seen[path] = read(repo, tag or "HEAD", path)
        return seen[path]

    files = {p: get(p) for p in ("pyproject.toml", "package.json")}
    for kind, label, work in options(repo, tag, files, get):
        try:
            version, deps = work()
        except Exception as err:  # a file we can't use is a reason to try the next one, not to stop
            errors.append(f"{label}: {type(err).__name__}: {err}"[:200])
            continue
        if deps:
            return {"version": version, "dependencies": deps[:MAX_PACKAGES], "source": {"kind": kind, "label": label}}
    errors.append("release: no published package or supported dependency file")
    return None
