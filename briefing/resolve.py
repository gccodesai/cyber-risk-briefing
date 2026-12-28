"""Work out what someone gets when they install a project's latest release.

No project code is run: uv only accepts prebuilt packages, npm has install scripts turned
off, and the other formats are dependency files that are just read.
"""
import json
import os
import re
import subprocess
import tempfile
import tomllib
import urllib.request
from pathlib import Path
from urllib.parse import quote

import yaml

from . import collect
from .http import AGENT, fetch


def dep(ecosystem, name, version, own=False):
    return {"ecosystem": ecosystem, "name": name, "version": version, "self": own}


def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def run(cmd, cwd):
    # Package tools read files written by strangers, so they never see our tokens.
    env = {k: v for k, v in os.environ.items() if not re.search(r"TOKEN|SECRET|_KEY|^ACTIONS_", k)}
    out = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=300)
    if out.returncode:
        raise RuntimeError(f"{cmd[0]} failed: {out.stderr.strip()[-300:]}")
    return out.stdout


def parse_pins(text, own=None):
    found = re.findall(r"^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?==([^\s;]+)", text, re.M)
    return [dep("PyPI", n, v, norm(n) == own) for n, v in found]


def uv_compile(requirements, own=None):
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "in.txt").write_text(requirements)
        return parse_pins(run(["uv", "pip", "compile", "in.txt", "--python-version", "3.12", "--python-platform",
                               "x86_64-manylinux_2_39", "--only-binary", ":all:", "--no-header", "--no-annotate", "-q"], tmp), own)


REQUIREMENT = re.compile(r"([A-Za-z0-9][\w.-]*)\s*(\[[\w,. -]*\])?\s*(\(?[\w.*+!,<>=~ -]*\)?)\s*(;[\w .'\"<>=!()-]*)?")


def clean_requirements(lines):
    """Keep plain "name version" lines. Options, web addresses, file paths and git links could point the
    resolver anywhere, so they are left out. Returns (safe lines, names left out)."""
    safe, left_out = [], []
    for line in lines:
        line = re.split(r"\s#|^#|\s--hash", line)[0].strip().rstrip("\\").strip()
        if not line or line.startswith("--hash"):
            continue
        if REQUIREMENT.fullmatch(line):
            safe.append(line)
        elif not re.match(r"-(r|c|i|f|-(?!editable))", line):
            m = re.match(r"([A-Za-z0-9][\w.-]*)\s*(\[[^\]]*\])?\s*@", line)
            left_out.append(m[1] if m else line[:60])
    return safe, left_out


def requirements(lines):
    safe, left_out = clean_requirements(lines)
    if not safe:
        raise ValueError("no plain requirements")
    return uv_compile("\n".join(safe) + "\n") + [dep("PyPI", n, None) for n in left_out]


def pypi(name):
    # Pinned to the newest version, so the resolver can't quietly settle on an older one.
    version = fetch(f"https://pypi.org/pypi/{quote(name)}/json")[1]["info"]["version"]
    return version, uv_compile(f"{name}=={version}\n", norm(name))


def parse_npm_lock(lock, own=None):
    found = {}
    for path, p in lock["packages"].items():
        if not path or p.get("dev") or p.get("link") or not p.get("version"):
            continue
        name = p.get("name") or path.rsplit("node_modules/", 1)[-1]
        found[(name, p["version"])] = dep("npm", name, p["version"], name == own)
    return list(found.values())


def npm(name):
    version = fetch(f"https://registry.npmjs.org/{quote(name, safe='')}/latest")[1]["version"]
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "package.json").write_text(json.dumps(
            {"name": "scan", "version": "1.0.0", "dependencies": {name: version}}))
        run(["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund",
             "--git=/bin/false"], tmp)  # a dependency that points at a git repo fails instead of being fetched
        return version, parse_npm_lock(json.loads((Path(tmp) / "package-lock.json").read_text()), name)


def parse_go_mod(text, version):
    module = re.search(r"^module\s+(\S+)", text, re.M)[1]
    replaced, deps = {}, {}
    for old, new, ver in re.findall(r"^\s*(?:replace\s+)?(\S+)(?:\s+v\S+)?\s+=>\s+(\S+)(?:\s+(v\S+))?", text, re.M):
        replaced[old] = (new, ver)
    for name, ver in re.findall(r"^\s*(?:require\s+)?([\w.-]+\.[\w-]+/\S+|go\.\S+|\w[\w.-]*\.\w+)\s+(v\d\S*)(?!.*=>)", text, re.M):
        name, ver = replaced.get(name, (name, ver))
        if ver:  # no version = a folder inside the project
            deps[name] = dep("Go", name, ver)
    # Go's own standard library isn't counted: go.mod gives the oldest Go version allowed, not the
    # one a release was built with, so its flaws would mostly be false alarms.
    return [dep("Go", module, version, True), *deps.values()]


def parse_cargo_lock(text):
    return [dep("crates.io", p["name"], p["version"]) for p in tomllib.loads(text)["package"]
            if p.get("source", "").startswith("registry+")]


SIDE = re.compile(r"(^|[/_-])(examples?|demos?|tests?|e2e|docs?|website|playgrounds?|bench\w*|fixtures?|scripts?|tools?)([/_-]|$)", re.I)


def parse_pnpm_lock(text, apps=None):
    """Follow only runtime dependencies from the deployed apps, so dev tools are left out. Without a list
    of apps, start from every part of the project except examples, tests, docs and the like."""
    # Newer lock files can hold a second document, for pnpm's own settings.
    docs = [d for d in yaml.load_all(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)) if d and "snapshots" in d]
    lock = max(docs, key=lambda d: len(d["snapshots"]))
    apps = apps or [p for p in lock["importers"] if not SIDE.search(p)]
    seen, todo, done = {}, [], set()

    def importer(path):
        if path in done:
            return
        done.add(path)
        entry = lock["importers"][path]
        for kind in ("dependencies", "optionalDependencies"):
            for name, d in (entry.get(kind) or {}).items():
                if d["version"].startswith("link:"):
                    parts = []
                    for step in f"{path}/{d['version'][5:]}".split("/"):
                        parts = parts[:-1] if step == ".." else parts + [step]
                    importer("/".join(parts))
                else:
                    todo.append((name, d["version"]))

    for app in apps:
        importer(app)
    while todo:
        name, ref = todo.pop()
        key = ref if re.match(r"@?[^@(]+@", ref) else f"{name}@{ref}"
        if key in seen:
            continue
        bare = key.split("(")[0]
        at = bare.rfind("@")
        version = bare[at + 1:]
        seen[key] = dep("npm", bare[:at], version if collect.EXACT.match(version) else None)
        snap = lock["snapshots"][key]
        for kind in ("dependencies", "optionalDependencies"):
            todo.extend((snap.get(kind) or {}).items())
    return list({(d["name"], d["version"]): d for d in seen.values()}.values())


def release(repo, how, token):
    kind = how["type"]
    if kind in ("pypi", "npm"):
        version, deps = (pypi if kind == "pypi" else npm)(how["name"])
        return {"version": version, "dependencies": deps}
    tag = collect.latest_release(repo, token)
    url = f"https://raw.githubusercontent.com/{repo}/{quote(tag)}/{how['path']}"
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": AGENT}), timeout=60) as resp:
        text = resp.read().decode()
    deps = {"go": lambda: parse_go_mod(text, tag), "cargo": lambda: parse_cargo_lock(text),
            "requirements": lambda: requirements(text.splitlines()),
            "pnpm": lambda: parse_pnpm_lock(text, how["apps"])}[kind]()
    return {"version": tag, "dependencies": deps}
