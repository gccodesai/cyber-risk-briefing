import json

import pytest

from briefing import collect, detect, resolve
from briefing.http import NotFound


def test_requirements_keep_only_plain_lines():
    safe, left = resolve.clean_requirements("""
requests>=2.0,<3  # comment
uvicorn[standard]==0.3 ; python_version >= "3.9"
numpy
flask==3.0.0 \\
    --hash=sha256:abc
--index-url http://evil.example/simple
--extra-index-url=http://evil.example
-r other.txt
-e git+https://github.com/x/y#egg=y
tool @ https://evil.example/tool.whl
git+https://github.com/x/z
./local
../../etc/passwd
""".splitlines())
    assert safe == ["requests>=2.0,<3", 'uvicorn[standard]==0.3 ; python_version >= "3.9"', "numpy", "flask==3.0.0"]
    assert "tool" in left and not any("index" in x for x in left)
    assert not any(c in line for line in safe for c in "/@:")


def test_package_must_link_back():
    for good in ("https://github.com/Pallets/Flask", "git+https://github.com/pallets/flask.git", "git@github.com:pallets/flask.git", "https://github.com/pallets/flask/issues"):
        assert detect.links_to("pallets/flask", None, good), good
    for bad in ("https://github.com/pallets/flask-evil", "https://github.com/evil/flask", "https://evil.example/pallets/flask", None, 5):
        assert not detect.links_to("pallets/flask", bad), bad


@pytest.fixture
def repo(monkeypatch):
    """A fake repo: a dict of files, and which registry packages link back to it."""
    state = {"files": {}, "pypi": set(), "npm": set(), "tag": "v2"}

    def tag(*_):
        if state["tag"] is None:
            raise NotFound("x")
        return state["tag"]
    monkeypatch.setattr(collect, "latest_release", tag)
    monkeypatch.setattr(detect, "read", lambda r, ref, path: state["files"].get(path))
    monkeypatch.setattr(detect, "on_pypi", lambda n, r: n in state["pypi"])
    monkeypatch.setattr(detect, "on_npm", lambda n, r: n in state["npm"])
    monkeypatch.setattr(resolve, "pypi", lambda n: ("1.0", [resolve.dep("PyPI", n, "1.0", True)]))
    monkeypatch.setattr(resolve, "npm", lambda n: ("3.0", [resolve.dep("npm", n, "3.0", True)]))
    return state["tag"]
    monkeypatch.setattr(collect, "latest_release", tag)
    monkeypatch.setattr(detect, "read", lambda r, ref, path: state["files"].get(path))
    monkeypatch.setattr(detect, "on_pypi", lambda n, r: n in state["pypi"])
    monkeypatch.setattr(detect, "on_npm", lambda n, r: n in state["npm"])
    monkeypatch.setattr(resolve, "pypi", lambda n: ("1.0", [resolve.dep("PyPI", n, "1.0", True)]))
    monkeypatch.setattr(resolve, "npm", lambda n: ("3.0", [resolve.dep("npm", n, "3.0", True)]))
    monkeypatch.setattr(collect, "sbom", lambda *a, **k: {"packages": [{"versionInfo": "1.0", "externalRefs": [
        {"referenceType": "purl", "referenceLocator": "pkg:npm/x@1.0"}]}]})
    return state


def label(repo_name="o/app"):
    errors = []
    out = detect.release(repo_name, None, errors)
    return out["source"]["label"], out["version"], errors


def test_published_package_comes_first(repo):
    repo["files"] = {"pyproject.toml": '[project]\nname = "app-lib"', "go.mod": "module a.com/b\ngo 1.24\n"}
    repo["pypi"] = {"app-lib"}
    assert label()[:2] == ("the app-lib package on PyPI", "1.0")


def test_look_alike_package_is_not_used(repo):
    repo["files"] = {"package.json": '{"name": "app"}', "go.mod": "module a.com/b\ngo 1.24\n"}
    assert label()[:2] == ("go.mod in v2", "v2")


def test_private_package_json_and_no_release(repo):
    repo["tag"] = None
    repo["files"] = {"package.json": '{"name": "app", "private": true}',
                     "package-lock.json": json.dumps({"packages": {"": {}, "node_modules/x": {"version": "1.0"}}})}
    repo["npm"] = set()
    assert label()[:2] == ("package-lock.json in the latest code", None)


def test_scoped_npm_name(repo):
    repo["npm"] = {"@app/app"}
    assert label()[0] == "the @app/app package on npm"


def test_unreadable_files_leave_the_flaws_unknown(repo):
    repo["files"] = {"pyproject.toml": "not toml [", "package.json": "[]", "go.mod": "nonsense", "Cargo.lock": "=", "pnpm-lock.yaml": "a: 1",
                     "package-lock.json": "{}", "requirements.txt": "--index-url http://evil.example"}
    errors = []
    assert detect.release("o/app", None, errors) is None and len(errors) == 6


def test_tools_never_see_tokens(monkeypatch, tmp_path):
    for k in ("GITHUB_TOKEN", "GEMINI_API_KEY", "ACTIONS_ID_TOKEN_REQUEST_URL"):
        monkeypatch.setenv(k, "leak")
    assert "leak" not in resolve.run(["env"], tmp_path)
