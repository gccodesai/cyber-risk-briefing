from briefing import collect
from briefing.run import NAME, evaluate


def pkg(purl, version):
    return {"versionInfo": version, "externalRefs": [{"referenceType": "purl", "referenceLocator": purl}]}


def test_parse_sbom():
    doc = {"packages": [
        pkg("pkg:github/ollama/ollama@main", "main"), pkg("pkg:githubactions/actions/checkout@4.%2A.%2A", "4.*.*"),
        pkg("pkg:npm/%40babel/core@7.2.0", "7.2.0"), pkg("pkg:npm/%40types/node", "^20"),
        pkg("pkg:golang/golang.org/x/net@0.17.0", "0.17.0"), pkg("pkg:pypi/requests", ">= 2.0, < 3"),
        pkg("pkg:maven/org.apache/log4j@2.14.1", "2.14.1"), pkg("pkg:pypi/requests", ">= 2.0, < 3"),
        {"versionInfo": "1.0"}]}
    assert [(d["ecosystem"], d["name"], d["version"]) for d in collect.parse_sbom(doc)] == [
        ("Go", "golang.org/x/net", "0.17.0"), ("Maven", "org.apache:log4j", "2.14.1"), ("PyPI", "requests", None),
        ("npm", "@babel/core", "7.2.0"), ("npm", "@types/node", None)]


def test_merge_vulns_joins_aliases_and_drops_withdrawn():
    deps = [{"name": "x", "version": "1", "ecosystem": "PyPI"}, {"name": "x", "version": "2", "ecosystem": "PyPI"}]
    cache = {
        "PYSEC-1": {"id": "PYSEC-1", "aliases": ["CVE-2024-1", "GHSA-a"]},
        "GHSA-a": {"id": "GHSA-a", "aliases": ["CVE-2024-1"], "summary": "Bad", "database_specific": {"severity": "HIGH"}},
        "GHSA-b": {"id": "GHSA-b", "withdrawn": "2024-01-01"},
        "GO-1": {"id": "GO-1", "aliases": ["GHSA-c"]},
        "GHSA-c": {"id": "GHSA-c", "database_specific": {"severity": "MODERATE"}}}
    out = collect.merge_vulns(deps, {0: {"PYSEC-1", "GHSA-b"}, 1: {"GHSA-a", "GO-1"}}, cache)
    assert sorted((v["id"], v["severity"], len(v["packages"])) for v in out) == [("CVE-2024-1", "high", 2), ("GO-1", "medium", 1)]


def test_osv_paging(monkeypatch):
    def fake(url, body):
        return 200, {"results": [{"vulns": [{"id": "B"}]} if q.get("page_token") else
                                 {"vulns": [{"id": "A"}], "next_page_token": "t"} for q in body["queries"]]}
    monkeypatch.setattr(collect, "fetch", fake)
    deps = [{"ecosystem": "PyPI", "name": "x", "version": "1"}, {"ecosystem": "PyPI", "name": "y", "version": None}]
    assert collect.osv_ids(deps) == {0: {"A", "B"}}


def test_mostly_ranges_means_unknown():
    raw = {"scorecard": None, "info": {"days_since_commit": 1, "archived": False}}
    out = evaluate(raw, {"exact": 4, "total": 10, "vulns": []})
    assert out["parts"]["vulnerabilities"] is None and out["band"] == "Unknown" and out["confidence"] == "Low"


def test_repo_names():
    assert NAME.match("run-llama/llama_index")
    for bad in ("a", "a/b/c", "../x", "a/b?x=1", "a/b\n", "a b/c"):
        assert not NAME.fullmatch(bad)


def go_record(rid, rng, **extra):
    return {"id": rid, "affected": [{"package": {"name": "m"}, "ranges": [{"type": "SEMVER", "events": rng}]}], **extra}


def test_open_ended_go_matches_defer_to_github():
    deps = [{"name": "m", "version": "v3.0.8", "ecosystem": "Go"}]
    def status(go, ghsa, hits=("GO-1",)):
        cache = {"GO-1": go_record("GO-1", go, aliases=["GHSA-a"]), "GHSA-a": go_record("GHSA-a", ghsa)}
        return collect.merge_vulns(deps, {0: set(hits)}, cache)[0]["status"]
    zero = [{"introduced": "0"}]
    assert status(zero, zero + [{"fixed": "2.5.27"}]) == "fixed"
    assert status(zero + [{"fixed": "0.1"}, {"introduced": "0.2"}], zero + [{"fixed": "2.4"}]) == "fixed"
    assert status(zero, zero + [{"last_affected": "0.3.3"}]) == "unconfirmed"
    assert status(zero, zero) == "affected"
    assert status(zero + [{"fixed": "4.0"}], zero + [{"fixed": "2.0"}]) == "affected"
    assert status(zero, zero + [{"fixed": "4.0"}], ("GO-1", "GHSA-a")) == "affected"


def test_unmaintained_notices_are_not_vulnerabilities():
    deps = [{"name": "m", "version": "1", "ecosystem": "crates.io"}]
    rec = go_record("RUSTSEC-1", [{"introduced": "0"}])
    assert len(collect.merge_vulns(deps, {0: {"RUSTSEC-1"}}, {"RUSTSEC-1": rec})) == 1
    rec["affected"][0]["database_specific"] = {"informational": "unmaintained"}
    assert collect.merge_vulns(deps, {0: {"RUSTSEC-1"}}, {"RUSTSEC-1": rec}) == []


def test_unconfirmed_flaws_give_a_range():
    raw = {"scorecard": {"checks": {"License": 10}}, "info": {"days_since_commit": 1, "archived": False}}
    vuln = {"severity": "critical", "epss": 0.5, "kev": None, "status": "unconfirmed"}
    out = evaluate(raw, {"exact": 1, "total": 1, "vulns": [vuln] * 4})
    assert out["score"] is None and out["range"] == [0, 63] and out["band"] == "Unknown"
    out = evaluate(raw, {"exact": 1, "total": 1, "vulns": [{**vuln, "status": "fixed"}]})
    assert out["score"] == 0


def test_fix_needs_every_range_closed():
    zero = [{"introduced": "0"}]
    assert collect.has_fix(go_record("A", zero + [{"fixed": "2"}]), {"m"})
    assert not collect.has_fix(go_record("A", zero + [{"fixed": "2"}, {"introduced": "3"}]), {"m"})
    assert not collect.has_fix(go_record("A", zero + [{"last_affected": "2"}]), {"m"})
    assert not collect.has_fix(go_record("A", zero + [{"fixed": "2"}]), {"other"})


def test_plain_description():
    text = "### Summary\nBad `x`.\n```py\nexploit()\n```\n### Impact\nAn attacker can make the *service* slow by sending large files. See [here](https://a.b).\n### Fix\nUpdate."
    out = collect.plain(text)
    assert out.startswith("An attacker can make the service slow by sending large files. See here.")
    assert "exploit()" not in out and "http" not in out and "#" not in out and "Bad" in out
    assert len(collect.plain("word " * 500)) <= 903 and collect.plain(None) == ""
