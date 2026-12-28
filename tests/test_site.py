import json
from datetime import date

from briefing import site


def flaw(sev="high", epss=.01, **k):
    return {"id": "CVE-1", "severity": sev, "epss": epss, "kev": None, "fix": True, "own": False, "status": "affected",
            "packages": ["@a/b@1.0"], "summary": "Bad", "url": "u", **k}


def project(vulns=(), **k):
    return {"name": "App", "repo": "o/app", "score": 20, "range": [20, 20], "band": "Low", "unconfirmed": 0, "release_version": "v1.2",
            "info": {"archived": False}, "scorecard": {"checks": {"Fuzzing": 0}},
            "parts": {"vulnerabilities": 9, "exploitation": 26.2, "practices": 10}, "views": {"release": {"dependencies": 3, "vulnerabilities": list(vulns)}}, **k}


def test_risks_are_grouped_and_ordered():
    vulns = [flaw(), flaw(sev="critical", epss=.02), flaw(sev="medium", epss=.9, packages=["z@1"], fix=False),
             flaw(sev="critical", epss=.2, own=True, fix=False)]
    out = site.risks(project(), vulns)
    assert [r["title"] for r in out] == ["1 known flaw in App itself (critical)", "1 known flaw in z, which it depends on",
                                         "2 known flaws in @a/b, which it depends on (1 critical)"]
    assert out[0]["action"].startswith("No fix is listed") and "@a/b exists" in out[2]["action"]


def test_archived_and_weak_practices_show_up():
    d = project(info={"archived": True}, parts={"vulnerabilities": 0, "exploitation": 0, "practices": 60})
    assert [r["title"] for r in site.risks(d, [])] == ["The project is archived", "Weak security practices"]
    assert "archived" in site.summary(d, [], d["views"]["release"])[-1]


def test_summary_wording():
    text = " ".join(site.summary(project(), [flaw(sev="critical")], {"dependencies": 1}))
    assert "Installing version 1.2 brings in 1 package with 1 known flaw, rated critical." in text and "about 26%" in text
    assert "exploiting 1 of them" in " ".join(site.summary(project(), [flaw(kev="2024-01-01")], {"dependencies": 1}))
    assert "between 10 and 51" in site.summary(project(score=None, range=[10, 51]), [], None)[0]


def test_change_needs_a_week_old_scan():
    today, row = date(2026, 1, 20), {"score": 30}
    assert site.change("r", row, {"2026-01-19": {"r": 10}}, today) is None
    assert site.change("r", row, {"2026-01-10": {"r": 5}, "2026-01-13": {"r": 20}, "2026-01-19": {"r": 1}}, today) == 10
    assert site.change("r", row, {"2026-01-13": {"r": None}}, today) is None
    assert site.change("r", {"score": None}, {"2026-01-13": {"r": 20}}, today) is None


def test_missing_flaw_data_is_not_no_flaws():
    d = project(score=None, range=[11, 76], parts={"vulnerabilities": None, "exploitation": None, "practices": 54}, views={})
    assert site.driver(d, [], None) == "Flaw data missing today"
    assert "couldn't be checked" in site.summary(d, [], None)[1]
    assert site.driver(project(), [], {}) == "No known flaws"
