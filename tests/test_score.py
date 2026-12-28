import pytest
from briefing import cvss, score


def v(severity, epss=0.0, kev=None):
    return {"severity": severity, "epss": epss, "kev": kev}


EXAMPLE = ([v("critical", .3)] + [v("high", .1)] + [v("high")] * 2 + [v("medium")] * 6 + [v("low")] * 2)


def test_plan_worked_example():
    parts = {"vulnerabilities": score.vulnerabilities(EXAMPLE), "exploitation": score.exploitation(EXAMPLE),
             "practices": 45, "maintenance": 0}
    assert parts["vulnerabilities"] == 75
    assert parts["exploitation"] == pytest.approx(37)
    out = score.combine(parts)
    assert (out["score"], out["band"]) == (46, "Moderate")
    parts["exploitation"] = 100
    assert score.combine(parts)["score"] == 65
    out = score.combine(parts, kev=True)
    assert (out["score"], out["band"]) == (75, "Critical")


def test_log4shell_project_is_critical():
    vulns = [v("critical", .97, "2021-12-10")]
    out = score.combine({"vulnerabilities": score.vulnerabilities(vulns), "exploitation": score.exploitation(vulns),
                         "practices": 0, "maintenance": 0}, kev=True)
    assert out["band"] == "Critical"


LANGCHAIN = {"Maintained": 10, "Code-Review": 5, "Dangerous-Workflow": 10, "CII-Best-Practices": 0,
             "Token-Permissions": 0, "Binary-Artifacts": 10, "License": 10, "Pinned-Dependencies": 8, "Fuzzing": 0,
             "Branch-Protection": 3, "Signed-Releases": 0, "Security-Policy": 9, "Packaging": 10, "SAST": -1}


def test_practices_skips_missing_and_double_counted_checks():
    assert score.practices(LANGCHAIN) == pytest.approx(45.5, abs=.05)
    assert score.practices({**LANGCHAIN, "Vulnerabilities": 0, "Maintained": 0}) == score.practices(LANGCHAIN)
    assert score.practices({"Maintained": 10}) is None


@pytest.mark.parametrize("days,risk", [(0, 0), (30, 0), (31, 25), (90, 25), (180, 50), (365, 75), (366, 100)])
def test_maintenance(days, risk):
    assert score.maintenance(days) == risk
    assert score.maintenance(days, archived=True) == 100


def test_unknown_is_a_range_not_safe():
    out = score.combine({"vulnerabilities": None, "exploitation": None, "practices": 50, "maintenance": 0})
    assert out["score"] is None and out["band"] == "Unknown"
    assert out["range"] == [10, 75]
    # A missing part must never make a project look safer than a complete one.
    gap = score.combine({"vulnerabilities": 0, "exploitation": 0, "practices": None, "maintenance": 0})
    assert gap["score"] is None and gap["range"] == [0, 20] and gap["band"] == "Low"


def test_band_matches_rounded_score():
    out = score.combine(dict.fromkeys(score.WEIGHTS, 49.6))
    assert (out["score"], out["band"]) == (50, "High")


def test_shifted_weights_still_total_100():
    for k in score.WEIGHTS:
        for by in (10, -10):
            assert sum(score.shifted_weights(k, by).values()) == pytest.approx(100)


@pytest.mark.parametrize("vector,expected", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),  # Log4Shell
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),  # Heartbleed
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),  # typical XSS
    ("CVSS:4.0/AV:N", None)])
def test_cvss(vector, expected):
    assert cvss.base_score(vector) == expected


def test_archived_projects_are_at_least_high():
    parts = {"vulnerabilities": 3, "exploitation": 0, "practices": 40, "maintenance": 100}
    assert score.combine(parts)["score"] == 24
    out = score.combine(parts, archived=True)
    assert (out["score"], out["band"]) == (50, "High")
    assert score.combine(parts, archived=True, kev=True)["score"] == 75
