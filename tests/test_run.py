import json
from datetime import date

from briefing.run import reuse_release


def test_last_good_package_list_is_reused_for_a_week(tmp_path):
    path, good = tmp_path / "i.json", {"version": "1", "dependencies": [{"name": "x"}]}
    reuse_release([{"repo": "o/a", "release": good}], path, date(2026, 1, 1))
    raw = {"repo": "o/a", "release": None}
    reuse_release([raw], path, date(2026, 1, 8))
    assert raw["release"] == {"date": "2026-01-01", **good}
    raw = {"repo": "o/a", "release": None}
    reuse_release([raw], path, date(2026, 1, 9))
    assert raw["release"] is None
    fresh = {"repo": "o/a", "release": good}
    reuse_release([fresh], path, date(2026, 1, 9))
    assert "date" not in fresh["release"] and json.loads(path.read_text())["o/a"]["date"] == "2026-01-09"
