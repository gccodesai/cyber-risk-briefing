"""The scoring rules. Pure functions: no network, no AI. Higher = more risk."""
import math

WEIGHTS = {"vulnerabilities": 35, "exploitation": 30, "practices": 20, "maintenance": 15}
POINTS = {"critical": 25, "high": 10, "medium": 3, "low": 1}
KEV_FLOOR = 75
ARCHIVED_FLOOR = 50  # archived projects are unlikely to get security fixes
MIN_EXACT = 0.5  # below this share of exact versions, vulnerability parts are unknown

# Scorecard's own risk weights. Vulnerabilities and Maintained are left out on
# purpose: other parts of this score already cover them. CI-Tests, Contributors and
# Dependency-Update-Tool are left out because the weekly public scan doesn't run them.
CHECK_WEIGHTS = {
    "Dangerous-Workflow": 10,
    "Binary-Artifacts": 7.5, "Branch-Protection": 7.5, "Code-Review": 7.5,
    "Signed-Releases": 7.5, "Token-Permissions": 7.5,
    "Fuzzing": 5, "Packaging": 5, "Pinned-Dependencies": 5, "SAST": 5, "Security-Policy": 5,
    "CII-Best-Practices": 2.5, "License": 2.5,
}


def vulnerabilities(vulns):
    """Points per unique vulnerability, capped at 100. No severity counts as medium."""
    return min(100, sum(POINTS[v["severity"] or "medium"] for v in vulns))


def exploitation(vulns):
    """100 if any is known exploited, else the chance at least one is exploited (EPSS)."""
    if any(v["kev"] for v in vulns):
        return 100
    return 100 * (1 - math.prod(1 - (v["epss"] or 0) for v in vulns))


def practices(checks):
    """Scorecard checks (0-10, -1 = no result) as a weighted average, reversed."""
    used = [(CHECK_WEIGHTS[n], s) for n, s in checks.items() if n in CHECK_WEIGHTS and s >= 0]
    if not used:
        return None
    return 100 - 10 * sum(w * s for w, s in used) / sum(w for w, _ in used)


def maintenance(days, archived=False):
    if archived:
        return 100
    for limit, risk in ((30, 0), (90, 25), (180, 50), (365, 75)):
        if days <= limit:
            return risk
    return 100


def band(total):
    return ("Critical" if total >= 75 else "High" if total >= 50
            else "Moderate" if total >= 25 else "Low")


def confidence(exact_share, has_scorecard, has_activity):
    points = 65 * exact_share + 20 * has_scorecard + 15 * has_activity
    return round(points), ("High" if points >= 80 else "Medium" if points >= 50 else "Low")


def combine(parts, kev=False, archived=False, weights=WEIGHTS):
    """parts: name -> 0-100, or None when unknown.

    Any unknown part means no single score, only a best-to-worst range. A band is still
    given when both ends of the range fall in the same one.
    """
    total = sum(weights.values())
    low = sum(weights[k] * (v or 0) for k, v in parts.items()) / total
    high = low + 100 * sum(weights[k] for k, v in parts.items() if v is None) / total
    floor = KEV_FLOOR if kev else ARCHIVED_FLOOR if archived else 0
    low, high = max(low, floor), max(high, floor)
    complete = None not in parts.values()
    # Bands are read off the rounded score, so the number and its label always agree.
    lo, hi = math.floor(low + 0.5), math.floor(high + 0.5)
    return {"score": lo if complete else None, "exact": low if complete else None, "range": [lo, hi],
            "band": band(lo) if band(lo) == band(hi) else "Unknown"}


def shifted_weights(name, by):
    """Move one weight by `by` points and spread the difference over the others."""
    rest = 100 - WEIGHTS[name]
    new = WEIGHTS[name] + by
    return {k: new if k == name else w * (100 - new) / rest for k, w in WEIGHTS.items()}
