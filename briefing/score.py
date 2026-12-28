"""The scoring rules. Pure functions: no network, no AI. Higher = more risk."""
import math

WEIGHTS = {"vulnerabilities": 35, "exploitation": 30, "practices": 20, "maintenance": 15}
POINTS = {"critical": 25, "high": 10, "medium": 3, "low": 1}
KEV_FLOOR = 75
MIN_EXACT = 0.5  # below this share of exact versions, vulnerability parts are unknown

# Scorecard's own risk weights. Vulnerabilities and Maintained are left out on
# purpose: other parts of this score already cover them.
CHECK_WEIGHTS = {
    "Dangerous-Workflow": 10,
    "Binary-Artifacts": 7.5, "Branch-Protection": 7.5, "Code-Review": 7.5,
    "Dependency-Update-Tool": 7.5, "Signed-Releases": 7.5, "Token-Permissions": 7.5,
    "Fuzzing": 5, "Packaging": 5, "Pinned-Dependencies": 5, "SAST": 5, "Security-Policy": 5,
    "CI-Tests": 2.5, "CII-Best-Practices": 2.5, "Contributors": 2.5, "License": 2.5,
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


def combine(parts, kev=False, weights=WEIGHTS):
    """parts: name -> 0-100, or None when unknown.

    Unknown parts give a best-to-worst range. The single score is the average of the
    known parts, and is withheld when they carry less than half the weight.
    """
    total = sum(weights.values())
    known = {k: v for k, v in parts.items() if v is not None}
    base = sum(weights[k] * v for k, v in known.items())
    known_weight = sum(weights[k] for k in known)
    low = base / total
    high = low + 100 * (total - known_weight) / total
    score = base / known_weight if known_weight * 2 >= total else None
    if kev:
        low, high = max(low, KEV_FLOOR), max(high, KEV_FLOOR)
        score = max(score or 0, KEV_FLOOR)
    # Bands are read off the rounded score, so the number and its label always agree.
    rnd = lambda x: None if x is None else math.floor(x + 0.5)
    return {"score": rnd(score), "exact": score, "range": [rnd(low), rnd(high)],
            "band": band(rnd(score)) if score is not None else "Unknown"}


def shifted_weights(name, by):
    """Move one weight by `by` points and spread the difference over the others."""
    rest = 100 - WEIGHTS[name]
    new = WEIGHTS[name] + by
    return {k: new if k == name else w * (100 - new) / rest for k, w in WEIGHTS.items()}
