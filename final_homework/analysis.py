"""Summaries and an educational risk model (not a validated detector)."""
import pandas as pd

SEVERITY = {1: 1.0, 2: 0.6, 3: 0.2}
LEVELS = ("low", "medium", "high", "critical")


def summarize(events, min_alerts, dns_threshold):
    if not events:
        return []
    df = pd.DataFrame(events)
    result = []
    for address, group in df.groupby("ip", sort=True):
        alerts = group[group["kind"] == "alert"]
        dns = int((group["kind"] == "dns").sum())
        count = len(alerts)
        if count < min_alerts and dns < dns_threshold:
            continue
        severity = alerts["severity"].map(SEVERITY).dropna()
        result.append(dict(ip=address, alerts=count, dns_requests=dns,
                           severity=float(severity.max()) if len(severity) else None))
    return result


def risk_level(value):
    return LEVELS[sum(value >= limit for limit in (25, 50, 75))]


def score(candidate, malicious):
    # Частые DNS-запросы сами по себе не дают оценку серьёзности.
    f = min(candidate["alerts"] / 10, 1)
    severity = candidate["severity"]
    v = min(malicious / 5, 1) if malicious is not None else None
    state = "complete" if severity is not None and v is not None else "partial"
    if severity is None:
        value, state = None, "insufficient_data"
    elif v is None:
        value = 100 * (0.35 * f + 0.25 * severity) / 0.60
    else:
        value = 100 * (0.35 * f + 0.25 * severity + 0.40 * v)
    return dict(candidate, malicious=malicious, frequency_factor=f, reputation_factor=v,
                risk_score=round(value, 2) if value is not None else None,
                level=risk_level(value) if value is not None else None, status=state)


def action(row):
    if row["status"] != "complete":
        return "warn_unverified"
    return {"low": "log", "medium": "console", "high": "notify",
            "critical": "simulate_block_and_notify"}[row["level"]]
