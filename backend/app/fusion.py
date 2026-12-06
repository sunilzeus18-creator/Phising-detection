import os


def _risk_thresholds() -> tuple[int, int, int]:
    raw = os.getenv("PHISHGUARD_RISK_THRESHOLDS", "25,50,75")
    try:
        values = tuple(int(value.strip()) for value in raw.split(","))
    except ValueError:
        values = ()
    if len(values) != 3 or not (0 < values[0] < values[1] < values[2] <= 100):
        return 25, 50, 75
    return values


def _risk_category(score: int) -> str:
    low, high, critical = _risk_thresholds()
    if score >= critical:
        return "CRITICAL"
    if score >= high:
        return "HIGH"
    if score >= low:
        return "MEDIUM"
    return "LOW"


def _recommendations(score: int) -> list[str]:
    low, high, critical = _risk_thresholds()
    if score >= critical:
        return [
            "Do not open the link, provide credentials, or approve a payment.",
            "Preserve the submitted message and indicators for analyst review.",
            "Verify the claimed organization through a separately obtained official channel.",
        ]
    if score >= high:
        return [
            "Pause before interacting with the message or URL.",
            "Verify the sender and domain through a trusted, independent channel.",
        ]
    if score >= low:
        return [
            "Treat the result cautiously; a moderate score is not a maliciousness verdict.",
            "Verify any request for payment or credentials through a known official channel.",
        ]
    return [
        "No strong configured risk indicators were found; this is not proof of safety.",
        "Use a trusted bookmark or independently verified contact details before sensitive actions.",
    ]


def fuse(signals: list[dict], ml_spam_probability: float | None = None) -> dict:
    """Combine heuristic signals without treating missing evidence as proof of safety."""
    heuristic_score = min(100, sum(s["points"] for s in signals))
    ml_score = None
    score = heuristic_score
    if ml_spam_probability is not None:
        probability = max(0.0, min(1.0, ml_spam_probability))
        ml_score = round(max(0.0, (probability - 0.5) * 200))
        # Use the stronger independent signal rather than double-counting correlated rules.
        score = max(heuristic_score, ml_score)
    verdict = "PHISHING" if score >= 60 else "SUSPICIOUS" if score >= 30 else "UNVERIFIED"
    edge = min(abs(score - 30), abs(score - 60)) if 30 <= score <= 60 else 30
    confidence = round(min(0.99, 0.55 + edge / 70), 2) if verdict != "UNVERIFIED" else 0
    result = {
        "risk_score": score,
        "risk_category": _risk_category(score),
        "verdict": verdict,
        "confidence": confidence,
        "confidence_basis": "Heuristic confidence is not statistically calibrated and is not proof of safety.",
        "risk_thresholds": list(_risk_thresholds()),
        "recommended_actions": _recommendations(score),
        "signals": sorted(signals, key=lambda s: -s["points"]),
    }
    if ml_spam_probability is not None:
        result.update(
            {
                "heuristic_risk_score": heuristic_score,
                "ml_risk_score": ml_score,
                "fusion_strategy": "maximum of heuristic risk and above-chance ML risk; no additive risk points",
            }
        )
    return result


def collapse_url_signals(signals: list[dict]) -> list[dict]:
    """Keep the strongest explanation in each URL risk group."""
    grouped: dict[str, dict] = {}
    for signal in signals:
        group = signal.get("group", signal["label"])
        current = grouped.get(group)
        if current is None or signal["points"] > current["points"]:
            grouped[group] = {"label": signal["label"], "points": signal["points"]}
    return list(grouped.values())


def fuse_url(signals: list[dict], ml_phishing_probability: float | None = None) -> dict:
    """Fuse URL signals by independent group to limit correlated risk double-counting."""
    result = fuse(collapse_url_signals(signals), ml_phishing_probability)
    result["fusion_strategy"] = (
        "maximum of grouped URL risk and above-chance model risk; no additive risk points"
        if ml_phishing_probability is not None
        else "maximum point value per URL signal group, then sum independent groups"
    )
    return result
