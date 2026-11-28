"""Composite risk scoring (Phase 5)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from enrichment.types import EnrichmentResult, EnrichmentStatus

# Configurable source weights (higher = more influence when they answer)
DEFAULT_WEIGHTS: dict[str, float] = {
    "VirusTotal": 1.0,
    "URLScan": 0.8,
    "URLScan (Search Cache)": 0.8,
    "CloudflareIntel": 0.9,
    "abuse.ch": 1.1,
    "AbuseIPDB": 0.9,
    "AlienVaultOTX": 0.85,
    "Pulsedive": 0.7,
    "GoogleWebRisk": 1.0,
    "GreyNoiseCommunity": 0.75,
    "RDAP": 0.5,
    "DNSBL": 0.9,
    "ShodanInternetDB": 0.55,
    "LocalFeeds": 0.95,
    "HeaderAuth": 0.6,
    "MicrosoftDefender": 1.2,
}

STATUS_SCORE = {
    EnrichmentStatus.MALICIOUS: 1.0,
    EnrichmentStatus.SUSPICIOUS: 0.55,
    EnrichmentStatus.CLEAN: 0.0,
    EnrichmentStatus.NO_DATA: None,
    EnrichmentStatus.SKIPPED_NO_KEY: None,
    EnrichmentStatus.SKIPPED_INTERNAL_PRIVACY: None,
    EnrichmentStatus.QUOTA_EXCEEDED: None,
    EnrichmentStatus.KEY_INVALID: None,
    EnrichmentStatus.ERROR: None,
    EnrichmentStatus.TIMEOUT: None,
}


@dataclass
class IndicatorScore:
    indicator: str
    indicator_type: str
    risk_label: str
    score: float
    confidence: float
    responded: int
    flagged: int
    total: int
    results: list[EnrichmentResult] = field(default_factory=list)
    summary: str = ""


@dataclass
class CaseScore:
    risk_label: str
    score: float
    confidence: float
    indicators: list[IndicatorScore]
    summary: str
    explicit_clean_count: int
    note: str


def score_indicator(
    indicator: str,
    indicator_type: str,
    results: Iterable[EnrichmentResult],
    weights: dict[str, float] | None = None,
) -> IndicatorScore:
    weight_map = weights or DEFAULT_WEIGHTS
    items = list(results)
    total = len(items)
    responded = 0
    flagged = 0
    weighted = 0.0
    weight_sum = 0.0
    clean_hits = 0

    for result in items:
        status = result.status if isinstance(result.status, EnrichmentStatus) else EnrichmentStatus(result.status)
        point = STATUS_SCORE.get(status)
        weight = weight_map.get(result.provider, 0.5)
        if point is None:
            continue
        responded += 1
        weighted += point * weight
        weight_sum += weight
        if status in {EnrichmentStatus.MALICIOUS, EnrichmentStatus.SUSPICIOUS}:
            flagged += 1
        if status == EnrichmentStatus.CLEAN:
            clean_hits += 1

    if weight_sum > 0:
        score = weighted / weight_sum
    else:
        score = 0.0

    # Confidence rises with how many providers answered; skips lower confidence only.
    confidence = responded / total if total else 0.0
    skipped = total - responded
    if skipped:
        confidence *= max(0.2, 1.0 - (skipped / max(total, 1)) * 0.5)

    # Never label CLEAN unless ≥1 explicit clean and nothing flagged
    if flagged == 0 and clean_hits >= 1 and responded > 0:
        label = "Low"
    elif score >= 0.75:
        label = "High"
    elif score >= 0.4:
        label = "Medium"
    elif responded == 0:
        label = "Inconclusive"
    else:
        label = "Low" if clean_hits else "Inconclusive"

    summary = f"{responded} of {total} sources responded, {flagged} flagged"
    return IndicatorScore(
        indicator=indicator,
        indicator_type=indicator_type,
        risk_label=label,
        score=round(score, 3),
        confidence=round(confidence, 3),
        responded=responded,
        flagged=flagged,
        total=total,
        results=items,
        summary=summary,
    )


def score_case(indicator_scores: list[IndicatorScore]) -> CaseScore:
    if not indicator_scores:
        return CaseScore(
            risk_label="Inconclusive",
            score=0.0,
            confidence=0.0,
            indicators=[],
            summary="0 of 0 sources responded, 0 flagged",
            explicit_clean_count=0,
            note="No enrichment results yet. Absence of data is not a clean bill of health.",
        )

    # Case risk = max indicator score, confidence = mean confidence
    top = max(indicator_scores, key=lambda s: s.score)
    mean_conf = sum(s.confidence for s in indicator_scores) / len(indicator_scores)
    flagged = sum(s.flagged for s in indicator_scores)
    responded = sum(s.responded for s in indicator_scores)
    total = sum(s.total for s in indicator_scores)
    cleans = sum(
        1
        for ind in indicator_scores
        for r in ind.results
        if (r.status if isinstance(r.status, EnrichmentStatus) else EnrichmentStatus(str(r.status)))
        == EnrichmentStatus.CLEAN
    )

    labels = {s.risk_label for s in indicator_scores}
    if "High" in labels:
        label = "High"
    elif "Medium" in labels:
        label = "Medium"
    elif labels == {"Low"}:
        label = "Low"
    else:
        label = "Inconclusive"

    if label == "Low" and cleans < 1:
        label = "Inconclusive"

    return CaseScore(
        risk_label=label,
        score=round(top.score, 3),
        confidence=round(mean_conf, 3),
        indicators=indicator_scores,
        summary=f"{responded} of {total} sources responded, {flagged} flagged",
        explicit_clean_count=cleans,
        note=(
            "Inconclusive does not mean safe. CLEAN is only used when a provider explicitly said clean "
            "and nothing flagged the indicator."
        ),
    )
