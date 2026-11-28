"""Enrichment report rendering (Phase 5) — UK English, DD/MM/YYYY, 24h."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from enrichment.scoring import CaseScore, IndicatorScore
from enrichment.types import EnrichmentResult, EnrichmentStatus

PIVOT_LINKS = {
    "VirusTotal": "https://www.virustotal.com/gui/search/{indicator}",
    "URLScan": "https://urlscan.io/search/#{indicator}",
    "URLScan (Search Cache)": "https://urlscan.io/search/#{indicator}",
    "CloudflareIntel": "https://radar.cloudflare.com/",
    "AbuseIPDB": "https://www.abuseipdb.com/check/{indicator}",
    "AlienVaultOTX": "https://otx.alienvault.com/",
    "Pulsedive": "https://pulsedive.com/indicator/?ioc={indicator}",
    "GoogleWebRisk": "https://transparencyreport.google.com/safe-browsing/search",
    "GreyNoiseCommunity": "https://www.greynoise.io/viz/ip/{indicator}",
    "RDAP": "https://rdap.org/domain/{indicator}",
    "abuse.ch": "https://urlhaus.abuse.ch/",
}


def format_checked_at(iso_value: str) -> str:
    if not iso_value:
        return "—"
    try:
        dt = datetime.fromisoformat(iso_value.replace("Z", "+00:00"))
        return dt.strftime("%d/%m/%Y %H:%M UTC")
    except ValueError:
        return iso_value


def render_enrichment_markdown(case: CaseScore, *, redirects: list[dict[str, Any]] | None = None) -> str:
    lines: list[str] = []
    lines.append("## Enrichment Composite")
    lines.append("")
    lines.append(f"**Risk:** {case.risk_label}  ")
    lines.append(f"**Score:** {case.score:.2f}  ")
    lines.append(f"**Confidence:** {case.confidence:.2f}  ")
    lines.append(f"**Coverage:** {case.summary}")
    lines.append("")
    lines.append(f"_{case.note}_")
    lines.append("")

    if redirects:
        lines.append("## URL redirect resolution")
        lines.append("")
        lines.append("| Original | Final | Hops | Click-tracker |")
        lines.append("|---|---|---:|:---:|")
        for item in redirects:
            tracker = "yes" if item.get("is_click_tracker") else "no"
            lines.append(
                f"| `{_cell(item.get('original_url'))}` | `{_cell(item.get('final_url'))}` | "
                f"{item.get('hop_count', 0)} | {tracker} |"
            )
        lines.append("")

    lines.append("## Per-indicator enrichment")
    lines.append("")
    for ind in case.indicators:
        lines.append(f"### `{ind.indicator}` ({ind.indicator_type})")
        lines.append("")
        lines.append(
            f"Risk **{ind.risk_label}** · score {ind.score:.2f} · confidence {ind.confidence:.2f} · {ind.summary}"
        )
        lines.append("")
        lines.append("| Provider | Status | Summary | Checked | Link |")
        lines.append("|---|---|---|---|---|")
        for result in ind.results:
            lines.append(_result_row(result))
        lines.append("")

    lines.append("## Analyst pivots for gaps")
    lines.append("")
    lines.append("Use these when status is SKIPPED / QUOTA / ERROR / TIMEOUT:")
    lines.append("")
    for ind in case.indicators:
        for result in ind.results:
            status = result.status if isinstance(result.status, EnrichmentStatus) else EnrichmentStatus(str(result.status))
            if status in {
                EnrichmentStatus.SKIPPED_NO_KEY,
                EnrichmentStatus.QUOTA_EXCEEDED,
                EnrichmentStatus.ERROR,
                EnrichmentStatus.TIMEOUT,
                EnrichmentStatus.KEY_INVALID,
            }:
                link = result.reference_url or _pivot(result.provider, result.indicator)
                lines.append(f"- `{result.indicator}` via **{result.provider}** ({status.value}): {link}")
    lines.append("")
    return "\n".join(lines)


def _result_row(result: EnrichmentResult) -> str:
    status = result.status.value if isinstance(result.status, EnrichmentStatus) else str(result.status)
    link = result.reference_url or _pivot(result.provider, result.indicator)
    cached = " cached" if result.cached else ""
    return (
        f"| {result.provider}{cached} | {status} | {_cell(result.summary)} | "
        f"{format_checked_at(result.checked_at)} | {link} |"
    )


def _pivot(provider: str, indicator: str) -> str:
    template = PIVOT_LINKS.get(provider)
    if not template:
        return "—"
    return template.format(indicator=indicator)


def _cell(value: Any) -> str:
    text = str(value or "").replace("|", "\\|").replace("\n", " ")
    return text[:160]
