"""Deterministic always-on enrichment pipeline (Phases 2/4/5)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import urlparse

from enrichment.base import ProviderAdapter, _normalise_type
from enrichment.cache import JsonFileCache
from enrichment.feeds import LocalFeedStore, LocalFeedsAdapter
from enrichment.parallel import lookup_parallel
from enrichment.privacy import host_from_indicator, is_internal
from enrichment.providers.cloudflare import CloudflareIntelAdapter
from enrichment.providers.defender import MicrosoftDefenderAdapter
from enrichment.providers.keyed import (
    AbuseChAdapter,
    AbuseIPDBAdapter,
    GoogleWebRiskAdapter,
    GreyNoiseCommunityAdapter,
    OtxAdapter,
    PulsediveAdapter,
)
from enrichment.providers.keyless import (
    DnsblAdapter,
    HeaderAuthAdapter,
    RdapAdapter,
    ShodanInternetDBAdapter,
)
from enrichment.providers.urlscan import UrlscanAdapter
from enrichment.providers.virustotal import VirusTotalAdapter
from enrichment.redirects import resolve_redirects, sanitise_url_for_lookup
from enrichment.report import render_enrichment_markdown
from enrichment.scoring import CaseScore, score_case, score_indicator
from enrichment.types import EnrichmentResult, EnrichmentStatus, IndicatorType

# Fallback chains per indicator type (first configured/high-signal sources first)
FALLBACK_CHAINS: dict[str, list[str]] = {
    IndicatorType.IP.value: [
        "LocalFeeds",
        "AbuseIPDB",
        "VirusTotal",
        "CloudflareIntel",
        "abuse.ch",
        "DNSBL",
        "ShodanInternetDB",
        "AlienVaultOTX",
        "GreyNoiseCommunity",
        "MicrosoftDefender",
    ],
    IndicatorType.DOMAIN.value: [
        "LocalFeeds",
        "RDAP",
        "VirusTotal",
        "URLScan",
        "CloudflareIntel",
        "abuse.ch",
        "DNSBL",
        "AlienVaultOTX",
        "Pulsedive",
        "MicrosoftDefender",
    ],
    IndicatorType.URL.value: [
        "LocalFeeds",
        "GoogleWebRisk",
        "URLScan",
        "abuse.ch",
        "AlienVaultOTX",
        "Pulsedive",
        "MicrosoftDefender",
    ],
    IndicatorType.FILE_HASH.value: [
        "VirusTotal",
        "abuse.ch",
        "AlienVaultOTX",
        "MicrosoftDefender",
    ],
}

HIGH_CONFIDENCE_STOP = 0.85


@dataclass
class EnrichmentBundle:
    results: list[EnrichmentResult] = field(default_factory=list)
    by_indicator: dict[str, list[EnrichmentResult]] = field(default_factory=dict)
    redirects: list[dict[str, Any]] = field(default_factory=list)
    case_score: CaseScore | None = None
    markdown: str = ""


def configured_providers(
    *,
    feed_store: LocalFeedStore | None = None,
) -> list[ProviderAdapter]:
    store = feed_store or LocalFeedStore()
    return [
        LocalFeedsAdapter(store),
        RdapAdapter(),
        DnsblAdapter(),
        ShodanInternetDBAdapter(),
        HeaderAuthAdapter(),
        VirusTotalAdapter(),
        UrlscanAdapter(),
        CloudflareIntelAdapter(),
        AbuseChAdapter(),
        AbuseIPDBAdapter(),
        OtxAdapter(),
        PulsediveAdapter(),
        GoogleWebRiskAdapter(),
        GreyNoiseCommunityAdapter(),
        MicrosoftDefenderAdapter(),
    ]


def extract_indicators(evidence: dict[str, Any]) -> list[tuple[str, str]]:
    """Return unique (indicator, type) pairs from parsed evidence."""
    found: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(value: str, itype: str) -> None:
        value = (value or "").strip()
        if not value:
            return
        key = (value.lower(), itype)
        if key in seen:
            return
        if itype == IndicatorType.DOMAIN.value and is_internal(value):
            return
        seen.add(key)
        found.append((value, itype))

    ip = (evidence.get("mail_transaction") or {}).get("earliest_external_ip")
    if ip:
        add(ip, IndicatorType.IP.value)

    identity = evidence.get("identity_checks") or {}
    for header in ("From", "Reply-To", "Return-Path"):
        host = host_from_indicator(str(identity.get(header) or ""))
        if host and "@" not in host:
            add(host, IndicatorType.DOMAIN.value)
        elif "@" in str(identity.get(header) or ""):
            domain = str(identity.get(header) or "").rsplit("@", 1)[-1].strip("> ")
            if domain:
                add(domain.lower(), IndicatorType.DOMAIN.value)

    for url in evidence.get("extracted_urls") or []:
        add(sanitise_url_for_lookup(url), IndicatorType.URL.value)
        host = host_from_indicator(url)
        if host:
            add(host, IndicatorType.DOMAIN.value)

    for link in evidence.get("html_link_analysis") or []:
        href = link.get("actual_href") or ""
        if href:
            add(sanitise_url_for_lookup(href), IndicatorType.URL.value)

    for att in evidence.get("attachments") or []:
        if not isinstance(att, dict):
            continue
        if att.get("type") == "nested_eml" and isinstance(att.get("parsed"), dict):
            for item in extract_indicators(att["parsed"]):
                add(item[0], item[1])
            continue
        sha = att.get("sha256")
        if sha:
            add(sha, IndicatorType.FILE_HASH.value)
        for url in att.get("extracted_urls") or []:
            add(sanitise_url_for_lookup(url), IndicatorType.URL.value)

    return found


def enrich_evidence(
    evidence: dict[str, Any],
    *,
    cache: JsonFileCache | None = None,
    feed_store: LocalFeedStore | None = None,
    resolve_url_redirects: bool = True,
    max_indicators: int = 12,
) -> EnrichmentBundle:
    """Always-on enrichment: keyless/local always; keyed providers when configured."""
    cache = cache or JsonFileCache()
    feed_store = feed_store or LocalFeedStore()
    providers = {p.name: p for p in configured_providers(feed_store=feed_store)}
    # Alias URLScan search-cache name for chain resolution
    providers["URLScan (Search Cache)"] = providers["URLScan"]

    indicators = extract_indicators(evidence)[:max_indicators]
    redirects: list[dict[str, Any]] = []

    # Expand URLs via redirect resolution (original + final)
    expanded: list[tuple[str, str]] = []
    for indicator, itype in indicators:
        expanded.append((indicator, itype))
        if resolve_url_redirects and itype == IndicatorType.URL.value:
            resolution = resolve_redirects(indicator)
            redirects.append(
                {
                    "original_url": resolution.original_url,
                    "final_url": resolution.final_url,
                    "hop_count": resolution.hop_count,
                    "is_click_tracker": resolution.is_click_tracker,
                    "error": resolution.error,
                }
            )
            if resolution.final_url and resolution.final_url != resolution.original_url:
                expanded.append((resolution.final_url, IndicatorType.URL.value))
                host = host_from_indicator(resolution.final_url)
                if host:
                    expanded.append((host, IndicatorType.DOMAIN.value))

    # Deduplicate expanded list
    deduped: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in expanded:
        key = (item[0].lower(), item[1])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)

    by_indicator: dict[str, list[EnrichmentResult]] = {}
    all_results: list[EnrichmentResult] = []

    # Header auth always-on
    auth_headers = evidence.get("authentication_results") or []
    auth_result = HeaderAuthAdapter().lookup(json.dumps(auth_headers), "email_auth")
    all_results.append(auth_result)
    by_indicator.setdefault("authentication_results", []).append(auth_result)

    for indicator, itype in deduped:
        chain = FALLBACK_CHAINS.get(itype, [])
        results_for_indicator: list[EnrichmentResult] = []
        jobs: list[tuple[ProviderAdapter, str, str]] = []

        for provider_name in chain:
            adapter = providers.get(provider_name)
            if adapter is None:
                continue
            if not adapter.supports(itype) and provider_name != "URLScan":
                # URLScan supports domain/url via same lookup
                if not (provider_name.startswith("URLScan") and itype in {IndicatorType.URL.value, IndicatorType.DOMAIN.value}):
                    continue

            # GreyNoise only when others already flagged or only NO_DATA/skips so far
            if provider_name == "GreyNoiseCommunity":
                if not _should_run_greynoise(results_for_indicator):
                    continue

            cached = cache.get(adapter.name, indicator)
            if cached is not None:
                results_for_indicator.append(cached)
                continue

            # Always schedule keyless / local; keyed only if configured (except URLScan search)
            if not adapter.is_configured() and adapter.name not in {"URLScan", "GreyNoiseCommunity"}:
                # Still record SKIPPED_NO_KEY via lookup for honesty
                result = adapter.lookup(indicator, itype)
                results_for_indicator.append(result)
                continue

            jobs.append((adapter, indicator, itype))

        # Parallelise remaining jobs for this indicator
        if jobs:
            # Early-stop: if cache/local already high confidence malicious, still run a small parallel set
            live_results = lookup_parallel(jobs)
            for result in live_results:
                if result.status not in {
                    EnrichmentStatus.SKIPPED_NO_KEY,
                    EnrichmentStatus.SKIPPED_INTERNAL_PRIVACY,
                    EnrichmentStatus.ERROR,
                    EnrichmentStatus.TIMEOUT,
                    EnrichmentStatus.QUOTA_EXCEEDED,
                    EnrichmentStatus.KEY_INVALID,
                }:
                    cache.set(result)
                results_for_indicator.append(result)

            # Early stop marker for future chain growth (confidence threshold)
            if any(
                r.status == EnrichmentStatus.MALICIOUS and r.confidence >= HIGH_CONFIDENCE_STOP
                for r in results_for_indicator
            ):
                pass  # chain already completed in parallel for this phase

        by_indicator[indicator] = results_for_indicator
        all_results.extend(results_for_indicator)

    indicator_scores = [
        score_indicator(indicator, itype, by_indicator.get(indicator, []))
        for indicator, itype in deduped
    ]
    # Include auth in scoring as its own indicator
    indicator_scores.append(score_indicator("authentication_results", "email_auth", by_indicator["authentication_results"]))
    case = score_case(indicator_scores)
    markdown = render_enrichment_markdown(case, redirects=redirects)
    return EnrichmentBundle(
        results=all_results,
        by_indicator=by_indicator,
        redirects=redirects,
        case_score=case,
        markdown=markdown,
    )


def _should_run_greynoise(existing: list[EnrichmentResult]) -> bool:
    if not existing:
        return True
    if any(r.status in {EnrichmentStatus.MALICIOUS, EnrichmentStatus.SUSPICIOUS} for r in existing):
        return True
    # Run when others only returned NO_DATA / skips
    return all(
        r.status
        in {
            EnrichmentStatus.NO_DATA,
            EnrichmentStatus.SKIPPED_NO_KEY,
            EnrichmentStatus.SKIPPED_INTERNAL_PRIVACY,
            EnrichmentStatus.QUOTA_EXCEEDED,
            EnrichmentStatus.KEY_INVALID,
            EnrichmentStatus.ERROR,
            EnrichmentStatus.TIMEOUT,
        }
        for r in existing
    )
