"""URLScan.io adapter."""

from __future__ import annotations

import os
from typing import Any, Iterable

import requests

from enrichment.base import ProviderAdapter
from enrichment.http import HttpTimeoutError, request_with_retry
from enrichment.privacy import host_from_indicator, is_internal
from enrichment.types import EnrichmentResult, EnrichmentStatus, IndicatorType, utc_now_iso


class UrlscanAdapter(ProviderAdapter):
    name = "URLScan"
    timeout = (3, 8)
    max_retries = 3

    def supported_types(self) -> Iterable[str]:
        return (IndicatorType.URL.value, IndicatorType.DOMAIN.value)

    def is_configured(self) -> bool:
        # Search works without a key; submit requires a key.
        return True

    def _api_key(self) -> str:
        return os.getenv("URLSCAN_API_KEY", "").strip()

    def lookup(self, indicator: str, indicator_type: str = "url") -> EnrichmentResult:
        legacy = self.lookup_legacy(indicator)
        return self._from_legacy(legacy, indicator_type)

    def lookup_legacy(self, url_or_domain: str) -> dict[str, Any]:
        """Preserve Gemini tool response shape from the original intel_tools module."""
        host = host_from_indicator(url_or_domain)
        if is_internal(host):
            return {"source": "URLScan", "indicator": host, "status": "SKIPPED_INTERNAL_PRIVACY"}

        api_key = self._api_key()
        headers = {"api-key": api_key, "Content-Type": "application/json"} if api_key else {}
        try:
            search = request_with_retry(
                "GET",
                "https://urlscan.io/api/v1/search/",
                params={"q": f"page.domain:{host}", "size": "3"},
                headers=headers,
                timeout=self.timeout,
                max_retries=self.max_retries,
            )
        except HttpTimeoutError:
            return {"source": "URLScan", "indicator": host, "status": "REQUEST_FAILED", "detail": "TIMEOUT"}
        except requests.RequestException:
            return {"source": "URLScan", "indicator": host, "status": "REQUEST_FAILED"}

        if search.status_code == 200:
            results = search.json().get("results", [])
            if results:
                latest = results[0]
                return {
                    "source": "URLScan (Search Cache)",
                    "indicator": host,
                    "status": "OK",
                    "page_ip": latest.get("page", {}).get("ip"),
                    "country": latest.get("page", {}).get("country"),
                    "domain_age_days": latest.get("page", {}).get("domainAgeDays"),
                    "verdicts": latest.get("verdicts", {}),
                    "report_url": latest.get("result"),
                }

        if not api_key:
            return {"source": "URLScan", "indicator": host, "status": "NO_CACHED_SCAN_AND_NO_KEY"}

        target_url = url_or_domain if url_or_domain.startswith(("http://", "https://")) else f"https://{host}"
        try:
            sub = request_with_retry(
                "POST",
                "https://urlscan.io/api/v1/scan",
                headers=headers,
                json={"url": target_url, "visibility": "unlisted"},
                timeout=self.timeout,
                max_retries=self.max_retries,
            )
        except HttpTimeoutError:
            return {"source": "URLScan", "indicator": host, "status": "REQUEST_FAILED", "detail": "TIMEOUT"}
        except requests.RequestException:
            return {"source": "URLScan", "indicator": host, "status": "REQUEST_FAILED"}

        if sub.status_code == 200:
            return {
                "source": "URLScan",
                "indicator": host,
                "status": "SUBMITTED_UNLISTED",
                "result_url": sub.json().get("result"),
            }
        return {"source": "URLScan", "indicator": host, "status": f"HTTP_{sub.status_code}"}

    def _from_legacy(self, legacy: dict[str, Any], indicator_type: str) -> EnrichmentResult:
        status_raw = legacy.get("status", "ERROR")
        indicator = str(legacy.get("indicator", ""))
        checked = utc_now_iso()
        itype = indicator_type if indicator_type else IndicatorType.URL.value

        if status_raw == "SKIPPED_INTERNAL_PRIVACY":
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=itype,
                status=EnrichmentStatus.SKIPPED_INTERNAL_PRIVACY,
                summary="URLScan skipped for an internal domain (privacy).",
                checked_at=checked,
                raw=legacy,
            )
        if status_raw == "NO_CACHED_SCAN_AND_NO_KEY":
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=itype,
                status=EnrichmentStatus.SKIPPED_NO_KEY,
                summary="No cached URLScan result and no API key to submit a scan.",
                checked_at=checked,
                raw=legacy,
            )
        if status_raw == "REQUEST_FAILED":
            status = EnrichmentStatus.TIMEOUT if legacy.get("detail") == "TIMEOUT" else EnrichmentStatus.ERROR
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=itype,
                status=status,
                summary="URLScan request failed.",
                checked_at=checked,
                raw=legacy,
            )
        if status_raw == "SUBMITTED_UNLISTED":
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=itype,
                status=EnrichmentStatus.NO_DATA,
                summary="Submitted an unlisted URLScan; verdict not ready yet.",
                reference_url=legacy.get("result_url"),
                checked_at=checked,
                raw=legacy,
            )
        if isinstance(status_raw, str) and status_raw.startswith("HTTP_"):
            code = status_raw.removeprefix("HTTP_")
            status = EnrichmentStatus.KEY_INVALID if code in {"401", "403"} else EnrichmentStatus.ERROR
            if code == "429":
                status = EnrichmentStatus.QUOTA_EXCEEDED
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=itype,
                status=status,
                summary=f"URLScan returned HTTP {code}.",
                checked_at=checked,
                raw=legacy,
            )

        verdicts = legacy.get("verdicts") or {}
        overall = (verdicts.get("overall") or {}) if isinstance(verdicts, dict) else {}
        score = overall.get("score")
        malicious = bool(overall.get("malicious"))
        if malicious or (isinstance(score, (int, float)) and score >= 50):
            status, verdict, confidence = EnrichmentStatus.MALICIOUS, "malicious", 0.75
            summary = "URLScan overall verdict indicates malicious activity."
        elif isinstance(score, (int, float)) and score > 0:
            status, verdict, confidence = EnrichmentStatus.SUSPICIOUS, "suspicious", 0.55
            summary = f"URLScan overall score is {score}."
        else:
            age = legacy.get("domain_age_days")
            if isinstance(age, (int, float)) and age < 30:
                status, verdict, confidence = EnrichmentStatus.SUSPICIOUS, "young_domain", 0.5
                summary = f"URLScan cache hit; domain age is {int(age)} days (under 30)."
            else:
                status, verdict, confidence = EnrichmentStatus.NO_DATA, "cached_scan", 0.4
                summary = "URLScan returned a cached scan without a strong malicious verdict."

        return EnrichmentResult(
            provider=legacy.get("source") or self.name,
            indicator=indicator,
            indicator_type=itype,
            status=status,
            verdict=verdict,
            confidence=confidence,
            summary=summary,
            reference_url=legacy.get("report_url") or legacy.get("result_url"),
            checked_at=checked,
            cached=True,
            raw=legacy,
        )
