"""VirusTotal v3 adapter."""

from __future__ import annotations

import os
from typing import Any, Iterable

import requests

from enrichment.base import ProviderAdapter, _normalise_type
from enrichment.http import HttpTimeoutError, request_with_retry
from enrichment.privacy import host_from_indicator, is_internal
from enrichment.types import EnrichmentResult, EnrichmentStatus, IndicatorType, utc_now_iso


class VirusTotalAdapter(ProviderAdapter):
    name = "VirusTotal"
    timeout = (3, 8)
    max_retries = 3

    def supported_types(self) -> Iterable[str]:
        return (IndicatorType.DOMAIN.value, IndicatorType.IP.value, IndicatorType.FILE_HASH.value)

    def is_configured(self) -> bool:
        return bool(self._api_key())

    def _api_key(self) -> str:
        return os.getenv("VT_API_KEY", "").strip()

    def lookup(self, indicator: str, indicator_type: str) -> EnrichmentResult:
        legacy = self.lookup_legacy(indicator, indicator_type)
        return self._from_legacy(legacy, indicator_type)

    def lookup_legacy(self, indicator: str, indicator_type: str) -> dict[str, Any]:
        """Preserve Gemini tool response shape from the original intel_tools module."""
        api_key = self._api_key()
        if not api_key:
            return {"source": "VirusTotal", "indicator": indicator, "status": "SKIPPED_NO_KEY"}

        clean = indicator.strip()
        normalised = _normalise_type(indicator_type)
        if normalised == IndicatorType.DOMAIN.value:
            host = host_from_indicator(clean)
            if is_internal(host):
                return {"source": "VirusTotal", "indicator": host, "status": "SKIPPED_INTERNAL_PRIVACY"}
            endpoint = f"https://www.virustotal.com/api/v3/domains/{host}"
            clean = host
        elif normalised == IndicatorType.IP.value:
            endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{clean}"
        elif normalised == IndicatorType.FILE_HASH.value:
            endpoint = f"https://www.virustotal.com/api/v3/files/{clean}"
        else:
            return {"source": "VirusTotal", "indicator": clean, "status": "UNSUPPORTED_TYPE"}

        try:
            resp = request_with_retry(
                "GET",
                endpoint,
                headers={"x-apikey": api_key},
                timeout=self.timeout,
                max_retries=self.max_retries,
            )
        except HttpTimeoutError:
            return {"source": "VirusTotal", "indicator": clean, "status": "REQUEST_FAILED", "detail": "TIMEOUT"}
        except requests.RequestException:
            return {"source": "VirusTotal", "indicator": clean, "status": "REQUEST_FAILED"}

        if resp.status_code == 429:
            return {"source": "VirusTotal", "indicator": clean, "status": "RATE_LIMITED_429"}
        if resp.status_code == 404:
            return {"source": "VirusTotal", "indicator": clean, "status": "NOT_FOUND_IN_VT"}
        if resp.status_code in {401, 403}:
            return {"source": "VirusTotal", "indicator": clean, "status": f"HTTP_{resp.status_code}"}
        if resp.status_code != 200:
            return {"source": "VirusTotal", "indicator": clean, "status": f"HTTP_{resp.status_code}"}

        attrs = resp.json().get("data", {}).get("attributes", {})
        return {
            "source": "VirusTotal",
            "indicator": clean,
            "status": "OK",
            "stats": attrs.get("last_analysis_stats", {}),
            "reputation": attrs.get("reputation"),
        }

    def _from_legacy(self, legacy: dict[str, Any], indicator_type: str) -> EnrichmentResult:
        status_raw = legacy.get("status", "ERROR")
        indicator = str(legacy.get("indicator", ""))
        checked = utc_now_iso()
        normalised_type = _normalise_type(indicator_type)

        if status_raw == "SKIPPED_NO_KEY":
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=normalised_type,
                status=EnrichmentStatus.SKIPPED_NO_KEY,
                summary="VirusTotal key is not configured.",
                checked_at=checked,
                raw=legacy,
            )
        if status_raw == "SKIPPED_INTERNAL_PRIVACY":
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=normalised_type,
                status=EnrichmentStatus.SKIPPED_INTERNAL_PRIVACY,
                summary="Lookup skipped for an internal domain (privacy).",
                checked_at=checked,
                raw=legacy,
            )
        if status_raw == "UNSUPPORTED_TYPE":
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=normalised_type,
                status=EnrichmentStatus.ERROR,
                summary="Unsupported indicator type for VirusTotal.",
                checked_at=checked,
                raw=legacy,
            )
        if status_raw == "RATE_LIMITED_429":
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=normalised_type,
                status=EnrichmentStatus.QUOTA_EXCEEDED,
                summary="VirusTotal rate limit exceeded.",
                checked_at=checked,
                raw=legacy,
            )
        if status_raw == "NOT_FOUND_IN_VT":
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=normalised_type,
                status=EnrichmentStatus.NO_DATA,
                summary="No VirusTotal record for this indicator.",
                checked_at=checked,
                raw=legacy,
            )
        if status_raw == "REQUEST_FAILED":
            status = EnrichmentStatus.TIMEOUT if legacy.get("detail") == "TIMEOUT" else EnrichmentStatus.ERROR
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=normalised_type,
                status=status,
                summary="VirusTotal request failed.",
                checked_at=checked,
                raw=legacy,
            )
        if isinstance(status_raw, str) and status_raw.startswith("HTTP_"):
            code = status_raw.removeprefix("HTTP_")
            status = EnrichmentStatus.KEY_INVALID if code in {"401", "403"} else EnrichmentStatus.ERROR
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=normalised_type,
                status=status,
                summary=f"VirusTotal returned HTTP {code}.",
                checked_at=checked,
                raw=legacy,
            )

        stats = legacy.get("stats") or {}
        malicious = int(stats.get("malicious") or 0)
        suspicious = int(stats.get("suspicious") or 0)
        harmless = int(stats.get("harmless") or 0)
        undetected = int(stats.get("undetected") or 0)
        total = malicious + suspicious + harmless + undetected

        if malicious > 0:
            status, verdict, confidence = EnrichmentStatus.MALICIOUS, "malicious", min(1.0, 0.5 + malicious / max(total, 1))
            summary = f"VirusTotal: {malicious} engines flagged malicious."
        elif suspicious > 0:
            status, verdict, confidence = EnrichmentStatus.SUSPICIOUS, "suspicious", min(0.8, 0.4 + suspicious / max(total, 1))
            summary = f"VirusTotal: {suspicious} engines flagged suspicious."
        elif total > 0 and malicious == 0 and suspicious == 0:
            # Explicit engine coverage with zero detections → still not "confirmed safe" for scoring;
            # normalised status stays NO_DATA for policy alignment (inconclusive ≠ clean).
            status, verdict, confidence = EnrichmentStatus.NO_DATA, "no_known_detections", 0.35
            summary = "VirusTotal has detections coverage but no malicious/suspicious hits (inconclusive)."
        else:
            status, verdict, confidence = EnrichmentStatus.NO_DATA, None, 0.2
            summary = "VirusTotal returned no usable detection stats."

        ref = f"https://www.virustotal.com/gui/search/{indicator}"
        return EnrichmentResult(
            provider=self.name,
            indicator=indicator,
            indicator_type=normalised_type,
            status=status,
            verdict=verdict,
            confidence=confidence,
            summary=summary,
            reference_url=ref,
            checked_at=checked,
            raw=legacy,
        )
