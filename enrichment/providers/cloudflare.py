"""Cloudflare Threat Intelligence adapter."""

from __future__ import annotations

import ipaddress
import os
from typing import Any, Iterable

import requests

from enrichment.base import ProviderAdapter, _normalise_type
from enrichment.http import HttpTimeoutError, request_with_retry
from enrichment.privacy import host_from_indicator, is_internal
from enrichment.types import EnrichmentResult, EnrichmentStatus, IndicatorType, utc_now_iso

_CF_INTEL = "https://api.cloudflare.com/client/v4/accounts/{account_id}/intel"


class CloudflareIntelAdapter(ProviderAdapter):
    name = "CloudflareIntel"
    timeout = (3, 8)
    max_retries = 3

    def supported_types(self) -> Iterable[str]:
        return (IndicatorType.DOMAIN.value, IndicatorType.IP.value)

    def is_configured(self) -> bool:
        return bool(self._token() and self._account_id())

    def _token(self) -> str:
        return os.getenv("CF_API_TOKEN", "").strip()

    def _account_id(self) -> str:
        return os.getenv("CF_ACCOUNT_ID", "").strip()

    def lookup(self, indicator: str, indicator_type: str) -> EnrichmentResult:
        legacy = self.lookup_legacy(indicator, indicator_type)
        return self._from_legacy(legacy, indicator_type)

    def lookup_legacy(self, indicator: str, indicator_type: str) -> dict[str, Any]:
        """Preserve Gemini tool response shape from the original intel_tools module."""
        token = self._token()
        account_id = self._account_id()
        if not (token and account_id):
            return {"source": "CloudflareIntel", "indicator": indicator, "status": "SKIPPED_NO_KEY"}

        clean = indicator.strip()
        base = _CF_INTEL.format(account_id=account_id)
        normalised = _normalise_type(indicator_type)

        if normalised == IndicatorType.DOMAIN.value:
            host = host_from_indicator(clean)
            if is_internal(host):
                return {"source": "CloudflareIntel", "indicator": host, "status": "SKIPPED_INTERNAL_PRIVACY"}
            url = f"{base}/domain"
            params = {"domain": host}
            clean = host
        elif normalised == IndicatorType.IP.value:
            try:
                ip_obj = ipaddress.ip_address(clean)
            except ValueError:
                return {"source": "CloudflareIntel", "indicator": clean, "status": "INVALID_IP"}
            url = f"{base}/ip"
            params = {"ipv6" if ip_obj.version == 6 else "ipv4": clean}
        else:
            return {"source": "CloudflareIntel", "indicator": clean, "status": "UNSUPPORTED_TYPE"}

        try:
            resp = request_with_retry(
                "GET",
                url,
                params=params,
                headers={"Authorization": f"Bearer {token}"},
                timeout=self.timeout,
                max_retries=self.max_retries,
            )
        except HttpTimeoutError:
            return {"source": "CloudflareIntel", "indicator": clean, "status": "REQUEST_FAILED", "detail": "TIMEOUT"}
        except requests.RequestException:
            return {"source": "CloudflareIntel", "indicator": clean, "status": "REQUEST_FAILED"}

        if resp.status_code != 200:
            return {"source": "CloudflareIntel", "indicator": clean, "status": f"HTTP_{resp.status_code}"}
        return {"source": "CloudflareIntel", "indicator": clean, "status": "OK", "result": resp.json().get("result")}

    def _from_legacy(self, legacy: dict[str, Any], indicator_type: str) -> EnrichmentResult:
        status_raw = legacy.get("status", "ERROR")
        indicator = str(legacy.get("indicator", ""))
        checked = utc_now_iso()
        normalised_type = _normalise_type(indicator_type)

        mapping = {
            "SKIPPED_NO_KEY": (
                EnrichmentStatus.SKIPPED_NO_KEY,
                "Cloudflare Intel is not configured (token and account id required).",
            ),
            "SKIPPED_INTERNAL_PRIVACY": (
                EnrichmentStatus.SKIPPED_INTERNAL_PRIVACY,
                "Cloudflare Intel skipped for an internal domain (privacy).",
            ),
            "INVALID_IP": (EnrichmentStatus.ERROR, "Invalid IP address for Cloudflare Intel."),
            "UNSUPPORTED_TYPE": (EnrichmentStatus.ERROR, "Unsupported indicator type for Cloudflare Intel."),
            "REQUEST_FAILED": (EnrichmentStatus.ERROR, "Cloudflare Intel request failed."),
        }
        if status_raw in mapping:
            status, summary = mapping[status_raw]
            if status_raw == "REQUEST_FAILED" and legacy.get("detail") == "TIMEOUT":
                status = EnrichmentStatus.TIMEOUT
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=normalised_type,
                status=status,
                summary=summary,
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
                indicator_type=normalised_type,
                status=status,
                summary=f"Cloudflare Intel returned HTTP {code}.",
                checked_at=checked,
                raw=legacy,
            )

        result = legacy.get("result") or {}
        risk = None
        if isinstance(result, dict):
            risk = result.get("risk_score") or result.get("risk") or result.get("score")
        summary = "Cloudflare Intel returned a result."
        status, verdict, confidence = EnrichmentStatus.NO_DATA, None, 0.4
        if isinstance(risk, (int, float)):
            if risk >= 80:
                status, verdict, confidence = EnrichmentStatus.MALICIOUS, "high_risk", 0.8
                summary = f"Cloudflare Intel risk score is {risk}."
            elif risk >= 40:
                status, verdict, confidence = EnrichmentStatus.SUSPICIOUS, "elevated_risk", 0.6
                summary = f"Cloudflare Intel risk score is {risk}."
            else:
                status, verdict, confidence = EnrichmentStatus.NO_DATA, "low_risk", 0.45
                summary = f"Cloudflare Intel risk score is {risk} (inconclusive without explicit clean)."

        return EnrichmentResult(
            provider=self.name,
            indicator=indicator,
            indicator_type=normalised_type,
            status=status,
            verdict=verdict,
            confidence=confidence,
            summary=summary,
            checked_at=checked,
            raw=legacy,
        )
