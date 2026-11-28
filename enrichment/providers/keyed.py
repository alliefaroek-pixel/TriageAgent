"""Keyed free-tier enrichment providers (Phase 2)."""

from __future__ import annotations

import os
from typing import Any, Iterable
from urllib.parse import quote

import requests

from enrichment.base import ProviderAdapter, _normalise_type
from enrichment.http import HttpTimeoutError, request_with_retry
from enrichment.privacy import host_from_indicator, is_internal
from enrichment.types import EnrichmentResult, EnrichmentStatus, IndicatorType, utc_now_iso


def _env(*names: str) -> str:
    for name in names:
        value = os.getenv(name, "").strip()
        if value:
            return value
    return ""


class AbuseChAdapter(ProviderAdapter):
    """abuse.ch Auth-Key covers URLhaus / ThreatFox / MalwareBazaar style lookups."""

    name = "abuse.ch"
    timeout = (3, 8)

    def supported_types(self) -> Iterable[str]:
        return (IndicatorType.URL.value, IndicatorType.DOMAIN.value, IndicatorType.IP.value, IndicatorType.FILE_HASH.value)

    def is_configured(self) -> bool:
        return bool(_env("ABUSECH_AUTH_KEY"))

    def lookup(self, indicator: str, indicator_type: str) -> EnrichmentResult:
        key = _env("ABUSECH_AUTH_KEY")
        if not key:
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=_normalise_type(indicator_type),
                status=EnrichmentStatus.SKIPPED_NO_KEY,
                summary="abuse.ch Auth-Key is not configured.",
            )
        normalised = _normalise_type(indicator_type)
        headers = {"Auth-Key": key}
        try:
            if normalised == IndicatorType.FILE_HASH.value:
                resp = request_with_retry(
                    "POST",
                    "https://mb-api.abuse.ch/api/v1/",
                    data={"query": "get_info", "hash": indicator.strip()},
                    headers=headers,
                    timeout=self.timeout,
                )
                return self._parse_mb(resp, indicator)
            if normalised in {IndicatorType.URL.value, IndicatorType.DOMAIN.value}:
                host = host_from_indicator(indicator)
                if is_internal(host):
                    return EnrichmentResult(
                        provider=self.name,
                        indicator=host,
                        indicator_type=normalised,
                        status=EnrichmentStatus.SKIPPED_INTERNAL_PRIVACY,
                        summary="abuse.ch skipped for an internal domain (privacy).",
                    )
                target = indicator if indicator.startswith("http") else f"https://{host}"
                resp = request_with_retry(
                    "POST",
                    "https://urlhaus-api.abuse.ch/v1/url/",
                    data={"url": target},
                    headers=headers,
                    timeout=self.timeout,
                )
                return self._parse_urlhaus(resp, host, normalised)
            # IP → ThreatFox search
            resp = request_with_retry(
                "POST",
                "https://threatfox-api.abuse.ch/api/v1/",
                json={"query": "search_ioc", "search_term": indicator.strip()},
                headers=headers,
                timeout=self.timeout,
            )
            return self._parse_threatfox(resp, indicator.strip())
        except HttpTimeoutError:
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=normalised,
                status=EnrichmentStatus.TIMEOUT,
                summary="abuse.ch request timed out.",
            )
        except requests.RequestException:
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=normalised,
                status=EnrichmentStatus.ERROR,
                summary="abuse.ch request failed.",
            )

    def _parse_urlhaus(self, resp: requests.Response, indicator: str, itype: str) -> EnrichmentResult:
        if resp.status_code in {401, 403}:
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=itype,
                status=EnrichmentStatus.KEY_INVALID,
                summary="abuse.ch Auth-Key was rejected.",
            )
        if resp.status_code == 429:
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=itype,
                status=EnrichmentStatus.QUOTA_EXCEEDED,
                summary="abuse.ch quota exceeded.",
            )
        if resp.status_code != 200:
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=itype,
                status=EnrichmentStatus.ERROR,
                summary=f"URLhaus returned HTTP {resp.status_code}.",
            )
        data = resp.json()
        query_status = (data.get("query_status") or "").lower()
        if query_status == "ok":
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=itype,
                status=EnrichmentStatus.MALICIOUS,
                verdict="urlhaus_listed",
                confidence=0.85,
                summary="URL/host is listed on abuse.ch URLhaus.",
                reference_url=data.get("urlhaus_reference") or "https://urlhaus.abuse.ch/",
                raw={"query_status": query_status},
            )
        return EnrichmentResult(
            provider=self.name,
            indicator=indicator,
            indicator_type=itype,
            status=EnrichmentStatus.NO_DATA,
            summary="No URLhaus listing for this indicator.",
            raw={"query_status": query_status},
        )

    def _parse_mb(self, resp: requests.Response, indicator: str) -> EnrichmentResult:
        if resp.status_code != 200:
            status = EnrichmentStatus.KEY_INVALID if resp.status_code in {401, 403} else EnrichmentStatus.ERROR
            if resp.status_code == 429:
                status = EnrichmentStatus.QUOTA_EXCEEDED
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=IndicatorType.FILE_HASH.value,
                status=status,
                summary=f"MalwareBazaar returned HTTP {resp.status_code}.",
            )
        data = resp.json()
        if (data.get("query_status") or "").lower() == "ok":
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=IndicatorType.FILE_HASH.value,
                status=EnrichmentStatus.MALICIOUS,
                verdict="malwarebazaar_hit",
                confidence=0.9,
                summary="Hash is present on abuse.ch MalwareBazaar.",
                reference_url="https://bazaar.abuse.ch/",
                raw={"query_status": data.get("query_status")},
            )
        return EnrichmentResult(
            provider=self.name,
            indicator=indicator,
            indicator_type=IndicatorType.FILE_HASH.value,
            status=EnrichmentStatus.NO_DATA,
            summary="Hash not found on MalwareBazaar.",
            raw={"query_status": data.get("query_status")},
        )

    def _parse_threatfox(self, resp: requests.Response, indicator: str) -> EnrichmentResult:
        if resp.status_code != 200:
            status = EnrichmentStatus.KEY_INVALID if resp.status_code in {401, 403} else EnrichmentStatus.ERROR
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=IndicatorType.IP.value,
                status=status,
                summary=f"ThreatFox returned HTTP {resp.status_code}.",
            )
        data = resp.json()
        if data.get("query_status") == "ok" and data.get("data"):
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=IndicatorType.IP.value,
                status=EnrichmentStatus.MALICIOUS,
                verdict="threatfox_hit",
                confidence=0.85,
                summary="Indicator found in abuse.ch ThreatFox.",
                reference_url="https://threatfox.abuse.ch/",
                raw={"count": len(data.get("data") or [])},
            )
        return EnrichmentResult(
            provider=self.name,
            indicator=indicator,
            indicator_type=IndicatorType.IP.value,
            status=EnrichmentStatus.NO_DATA,
            summary="No ThreatFox hit for this IP.",
        )


class AbuseIPDBAdapter(ProviderAdapter):
    name = "AbuseIPDB"
    timeout = (3, 8)

    def supported_types(self) -> Iterable[str]:
        return (IndicatorType.IP.value,)

    def is_configured(self) -> bool:
        return bool(_env("ABUSEIPDB_API_KEY"))

    def lookup(self, indicator: str, indicator_type: str = "ip") -> EnrichmentResult:
        key = _env("ABUSEIPDB_API_KEY")
        if not key:
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=IndicatorType.IP.value,
                status=EnrichmentStatus.SKIPPED_NO_KEY,
                summary="AbuseIPDB API key is not configured.",
            )
        try:
            resp = request_with_retry(
                "GET",
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": indicator.strip(), "maxAgeInDays": 90},
                headers={"Key": key, "Accept": "application/json"},
                timeout=self.timeout,
            )
        except HttpTimeoutError:
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=IndicatorType.IP.value,
                status=EnrichmentStatus.TIMEOUT,
                summary="AbuseIPDB timed out.",
            )
        except requests.RequestException:
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=IndicatorType.IP.value,
                status=EnrichmentStatus.ERROR,
                summary="AbuseIPDB request failed.",
            )
        if resp.status_code in {401, 403}:
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=IndicatorType.IP.value,
                status=EnrichmentStatus.KEY_INVALID,
                summary="AbuseIPDB key was rejected.",
            )
        if resp.status_code == 429:
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=IndicatorType.IP.value,
                status=EnrichmentStatus.QUOTA_EXCEEDED,
                summary="AbuseIPDB quota exceeded.",
            )
        if resp.status_code != 200:
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=IndicatorType.IP.value,
                status=EnrichmentStatus.ERROR,
                summary=f"AbuseIPDB returned HTTP {resp.status_code}.",
            )
        data = (resp.json() or {}).get("data") or {}
        score = int(data.get("abuseConfidenceScore") or 0)
        if score >= 75:
            status, verdict, confidence = EnrichmentStatus.MALICIOUS, "high_abuse_score", 0.8
        elif score >= 25:
            status, verdict, confidence = EnrichmentStatus.SUSPICIOUS, "elevated_abuse_score", 0.55
        else:
            status, verdict, confidence = EnrichmentStatus.NO_DATA, "low_abuse_score", 0.35
        return EnrichmentResult(
            provider=self.name,
            indicator=indicator.strip(),
            indicator_type=IndicatorType.IP.value,
            status=status,
            verdict=verdict,
            confidence=confidence,
            summary=f"AbuseIPDB abuse confidence score is {score}.",
            reference_url=f"https://www.abuseipdb.com/check/{quote(indicator.strip())}",
            raw={"abuseConfidenceScore": score, "totalReports": data.get("totalReports")},
        )


class OtxAdapter(ProviderAdapter):
    name = "AlienVaultOTX"
    timeout = (3, 8)

    def supported_types(self) -> Iterable[str]:
        return (IndicatorType.IP.value, IndicatorType.DOMAIN.value, IndicatorType.URL.value, IndicatorType.FILE_HASH.value)

    def is_configured(self) -> bool:
        return bool(_env("OTX_API_KEY"))

    def lookup(self, indicator: str, indicator_type: str) -> EnrichmentResult:
        key = _env("OTX_API_KEY")
        normalised = _normalise_type(indicator_type)
        if not key:
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=normalised,
                status=EnrichmentStatus.SKIPPED_NO_KEY,
                summary="AlienVault OTX API key is not configured.",
            )
        section = {
            IndicatorType.IP.value: "IPv4",
            IndicatorType.DOMAIN.value: "domain",
            IndicatorType.URL.value: "url",
            IndicatorType.FILE_HASH.value: "file",
        }.get(normalised)
        if not section:
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=normalised,
                status=EnrichmentStatus.ERROR,
                summary="Unsupported indicator type for OTX.",
            )
        value = host_from_indicator(indicator) if normalised in {IndicatorType.DOMAIN.value, IndicatorType.URL.value} else indicator.strip()
        if normalised in {IndicatorType.DOMAIN.value, IndicatorType.URL.value} and is_internal(value):
            return EnrichmentResult(
                provider=self.name,
                indicator=value,
                indicator_type=normalised,
                status=EnrichmentStatus.SKIPPED_INTERNAL_PRIVACY,
                summary="OTX skipped for an internal domain (privacy).",
            )
        url = f"https://otx.alienvault.com/api/v1/indicators/{section}/{quote(value, safe='')}/general"
        try:
            resp = request_with_retry(
                "GET",
                url,
                headers={"X-OTX-API-KEY": key},
                timeout=self.timeout,
            )
        except HttpTimeoutError:
            return EnrichmentResult(
                provider=self.name,
                indicator=value,
                indicator_type=normalised,
                status=EnrichmentStatus.TIMEOUT,
                summary="OTX timed out.",
            )
        except requests.RequestException:
            return EnrichmentResult(
                provider=self.name,
                indicator=value,
                indicator_type=normalised,
                status=EnrichmentStatus.ERROR,
                summary="OTX request failed.",
            )
        if resp.status_code in {401, 403}:
            return EnrichmentResult(
                provider=self.name,
                indicator=value,
                indicator_type=normalised,
                status=EnrichmentStatus.KEY_INVALID,
                summary="OTX key was rejected.",
            )
        if resp.status_code == 404:
            return EnrichmentResult(
                provider=self.name,
                indicator=value,
                indicator_type=normalised,
                status=EnrichmentStatus.NO_DATA,
                summary="No OTX pulse data for this indicator.",
            )
        if resp.status_code != 200:
            return EnrichmentResult(
                provider=self.name,
                indicator=value,
                indicator_type=normalised,
                status=EnrichmentStatus.ERROR,
                summary=f"OTX returned HTTP {resp.status_code}.",
            )
        data = resp.json()
        pulse_count = int(((data.get("pulse_info") or {}).get("count")) or 0)
        if pulse_count > 0:
            return EnrichmentResult(
                provider=self.name,
                indicator=value,
                indicator_type=normalised,
                status=EnrichmentStatus.SUSPICIOUS if pulse_count < 3 else EnrichmentStatus.MALICIOUS,
                verdict="otx_pulses",
                confidence=min(0.9, 0.4 + pulse_count * 0.1),
                summary=f"OTX pulse count is {pulse_count}.",
                reference_url=f"https://otx.alienvault.com/indicator/{section}/{value}",
                raw={"pulse_count": pulse_count},
            )
        return EnrichmentResult(
            provider=self.name,
            indicator=value,
            indicator_type=normalised,
            status=EnrichmentStatus.NO_DATA,
            summary="OTX returned zero pulses (inconclusive).",
            raw={"pulse_count": 0},
        )


class PulsediveAdapter(ProviderAdapter):
    name = "Pulsedive"
    timeout = (3, 8)

    def supported_types(self) -> Iterable[str]:
        return (IndicatorType.IP.value, IndicatorType.DOMAIN.value, IndicatorType.URL.value)

    def is_configured(self) -> bool:
        return bool(_env("PULSEDIVE_API_KEY"))

    def lookup(self, indicator: str, indicator_type: str) -> EnrichmentResult:
        key = _env("PULSEDIVE_API_KEY")
        normalised = _normalise_type(indicator_type)
        if not key:
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=normalised,
                status=EnrichmentStatus.SKIPPED_NO_KEY,
                summary="Pulsedive API key is not configured.",
            )
        value = host_from_indicator(indicator) if normalised != IndicatorType.IP.value else indicator.strip()
        try:
            resp = request_with_retry(
                "GET",
                "https://pulsedive.com/api/info.php",
                params={"indicator": value, "key": key},
                timeout=self.timeout,
            )
        except HttpTimeoutError:
            return EnrichmentResult(
                provider=self.name,
                indicator=value,
                indicator_type=normalised,
                status=EnrichmentStatus.TIMEOUT,
                summary="Pulsedive timed out.",
            )
        except requests.RequestException:
            return EnrichmentResult(
                provider=self.name,
                indicator=value,
                indicator_type=normalised,
                status=EnrichmentStatus.ERROR,
                summary="Pulsedive request failed.",
            )
        # Avoid retaining key in any debug raw by not storing params
        if resp.status_code in {401, 403}:
            return EnrichmentResult(
                provider=self.name,
                indicator=value,
                indicator_type=normalised,
                status=EnrichmentStatus.KEY_INVALID,
                summary="Pulsedive key was rejected.",
            )
        if resp.status_code == 404:
            return EnrichmentResult(
                provider=self.name,
                indicator=value,
                indicator_type=normalised,
                status=EnrichmentStatus.NO_DATA,
                summary="Pulsedive has no data for this indicator.",
            )
        if resp.status_code != 200:
            return EnrichmentResult(
                provider=self.name,
                indicator=value,
                indicator_type=normalised,
                status=EnrichmentStatus.ERROR,
                summary=f"Pulsedive returned HTTP {resp.status_code}.",
            )
        data = resp.json()
        risk = (data.get("risk") or data.get("risklevel") or "").lower()
        if risk in {"critical", "high"}:
            status = EnrichmentStatus.MALICIOUS
        elif risk in {"medium", "low"}:
            status = EnrichmentStatus.SUSPICIOUS
        else:
            status = EnrichmentStatus.NO_DATA
        return EnrichmentResult(
            provider=self.name,
            indicator=value,
            indicator_type=normalised,
            status=status,
            verdict=risk or None,
            confidence=0.7 if status == EnrichmentStatus.MALICIOUS else 0.45,
            summary=f"Pulsedive risk is '{risk or 'unknown'}'.",
            reference_url=f"https://pulsedive.com/indicator/?ioc={quote(value)}",
            raw={"risk": risk},
        )


class GoogleWebRiskAdapter(ProviderAdapter):
    name = "GoogleWebRisk"
    timeout = (3, 8)

    def supported_types(self) -> Iterable[str]:
        return (IndicatorType.URL.value,)

    def is_configured(self) -> bool:
        return bool(_env("WEB_RISK_API_KEY"))

    def lookup(self, indicator: str, indicator_type: str = "url") -> EnrichmentResult:
        key = _env("WEB_RISK_API_KEY")
        if not key:
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=IndicatorType.URL.value,
                status=EnrichmentStatus.SKIPPED_NO_KEY,
                summary="Google Web Risk API key is not configured.",
            )
        url = indicator if indicator.startswith("http") else f"https://{host_from_indicator(indicator)}"
        try:
            resp = request_with_retry(
                "GET",
                "https://webrisk.googleapis.com/v1/uris:search",
                params=[
                    ("key", key),
                    ("uri", url),
                    ("threatTypes", "MALWARE"),
                    ("threatTypes", "SOCIAL_ENGINEERING"),
                    ("threatTypes", "UNWANTED_SOFTWARE"),
                ],
                timeout=self.timeout,
            )
        except HttpTimeoutError:
            return EnrichmentResult(
                provider=self.name,
                indicator=url,
                indicator_type=IndicatorType.URL.value,
                status=EnrichmentStatus.TIMEOUT,
                summary="Google Web Risk timed out.",
            )
        except requests.RequestException:
            return EnrichmentResult(
                provider=self.name,
                indicator=url,
                indicator_type=IndicatorType.URL.value,
                status=EnrichmentStatus.ERROR,
                summary="Google Web Risk request failed.",
            )
        if resp.status_code in {401, 403}:
            return EnrichmentResult(
                provider=self.name,
                indicator=url,
                indicator_type=IndicatorType.URL.value,
                status=EnrichmentStatus.KEY_INVALID,
                summary="Google Web Risk key was rejected.",
            )
        if resp.status_code != 200:
            return EnrichmentResult(
                provider=self.name,
                indicator=url,
                indicator_type=IndicatorType.URL.value,
                status=EnrichmentStatus.ERROR,
                summary=f"Google Web Risk returned HTTP {resp.status_code}.",
            )
        data = resp.json()
        threat = data.get("threat")
        if threat:
            return EnrichmentResult(
                provider=self.name,
                indicator=url,
                indicator_type=IndicatorType.URL.value,
                status=EnrichmentStatus.MALICIOUS,
                verdict="webrisk_hit",
                confidence=0.85,
                summary="Google Web Risk reports a known threat type for this URL.",
                raw={"threat": threat},
            )
        return EnrichmentResult(
            provider=self.name,
            indicator=url,
            indicator_type=IndicatorType.URL.value,
            status=EnrichmentStatus.NO_DATA,
            summary="Google Web Risk returned no threat match (inconclusive).",
            raw={},
        )


class GreyNoiseCommunityAdapter(ProviderAdapter):
    """GreyNoise Community — use when others flag or return NO_DATA (pipeline decides)."""

    name = "GreyNoiseCommunity"
    timeout = (3, 8)

    def supported_types(self) -> Iterable[str]:
        return (IndicatorType.IP.value,)

    def is_configured(self) -> bool:
        # Community endpoint can work without a key with stricter limits; key optional.
        return True

    def lookup(self, indicator: str, indicator_type: str = "ip") -> EnrichmentResult:
        ip = indicator.strip()
        headers = {}
        key = _env("GREYNOISE_API_KEY")
        if key:
            headers["key"] = key
        try:
            resp = request_with_retry(
                "GET",
                f"https://api.greynoise.io/v3/community/{ip}",
                headers=headers,
                timeout=self.timeout,
            )
        except HttpTimeoutError:
            return EnrichmentResult(
                provider=self.name,
                indicator=ip,
                indicator_type=IndicatorType.IP.value,
                status=EnrichmentStatus.TIMEOUT,
                summary="GreyNoise Community timed out.",
            )
        except requests.RequestException:
            return EnrichmentResult(
                provider=self.name,
                indicator=ip,
                indicator_type=IndicatorType.IP.value,
                status=EnrichmentStatus.ERROR,
                summary="GreyNoise Community request failed.",
            )
        if resp.status_code == 429:
            return EnrichmentResult(
                provider=self.name,
                indicator=ip,
                indicator_type=IndicatorType.IP.value,
                status=EnrichmentStatus.QUOTA_EXCEEDED,
                summary="GreyNoise Community quota exceeded.",
            )
        if resp.status_code == 404:
            return EnrichmentResult(
                provider=self.name,
                indicator=ip,
                indicator_type=IndicatorType.IP.value,
                status=EnrichmentStatus.NO_DATA,
                summary="IP not observed by GreyNoise Community.",
            )
        if resp.status_code != 200:
            return EnrichmentResult(
                provider=self.name,
                indicator=ip,
                indicator_type=IndicatorType.IP.value,
                status=EnrichmentStatus.ERROR,
                summary=f"GreyNoise Community returned HTTP {resp.status_code}.",
            )
        data = resp.json()
        classification = (data.get("classification") or "").lower()
        if classification == "malicious":
            status = EnrichmentStatus.MALICIOUS
        elif classification == "benign":
            # Explicit benign from GreyNoise — rare case of CLEAN from a provider
            status = EnrichmentStatus.CLEAN
        else:
            status = EnrichmentStatus.NO_DATA
        return EnrichmentResult(
            provider=self.name,
            indicator=ip,
            indicator_type=IndicatorType.IP.value,
            status=status,
            verdict=classification or None,
            confidence=0.7 if status in {EnrichmentStatus.MALICIOUS, EnrichmentStatus.CLEAN} else 0.35,
            summary=f"GreyNoise Community classification is '{classification or 'unknown'}'.",
            reference_url=data.get("link") or f"https://www.greynoise.io/riot/{ip}",
            raw={"classification": classification, "name": data.get("name")},
        )
