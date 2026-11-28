"""Keyless / local enrichment providers (Phase 2)."""

from __future__ import annotations

import json
import socket
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import urlparse

import requests

from enrichment.base import ProviderAdapter, _normalise_type
from enrichment.http import HttpTimeoutError, request_with_retry
from enrichment.privacy import host_from_indicator, is_internal
from enrichment.types import EnrichmentResult, EnrichmentStatus, IndicatorType, utc_now_iso


class RdapAdapter(ProviderAdapter):
    name = "RDAP"
    timeout = (3, 8)

    def supported_types(self) -> Iterable[str]:
        return (IndicatorType.DOMAIN.value,)

    def is_configured(self) -> bool:
        return True

    def lookup(self, indicator: str, indicator_type: str = "domain") -> EnrichmentResult:
        host = host_from_indicator(indicator)
        if is_internal(host):
            return EnrichmentResult(
                provider=self.name,
                indicator=host,
                indicator_type=IndicatorType.DOMAIN.value,
                status=EnrichmentStatus.SKIPPED_INTERNAL_PRIVACY,
                summary="RDAP skipped for an internal domain (privacy).",
            )
        # RDAP bootstrap via rdap.org redirector
        try:
            resp = request_with_retry(
                "GET",
                f"https://rdap.org/domain/{host}",
                timeout=self.timeout,
                max_retries=2,
                headers={"Accept": "application/rdap+json, application/json"},
            )
        except HttpTimeoutError:
            return EnrichmentResult(
                provider=self.name,
                indicator=host,
                indicator_type=IndicatorType.DOMAIN.value,
                status=EnrichmentStatus.TIMEOUT,
                summary="RDAP lookup timed out.",
            )
        except requests.RequestException:
            return EnrichmentResult(
                provider=self.name,
                indicator=host,
                indicator_type=IndicatorType.DOMAIN.value,
                status=EnrichmentStatus.ERROR,
                summary="RDAP lookup failed.",
            )

        if resp.status_code == 404:
            return EnrichmentResult(
                provider=self.name,
                indicator=host,
                indicator_type=IndicatorType.DOMAIN.value,
                status=EnrichmentStatus.NO_DATA,
                summary="RDAP has no record for this domain.",
            )
        if resp.status_code != 200:
            return EnrichmentResult(
                provider=self.name,
                indicator=host,
                indicator_type=IndicatorType.DOMAIN.value,
                status=EnrichmentStatus.ERROR,
                summary=f"RDAP returned HTTP {resp.status_code}.",
                raw={"http_status": resp.status_code},
            )

        data = resp.json()
        created = _rdap_created(data)
        age_days = None
        if created:
            age_days = (datetime.now(timezone.utc) - created).days
        status = EnrichmentStatus.NO_DATA
        verdict = None
        confidence = 0.4
        summary = "RDAP registration data retrieved."
        if age_days is not None and age_days < 30:
            status = EnrichmentStatus.SUSPICIOUS
            verdict = "young_domain"
            confidence = 0.55
            summary = f"Domain age is {age_days} days (under 30) via RDAP."
        elif age_days is not None:
            summary = f"Domain age is {age_days} days via RDAP."

        return EnrichmentResult(
            provider=self.name,
            indicator=host,
            indicator_type=IndicatorType.DOMAIN.value,
            status=status,
            verdict=verdict,
            confidence=confidence,
            summary=summary,
            reference_url=f"https://rdap.org/domain/{host}",
            raw={"domain_age_days": age_days, "created": created.isoformat() if created else None},
        )


def _rdap_created(data: dict[str, Any]) -> datetime | None:
    for event in data.get("events") or []:
        if event.get("eventAction") in {"registration", "created"}:
            value = event.get("eventDate")
            if not value:
                continue
            try:
                return datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                continue
    return None


class ShodanInternetDBAdapter(ProviderAdapter):
    name = "ShodanInternetDB"
    timeout = (3, 8)

    def supported_types(self) -> Iterable[str]:
        return (IndicatorType.IP.value,)

    def is_configured(self) -> bool:
        return True

    def lookup(self, indicator: str, indicator_type: str = "ip") -> EnrichmentResult:
        ip = indicator.strip()
        try:
            resp = request_with_retry(
                "GET",
                f"https://internetdb.shodan.io/{ip}",
                timeout=self.timeout,
                max_retries=2,
            )
        except HttpTimeoutError:
            return EnrichmentResult(
                provider=self.name,
                indicator=ip,
                indicator_type=IndicatorType.IP.value,
                status=EnrichmentStatus.TIMEOUT,
                summary="Shodan InternetDB timed out.",
            )
        except requests.RequestException:
            return EnrichmentResult(
                provider=self.name,
                indicator=ip,
                indicator_type=IndicatorType.IP.value,
                status=EnrichmentStatus.ERROR,
                summary="Shodan InternetDB request failed.",
            )
        if resp.status_code == 404:
            return EnrichmentResult(
                provider=self.name,
                indicator=ip,
                indicator_type=IndicatorType.IP.value,
                status=EnrichmentStatus.NO_DATA,
                summary="No Shodan InternetDB record.",
            )
        if resp.status_code != 200:
            return EnrichmentResult(
                provider=self.name,
                indicator=ip,
                indicator_type=IndicatorType.IP.value,
                status=EnrichmentStatus.ERROR,
                summary=f"Shodan InternetDB returned HTTP {resp.status_code}.",
            )
        data = resp.json()
        vulns = data.get("vulns") or []
        ports = data.get("ports") or []
        status = EnrichmentStatus.SUSPICIOUS if vulns else EnrichmentStatus.NO_DATA
        return EnrichmentResult(
            provider=self.name,
            indicator=ip,
            indicator_type=IndicatorType.IP.value,
            status=status,
            verdict="vulns_present" if vulns else "internetdb_hit",
            confidence=0.6 if vulns else 0.35,
            summary=(
                f"Shodan InternetDB: {len(vulns)} known vulns, ports={ports[:12]}."
                if vulns
                else f"Shodan InternetDB open ports: {ports[:12]}."
            ),
            reference_url=f"https://internetdb.shodan.io/{ip}",
            raw={"ports": ports, "vulns": vulns, "hostnames": data.get("hostnames") or []},
        )


# Configurable DNSBL zones — honour provider ToS; query only public indicators.
DEFAULT_DNSBLS = (
    # Spamhaus ZEN — check https://www.spamhaus.org/organization/dnsbl-usage/ for acceptable use
    "zen.spamhaus.org",
    # SURBL / URIBL multi zones — check respective ToS before production volume
    "multi.surbl.org",
    "multi.uribl.com",
)


class DnsblAdapter(ProviderAdapter):
    name = "DNSBL"
    timeout = (3, 8)

    def __init__(self, zones: Iterable[str] | None = None):
        self.zones = tuple(zones or DEFAULT_DNSBLS)

    def supported_types(self) -> Iterable[str]:
        return (IndicatorType.IP.value, IndicatorType.DOMAIN.value)

    def is_configured(self) -> bool:
        return True

    def lookup(self, indicator: str, indicator_type: str) -> EnrichmentResult:
        normalised = _normalise_type(indicator_type)
        hits: list[str] = []
        errors = 0
        if normalised == IndicatorType.IP.value:
            query_base = _reverse_ipv4(indicator.strip())
            if not query_base:
                return EnrichmentResult(
                    provider=self.name,
                    indicator=indicator,
                    indicator_type=normalised,
                    status=EnrichmentStatus.ERROR,
                    summary="DNSBL currently supports IPv4 only for IP lookups.",
                )
            for zone in self.zones:
                qname = f"{query_base}.{zone}"
                listed, err = _dns_a_listed(qname)
                if err:
                    errors += 1
                elif listed:
                    hits.append(zone)
        else:
            host = host_from_indicator(indicator)
            if is_internal(host):
                return EnrichmentResult(
                    provider=self.name,
                    indicator=host,
                    indicator_type=IndicatorType.DOMAIN.value,
                    status=EnrichmentStatus.SKIPPED_INTERNAL_PRIVACY,
                    summary="DNSBL skipped for an internal domain (privacy).",
                )
            for zone in self.zones:
                qname = f"{host}.{zone}"
                listed, err = _dns_a_listed(qname)
                if err:
                    errors += 1
                elif listed:
                    hits.append(zone)

        if hits:
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator.strip(),
                indicator_type=normalised,
                status=EnrichmentStatus.MALICIOUS,
                verdict="dnsbl_listed",
                confidence=0.7,
                summary=f"Listed on DNSBL zone(s): {', '.join(hits)}.",
                raw={"hits": hits, "zones_checked": list(self.zones)},
            )
        if errors and errors == len(self.zones):
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator.strip(),
                indicator_type=normalised,
                status=EnrichmentStatus.ERROR,
                summary="All DNSBL queries failed.",
                raw={"zones_checked": list(self.zones)},
            )
        return EnrichmentResult(
            provider=self.name,
            indicator=indicator.strip(),
            indicator_type=normalised,
            status=EnrichmentStatus.NO_DATA,
            summary="Not listed on configured DNSBL zones (not proof of safety).",
            raw={"hits": [], "zones_checked": list(self.zones)},
        )


def _reverse_ipv4(ip: str) -> str | None:
    parts = ip.split(".")
    if len(parts) != 4:
        return None
    try:
        if not all(0 <= int(p) <= 255 for p in parts):
            return None
    except ValueError:
        return None
    return ".".join(reversed(parts))


def _dns_a_listed(qname: str) -> tuple[bool, bool]:
    try:
        socket.getaddrinfo(qname, None)
        return True, False
    except socket.gaierror as exc:
        # NXDOMAIN / not listed
        if getattr(exc, "errno", None) in {socket.EAI_NONAME, socket.EAI_NODATA, -2, -5}:
            return False, False
        return False, True
    except OSError:
        return False, True


class HeaderAuthAdapter(ProviderAdapter):
    """Local SPF/DKIM/DMARC interpretation from already-parsed authentication headers."""

    name = "HeaderAuth"

    def supported_types(self) -> Iterable[str]:
        return ("email_auth",)

    def is_configured(self) -> bool:
        return True

    def lookup(self, indicator: str, indicator_type: str = "email_auth") -> EnrichmentResult:
        # indicator is JSON-encoded list of auth header strings, or raw joined text
        text = indicator or ""
        try:
            headers = json.loads(text)
            if isinstance(headers, list):
                text = "\n".join(str(h) for h in headers)
        except json.JSONDecodeError:
            pass
        lower = text.lower()
        if not text.strip():
            return EnrichmentResult(
                provider=self.name,
                indicator="authentication_results",
                indicator_type="email_auth",
                status=EnrichmentStatus.NO_DATA,
                summary="Authentication headers are missing. SPF, DKIM and DMARC are unknown.",
                confidence=0.1,
            )

        spf = _auth_token(lower, "spf")
        dkim = _auth_token(lower, "dkim")
        dmarc = _auth_token(lower, "dmarc")
        fails = [name for name, val in (("SPF", spf), ("DKIM", dkim), ("DMARC", dmarc)) if val == "fail"]
        if fails:
            return EnrichmentResult(
                provider=self.name,
                indicator="authentication_results",
                indicator_type="email_auth",
                status=EnrichmentStatus.SUSPICIOUS,
                verdict="auth_fail",
                confidence=0.65,
                summary=f"Authentication failure(s): {', '.join(fails)}.",
                raw={"spf": spf, "dkim": dkim, "dmarc": dmarc},
            )
        if all(v == "pass" for v in (spf, dkim, dmarc) if v):
            return EnrichmentResult(
                provider=self.name,
                indicator="authentication_results",
                indicator_type="email_auth",
                status=EnrichmentStatus.NO_DATA,
                verdict="auth_pass",
                confidence=0.5,
                summary="SPF/DKIM/DMARC show pass where present (alignment still needs analyst review).",
                raw={"spf": spf, "dkim": dkim, "dmarc": dmarc},
            )
        return EnrichmentResult(
            provider=self.name,
            indicator="authentication_results",
            indicator_type="email_auth",
            status=EnrichmentStatus.NO_DATA,
            summary=f"Auth results — SPF={spf or 'unknown'}, DKIM={dkim or 'unknown'}, DMARC={dmarc or 'unknown'}.",
            raw={"spf": spf, "dkim": dkim, "dmarc": dmarc},
        )


def _auth_token(lower_text: str, mechanism: str) -> str | None:
    # crude parse of Authentication-Results style "spf=pass" tokens
    key = f"{mechanism}="
    idx = lower_text.find(key)
    if idx < 0:
        return None
    rest = lower_text[idx + len(key) :]
    token = rest.split()[0].strip(" ;") if rest.split() else ""
    return token or None
