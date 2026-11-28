"""Common provider adapter interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Iterable

from enrichment.types import EnrichmentResult, IndicatorType


class ProviderAdapter(ABC):
    """Threat-intel provider adapter."""

    name: str = "provider"
    timeout: tuple[float, float] = (3, 8)
    max_retries: int = 3

    @abstractmethod
    def supported_types(self) -> Iterable[str]:
        """Return indicator types this provider accepts (ip, domain, url, file_hash)."""

    @abstractmethod
    def is_configured(self) -> bool:
        """True when required secrets/env are present for full operation."""

    @abstractmethod
    def lookup(self, indicator: str, indicator_type: str) -> EnrichmentResult:
        """Look up one indicator and return a normalised result."""

    def supports(self, indicator_type: str) -> bool:
        normalised = _normalise_type(indicator_type)
        return normalised in {_normalise_type(t) for t in self.supported_types()}


def _normalise_type(indicator_type: str) -> str:
    raw = (indicator_type or "").strip().lower()
    aliases = {
        "ip": IndicatorType.IP.value,
        "ip_address": IndicatorType.IP.value,
        "ipv4": IndicatorType.IP.value,
        "ipv6": IndicatorType.IP.value,
        "domain": IndicatorType.DOMAIN.value,
        "url": IndicatorType.URL.value,
        "file_hash": IndicatorType.FILE_HASH.value,
        "hash": IndicatorType.FILE_HASH.value,
        "sha256": IndicatorType.FILE_HASH.value,
    }
    return aliases.get(raw, raw)
