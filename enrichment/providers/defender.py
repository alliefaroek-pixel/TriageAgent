"""Microsoft Defender / Graph adapter stub (Phase 3 — no live calls without credentials)."""

from __future__ import annotations

import os
from typing import Iterable

from enrichment.base import ProviderAdapter, _normalise_type
from enrichment.types import EnrichmentResult, EnrichmentStatus, IndicatorType

# Documented env names for the live build
GRAPH_ENV = (
    "MS_GRAPH_TENANT_ID",
    "MS_GRAPH_CLIENT_ID",
    "MS_GRAPH_CLIENT_SECRET",
)


class MicrosoftDefenderAdapter(ProviderAdapter):
    """
    Stub adapter for Defender / Graph Security enrichment.

    Live Graph calls are intentionally disabled until Faroek supplies app
    registration credentials at the live build. See docs/enrichment-phase-3.md.
    """

    name = "MicrosoftDefender"
    live_enabled = False  # flip only when credentials confirmed and implementation completed

    def supported_types(self) -> Iterable[str]:
        return (IndicatorType.IP.value, IndicatorType.DOMAIN.value, IndicatorType.URL.value, IndicatorType.FILE_HASH.value)

    def is_configured(self) -> bool:
        return all(os.getenv(name, "").strip() for name in GRAPH_ENV)

    def lookup(self, indicator: str, indicator_type: str) -> EnrichmentResult:
        normalised = _normalise_type(indicator_type)
        if not self.is_configured():
            return EnrichmentResult(
                provider=self.name,
                indicator=indicator,
                indicator_type=normalised,
                status=EnrichmentStatus.SKIPPED_NO_KEY,
                summary=(
                    "Microsoft Graph / Defender credentials are not configured. "
                    "Live lookups are deferred to the live build — see enrichment-phase-3.md."
                ),
                reference_url="https://learn.microsoft.com/graph/api/resources/security-api-overview",
            )
        # Even if env vars appear present in a future environment, refuse live calls
        # until live_enabled is explicitly set after Faroek's confirmation.
        return EnrichmentResult(
            provider=self.name,
            indicator=indicator,
            indicator_type=normalised,
            status=EnrichmentStatus.SKIPPED_NO_KEY,
            summary=(
                "Graph credentials look present, but live Defender calls remain disabled "
                "until the live-build confirmation. No tokens were used."
            ),
            raw={"live_enabled": False},
        )
