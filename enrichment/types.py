"""Normalised enrichment result types (Phase 1)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class IndicatorType(str, Enum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    FILE_HASH = "file_hash"


class EnrichmentStatus(str, Enum):
    """Brief statuses plus Triage Desk privacy extension."""

    MALICIOUS = "MALICIOUS"
    SUSPICIOUS = "SUSPICIOUS"
    CLEAN = "CLEAN"
    NO_DATA = "NO_DATA"
    SKIPPED_NO_KEY = "SKIPPED_NO_KEY"
    QUOTA_EXCEEDED = "QUOTA_EXCEEDED"
    KEY_INVALID = "KEY_INVALID"
    ERROR = "ERROR"
    TIMEOUT = "TIMEOUT"
    # POPIA / INTERNAL_DOMAINS — explicit skip, not an absence of intel
    SKIPPED_INTERNAL_PRIVACY = "SKIPPED_INTERNAL_PRIVACY"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass
class EnrichmentResult:
    provider: str
    indicator: str
    indicator_type: str
    status: EnrichmentStatus
    verdict: str | None = None
    confidence: float = 0.0
    summary: str = ""
    reference_url: str | None = None
    checked_at: str = field(default_factory=utc_now_iso)
    cached: bool = False
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value if isinstance(self.status, EnrichmentStatus) else str(self.status)
        return data
