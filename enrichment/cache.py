"""JSON-file enrichment cache (Phase 4)."""

from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any

from enrichment.types import EnrichmentResult, EnrichmentStatus

DEFAULT_TTL_SECONDS = 24 * 60 * 60
LONG_TTL_SECONDS = 72 * 60 * 60
LONG_TTL_PROVIDERS = {"RDAP", "ShodanInternetDB", "LocalFeeds"}

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


class JsonFileCache:
    def __init__(self, root: str | Path | None = None):
        self.root = Path(root or Path(__file__).resolve().parent.parent / ".cache" / "enrichment")
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, provider: str, indicator: str) -> Path:
        digest = hashlib.sha256(f"{provider}|{indicator}".encode("utf-8")).hexdigest()[:32]
        safe_provider = _SAFE_NAME.sub("_", provider)[:40] or "provider"
        return self.root / safe_provider / f"{digest}.json"

    def ttl_for(self, provider: str) -> int:
        return LONG_TTL_SECONDS if provider in LONG_TTL_PROVIDERS else DEFAULT_TTL_SECONDS

    def get(self, provider: str, indicator: str) -> EnrichmentResult | None:
        path = self._path(provider, indicator)
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        expires_at = float(data.get("expires_at") or 0)
        if time.time() > expires_at:
            return None
        payload = data.get("result") or {}
        try:
            status = EnrichmentStatus(payload.get("status", "ERROR"))
        except ValueError:
            status = EnrichmentStatus.ERROR
        result = EnrichmentResult(
            provider=payload.get("provider", provider),
            indicator=payload.get("indicator", indicator),
            indicator_type=payload.get("indicator_type", ""),
            status=status,
            verdict=payload.get("verdict"),
            confidence=float(payload.get("confidence") or 0),
            summary=payload.get("summary") or "",
            reference_url=payload.get("reference_url"),
            checked_at=payload.get("checked_at") or "",
            cached=True,
            raw=payload.get("raw") or {},
        )
        return result

    def set(self, result: EnrichmentResult, ttl_seconds: int | None = None) -> None:
        ttl = ttl_seconds if ttl_seconds is not None else self.ttl_for(result.provider)
        path = self._path(result.provider, result.indicator)
        path.parent.mkdir(parents=True, exist_ok=True)
        envelope: dict[str, Any] = {
            "expires_at": time.time() + ttl,
            "ttl_seconds": ttl,
            "result": result.to_dict(),
        }
        # Never persist obvious secret-bearing headers if present in raw
        raw = envelope["result"].get("raw") or {}
        if isinstance(raw, dict):
            for key in list(raw.keys()):
                if "key" in key.lower() or "token" in key.lower() or "secret" in key.lower() or "authorization" in key.lower():
                    raw[key] = "[redacted]"
            envelope["result"]["raw"] = raw
        path.write_text(json.dumps(envelope, indent=2, sort_keys=True), encoding="utf-8")
