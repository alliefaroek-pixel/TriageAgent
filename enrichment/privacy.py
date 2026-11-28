"""Indicator normalisation and POPIA-oriented domain skips."""

from __future__ import annotations

import os
from urllib.parse import urlparse


def host_from_indicator(value: str) -> str:
    raw = (value or "").strip()
    parsed = urlparse(raw if "://" in raw else f"//{raw}")
    return (parsed.hostname or raw).lower().strip(".")


def internal_domains() -> set[str]:
    return {d.strip().lower() for d in os.getenv("INTERNAL_DOMAINS", "").split(",") if d.strip()}


def is_internal(host: str) -> bool:
    h = host.lower().strip(".")
    return any(h == d or h.endswith("." + d) for d in internal_domains())
