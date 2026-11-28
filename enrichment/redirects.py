"""Safe URL redirect resolution (Phase 4) — HEAD/GET without executing content."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import requests

from enrichment.http import request_with_retry
from enrichment.privacy import host_from_indicator

CLICK_TRACKER_HINTS = (
    "safelinks.protection.outlook.com",
    "urldefense.com",
    "urldefense.proofpoint.com",
    "protect.checkpoint.com",
    "click.email.",
    "lnkdin.",
    "email.",
)


@dataclass
class RedirectResolution:
    original_url: str
    final_url: str
    hop_count: int
    is_click_tracker: bool
    error: str | None = None


def sanitise_url_for_lookup(url: str) -> str:
    """Strip common PII-bearing query parameters before external enrichment."""
    parsed = urlparse(url.strip())
    blocked = {
        "email",
        "mail",
        "user",
        "username",
        "userid",
        "uid",
        "token",
        "auth",
        "access_token",
        "session",
        "password",
        "passwd",
        "phone",
        "mobile",
    }
    query = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k.lower() not in blocked]
    return urlunparse(
        (parsed.scheme, parsed.netloc, parsed.path, parsed.params, urlencode(query), "")
    )


def is_click_tracker(url: str) -> bool:
    host = host_from_indicator(url).lower()
    path = urlparse(url).path.lower()
    blob = f"{host}{path}"
    return any(hint in host or hint in blob for hint in CLICK_TRACKER_HINTS)


def resolve_redirects(url: str, *, max_hops: int = 5, timeout: tuple[float, float] = (3, 8)) -> RedirectResolution:
    current = sanitise_url_for_lookup(url)
    tracker = is_click_tracker(current)
    hops = 0
    session = requests.Session()
    session.max_redirects = max_hops
    try:
        # Allow requests to follow redirects; capture final URL.
        resp = request_with_retry(
            "GET",
            current,
            timeout=timeout,
            max_retries=1,
            session=session,
            allow_redirects=True,
            headers={"User-Agent": "TriageDesk-Enrichment/1.0"},
            stream=True,
        )
        final = sanitise_url_for_lookup(str(resp.url))
        hops = len(resp.history)
        resp.close()
        tracker = tracker or is_click_tracker(final)
        return RedirectResolution(
            original_url=sanitise_url_for_lookup(url),
            final_url=final,
            hop_count=hops,
            is_click_tracker=tracker,
        )
    except Exception as exc:  # noqa: BLE001
        return RedirectResolution(
            original_url=sanitise_url_for_lookup(url),
            final_url=sanitise_url_for_lookup(url),
            hop_count=0,
            is_click_tracker=tracker,
            error=exc.__class__.__name__,
        )
