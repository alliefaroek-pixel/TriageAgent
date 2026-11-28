"""Gemini-facing threat-intel tool facades (legacy response shapes preserved)."""

from __future__ import annotations

from dotenv import load_dotenv

from enrichment.providers.cloudflare import CloudflareIntelAdapter
from enrichment.providers.urlscan import UrlscanAdapter
from enrichment.providers.virustotal import VirusTotalAdapter

load_dotenv()

_vt = VirusTotalAdapter()
_urlscan = UrlscanAdapter()
_cf = CloudflareIntelAdapter()


def virustotal_lookup(indicator: str, indicator_type: str) -> dict:
    """Query VirusTotal v3 for 'domain', 'ip_address', or 'file_hash' (SHA-256)."""
    return _vt.lookup_legacy(indicator, indicator_type)


def urlscan_lookup(url_or_domain: str) -> dict:
    """Search existing URLScan.io history first, or submit an unlisted scan if uncached."""
    return _urlscan.lookup_legacy(url_or_domain)


def cloudflare_intel_lookup(indicator: str, indicator_type: str) -> dict:
    """Query Cloudflare Threat Intelligence for 'domain' or 'ip_address' (IPv4/IPv6)."""
    return _cf.lookup_legacy(indicator, indicator_type)
