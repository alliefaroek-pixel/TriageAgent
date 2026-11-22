import ipaddress
import os
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv

load_dotenv()

VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
URLSCAN_API_KEY = os.getenv("URLSCAN_API_KEY", "").strip()
CF_API_TOKEN = os.getenv("CF_API_TOKEN", "").strip()
CF_ACCOUNT_ID = os.getenv("CF_ACCOUNT_ID", "").strip()
INTERNAL_DOMAINS = {d.strip().lower() for d in os.getenv("INTERNAL_DOMAINS", "").split(",") if d.strip()}

_CF_INTEL = "https://api.cloudflare.com/client/v4/accounts/{account_id}/intel"


def _host_from_indicator(value: str) -> str:
    raw = (value or "").strip()
    parsed = urlparse(raw if "://" in raw else f"//{raw}")
    return (parsed.hostname or raw).lower().strip(".")


def _is_internal(host: str) -> bool:
    h = host.lower().strip(".")
    return any(h == d or h.endswith("." + d) for d in INTERNAL_DOMAINS)


def _request_failed(source: str, indicator: str) -> dict:
    return {"source": source, "indicator": indicator, "status": "REQUEST_FAILED"}


def virustotal_lookup(indicator: str, indicator_type: str) -> dict:
    """Query VirusTotal v3 for 'domain', 'ip_address', or 'file_hash' (SHA-256)."""
    if not VT_API_KEY:
        return {"source": "VirusTotal", "indicator": indicator, "status": "SKIPPED_NO_KEY"}
    clean = indicator.strip()
    if indicator_type == "domain":
        host = _host_from_indicator(clean)
        if _is_internal(host):
            return {"source": "VirusTotal", "indicator": host, "status": "SKIPPED_INTERNAL_PRIVACY"}
        endpoint = f"https://www.virustotal.com/api/v3/domains/{host}"
        clean = host
    elif indicator_type == "ip_address":
        endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{clean}"
    elif indicator_type == "file_hash":
        endpoint = f"https://www.virustotal.com/api/v3/files/{clean}"
    else:
        return {"source": "VirusTotal", "indicator": clean, "status": "UNSUPPORTED_TYPE"}

    try:
        resp = requests.get(endpoint, headers={"x-apikey": VT_API_KEY}, timeout=(3, 8))
    except requests.RequestException:
        return _request_failed("VirusTotal", clean)
    if resp.status_code == 429:
        return {"source": "VirusTotal", "indicator": clean, "status": "RATE_LIMITED_429"}
    if resp.status_code == 404:
        return {"source": "VirusTotal", "indicator": clean, "status": "NOT_FOUND_IN_VT"}
    if resp.status_code != 200:
        return {"source": "VirusTotal", "indicator": clean, "status": f"HTTP_{resp.status_code}"}
    attrs = resp.json().get("data", {}).get("attributes", {})
    return {
        "source": "VirusTotal",
        "indicator": clean,
        "status": "OK",
        "stats": attrs.get("last_analysis_stats", {}),
        "reputation": attrs.get("reputation"),
    }


def urlscan_lookup(url_or_domain: str) -> dict:
    """Search existing URLScan.io history first, or submit an unlisted scan if uncached."""
    host = _host_from_indicator(url_or_domain)
    if _is_internal(host):
        return {"source": "URLScan", "indicator": host, "status": "SKIPPED_INTERNAL_PRIVACY"}

    headers = {"api-key": URLSCAN_API_KEY, "Content-Type": "application/json"} if URLSCAN_API_KEY else {}
    try:
        search = requests.get(
            "https://urlscan.io/api/v1/search/",
            params={"q": f"page.domain:{host}", "size": "3"},
            headers=headers,
            timeout=(3, 8),
        )
    except requests.RequestException:
        return _request_failed("URLScan", host)
    if search.status_code == 200:
        results = search.json().get("results", [])
        if results:
            latest = results[0]
            return {
                "source": "URLScan (Search Cache)",
                "indicator": host,
                "status": "OK",
                "page_ip": latest.get("page", {}).get("ip"),
                "country": latest.get("page", {}).get("country"),
                "domain_age_days": latest.get("page", {}).get("domainAgeDays"),
                "verdicts": latest.get("verdicts", {}),
                "report_url": latest.get("result"),
            }

    if not URLSCAN_API_KEY:
        return {"source": "URLScan", "indicator": host, "status": "NO_CACHED_SCAN_AND_NO_KEY"}

    target_url = url_or_domain if url_or_domain.startswith(("http://", "https://")) else f"https://{host}"
    try:
        sub = requests.post(
            "https://urlscan.io/api/v1/scan",
            headers=headers,
            json={"url": target_url, "visibility": "unlisted"},
            timeout=(3, 8),
        )
    except requests.RequestException:
        return _request_failed("URLScan", host)
    if sub.status_code == 200:
        return {
            "source": "URLScan",
            "indicator": host,
            "status": "SUBMITTED_UNLISTED",
            "result_url": sub.json().get("result"),
        }
    return {"source": "URLScan", "indicator": host, "status": f"HTTP_{sub.status_code}"}


def cloudflare_intel_lookup(indicator: str, indicator_type: str) -> dict:
    """Query Cloudflare Threat Intelligence for 'domain' or 'ip_address' (IPv4/IPv6)."""
    if not (CF_API_TOKEN and CF_ACCOUNT_ID):
        return {"source": "CloudflareIntel", "indicator": indicator, "status": "SKIPPED_NO_KEY"}
    clean = indicator.strip()
    base = _CF_INTEL.format(account_id=CF_ACCOUNT_ID)
    if indicator_type == "domain":
        host = _host_from_indicator(clean)
        if _is_internal(host):
            return {"source": "CloudflareIntel", "indicator": host, "status": "SKIPPED_INTERNAL_PRIVACY"}
        url = f"{base}/domain"
        params = {"domain": host}
        clean = host
    elif indicator_type == "ip_address":
        try:
            ip_obj = ipaddress.ip_address(clean)
        except ValueError:
            return {"source": "CloudflareIntel", "indicator": clean, "status": "INVALID_IP"}
        url = f"{base}/ip"
        params = {"ipv6" if ip_obj.version == 6 else "ipv4": clean}
    else:
        return {"source": "CloudflareIntel", "indicator": clean, "status": "UNSUPPORTED_TYPE"}

    try:
        resp = requests.get(
            url,
            params=params,
            headers={"Authorization": f"Bearer {CF_API_TOKEN}"},
            timeout=(3, 8),
        )
    except requests.RequestException:
        return _request_failed("CloudflareIntel", clean)
    if resp.status_code != 200:
        return {"source": "CloudflareIntel", "indicator": clean, "status": f"HTTP_{resp.status_code}"}
    return {"source": "CloudflareIntel", "indicator": clean, "status": "OK", "result": resp.json().get("result")}
