"""Local threat-feed cache job (Phase 4)."""

from __future__ import annotations

import ipaddress
import json
import time
from pathlib import Path
from typing import Iterable

import requests

from enrichment.base import ProviderAdapter
from enrichment.http import request_with_retry
from enrichment.privacy import host_from_indicator
from enrichment.types import EnrichmentResult, EnrichmentStatus, IndicatorType

FEED_SOURCES = {
    "spamhaus_drop": "https://www.spamhaus.org/drop/drop.txt",
    "firehol_level1": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
    "openphish_community": "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
    "tor_exits": "https://check.torproject.org/torbulkexitlist",
    "urlhaus_recent": "https://urlhaus.abuse.ch/downloads/text_recent/",
}

DEFAULT_FEED_DIR = Path(__file__).resolve().parent.parent / ".cache" / "feeds"


class LocalFeedStore:
    def __init__(self, root: str | Path | None = None):
        self.root = Path(root or DEFAULT_FEED_DIR)
        self.root.mkdir(parents=True, exist_ok=True)
        self._ips: set[str] = set()
        self._cidrs: list[ipaddress._BaseNetwork] = []
        self._domains: set[str] = set()
        self._urls: set[str] = set()
        self._loaded = False

    def refresh(self, *, timeout: tuple[float, float] = (5, 20)) -> dict[str, str]:
        report: dict[str, str] = {}
        for name, url in FEED_SOURCES.items():
            path = self.root / f"{name}.txt"
            try:
                resp = request_with_retry("GET", url, timeout=timeout, max_retries=2)
                if resp.status_code != 200:
                    report[name] = f"http_{resp.status_code}"
                    continue
                path.write_text(resp.text, encoding="utf-8")
                meta = {"fetched_at": time.time(), "source": url, "bytes": len(resp.content)}
                (self.root / f"{name}.meta.json").write_text(json.dumps(meta), encoding="utf-8")
                report[name] = "ok"
            except Exception as exc:  # noqa: BLE001
                report[name] = exc.__class__.__name__
        self._loaded = False
        self.load()
        return report

    def load(self) -> None:
        self._ips.clear()
        self._cidrs.clear()
        self._domains.clear()
        self._urls.clear()
        for path in self.root.glob("*.txt"):
            text = path.read_text(encoding="utf-8", errors="ignore")
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#") or line.startswith(";"):
                    continue
                # Spamhaus DROP: "cidr ; comment"
                if ";" in line:
                    line = line.split(";", 1)[0].strip()
                if line.startswith("http://") or line.startswith("https://"):
                    self._urls.add(line.rstrip("/").lower())
                    host = host_from_indicator(line)
                    if host:
                        self._domains.add(host)
                    continue
                if "/" in line:
                    try:
                        self._cidrs.append(ipaddress.ip_network(line, strict=False))
                        continue
                    except ValueError:
                        pass
                try:
                    ipaddress.ip_address(line)
                    self._ips.add(line)
                    continue
                except ValueError:
                    pass
                if "." in line:
                    self._domains.add(line.lower().strip("."))
        self._loaded = True

    def ensure_loaded(self) -> None:
        if not self._loaded:
            self.load()

    def match_ip(self, ip: str) -> list[str]:
        self.ensure_loaded()
        hits: list[str] = []
        if ip in self._ips:
            hits.append("exact_ip")
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return hits
        for net in self._cidrs:
            if addr in net:
                hits.append(f"cidr:{net}")
                break
        return hits

    def match_domain(self, domain: str) -> bool:
        self.ensure_loaded()
        host = domain.lower().strip(".")
        return host in self._domains or any(host.endswith("." + d) for d in self._domains)

    def match_url(self, url: str) -> bool:
        self.ensure_loaded()
        return url.rstrip("/").lower() in self._urls or self.match_domain(host_from_indicator(url))


class LocalFeedsAdapter(ProviderAdapter):
    name = "LocalFeeds"

    def __init__(self, store: LocalFeedStore | None = None):
        self.store = store or LocalFeedStore()

    def supported_types(self) -> Iterable[str]:
        return (IndicatorType.IP.value, IndicatorType.DOMAIN.value, IndicatorType.URL.value)

    def is_configured(self) -> bool:
        self.store.ensure_loaded()
        return bool(self.store._ips or self.store._cidrs or self.store._domains or self.store._urls)

    def lookup(self, indicator: str, indicator_type: str) -> EnrichmentResult:
        self.store.ensure_loaded()
        itype = indicator_type
        if itype in {"ip", "ip_address"}:
            hits = self.store.match_ip(indicator.strip())
            if hits:
                return EnrichmentResult(
                    provider=self.name,
                    indicator=indicator.strip(),
                    indicator_type=IndicatorType.IP.value,
                    status=EnrichmentStatus.MALICIOUS,
                    verdict="local_feed_hit",
                    confidence=0.75,
                    summary=f"Matched local feed ({', '.join(hits[:3])}).",
                    raw={"hits": hits},
                )
        elif itype == "domain":
            host = host_from_indicator(indicator)
            if self.store.match_domain(host):
                return EnrichmentResult(
                    provider=self.name,
                    indicator=host,
                    indicator_type=IndicatorType.DOMAIN.value,
                    status=EnrichmentStatus.MALICIOUS,
                    verdict="local_feed_hit",
                    confidence=0.75,
                    summary="Domain matched a local threat feed.",
                )
        else:
            if self.store.match_url(indicator):
                return EnrichmentResult(
                    provider=self.name,
                    indicator=indicator,
                    indicator_type=IndicatorType.URL.value,
                    status=EnrichmentStatus.MALICIOUS,
                    verdict="local_feed_hit",
                    confidence=0.8,
                    summary="URL matched a local threat feed.",
                )
        return EnrichmentResult(
            provider=self.name,
            indicator=indicator,
            indicator_type=itype,
            status=EnrichmentStatus.NO_DATA,
            summary="No match in local threat feeds (inconclusive).",
        )
