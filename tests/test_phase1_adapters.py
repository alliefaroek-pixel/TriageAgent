"""Phase 1 adapter tests — mocked HTTP only; no live secrets."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
import requests

from enrichment.http import HttpTimeoutError, request_with_retry
from enrichment.parallel import lookup_parallel
from enrichment.providers.cloudflare import CloudflareIntelAdapter
from enrichment.providers.urlscan import UrlscanAdapter
from enrichment.providers.virustotal import VirusTotalAdapter
from enrichment.types import EnrichmentStatus
from intel_tools import cloudflare_intel_lookup, urlscan_lookup, virustotal_lookup


def _resp(status_code: int, payload: dict | None = None) -> MagicMock:
    mock = MagicMock()
    mock.status_code = status_code
    mock.json.return_value = payload or {}
    return mock


class TestHttpRetry:
    def test_retries_then_succeeds(self):
        side = [
            requests.ConnectionError("boom"),
            _resp(200, {"ok": True}),
        ]
        with patch("enrichment.http.time.sleep"), patch("requests.request", side_effect=side) as req:
            resp = request_with_retry("GET", "https://example.test", max_retries=3, backoff_base=0.01)
        assert resp.status_code == 200
        assert req.call_count == 2

    def test_timeout_exhausted(self):
        with patch("enrichment.http.time.sleep"), patch(
            "requests.request", side_effect=requests.Timeout("slow")
        ):
            with pytest.raises(HttpTimeoutError):
                request_with_retry("GET", "https://example.test", max_retries=2, backoff_base=0.01)


class TestVirusTotal:
    def test_skipped_no_key(self, monkeypatch):
        monkeypatch.delenv("VT_API_KEY", raising=False)
        out = VirusTotalAdapter().lookup_legacy("evil.example", "domain")
        assert out["status"] == "SKIPPED_NO_KEY"
        assert virustotal_lookup("evil.example", "domain")["status"] == "SKIPPED_NO_KEY"

    def test_ok_stats(self, monkeypatch):
        monkeypatch.setenv("VT_API_KEY", "test-key-not-real")
        payload = {"data": {"attributes": {"last_analysis_stats": {"malicious": 3, "suspicious": 0, "harmless": 70, "undetected": 5}, "reputation": -10}}}
        with patch("enrichment.providers.virustotal.request_with_retry", return_value=_resp(200, payload)):
            legacy = VirusTotalAdapter().lookup_legacy("evil.example", "domain")
            result = VirusTotalAdapter().lookup("evil.example", "domain")
        assert legacy["status"] == "OK"
        assert legacy["stats"]["malicious"] == 3
        assert result.status == EnrichmentStatus.MALICIOUS

    def test_not_found(self, monkeypatch):
        monkeypatch.setenv("VT_API_KEY", "test-key-not-real")
        with patch("enrichment.providers.virustotal.request_with_retry", return_value=_resp(404)):
            result = VirusTotalAdapter().lookup("abc", "file_hash")
        assert result.status == EnrichmentStatus.NO_DATA

    def test_internal_privacy(self, monkeypatch):
        monkeypatch.setenv("VT_API_KEY", "test-key-not-real")
        monkeypatch.setenv("INTERNAL_DOMAINS", "corp.example")
        out = VirusTotalAdapter().lookup_legacy("mail.corp.example", "domain")
        assert out["status"] == "SKIPPED_INTERNAL_PRIVACY"


class TestUrlscan:
    def test_no_cache_no_key(self, monkeypatch):
        monkeypatch.delenv("URLSCAN_API_KEY", raising=False)
        with patch("enrichment.providers.urlscan.request_with_retry", return_value=_resp(200, {"results": []})):
            legacy = urlscan_lookup("phish.example")
            result = UrlscanAdapter().lookup("phish.example", "domain")
        assert legacy["status"] == "NO_CACHED_SCAN_AND_NO_KEY"
        assert result.status == EnrichmentStatus.SKIPPED_NO_KEY

    def test_cached_hit(self, monkeypatch):
        monkeypatch.delenv("URLSCAN_API_KEY", raising=False)
        payload = {
            "results": [
                {
                    "page": {"ip": "1.2.3.4", "country": "ZA", "domainAgeDays": 10},
                    "verdicts": {"overall": {"score": 0, "malicious": False}},
                    "result": "https://urlscan.io/result/x/",
                }
            ]
        }
        with patch("enrichment.providers.urlscan.request_with_retry", return_value=_resp(200, payload)):
            legacy = UrlscanAdapter().lookup_legacy("new.example")
            result = UrlscanAdapter().lookup("new.example", "domain")
        assert legacy["status"] == "OK"
        assert result.status == EnrichmentStatus.SUSPICIOUS  # young domain
        assert result.cached is True


class TestCloudflare:
    def test_skipped_no_key(self, monkeypatch):
        monkeypatch.delenv("CF_API_TOKEN", raising=False)
        monkeypatch.delenv("CF_ACCOUNT_ID", raising=False)
        out = cloudflare_intel_lookup("1.1.1.1", "ip_address")
        assert out["status"] == "SKIPPED_NO_KEY"

    def test_ok(self, monkeypatch):
        monkeypatch.setenv("CF_API_TOKEN", "tok")
        monkeypatch.setenv("CF_ACCOUNT_ID", "acct")
        with patch(
            "enrichment.providers.cloudflare.request_with_retry",
            return_value=_resp(200, {"result": {"risk_score": 90}}),
        ):
            result = CloudflareIntelAdapter().lookup("8.8.8.8", "ip_address")
        assert result.status == EnrichmentStatus.MALICIOUS


class TestParallel:
    def test_one_failure_does_not_block(self, monkeypatch):
        monkeypatch.delenv("VT_API_KEY", raising=False)
        monkeypatch.delenv("CF_API_TOKEN", raising=False)
        monkeypatch.delenv("CF_ACCOUNT_ID", raising=False)

        class Boom(VirusTotalAdapter):
            name = "Boom"

            def lookup(self, indicator: str, indicator_type: str):
                raise RuntimeError("provider exploded")

        results = lookup_parallel(
            [
                (Boom(), "evil.example", "domain"),
                (CloudflareIntelAdapter(), "1.2.3.4", "ip"),
            ]
        )
        statuses = {r.provider: r.status for r in results}
        assert statuses["Boom"] == EnrichmentStatus.ERROR
        assert statuses["CloudflareIntel"] == EnrichmentStatus.SKIPPED_NO_KEY
