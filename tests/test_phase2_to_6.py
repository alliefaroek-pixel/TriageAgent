"""Phases 2–6 unit tests — mocked network only."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

from enrichment.cache import JsonFileCache
from enrichment.pipeline import enrich_evidence, extract_indicators
from enrichment.redirects import sanitise_url_for_lookup
from enrichment.scoring import score_case, score_indicator
from enrichment.secrets import build_health_report, get_secret, secret_status
from enrichment.types import EnrichmentResult, EnrichmentStatus


def test_sanitise_url_strips_pii_params():
    url = "https://phish.example/login?email=a@b.com&token=secret&ref=1"
    cleaned = sanitise_url_for_lookup(url)
    assert "email=" not in cleaned
    assert "token=" not in cleaned
    assert "ref=1" in cleaned


def test_extract_indicators_from_evidence():
    evidence = {
        "mail_transaction": {"earliest_external_ip": "203.0.113.10"},
        "identity_checks": {"From": "Bad Actor <bad@evil.example>"},
        "extracted_urls": ["https://evil.example/path?user=jane"],
        "html_link_analysis": [],
        "attachments": [{"sha256": "a" * 64, "extracted_urls": []}],
        "authentication_results": ["mx.google.com; spf=pass"],
    }
    items = extract_indicators(evidence)
    types = {t for _, t in items}
    assert "ip" in types
    assert "domain" in types
    assert "url" in types
    assert "file_hash" in types
    url = next(v for v, t in items if t == "url")
    assert "user=" not in url


def test_json_cache_roundtrip(tmp_path: Path):
    cache = JsonFileCache(tmp_path)
    result = EnrichmentResult(
        provider="RDAP",
        indicator="evil.example",
        indicator_type="domain",
        status=EnrichmentStatus.SUSPICIOUS,
        summary="young domain",
        confidence=0.55,
        raw={"api_key": "should-redact"},
    )
    cache.set(result, ttl_seconds=60)
    hit = cache.get("RDAP", "evil.example")
    assert hit is not None
    assert hit.cached is True
    assert hit.status == EnrichmentStatus.SUSPICIOUS
    # Secret-like raw keys redacted on disk
    stored = json.loads(next(tmp_path.joinpath("RDAP").glob("*.json")).read_text(encoding="utf-8"))
    assert stored["result"]["raw"]["api_key"] == "[redacted]"


def test_scoring_never_clean_without_explicit_clean():
    results = [
        EnrichmentResult("VirusTotal", "x", "domain", EnrichmentStatus.NO_DATA, summary="none"),
        EnrichmentResult("RDAP", "x", "domain", EnrichmentStatus.NO_DATA, summary="none"),
    ]
    scored = score_indicator("x", "domain", results)
    assert scored.risk_label == "Inconclusive"
    case = score_case([scored])
    assert case.risk_label == "Inconclusive"
    assert "not mean safe" in case.note.lower() or "does not mean safe" in case.note.lower()


def test_scoring_high_when_malicious():
    results = [
        EnrichmentResult("VirusTotal", "x", "ip", EnrichmentStatus.MALICIOUS, confidence=0.9, summary="bad"),
        EnrichmentResult("AbuseIPDB", "x", "ip", EnrichmentStatus.SUSPICIOUS, confidence=0.6, summary="elevated"),
        EnrichmentResult("RDAP", "x", "ip", EnrichmentStatus.SKIPPED_NO_KEY, summary="n/a"),
    ]
    scored = score_indicator("x", "ip", results)
    assert scored.risk_label == "High"
    assert scored.flagged == 2
    assert scored.responded == 2


def test_enrich_evidence_with_mocks(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.delenv("URLSCAN_API_KEY", raising=False)
    monkeypatch.delenv("CF_API_TOKEN", raising=False)
    monkeypatch.delenv("CF_ACCOUNT_ID", raising=False)
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    monkeypatch.delenv("OTX_API_KEY", raising=False)
    monkeypatch.delenv("PULSEDIVE_API_KEY", raising=False)
    monkeypatch.delenv("WEB_RISK_API_KEY", raising=False)

    evidence = {
        "mail_transaction": {"earliest_external_ip": "198.51.100.2"},
        "identity_checks": {"From": "phish@bad.example", "Subject": "Urgent"},
        "extracted_urls": ["https://bad.example/login"],
        "html_link_analysis": [],
        "attachments": [],
        "authentication_results": [],
    }

    def fake_request(method, url, **kwargs):
        mock = MagicMock()
        mock.status_code = 404
        mock.json.return_value = {}
        mock.url = url
        mock.history = []
        mock.close = MagicMock()
        return mock

    with (
        patch("enrichment.http.request_with_retry", side_effect=fake_request),
        patch("enrichment.redirects.request_with_retry", side_effect=fake_request),
        patch("enrichment.providers.keyless._dns_a_listed", return_value=(False, False)),
    ):
        bundle = enrich_evidence(
            evidence,
            cache=JsonFileCache(tmp_path / "enrichment"),
            resolve_url_redirects=True,
        )

    assert bundle.case_score is not None
    assert bundle.markdown.startswith("## Enrichment Composite")
    assert any(r.provider == "HeaderAuth" for r in bundle.results)
    # Missing keys must not crash — expect skip/no_data statuses present
    statuses = {r.status for r in bundle.results}
    assert EnrichmentStatus.SKIPPED_NO_KEY in statuses or EnrichmentStatus.NO_DATA in statuses


def test_secrets_do_not_expose_values(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "super-secret-value")
    status = secret_status()
    assert status["VT_API_KEY"]["configured"] is True
    assert "super-secret-value" not in json.dumps(status)
    assert get_secret("VT_API_KEY") == "super-secret-value"  # readable in-process only
    report = build_health_report()
    assert "super-secret-value" not in json.dumps(report)
