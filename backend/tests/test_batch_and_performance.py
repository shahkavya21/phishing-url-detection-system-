"""Batch endpoint, TTL caching, SQLite filtering/deletion, and performance tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api import routes
from app.db.sqlite_store import SQLiteScanStore
from app.main import app, rate_limiter
from app.services import domain_intel, redirects


@pytest.fixture()
def api_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    domain_intel.clear_domain_cache()
    rate_limiter.reset()
    store = SQLiteScanStore(tmp_path / "perf.db")
    app.dependency_overrides[routes.get_store] = lambda: store

    calls = {"dns": 0, "rdap": 0}

    async def fake_dns(hostname: str, _timeout: float):
        calls["dns"] += 1
        return {"A": ["93.184.216.34"], "NS": ["ns1.example.com"]}

    async def fake_rdap(domain: str, _timeout: float):
        calls["rdap"] += 1
        if "paypa1" in domain:
            recent = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat()
            return {"events": [{"eventAction": "registration", "eventDate": recent}]}
        old = (datetime.now(timezone.utc) - timedelta(days=1500)).isoformat()
        return {"events": [{"eventAction": "registration", "eventDate": old}]}

    monkeypatch.setattr(domain_intel, "query_dns_records", fake_dns)
    monkeypatch.setattr(domain_intel, "query_rdap_domain", fake_rdap)
    monkeypatch.setattr(redirects, "_resolve_and_check_ssrf", lambda *_a, **_kw: (True, None))

    async def fake_fetch(_client, _url):
        return httpx.Response(200)

    monkeypatch.setattr(redirects, "_fetch_single_hop", fake_fetch)

    with TestClient(app) as client:
        yield client, calls

    app.dependency_overrides.clear()
    domain_intel.clear_domain_cache()
    rate_limiter.reset()


def test_domain_cache_avoids_duplicate_external_lookups(api_client) -> None:
    client, calls = api_client

    first = client.post("/api/v1/analyze", json={"url": "https://example.com/path1"})
    assert first.status_code == 200
    first_data = first.json()
    assert first_data["domain"]["cache_hit"] is False
    assert first_data["analysis_duration_ms"] >= 0.0
    assert calls == {"dns": 1, "rdap": 1}

    second = client.post("/api/v1/analyze", json={"url": "https://example.com/path2"})
    assert second.status_code == 200
    second_data = second.json()
    assert second_data["domain"]["cache_hit"] is True
    assert calls == {"dns": 1, "rdap": 1}

    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["cache_entries"] == 1


def test_batch_analyze_isolates_invalid_urls_and_persists_valid(api_client) -> None:
    client, _calls = api_client

    res = client.post(
        "/api/v1/analyze/batch",
        json={
            "urls": [
                "https://example.com/",
                "http://paypa1.com/login/verify",
                "ftp://unsupported-scheme.example/file",
                "https://p\u0430ypal.com/signin",
            ],
            "check_redirects": True,
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["total_submitted"] == 4
    assert body["succeeded_count"] == 3
    assert body["failed_count"] == 1
    assert body["total_duration_ms"] >= 0.0

    items = body["items"]
    assert items[0]["ok"] is True
    assert items[0]["result"]["risk_score"] < 25
    assert items[1]["ok"] is True
    assert items[1]["result"]["risk_score"] >= 45
    assert items[2]["ok"] is False
    assert "scheme" in items[2]["error"].lower()
    assert items[3]["ok"] is True
    assert items[3]["result"]["risk_score"] >= 35

    overview = client.get("/api/v1/scans")
    assert overview.status_code == 200
    assert overview.json()["total_scans"] == 3


def test_batch_rejects_over_20_urls(api_client) -> None:
    client, _calls = api_client
    urls = [f"https://site-{i}.example/" for i in range(21)]
    res = client.post("/api/v1/analyze/batch", json={"urls": urls})
    assert res.status_code == 422


def test_scan_history_search_filter_and_delete(api_client) -> None:
    client, _calls = api_client

    r1 = client.post("/api/v1/analyze", json={"url": "https://example.com/home"}).json()
    r2 = client.post(
        "/api/v1/analyze",
        json={"url": "http://paypa1.com/login/verify?session=1&a=2&b=3&c=4&d=5"},
    ).json()

    filtered = client.get("/api/v1/scans", params={"q": "paypa1"})
    assert filtered.status_code == 200
    assert len(filtered.json()["recent_scans"]) == 1
    assert filtered.json()["recent_scans"][0]["scan_id"] == r2["scan_id"]

    by_band = client.get("/api/v1/scans", params={"risk_level": "Low observed risk"})
    assert by_band.status_code == 200
    assert len(by_band.json()["recent_scans"]) == 1
    assert by_band.json()["recent_scans"][0]["scan_id"] == r1["scan_id"]

    deleted = client.delete(f"/api/v1/scans/{r1['scan_id']}")
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True, "scan_id": r1["scan_id"]}

    missing = client.get(f"/api/v1/scans/{r1['scan_id']}")
    assert missing.status_code == 404

    delete_again = client.delete(f"/api/v1/scans/{r1['scan_id']}")
    assert delete_again.status_code == 404
