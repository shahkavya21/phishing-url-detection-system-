"""FastAPI endpoint and SQLite persistence integration tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.api import routes
from app.db.sqlite_store import SQLiteScanStore
from app.main import app
from app.services import domain_intel, redirects


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    db_file = tmp_path / "test_scans.db"
    store = SQLiteScanStore(db_file)
    app.dependency_overrides[routes.get_store] = lambda: store

    async def fake_dns(hostname: str, _timeout: float):
        if "timeout" in hostname:
            return {}
        return {"A": ["93.184.216.34"], "NS": ["ns1.example.com"]}

    async def fake_rdap(domain: str, _timeout: float):
        if "timeout" in domain:
            return None
        if "paypa1" in domain:
            recent = (datetime.now(timezone.utc) - timedelta(days=4, hours=1)).isoformat()
            return {"events": [{"eventAction": "registration", "eventDate": recent}]}
        old = (datetime.now(timezone.utc) - timedelta(days=2500)).isoformat()
        return {"events": [{"eventAction": "registration", "eventDate": old}]}

    monkeypatch.setattr(domain_intel, "query_dns_records", fake_dns)
    monkeypatch.setattr(domain_intel, "query_rdap_domain", fake_rdap)
    monkeypatch.setattr(redirects, "_resolve_and_check_ssrf", lambda *_a, **_kw: (True, None))

    async def fake_fetch(_client, _url):
        import httpx

        return httpx.Response(200)

    monkeypatch.setattr(redirects, "_fetch_single_hop", fake_fetch)

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()


def test_health_endpoint(client: TestClient) -> None:
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["persistence_enabled"] is True


def test_analyze_high_risk_phishing_like_url_and_retrieve_scan(client: TestClient) -> None:
    response = client.post(
        "/api/v1/analyze",
        json={"url": "http://paypa1.com/login/verify-account?session=1&a=2&b=3&c=4&d=5"},
    )
    assert response.status_code == 200
    data = response.json()

    assert data["risk_score"] >= 45
    assert data["risk_level"] in {"Moderate observed risk", "High observed risk", "Very high observed risk"}
    assert data["domain"]["age_days"] == 4
    assert data["status"] == "completed"

    # Verify persistence via GET /api/v1/scans/{scan_id} and GET /api/v1/scans
    fetch = client.get(f"/api/v1/scans/{data['scan_id']}")
    assert fetch.status_code == 200
    assert fetch.json()["scan_id"] == data["scan_id"]

    overview = client.get("/api/v1/scans")
    assert overview.status_code == 200
    assert overview.json()["total_scans"] == 1
    assert overview.json()["recent_scans"][0]["scan_id"] == data["scan_id"]


def test_analyze_partial_result_when_lookup_unavailable(client: TestClient) -> None:
    response = client.post(
        "/api/v1/analyze",
        json={"url": "https://lookup-timeout.example/", "check_redirects": False},
    )
    assert response.status_code == 200
    data = response.json()

    assert data["status"] == "partial"
    assert data["domain"]["lookup_status"] == "unavailable"
    assert data["redirects"]["checked"] is False
    assert any("RDAP" in item for item in data["limitations"])


def test_analyze_rejects_malformed_url_with_422(client: TestClient) -> None:
    response = client.post("/api/v1/analyze", json={"url": "ftp://not-http.example/file"})
    assert response.status_code == 422
    assert "Unsupported or missing URL scheme" in response.json()["detail"]


def test_get_missing_scan_returns_404(client: TestClient) -> None:
    response = client.get("/api/v1/scans/non-existent-id")
    assert response.status_code == 404
