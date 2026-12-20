"""Security hardening tests: SSRF edge cases, security headers, rate limiting, and homoglyph typosquatting."""

from __future__ import annotations

import socket
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api import routes
from app.core.security import SlidingWindowRateLimiter
from app.db.sqlite_store import SQLiteScanStore
from app.main import app, rate_limiter
from app.services import domain_intel, redirects
from app.services.typosquatting import evaluate_typosquatting_signal
from app.services.url_parser import parse_and_normalise_url


@pytest.fixture()
def hardened_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    domain_intel.clear_domain_cache()
    rate_limiter.reset()
    store = SQLiteScanStore(tmp_path / "hardening.db")
    app.dependency_overrides[routes.get_store] = lambda: store

    async def fake_dns(*_a, **_kw):
        return {"A": ["93.184.216.34"]}

    async def fake_rdap(*_a, **_kw):
        return None

    monkeypatch.setattr(domain_intel, "query_dns_records", fake_dns)
    monkeypatch.setattr(domain_intel, "query_rdap_domain", fake_rdap)
    monkeypatch.setattr(redirects, "_resolve_and_check_ssrf", lambda *_a, **_kw: (True, None))

    async def fake_fetch(_client, _url):
        return httpx.Response(200)

    monkeypatch.setattr(redirects, "_fetch_single_hop", fake_fetch)

    with TestClient(app, raise_server_exceptions=False) as client:
        yield client

    app.dependency_overrides.clear()
    domain_intel.clear_domain_cache()
    rate_limiter.reset()


class TestSSRFHardening:
    @pytest.mark.parametrize(
        "blocked_url",
        [
            "http://[::ffff:127.0.0.1]/admin",
            "http://[::ffff:169.254.169.254]/latest/meta-data",
            "http://100.64.0.1/internal",
            "http://0.0.0.0:8000/",
            "http://localhost:8000/api/v1/health",
            "http://api.localhost/secret",
            "http://metadata.internal/token",
            "http://printer.local/",
        ],
    )
    async def test_ssrf_blocks_ipv6_mapped_cgnat_and_local_hostnames(self, blocked_url: str) -> None:
        parsed = parse_and_normalise_url(blocked_url)
        summary, signal, limitations = await redirects.inspect_redirects(parsed, enabled_override=True)
        assert summary.checked is False
        assert summary.status == "blocked"
        assert signal.status == "not_checked"
        assert limitations

    def test_dns_rebinding_private_ip_blocked(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def fake_getaddrinfo(*_args, **_kwargs):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.50", 443))]

        monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
        allowed, reason = redirects._resolve_and_check_ssrf("rebind-target.example", 443)
        assert allowed is False
        assert reason is not None
        assert "192.168.1.50" in reason

    async def test_redirect_to_userinfo_or_non_http_scheme_blocked(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(redirects, "_resolve_and_check_ssrf", lambda *_a, **_kw: (True, None))

        async def fake_fetch(_client, _url):
            return httpx.Response(302, headers={"location": "https://admin:secret@evil.test/login"})

        monkeypatch.setattr(redirects, "_fetch_single_hop", fake_fetch)

        parsed = parse_and_normalise_url("https://start.example.test/")
        summary, signal, limitations = await redirects.inspect_redirects(parsed, enabled_override=True)
        assert summary.status == "blocked"
        assert "userinfo" in (summary.note or "").lower()
        assert signal.status == "not_checked"
        assert limitations

    async def test_open_redirect_param_and_shortener_flagged(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(redirects, "_resolve_and_check_ssrf", lambda *_a, **_kw: (True, None))

        async def fake_fetch(_client, _url):
            return httpx.Response(200)

        monkeypatch.setattr(redirects, "_fetch_single_hop", fake_fetch)

        parsed = parse_and_normalise_url(
            "https://bit.ly/auth-check?redirect=https://evil-phish.test/signin"
        )
        summary, signal, _ = await redirects.inspect_redirects(parsed, enabled_override=True)
        assert summary.status == "suspicious"
        assert signal.status == "observed"
        assert signal.points >= 14
        assert "shortener" in signal.explanation.lower()
        assert "open-redirect" in signal.explanation.lower()


class TestHomoglyphTyposquattingIntegration:
    def test_punycode_homoglyph_matches_protected_brand(self) -> None:
        # Cyrillic 'а' (U+0430) in pаypal.com encodes as xn--pypal-1qa.com
        parsed = parse_and_normalise_url("https://p\u0430ypal.com/signin")
        signal = evaluate_typosquatting_signal(parsed)
        assert signal.status == "observed"
        assert signal.points >= 24
        assert signal.evidence is not None
        assert signal.evidence["matched_reference"] == "paypal.com"


class TestAPISecurityMiddleware:
    def test_security_headers_and_request_id_present(self, hardened_client: TestClient) -> None:
        res = hardened_client.get("/api/v1/health", headers={"X-Request-ID": "req-m3-test"})
        assert res.status_code == 200
        assert res.headers["x-request-id"] == "req-m3-test"
        assert res.headers["x-content-type-options"] == "nosniff"
        assert res.headers["x-frame-options"] == "DENY"
        assert res.headers["referrer-policy"] == "no-referrer"
        assert "default-src 'none'" in res.headers["content-security-policy"]
        assert res.headers["cache-control"] == "no-store"
        assert float(res.headers["x-process-time-ms"]) >= 0.0

    def test_sliding_window_rate_limiter_enforces_limit(self) -> None:
        limiter = SlidingWindowRateLimiter(max_requests=3, window_seconds=60)
        assert limiter.check("10.0.0.1", now=100.0) == (True, 2, 0)
        assert limiter.check("10.0.0.1", now=101.0) == (True, 1, 0)
        assert limiter.check("10.0.0.1", now=102.0) == (True, 0, 0)
        allowed, remaining, retry_after = limiter.check("10.0.0.1", now=103.0)
        assert allowed is False
        assert remaining == 0
        assert retry_after >= 57
        # Sliding window expires old timestamps
        assert limiter.check("10.0.0.1", now=161.0)[0] is True

    def test_api_returns_429_when_rate_limit_exceeded(
        self, hardened_client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(rate_limiter, "max_requests", 2)
        r1 = hardened_client.get("/api/v1/scans")
        r2 = hardened_client.get("/api/v1/scans")
        r3 = hardened_client.get("/api/v1/scans")

        assert r1.status_code == 200
        assert r2.status_code == 200
        assert r3.status_code == 429
        assert "retry-after" in r3.headers
        assert "rate limit exceeded" in r3.json()["detail"].lower()

    def test_unhandled_exception_returns_sanitized_500(
        self, hardened_client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def explode(*_args, **_kwargs):
            raise RuntimeError("sensitive internal connection string")

        monkeypatch.setattr(routes, "analyze_url", explode)
        res = hardened_client.post("/api/v1/analyze", json={"url": "https://example.com/"})
        assert res.status_code == 500
        body = res.json()
        assert "sensitive internal connection string" not in str(body)
        assert "internal error" in body["detail"].lower()

    def test_cors_allows_configured_local_origin_and_blocks_unknown(
        self, hardened_client: TestClient
    ) -> None:
        allowed_res = hardened_client.options(
            "/api/v1/health",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert allowed_res.headers.get("access-control-allow-origin") == "http://localhost:3000"

        blocked_res = hardened_client.options(
            "/api/v1/health",
            headers={
                "Origin": "https://untrusted-site.example",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert "access-control-allow-origin" not in blocked_res.headers
