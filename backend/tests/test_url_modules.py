"""Unit tests covering URL parsing, lexical, IDN, typosquatting, redirects, and risk boundaries."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.schemas.analyze import DomainIntelSummary, RedirectSummary
from app.services import domain_intel, redirects
from app.services.idn import evaluate_idn_signal
from app.services.lexical import evaluate_lexical_signal, extract_lexical_features
from app.services.risk_engine import classify_risk_score
from app.services.typosquatting import evaluate_typosquatting_signal
from app.services.url_parser import URLValidationError, parse_and_normalise_url


class TestURLParser:
    def test_valid_https_and_default_port_normalisation(self) -> None:
        parsed = parse_and_normalise_url("HTTPS://Example.COM:443/Login?next=home#top")
        assert parsed.scheme == "https"
        assert parsed.ascii_hostname == "example.com"
        assert parsed.normalised_url == "https://example.com/Login?next=home"
        assert parsed.registrable_domain == "example.com"

    @pytest.mark.parametrize(
        "bad_url",
        [
            "",
            "   ",
            "ftp://example.com/file",
            "javascript:alert(1)",
            "https:///missing-host",
            "https://example.com/has space",
            "example.com/no-scheme",
            "https://invalid_host_label/path",
            "https://" + ("a" * 2050) + ".com",
        ],
    )
    def test_invalid_urls_rejected(self, bad_url: str) -> None:
        with pytest.raises(URLValidationError):
            parse_and_normalise_url(bad_url)


class TestLexicalAndIDN:
    def test_long_complex_and_ip_literal_url(self) -> None:
        long_url = (
            "http://user@192.0.2.10:8080/auth/login/verify/"
            + ("a" * 90)
            + "?a=1&b=2&c=3&d=4&e=5&token=abc"
        )
        parsed = parse_and_normalise_url(long_url)
        features = extract_lexical_features(parsed)
        signal = evaluate_lexical_signal(parsed, features)

        assert features.is_ip_literal is True
        assert features.has_userinfo is True
        assert features.is_non_standard_port is True
        assert features.query_param_count == 6
        assert "login" in features.suspicious_keywords
        assert signal.status == "observed"
        assert signal.points > 10

    def test_punycode_single_script_not_auto_high_risk(self) -> None:
        # Pure German umlaut IDN (münchen.de -> xn--mnchen-3ya.de): single Latin script
        parsed = parse_and_normalise_url("https://xn--mnchen-3ya.de/")
        signal = evaluate_idn_signal(parsed)

        assert parsed.decoded_hostname == "münchen.de"
        assert signal.status == "observed"
        assert signal.points <= 5

    def test_mixed_script_homoglyph_flagged_strongly(self) -> None:
        # 'pаypal.com' using Cyrillic 'а' (U+0430)
        parsed = parse_and_normalise_url("https://p\u0430ypal.com/signin")
        signal = evaluate_idn_signal(parsed)

        assert signal.status == "observed"
        assert signal.points >= 15
        assert "mixed unicode scripts" in signal.explanation.lower()


class TestTyposquatting:
    @pytest.mark.parametrize(
        ("url", "expected_ref"),
        [
            ("https://paypa1.com/login", "paypal.com"),
            ("https://g00gle.com/", "google.com"),
            ("https://paypal-secure-verify.org/", "paypal.com"),
            ("https://paypal.login-check.test/", "paypal.com"),
            ("https://microsft.com/", "microsoft.com"),
        ],
    )
    def test_typosquatting_matches(self, url: str, expected_ref: str) -> None:
        parsed = parse_and_normalise_url(url)
        signal = evaluate_typosquatting_signal(parsed)
        assert signal.status == "observed"
        assert signal.points >= 15
        assert signal.evidence is not None
        assert signal.evidence["matched_reference"] == expected_ref

    def test_exact_protected_domain_scores_zero(self) -> None:
        parsed = parse_and_normalise_url("https://www.paypal.com/signin")
        signal = evaluate_typosquatting_signal(parsed)
        assert signal.status == "clear"
        assert signal.points == 0


class TestDomainIntelAndRedirects:
    async def test_domain_lookup_failure_returns_unavailable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def fake_dns(*_args, **_kwargs):
            return {}

        async def fake_rdap(*_args, **_kwargs):
            return None

        monkeypatch.setattr(domain_intel, "query_dns_records", fake_dns)
        monkeypatch.setattr(domain_intel, "query_rdap_domain", fake_rdap)

        parsed = parse_and_normalise_url("https://example-unknown.test/")
        summary, signal, limitations = await domain_intel.enrich_domain_intelligence(parsed)

        assert summary.lookup_status == "unavailable"
        assert signal.status == "unavailable"
        assert signal.points == 0
        assert len(limitations) >= 1

    async def test_recent_domain_scores_points(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        now = datetime(2026, 12, 11, tzinfo=timezone.utc)
        recent_iso = (now - timedelta(days=5)).isoformat()

        async def fake_dns(*_args, **_kwargs):
            return {"A": ["93.184.216.34"], "NS": ["ns1.example.com"]}

        async def fake_rdap(*_args, **_kwargs):
            return {
                "events": [{"eventAction": "registration", "eventDate": recent_iso}],
                "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Test Registrar"]]]}],
            }

        monkeypatch.setattr(domain_intel, "query_dns_records", fake_dns)
        monkeypatch.setattr(domain_intel, "query_rdap_domain", fake_rdap)

        parsed = parse_and_normalise_url("https://brand-new-site.test/")
        summary, signal, limitations = await domain_intel.enrich_domain_intelligence(parsed, now=now)

        assert summary.lookup_status == "available"
        assert summary.age_days == 5
        assert summary.registrar == "Test Registrar"
        assert signal.points == 20
        assert limitations == []

    @pytest.mark.parametrize("private_url", ["http://127.0.0.1/admin", "http://169.254.169.254/latest", "http://10.0.0.5/"])
    async def test_ssrf_blocks_private_loopback_link_local_ips(self, private_url: str) -> None:
        parsed = parse_and_normalise_url(private_url)
        summary, signal, limitations = await redirects.inspect_redirects(parsed, enabled_override=True)

        assert summary.checked is False
        assert summary.status == "blocked"
        assert signal.status == "not_checked"
        assert limitations

    async def test_redirect_loop_detected(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(redirects, "_resolve_and_check_ssrf", lambda *_a, **_kw: (True, None))

        responses = [
            httpx.Response(302, headers={"location": "https://hop1.other-domain.test/step2"}),
            httpx.Response(302, headers={"location": "https://start.example.test/"}),
        ]

        async def fake_fetch(_client, _url):
            return responses.pop(0)

        monkeypatch.setattr(redirects, "_fetch_single_hop", fake_fetch)

        parsed = parse_and_normalise_url("https://start.example.test/")
        summary, signal, _limitations = await redirects.inspect_redirects(parsed, enabled_override=True)

        assert summary.checked is True
        assert summary.status == "suspicious"
        assert summary.hop_count == 2
        assert "loop" in signal.explanation.lower()
        assert signal.points >= 12

    async def test_redirect_cross_domain_destination_mismatch(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(redirects, "_resolve_and_check_ssrf", lambda *_a, **_kw: (True, None))

        responses = [
            httpx.Response(302, headers={"location": "https://external-landing.test/login"}),
            httpx.Response(200),
        ]

        async def fake_fetch(_client, _url):
            return responses.pop(0)

        monkeypatch.setattr(redirects, "_fetch_single_hop", fake_fetch)

        parsed = parse_and_normalise_url("https://start.example.test/")
        summary, signal, _limitations = await redirects.inspect_redirects(parsed, enabled_override=True)

        assert summary.checked is True
        assert summary.status == "suspicious"
        assert summary.hop_count == 1
        assert summary.destination_mismatch is True
        assert summary.final_url == "https://external-landing.test/login"
        assert signal.points >= 10


class TestRiskBoundaries:
    @pytest.mark.parametrize(
        ("score", "expected_label"),
        [
            (0, "Low observed risk"),
            (24, "Low observed risk"),
            (25, "Moderate observed risk"),
            (49, "Moderate observed risk"),
            (50, "High observed risk"),
            (74, "High observed risk"),
            (75, "Very high observed risk"),
            (100, "Very high observed risk"),
        ],
    )
    def test_score_band_boundaries(self, score: int, expected_label: str) -> None:
        label, action = classify_risk_score(score)
        assert label == expected_label
        assert len(action) > 10
