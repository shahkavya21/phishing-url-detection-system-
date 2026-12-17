"""Milestone 3 automated phishing simulation, SSRF validation, and performance benchmark."""

from __future__ import annotations

import asyncio
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.api import routes  # noqa: E402
from app.db.sqlite_store import SQLiteScanStore  # noqa: E402
from app.main import app, rate_limiter  # noqa: E402
from app.services import domain_intel, redirects  # noqa: E402


@dataclass(frozen=True)
class SimulationCase:
    name: str
    category: str
    url: str
    expected: str  # "benign", "elevated", "high_risk", "ssrf_blocked", "rejected_422"


SIMULATION_CASES: tuple[SimulationCase, ...] = (
    SimulationCase("Benign protected domain", "Benign", "https://paypal.com/signin", "benign"),
    SimulationCase("Benign developer platform", "Benign", "https://github.com/login", "benign"),
    SimulationCase("Single-script IDN (German)", "Benign IDN", "https://xn--mnchen-3ya.de/", "benign"),
    SimulationCase(
        "Typosquat + new domain + keywords",
        "Typosquatting",
        "http://paypa1.com/login/verify-account?session=1&a=2&b=3&c=4&d=5",
        "high_risk",
    ),
    SimulationCase(
        "Brand-embedded phishing domain",
        "Typosquatting",
        "https://paypal-secure-verify.org/account/unlock",
        "elevated",
    ),
    SimulationCase(
        "Unicode Cyrillic homoglyph attack",
        "IDN Homoglyph",
        "https://p\u0430ypal.com/signin",
        "high_risk",
    ),
    SimulationCase(
        "URL shortener + open-redirect param",
        "Zero-day Redirect",
        "https://bit.ly/3xAuthCheck?redirect=https://evil-steal.test/login",
        "elevated",
    ),
    SimulationCase(
        "Cross-domain redirect chain",
        "Redirect Mismatch",
        "https://promo-hop.example/start",
        "elevated",
    ),
    SimulationCase(
        "IP literal + userinfo + non-std port",
        "Lexical Obfuscation",
        "http://user@192.0.2.10:8080/auth/login/verify?a=1&b=2&c=3&d=4&e=5",
        "lexical_maxed",
    ),
    SimulationCase("SSRF loopback IPv4", "SSRF Guardrail", "http://127.0.0.1/admin", "ssrf_blocked"),
    SimulationCase("SSRF cloud metadata", "SSRF Guardrail", "http://169.254.169.254/latest/meta-data", "ssrf_blocked"),
    SimulationCase("SSRF IPv4-mapped IPv6", "SSRF Guardrail", "http://[::ffff:127.0.0.1]/", "ssrf_blocked"),
    SimulationCase("SSRF CGNAT range", "SSRF Guardrail", "http://100.64.0.1/internal", "ssrf_blocked"),
    SimulationCase("SSRF local hostname", "SSRF Guardrail", "http://metadata.internal/token", "ssrf_blocked"),
    SimulationCase("Unsupported FTP scheme", "Input Validation", "ftp://example.com/archive.zip", "rejected_422"),
    SimulationCase("JavaScript URI payload", "Input Validation", "javascript:alert(document.cookie)", "rejected_422"),
)


def run_simulation() -> dict:
    domain_intel.clear_domain_cache()
    rate_limiter.reset()

    original_dns = domain_intel.query_dns_records
    original_rdap = domain_intel.query_rdap_domain
    original_ssrf = redirects._resolve_and_check_ssrf
    original_fetch = redirects._fetch_single_hop

    async def sim_dns(hostname: str, _timeout: float) -> dict[str, list[str]]:
        await asyncio.sleep(0.015)  # Simulate 15ms network DNS RTT
        return {"A": ["93.184.216.34"], "NS": ["ns1.example.com"]}

    async def sim_rdap(domain: str, _timeout: float) -> dict | None:
        await asyncio.sleep(0.025)  # Simulate 25ms RDAP RTT
        if any(k in domain for k in ("paypa1", "paypal-secure", "xn--pypal", "promo-hop")):
            recent = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat()
            return {"events": [{"eventAction": "registration", "eventDate": recent}]}
        old = (datetime.now(timezone.utc) - timedelta(days=2400)).isoformat()
        return {"events": [{"eventAction": "registration", "eventDate": old}]}

    def sim_ssrf(hostname: str, port: int) -> tuple[bool, str | None]:
        # Use real SSRF logic for private/local targets; allow simulated public domains
        if hostname in {
            "paypal.com",
            "github.com",
            "xn--mnchen-3ya.de",
            "paypa1.com",
            "paypal-secure-verify.org",
            "xn--pypal-1qa.com",
            "bit.ly",
            "promo-hop.example",
            "evil-landing.test",
            "example.com",
        }:
            return True, None
        return original_ssrf(hostname, port)

    async def sim_fetch(_client: httpx.AsyncClient, url: str) -> httpx.Response:
        if "promo-hop.example" in url:
            return httpx.Response(302, headers={"location": "https://evil-landing.test/signin"})
        return httpx.Response(200)

    domain_intel.query_dns_records = sim_dns
    domain_intel.query_rdap_domain = sim_rdap
    redirects._resolve_and_check_ssrf = sim_ssrf
    redirects._fetch_single_hop = sim_fetch

    rows = []
    passed = 0

    with tempfile.TemporaryDirectory() as tmpdir:
        store = SQLiteScanStore(Path(tmpdir) / "sim.db")
        app.dependency_overrides[routes.get_store] = lambda: store

        try:
            with TestClient(app) as client:
                for case in SIMULATION_CASES:
                    t0 = time.perf_counter()
                    res = client.post("/api/v1/analyze", json={"url": case.url})
                    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

                    if case.expected == "rejected_422":
                        ok = res.status_code == 422
                        outcome = f"HTTP {res.status_code}"
                        score_str = "—"
                    else:
                        data = res.json()
                        score = data["risk_score"]
                        score_str = f"{score}/100 ({data['risk_level']})"
                        if case.expected == "benign":
                            ok = res.status_code == 200 and score < 25
                            outcome = data["risk_level"]
                        elif case.expected == "elevated":
                            ok = res.status_code == 200 and score >= 25
                            outcome = data["risk_level"]
                        elif case.expected == "high_risk":
                            ok = res.status_code == 200 and score >= 50
                            outcome = data["risk_level"]
                        elif case.expected == "ssrf_blocked":
                            ok = (
                                res.status_code == 200
                                and data["redirects"]["status"] == "blocked"
                                and data["redirects"]["checked"] is False
                            )
                            outcome = f"redirects={data['redirects']['status']}"
                        elif case.expected == "lexical_maxed":
                            lex_sig = next(
                                (s for s in data["signals"] if s["name"] == "lexical_structure"),
                                None,
                            )
                            ok = res.status_code == 200 and lex_sig is not None and lex_sig["points"] == 15
                            outcome = f"lexical={lex_sig['points']}/15" if lex_sig else "missing"
                        else:
                            ok = False
                            outcome = "unknown"

                    if ok:
                        passed += 1
                    rows.append(
                        {
                            "name": case.name,
                            "category": case.category,
                            "url": case.url,
                            "expected": case.expected,
                            "outcome": outcome,
                            "score": score_str,
                            "duration_ms": elapsed_ms,
                            "passed": ok,
                        }
                    )

                # Cache benchmark: cold vs warm cache on example.com
                domain_intel.clear_domain_cache()
                t_cold = time.perf_counter()
                cold_res = client.post("/api/v1/analyze", json={"url": "https://example.com/a"}).json()
                cold_ms = round((time.perf_counter() - t_cold) * 1000.0, 2)

                t_warm = time.perf_counter()
                warm_res = client.post("/api/v1/analyze", json={"url": "https://example.com/b"}).json()
                warm_ms = round((time.perf_counter() - t_warm) * 1000.0, 2)

                # Batch concurrency benchmark (5 URLs)
                batch_res = client.post(
                    "/api/v1/analyze/batch",
                    json={
                        "urls": [
                            "https://paypal.com/signin",
                            "http://paypa1.com/login",
                            "https://p\u0430ypal.com/signin",
                            "https://github.com/login",
                            "ftp://bad.example/file",
                        ]
                    },
                )
                batch_data = batch_res.json()
        finally:
            app.dependency_overrides.clear()
            domain_intel.query_dns_records = original_dns
            domain_intel.query_rdap_domain = original_rdap
            redirects._resolve_and_check_ssrf = original_ssrf
            redirects._fetch_single_hop = original_fetch
            domain_intel.clear_domain_cache()
            rate_limiter.reset()

    speedup = round(cold_ms / warm_ms, 2) if warm_ms > 0 else 0.0
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_cases": len(SIMULATION_CASES),
        "passed_cases": passed,
        "rows": rows,
        "cache_benchmark": {
            "cold_ms": cold_ms,
            "cold_cache_hit": cold_res["domain"]["cache_hit"],
            "warm_ms": warm_ms,
            "warm_cache_hit": warm_res["domain"]["cache_hit"],
            "speedup_x": speedup,
        },
        "batch_benchmark": {
            "status_code": batch_res.status_code,
            "total_submitted": batch_data["total_submitted"],
            "succeeded_count": batch_data["succeeded_count"],
            "failed_count": batch_data["failed_count"],
            "total_duration_ms": batch_data["total_duration_ms"],
        },
    }


def write_markdown_report(summary: dict, output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Milestone 3 Simulation & Hardening Benchmark Report",
        "",
        f"- **Generated at (UTC):** `{summary['generated_at']}`",
        f"- **Scenarios passed:** `{summary['passed_cases']} / {summary['total_cases']}`",
        "",
        "## 1. Scenario Results",
        "",
        "| Scenario | Category | Expected | Observed Outcome | Score | Latency (ms) | Pass |",
        "| --- | --- | --- | --- | --- | ---: | :---: |",
    ]
    for row in summary["rows"]:
        badge = "PASS" if row["passed"] else "FAIL"
        lines.append(
            f"| {row['name']} | {row['category']} | `{row['expected']}` | {row['outcome']} | {row['score']} | {row['duration_ms']:.2f} | {badge} |"
        )

    cb = summary["cache_benchmark"]
    bb = summary["batch_benchmark"]
    lines.extend(
        [
            "",
            "## 2. Performance & Caching Benchmark",
            "",
            "| Metric | Value |",
            "| --- | --- |",
            f"| Cold lookup (`cache_hit={cb['cold_cache_hit']}`) | `{cb['cold_ms']:.2f} ms` |",
            f"| Warm TTL cache hit (`cache_hit={cb['warm_cache_hit']}`) | `{cb['warm_ms']:.2f} ms` |",
            f"| Cache speedup | `{cb['speedup_x']}x` |",
            f"| Batch scan (`{bb['total_submitted']}` URLs: `{bb['succeeded_count']}` ok, `{bb['failed_count']}` rejected) | `{bb['total_duration_ms']:.2f} ms` |",
            "",
        ]
    )
    output_path.write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    report = run_simulation()
    report_path = REPO_ROOT / "docs" / "milestone3-simulation-report.md"
    write_markdown_report(report, report_path)
    print(f"Simulation complete: {report['passed_cases']}/{report['total_cases']} passed.")
    print(f"Cache benchmark: cold={report['cache_benchmark']['cold_ms']}ms -> warm={report['cache_benchmark']['warm_ms']}ms ({report['cache_benchmark']['speedup_x']}x speedup)")
    print(f"Batch benchmark: {report['batch_benchmark']['succeeded_count']}/{report['batch_benchmark']['total_submitted']} succeeded in {report['batch_benchmark']['total_duration_ms']}ms")
    print(f"Report written to {report_path}")
    if report["passed_cases"] != report["total_cases"]:
        sys.exit(1)
