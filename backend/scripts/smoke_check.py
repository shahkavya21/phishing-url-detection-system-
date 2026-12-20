"""Post-deployment live smoke check for LINKCHECK backend and frontend."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from typing import Any


def _request_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, resp_headers, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        resp_headers = {k.lower(): v for k, v in exc.headers.items()}
        body = json.loads(raw) if raw else {}
        return exc.code, resp_headers, body


def _cleanup_scan(api_url: str, scan_id: str) -> None:
    try:
        status_code, _, _ = _request_json(
            f"{api_url}/api/v1/scans/{scan_id}",
            method="DELETE",
        )
        assert status_code == 200, f"Expected 200 deleting scan {scan_id}, got {status_code}"
    except Exception as exc:  # pragma: no cover - best-effort cleanup reporting
        raise AssertionError(f"Failed to clean up scan {scan_id}: {exc}") from exc


def run_smoke_check(api_url: str, frontend_url: str | None = None) -> None:
    """Verify live health, analysis, batch isolation, SSRF protection, and frontend availability."""
    base_api = api_url.rstrip("/")
    created_ids: list[str] = []

    print(f"[1/5] Checking API health at {base_api}/api/v1/health ...")
    status_code, headers, health = _request_json(f"{base_api}/api/v1/health")
    assert status_code == 200, f"Health check failed with HTTP {status_code}"
    assert health.get("status") == "ok", f"Unexpected health payload: {health}"
    assert headers.get("x-content-type-options") == "nosniff", "Missing nosniff header"
    assert headers.get("x-frame-options") == "DENY", "Missing X-Frame-Options header"
    assert "x-request-id" in headers, "Missing X-Request-ID header"
    print(f"      OK (v{health.get('version')}, cache_enabled={health.get('cache_enabled')})")

    print("[2/5] Checking single URL analysis (typosquat + lexical) ...")
    status_code, _, phish = _request_json(
        f"{base_api}/api/v1/analyze",
        method="POST",
        payload={"url": "http://paypa1.com/login/verify-account", "check_redirects": False},
    )
    assert status_code == 200, f"Analyze failed with HTTP {status_code}: {phish}"
    assert phish["risk_score"] >= 25, f"Expected elevated risk score, got {phish['risk_score']}"
    created_ids.append(phish["scan_id"])
    print(f"      OK (score={phish['risk_score']}/100, level={phish['risk_level']})")

    print("[3/5] Checking SSRF protection on loopback target ...")
    status_code, _, ssrf = _request_json(
        f"{base_api}/api/v1/analyze",
        method="POST",
        payload={"url": "http://127.0.0.1/admin", "check_redirects": True},
    )
    assert status_code == 200, f"SSRF check failed with HTTP {status_code}: {ssrf}"
    assert ssrf["redirects"]["status"] == "blocked", "Expected SSRF target to be blocked"
    assert ssrf["redirects"]["checked"] is False, "Expected SSRF redirect check to be skipped"
    created_ids.append(ssrf["scan_id"])
    print(f"      OK (note={ssrf['redirects'].get('note')})")

    print("[4/5] Checking batch endpoint with per-item error isolation ...")
    status_code, _, batch = _request_json(
        f"{base_api}/api/v1/analyze/batch",
        method="POST",
        payload={
            "urls": ["https://example.com/", "ftp://invalid.example/file"],
            "check_redirects": False,
        },
    )
    assert status_code == 200, f"Batch failed with HTTP {status_code}: {batch}"
    assert batch["succeeded_count"] == 1 and batch["failed_count"] == 1, f"Unexpected batch counts: {batch}"
    for item in batch["items"]:
        if item["ok"] and item.get("result"):
            created_ids.append(item["result"]["scan_id"])
    print(f"      OK (succeeded={batch['succeeded_count']}, failed={batch['failed_count']})")

    print("[5/5] Cleaning up smoke-test scan records ...")
    for scan_id in created_ids:
        _cleanup_scan(base_api, scan_id)
    print(f"      Cleaned up {len(created_ids)} smoke-test records.")

    if frontend_url:
        base_fe = frontend_url.rstrip("/")
        print(f"[+] Checking frontend availability at {base_fe} ...")
        req = urllib.request.Request(base_fe, method="GET")
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            html = resp.read().decode("utf-8", errors="replace")
            assert resp.status == 200, f"Frontend returned HTTP {resp.status}"
            assert "Phishing URL Detection" in html or "LINKCHECK" in html, (
                "Frontend HTML did not contain expected LINKCHECK marker"
            )
        print("      Frontend OK.")

    print("All smoke checks passed.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run live smoke checks against deployed LINKCHECK services.")
    parser.add_argument("--api-url", default="http://127.0.0.1:8000", help="Backend API base URL")
    parser.add_argument("--frontend-url", default=None, help="Optional frontend dashboard URL")
    args = parser.parse_args()

    try:
        run_smoke_check(args.api_url, args.frontend_url)
    except Exception as exc:
        print(f"Smoke check FAILED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
