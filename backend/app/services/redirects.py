"""SSRF-safe, bounded HTTP(S) redirect inspection (Section 7.5)."""

from __future__ import annotations

import ipaddress
import socket
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

import httpx

from app.core.config import settings
from app.schemas.analyze import RedirectHop, RedirectSummary, SignalItem
from app.services.url_parser import ParsedURL, parse_and_normalise_url

_REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}


def _is_disallowed_ip(ip_str: str) -> bool:
    """Block private, loopback, link-local, multicast, reserved, and unspecified IPs."""
    ip_obj = ipaddress.ip_address(ip_str)
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _resolve_and_check_ssrf(hostname: str, port: int) -> tuple[bool, str | None]:
    """Ensure every resolved IP for a target hostname is globally routable."""
    try:
        ipaddress.ip_address(hostname)
        if _is_disallowed_ip(hostname):
            return False, f"Blocked non-public IP literal destination: {hostname}"
        return True, None
    except ValueError:
        pass

    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        return False, f"Could not resolve hostname '{hostname}' for safe redirect check: {exc}"

    if not addr_info:
        return False, f"No addresses resolved for '{hostname}'."

    for entry in addr_info:
        resolved_ip = entry[4][0].split("%")[0]
        if _is_disallowed_ip(resolved_ip):
            return False, f"Blocked redirect target resolving to restricted IP range ({resolved_ip})."

    return True, None


async def _fetch_single_hop(
    client: httpx.AsyncClient,
    url: str,
) -> httpx.Response:
    """Issue a bounded HEAD request (falling back to streamed GET) without executing scripts."""
    response = await client.head(url)
    if response.status_code == 405:
        async with client.stream("GET", url) as streamed:
            # Read at most redirect_max_response_bytes so bodies never buffer unboundedly.
            total = 0
            async for chunk in streamed.aiter_bytes():
                total += len(chunk)
                if total >= settings.redirect_max_response_bytes:
                    break
            return streamed
    return response


async def inspect_redirects(
    parsed: ParsedURL,
    enabled_override: bool | None = None,
) -> tuple[RedirectSummary, SignalItem, list[str]]:
    """Follow redirects safely with strict SSRF, hop, scheme, and timeout guardrails."""
    limitations: list[str] = []
    should_run = (
        settings.enable_redirect_inspection
        if enabled_override is None
        else enabled_override
    )

    if not should_run:
        summary = RedirectSummary(
            checked=False,
            status="not_checked",
            note="Redirect inspection disabled or skipped by request.",
        )
        signal = SignalItem(
            name="redirects",
            category="Redirect analysis",
            status="not_checked",
            points=0,
            max_points=20,
            explanation="Redirect inspection was not run.",
        )
        limitations.append("Redirect inspection was not executed.")
        return summary, signal, limitations

    current_url = parsed.normalised_url
    visited: set[str] = {current_url}
    hops: list[RedirectHop] = []
    loop_detected = False
    excessive_hops = False
    downgraded_to_http = False
    blocked_reason: str | None = None
    error_reason: str | None = None

    try:
        async with httpx.AsyncClient(
            timeout=settings.redirect_timeout_seconds,
            follow_redirects=False,
            headers={"User-Agent": "LinkCheck-SecurityScanner/0.2"},
        ) as client:
            for hop_idx in range(1, settings.redirect_max_hops + 2):
                split = urlsplit(current_url)
                scheme = split.scheme.lower()
                if scheme not in ("http", "https"):
                    blocked_reason = f"Blocked redirect to unsupported scheme '{scheme}'."
                    break

                host = split.hostname or ""
                port = split.port or (443 if scheme == "https" else 80)
                allowed, ssrf_msg = _resolve_and_check_ssrf(host, port)
                if not allowed:
                    blocked_reason = ssrf_msg
                    break

                response = await _fetch_single_hop(client, current_url)
                if response.status_code not in _REDIRECT_STATUS_CODES:
                    break

                location = response.headers.get("location")
                if not location:
                    break

                next_url = urljoin(current_url, location.strip())
                next_split = urlsplit(next_url)
                if next_split.scheme.lower() not in ("http", "https"):
                    blocked_reason = f"Blocked redirect target with non-HTTP(S) scheme '{next_split.scheme}'."
                    break

                # Normalise and validate destination before recording hop.
                try:
                    normalised_next = parse_and_normalise_url(next_url).normalised_url
                except ValueError as exc:
                    blocked_reason = f"Blocked malformed redirect destination: {exc}"
                    break

                hops.append(
                    RedirectHop(
                        hop_number=hop_idx,
                        source_url=current_url,
                        destination_url=normalised_next,
                        status_code=response.status_code,
                        observed_at=datetime.now(timezone.utc).isoformat(),
                    )
                )

                if split.scheme.lower() == "https" and next_split.scheme.lower() == "http":
                    downgraded_to_http = True

                if normalised_next in visited:
                    loop_detected = True
                    current_url = normalised_next
                    break

                if hop_idx >= settings.redirect_max_hops:
                    excessive_hops = True
                    current_url = normalised_next
                    break

                visited.add(normalised_next)
                current_url = normalised_next
    except httpx.HTTPError as exc:
        error_reason = f"Redirect inspection aborted due to network/HTTP error: {exc.__class__.__name__}"

    if blocked_reason and not hops:
        summary = RedirectSummary(
            checked=False,
            status="blocked",
            hops=[],
            hop_count=0,
            note=blocked_reason,
        )
        signal = SignalItem(
            name="redirects",
            category="Redirect analysis",
            status="not_checked",
            points=0,
            max_points=20,
            explanation=f"Redirect check stopped by safety policy: {blocked_reason}",
            evidence={"blocked_reason": blocked_reason},
        )
        limitations.append(blocked_reason)
        return summary, signal, limitations

    if error_reason and not hops:
        summary = RedirectSummary(
            checked=False,
            status="error",
            hops=[],
            hop_count=0,
            note=error_reason,
        )
        signal = SignalItem(
            name="redirects",
            category="Redirect analysis",
            status="unavailable",
            points=0,
            max_points=20,
            explanation=f"Redirect check could not complete ({error_reason}); treated as unavailable.",
        )
        limitations.append(error_reason)
        return summary, signal, limitations

    final_url = hops[-1].destination_url if hops else parsed.normalised_url
    final_parsed = parse_and_normalise_url(final_url) if hops else parsed
    destination_mismatch = bool(
        hops
        and final_parsed.registrable_domain != parsed.registrable_domain
        and final_parsed.ascii_hostname != parsed.ascii_hostname
    )

    points = 0
    reasons: list[str] = []

    if blocked_reason:
        points += 15
        reasons.append(blocked_reason)
    if loop_detected:
        points += 12
        reasons.append("redirect loop detected")
    if excessive_hops:
        points += 10
        reasons.append(f"reached maximum redirect limit ({settings.redirect_max_hops} hops)")
    elif len(hops) >= 3:
        points += 8
        reasons.append(f"multi-hop redirect chain ({len(hops)} hops)")
    if destination_mismatch:
        points += 10
        reasons.append(
            f"redirect destination domain '{final_parsed.registrable_domain or final_parsed.ascii_hostname}' differs from submitted domain"
        )
    if downgraded_to_http:
        points += 6
        reasons.append("redirect chain downgraded from HTTPS to HTTP")

    capped_points = min(points, 20)
    status = "blocked" if blocked_reason else ("suspicious" if capped_points > 0 else "ok")

    summary = RedirectSummary(
        checked=True,
        status=status,
        final_url=final_url,
        hop_count=len(hops),
        destination_mismatch=destination_mismatch,
        hops=hops,
        note=blocked_reason or error_reason,
    )

    if capped_points == 0:
        explanation = (
            "No redirects observed."
            if not hops
            else f"Observed {len(hops)} redirect hop(s) within the same domain ({final_parsed.ascii_hostname})."
        )
        signal = SignalItem(
            name="redirects",
            category="Redirect analysis",
            status="clear",
            points=0,
            max_points=20,
            explanation=explanation,
            evidence={"hop_count": len(hops), "final_url": final_url},
        )
    else:
        signal = SignalItem(
            name="redirects",
            category="Redirect analysis",
            status="observed",
            points=capped_points,
            max_points=20,
            explanation="Suspicious redirect behaviour: " + "; ".join(reasons) + ".",
            evidence={
                "hop_count": len(hops),
                "final_url": final_url,
                "destination_mismatch": destination_mismatch,
            },
        )

    return summary, signal, limitations
