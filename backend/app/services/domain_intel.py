"""Domain registration age (RDAP) and DNS intelligence lookups with concurrency & TTL caching."""

from __future__ import annotations

import asyncio
import time
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any

import dns.asyncresolver
import dns.exception
import httpx

from app.core.config import settings
from app.schemas.analyze import DomainIntelSummary, SignalItem
from app.services.url_parser import ParsedURL

DNS_RECORD_TYPES = ("A", "AAAA", "MX", "NS")

# Bounded in-memory TTL cache mapping (ascii_hostname, registrable_domain) -> (expires_at, summary, signal, limitations)
_DOMAIN_CACHE: OrderedDict[
    tuple[str, str],
    tuple[float, DomainIntelSummary, SignalItem, list[str]],
] = OrderedDict()


def clear_domain_cache() -> None:
    """Clear the in-memory domain intelligence TTL cache."""
    _DOMAIN_CACHE.clear()


def get_domain_cache_size() -> int:
    """Return the number of non-expired entries currently in the domain cache."""
    now = time.monotonic()
    expired = [k for k, (expires_at, *_rest) in _DOMAIN_CACHE.items() if expires_at <= now]
    for key in expired:
        _DOMAIN_CACHE.pop(key, None)
    return len(_DOMAIN_CACHE)


def _parse_iso_datetime(value: str) -> datetime | None:
    try:
        normalised = value.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalised)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _extract_rdap_metadata(payload: dict[str, Any]) -> tuple[str | None, str | None]:
    creation_date: str | None = None
    for event in payload.get("events", []):
        if isinstance(event, dict) and event.get("eventAction") == "registration":
            date_val = event.get("eventDate")
            if isinstance(date_val, str) and date_val.strip():
                creation_date = date_val.strip()
                break

    registrar: str | None = None
    for entity in payload.get("entities", []):
        if not isinstance(entity, dict):
            continue
        roles = entity.get("roles", [])
        if "registrar" in roles:
            vcard = entity.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        registrar = str(item[3])
                        break
            if registrar:
                break

    return creation_date, registrar


async def _resolve_record_type(
    resolver: dns.asyncresolver.Resolver,
    hostname: str,
    rtype: str,
) -> tuple[str, list[str]]:
    try:
        answers = await resolver.resolve(hostname, rtype)
        values = sorted(str(rdata).rstrip(".") for rdata in answers)
        return rtype, values
    except (dns.exception.DNSException, TimeoutError, OSError):
        return rtype, []


async def query_dns_records(hostname: str, timeout: float) -> dict[str, list[str]]:
    """Query A, AAAA, MX, and NS records concurrently with explicit timeout."""
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = timeout

    results = await asyncio.gather(
        *(_resolve_record_type(resolver, hostname, rtype) for rtype in DNS_RECORD_TYPES)
    )
    return {rtype: values for rtype, values in results if values}


async def query_rdap_domain(registrable_domain: str, timeout: float) -> dict[str, Any] | None:
    """Query public RDAP bootstrap service for domain registration metadata."""
    url = f"https://rdap.org/domain/{registrable_domain}"
    try:
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=True,
            trust_env=False,
        ) as client:
            response = await client.get(
                url,
                headers={"Accept": "application/rdap+json, application/json"},
            )
        if response.status_code == 200:
            data = response.json()
            return data if isinstance(data, dict) else None
    except (httpx.HTTPError, ValueError):
        return None
    return None


async def enrich_domain_intelligence(
    parsed: ParsedURL,
    now: datetime | None = None,
) -> tuple[DomainIntelSummary, SignalItem, list[str]]:
    """Collect domain age and DNS intelligence; mark missing data explicitly as unavailable."""
    limitations: list[str] = []
    current_time = now or datetime.now(timezone.utc)

    if parsed.is_ip_literal or not parsed.registrable_domain:
        summary = DomainIntelSummary(
            hostname=parsed.ascii_hostname,
            registrable_domain=None,
            creation_date=None,
            age_days=None,
            registrar=None,
            dns_records={},
            lookup_status="unavailable",
            provider="rdap.org + dnspython",
            cache_hit=False,
        )
        signal = SignalItem(
            name="domain_age",
            category="Domain registration",
            status="not_checked",
            points=0,
            max_points=20,
            explanation="Domain registration age does not apply to IP-literal hosts.",
        )
        limitations.append("Domain registration lookup skipped for IP-literal URL.")
        return summary, signal, limitations

    if not settings.enable_external_lookups:
        summary = DomainIntelSummary(
            hostname=parsed.ascii_hostname,
            registrable_domain=parsed.registrable_domain,
            lookup_status="unavailable",
            provider="disabled",
            cache_hit=False,
        )
        signal = SignalItem(
            name="domain_age",
            category="Domain registration",
            status="not_checked",
            points=0,
            max_points=20,
            explanation="External domain and DNS lookups are disabled in configuration.",
        )
        limitations.append("External WHOIS/RDAP and DNS lookups are disabled.")
        return summary, signal, limitations

    cache_key = (parsed.ascii_hostname, parsed.registrable_domain)
    if settings.cache_enabled and now is None:
        cached = _DOMAIN_CACHE.get(cache_key)
        if cached is not None:
            expires_at, cached_summary, cached_signal, cached_limits = cached
            if expires_at > time.monotonic():
                _DOMAIN_CACHE.move_to_end(cache_key)
                return (
                    cached_summary.model_copy(update={"cache_hit": True}),
                    cached_signal.model_copy(deep=True),
                    list(cached_limits),
                )
            _DOMAIN_CACHE.pop(cache_key, None)

    dns_records, rdap_payload = await asyncio.gather(
        query_dns_records(parsed.ascii_hostname, settings.lookup_timeout_seconds),
        query_rdap_domain(parsed.registrable_domain, settings.lookup_timeout_seconds),
    )

    creation_date_str: str | None = None
    registrar: str | None = None
    age_days: int | None = None

    if rdap_payload:
        creation_date_str, registrar = _extract_rdap_metadata(rdap_payload)
        if creation_date_str:
            parsed_dt = _parse_iso_datetime(creation_date_str)
            if parsed_dt is not None:
                age_days = max(0, (current_time - parsed_dt).days)

    has_rdap_age = age_days is not None
    has_dns = len(dns_records) > 0

    if has_rdap_age and has_dns:
        lookup_status = "available"
    elif has_rdap_age or has_dns:
        lookup_status = "partial"
    else:
        lookup_status = "unavailable"

    if not has_rdap_age:
        limitations.append("RDAP registration date unavailable or redacted.")
    if not has_dns:
        limitations.append("DNS records could not be resolved for this host.")

    summary = DomainIntelSummary(
        hostname=parsed.ascii_hostname,
        registrable_domain=parsed.registrable_domain,
        creation_date=creation_date_str,
        age_days=age_days,
        registrar=registrar,
        dns_records=dns_records,
        lookup_status=lookup_status,
        provider="rdap.org + dnspython",
        cache_hit=False,
    )

    if age_days is None:
        signal = SignalItem(
            name="domain_age",
            category="Domain registration",
            status="unavailable",
            points=0,
            max_points=20,
            explanation="Domain registration age unavailable; treated as unknown (0 points added, not evidence of safety).",
            evidence={"lookup_status": lookup_status, "dns_record_types": sorted(dns_records.keys())},
        )
    elif age_days <= settings.new_domain_high_risk_days:
        signal = SignalItem(
            name="domain_age",
            category="Domain registration",
            status="observed",
            points=20,
            max_points=20,
            explanation=f"Domain was registered {age_days} day(s) ago (within {settings.new_domain_high_risk_days}-day new-domain window).",
            evidence={"creation_date": creation_date_str, "age_days": age_days, "registrar": registrar},
        )
    elif age_days <= settings.new_domain_moderate_risk_days:
        signal = SignalItem(
            name="domain_age",
            category="Domain registration",
            status="observed",
            points=10,
            max_points=20,
            explanation=f"Domain is relatively recent ({age_days} days old; within {settings.new_domain_moderate_risk_days} days).",
            evidence={"creation_date": creation_date_str, "age_days": age_days, "registrar": registrar},
        )
    else:
        signal = SignalItem(
            name="domain_age",
            category="Domain registration",
            status="clear",
            points=0,
            max_points=20,
            explanation=f"Domain registration age is {age_days} days (established registration date).",
            evidence={"creation_date": creation_date_str, "age_days": age_days, "registrar": registrar},
        )

    # Cache successful or partial lookups (avoid negative-caching transient complete failures).
    if settings.cache_enabled and now is None and lookup_status != "unavailable":
        expires_at = time.monotonic() + settings.cache_ttl_seconds
        _DOMAIN_CACHE[cache_key] = (
            expires_at,
            summary.model_copy(deep=True),
            signal.model_copy(deep=True),
            list(limitations),
        )
        _DOMAIN_CACHE.move_to_end(cache_key)
        while len(_DOMAIN_CACHE) > settings.cache_max_entries:
            _DOMAIN_CACHE.popitem(last=False)

    return summary, signal, limitations
