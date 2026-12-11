"""Standards-aware URL validation, parsing, and normalisation."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import SplitResult, urlsplit, urlunsplit

import tldextract

from app.core.config import settings

# Offline public suffix snapshot so parsing never triggers external network requests.
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

_VALID_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)
_WHITESPACE_OR_CONTROL_RE = re.compile(r"[\s\x00-\x1f\x7f]")


class URLValidationError(ValueError):
    """Raised when a submitted URL fails syntactic or safety validation."""


@dataclass(frozen=True)
class ParsedURL:
    """Structured representation of a validated and normalised URL."""

    submitted_url: str
    normalised_url: str
    scheme: str
    ascii_hostname: str
    decoded_hostname: str
    registrable_domain: str | None
    domain_label: str
    suffix: str
    subdomain: str
    port: int | None
    path: str
    query: str
    fragment: str
    has_userinfo: bool
    is_ip_literal: bool


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _validate_ascii_hostname(ascii_host: str) -> None:
    if not ascii_host or len(ascii_host) > 253:
        raise URLValidationError("URL hostname is empty or exceeds 253 characters.")

    if _is_ip_literal(ascii_host):
        return

    if ascii_host.startswith(".") or ascii_host.endswith(".") or ".." in ascii_host:
        raise URLValidationError("URL hostname contains invalid dot placement.")

    labels = ascii_host.split(".")
    for label in labels:
        if not _VALID_HOSTNAME_LABEL_RE.match(label):
            raise URLValidationError(f"URL hostname contains an invalid label: '{label}'.")

    # Require at least one dot for standard public-style domains unless localhost (rejected later or flagged)
    if len(labels) < 2 and ascii_host != "localhost":
        raise URLValidationError("URL hostname must include a top-level domain (e.g. example.com).")


def parse_and_normalise_url(raw_url: str) -> ParsedURL:
    """Validate, parse, and normalise a submitted URL safely."""
    if not isinstance(raw_url, str):
        raise URLValidationError("URL must be a string.")

    cleaned = raw_url.strip()
    if not cleaned:
        raise URLValidationError("URL cannot be empty.")

    if len(cleaned) > settings.max_url_length:
        raise URLValidationError(
            f"URL exceeds maximum allowed length of {settings.max_url_length} characters."
        )

    if _WHITESPACE_OR_CONTROL_RE.search(cleaned):
        raise URLValidationError("URL must not contain whitespace or control characters.")

    parsed: SplitResult = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in settings.allowed_schemes:
        raise URLValidationError(
            "Unsupported or missing URL scheme. Only 'http://' and 'https://' URLs are accepted."
        )

    if not parsed.netloc or not parsed.hostname:
        raise URLValidationError("URL is missing a valid hostname.")

    has_userinfo = bool(parsed.username is not None or parsed.password is not None or "@" in parsed.netloc)

    try:
        port = parsed.port
    except ValueError as exc:
        raise URLValidationError("URL contains an invalid port number.") from exc

    raw_host = parsed.hostname.rstrip(".").lower()
    if not raw_host:
        raise URLValidationError("URL hostname cannot be empty.")

    is_ip = _is_ip_literal(raw_host)
    if is_ip:
        ascii_host = raw_host
        decoded_host = raw_host
    else:
        try:
            ascii_host = raw_host.encode("idna").decode("ascii").lower()
            decoded_host = ascii_host.encode("ascii").decode("idna")
        except UnicodeError as exc:
            raise URLValidationError("URL hostname contains invalid internationalised characters.") from exc

    _validate_ascii_hostname(ascii_host)

    # Strip default port for canonical comparison
    default_port = 80 if scheme == "http" else 443
    netloc_host = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
    normalised_netloc = netloc_host if (port is None or port == default_port) else f"{netloc_host}:{port}"

    normalised_path = parsed.path or "/"
    normalised_url = urlunsplit((scheme, normalised_netloc, normalised_path, parsed.query, ""))

    if is_ip:
        registrable_domain = None
        domain_label = ascii_host
        suffix = ""
        subdomain = ""
    else:
        extracted = _TLD_EXTRACTOR(ascii_host)
        domain_label = extracted.domain
        suffix = extracted.suffix
        subdomain = extracted.subdomain
        registrable_domain = (
            f"{domain_label}.{suffix}" if domain_label and suffix else ascii_host
        )

    return ParsedURL(
        submitted_url=cleaned,
        normalised_url=normalised_url,
        scheme=scheme,
        ascii_hostname=ascii_host,
        decoded_hostname=decoded_host,
        registrable_domain=registrable_domain,
        domain_label=domain_label,
        suffix=suffix,
        subdomain=subdomain,
        port=port,
        path=normalised_path,
        query=parsed.query,
        fragment=parsed.fragment,
        has_userinfo=has_userinfo,
        is_ip_literal=is_ip,
    )
