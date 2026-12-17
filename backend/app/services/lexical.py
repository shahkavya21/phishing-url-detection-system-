"""Lexical and structural feature extraction and scoring (Section 7.1)."""

from __future__ import annotations

import math
import re
from urllib.parse import parse_qsl

from app.schemas.analyze import LexicalFeatures, SignalItem
from app.services.url_parser import ParsedURL

SUSPICIOUS_PATH_KEYWORDS = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "account",
    "update",
    "password",
    "passwd",
    "credential",
    "banking",
    "wallet",
    "confirm",
    "security",
    "unlock",
    "suspend",
    "otp",
    "token",
    "webscr",
)

_PERCENT_ENCODING_RE = re.compile(r"%[0-9a-fA-F]{2}")


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def extract_lexical_features(parsed: ParsedURL) -> LexicalFeatures:
    """Compute documented lexical and structural features from a parsed URL."""
    subdomain_parts = [part for part in parsed.subdomain.split(".") if part] if parsed.subdomain else []
    path_segments = [seg for seg in parsed.path.split("/") if seg]
    query_params = parse_qsl(parsed.query, keep_blank_values=True)

    non_punycode_labels = [
        label for label in parsed.ascii_hostname.split(".") if not label.startswith("xn--")
    ]
    repeated_hyphens = any("--" in label for label in non_punycode_labels)

    combined_path_query = f"{parsed.path}?{parsed.query}".lower()
    matched_keywords = sorted(
        {kw for kw in SUSPICIOUS_PATH_KEYWORDS if kw in combined_path_query}
    )

    percent_encoded_count = len(_PERCENT_ENCODING_RE.findall(parsed.submitted_url))
    has_punycode = any(label.startswith("xn--") for label in parsed.ascii_hostname.split("."))

    default_port = 80 if parsed.scheme == "http" else 443
    is_non_standard_port = parsed.port is not None and parsed.port != default_port

    return LexicalFeatures(
        url_length=len(parsed.submitted_url),
        hostname_length=len(parsed.ascii_hostname),
        subdomain_count=len(subdomain_parts),
        path_depth=len(path_segments),
        query_param_count=len(query_params),
        scheme=parsed.scheme,
        port=parsed.port,
        is_ip_literal=parsed.is_ip_literal,
        has_userinfo=parsed.has_userinfo,
        repeated_hyphens=repeated_hyphens,
        percent_encoded_count=percent_encoded_count,
        has_punycode=has_punycode,
        suspicious_keywords=matched_keywords,
        is_non_standard_port=is_non_standard_port,
    )


def evaluate_lexical_signal(parsed: ParsedURL, features: LexicalFeatures) -> SignalItem:
    """Score lexical and structural anomalies up to 15 points."""
    points = 0
    reasons: list[str] = []

    if features.is_ip_literal:
        points += 8
        reasons.append("IP literal used instead of a domain name")

    if features.has_userinfo:
        points += 6
        reasons.append("URL contains '@' userinfo separator which can mask the true host")

    if features.is_non_standard_port:
        points += 4
        reasons.append(f"non-standard port ({features.port}) specified")

    if features.url_length > 120:
        points += 3
        reasons.append(f"very long URL ({features.url_length} characters)")
    elif features.url_length > 75:
        points += 2
        reasons.append(f"long URL ({features.url_length} characters)")

    if features.hostname_length > 35:
        points += 2
        reasons.append(f"long hostname ({features.hostname_length} characters)")

    if features.subdomain_count >= 3:
        points += 3
        reasons.append(f"excessive subdomains ({features.subdomain_count})")

    if features.repeated_hyphens:
        points += 2
        reasons.append("repeated hyphens in hostname")

    if features.percent_encoded_count >= 5:
        points += 2
        reasons.append(f"heavy percent-encoding ({features.percent_encoded_count} sequences)")

    if features.query_param_count >= 5:
        points += 2
        reasons.append(f"many query parameters ({features.query_param_count})")

    if features.suspicious_keywords:
        points += 2
        reasons.append(
            f"credential/action terms in path or query ({', '.join(features.suspicious_keywords[:4])})"
        )

    if parsed.query and ("http://" in parsed.query.lower() or "https://" in parsed.query.lower()):
        points += 5
        reasons.append("embedded external URL inside query parameters")

    long_random_segments = [
        seg
        for seg in parsed.path.split("/")
        if len(seg) >= 24 and _shannon_entropy(seg) >= 4.0
    ]
    if long_random_segments:
        points += 2
        reasons.append("high-entropy random-looking path segment")

    if features.scheme == "http":
        points += 2
        reasons.append("unencrypted HTTP scheme")

    capped_points = min(points, 15)
    if capped_points == 0:
        return SignalItem(
            name="lexical_structure",
            category="URL structure",
            status="clear",
            points=0,
            max_points=15,
            explanation="No unusual lexical or structural anomalies detected.",
            evidence={"indicators": []},
        )

    return SignalItem(
        name="lexical_structure",
        category="URL structure",
        status="observed",
        points=capped_points,
        max_points=15,
        explanation="Observed " + "; ".join(reasons) + ".",
        evidence={"indicators": reasons, "raw_points": points},
    )
