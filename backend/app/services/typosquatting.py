"""Typosquatting and brand similarity detection (Section 7.3)."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

from app.core.config import settings
from app.schemas.analyze import SignalItem
from app.services.idn import to_ascii_skeleton
from app.services.url_parser import ParsedURL

_ASCII_LOOKALIKES = (
    ("rn", "m"),
    ("vv", "w"),
    ("cl", "d"),
    ("0", "o"),
    ("1", "l"),
    ("3", "e"),
    ("5", "s"),
    ("4", "a"),
    ("7", "t"),
    ("@", "a"),
)


@lru_cache(maxsize=1)
def load_protected_domains(path: Path = settings.protected_domains_path) -> tuple[str, ...]:
    """Load the curated protected domain reference list from disk."""
    with path.open("r", encoding="utf-8") as handle:
        payload = json.load(handle)
    return tuple(domain.strip().lower() for domain in payload.get("domains", []) if domain.strip())


def damerau_levenshtein(a: str, b: str) -> int:
    """Compute optimal string alignment (restricted Damerau-Levenshtein) distance."""
    len_a, len_b = len(a), len(b)
    if a == b:
        return 0
    if len_a == 0:
        return len_b
    if len_b == 0:
        return len_a

    dp = [[0] * (len_b + 1) for _ in range(len_a + 1)]
    for i in range(len_a + 1):
        dp[i][0] = i
    for j in range(len_b + 1):
        dp[0][j] = j

    for i in range(1, len_a + 1):
        for j in range(1, len_b + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,       # deletion
                dp[i][j - 1] + 1,       # insertion
                dp[i - 1][j - 1] + cost # substitution
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)  # transposition

    return dp[len_a][len_b]


def _normalise_lookalikes(label: str) -> str:
    skeleton = to_ascii_skeleton(label)
    for src, dst in _ASCII_LOOKALIKES:
        skeleton = skeleton.replace(src, dst)
    return skeleton


def evaluate_typosquatting_signal(
    parsed: ParsedURL,
    protected_domains: tuple[str, ...] | None = None,
) -> SignalItem:
    """Compare registrable domain and subdomains against protected reference domains (0–25 pts)."""
    if parsed.is_ip_literal or not parsed.registrable_domain:
        return SignalItem(
            name="typosquatting",
            category="Domain similarity",
            status="clear",
            points=0,
            max_points=25,
            explanation="IP-literal URL has no registrable domain to compare for typosquatting.",
        )

    references = protected_domains if protected_domains is not None else load_protected_domains()
    reg_domain = parsed.registrable_domain.lower()

    # Exact match to a protected domain itself is benign unless a different brand appears in subdomain.
    is_exact_protected = reg_domain in references

    raw_domain_label = parsed.domain_label.lower()
    if raw_domain_label.startswith("xn--"):
        try:
            raw_domain_label = raw_domain_label.encode("ascii").decode("idna").lower()
        except UnicodeError:
            pass

    submitted_label = to_ascii_skeleton(raw_domain_label)
    submitted_skeleton = _normalise_lookalikes(submitted_label)

    decoded_subdomain_parts: list[str] = []
    for tok in re.split(r"[.-]", parsed.subdomain.lower()):
        if not tok:
            continue
        if tok.startswith("xn--"):
            try:
                tok = tok.encode("ascii").decode("idna").lower()
            except UnicodeError:
                pass
        decoded_subdomain_parts.append(to_ascii_skeleton(tok))
    subdomain_tokens = decoded_subdomain_parts

    best_points = 0
    best_match: str | None = None
    best_reason: str | None = None

    for ref in references:
        ref_label = ref.split(".")[0]
        if reg_domain == ref:
            continue

        # 1. Unicode homoglyph collapse matches protected brand (e.g., pаypal.com -> paypal.com)
        if raw_domain_label != submitted_label and submitted_label == ref_label:
            pts = 24
            reason = f"Unicode homoglyph substitution closely imitates '{ref}'"
        # 2. Exact brand label under a different TLD (e.g., paypal.xyz or google.test)
        elif submitted_label == ref_label and reg_domain != ref:
            pts = 20
            reason = f"uses protected brand label '{ref_label}' under different domain '{reg_domain}' (reference: {ref})"
        # 3. ASCII/Unicode lookalike collapse matches brand (e.g., paypa1 -> paypal, g00gle -> google)
        elif submitted_skeleton == ref_label and submitted_label != ref_label:
            pts = 24
            reason = f"lookalike character substitution closely imitates '{ref}'"
        else:
            dist = damerau_levenshtein(submitted_label, ref_label)
            skeleton_dist = damerau_levenshtein(submitted_skeleton, ref_label)
            effective_dist = min(dist, skeleton_dist)

            if len(ref_label) >= 4 and effective_dist == 1:
                pts = 23
                reason = f"1-edit typosquatting similarity to '{ref}'"
            elif len(ref_label) >= 6 and effective_dist == 2:
                pts = 17
                reason = f"2-edit typosquatting similarity to '{ref}'"
            elif (
                len(ref_label) >= 4
                and not is_exact_protected
                and ref_label in submitted_label
                and submitted_label != ref_label
            ):
                pts = 19
                reason = f"embeds protected brand name '{ref_label}' within registrable domain '{reg_domain}' (reference: {ref})"
            elif (
                len(ref_label) >= 4
                and not is_exact_protected
                and ref_label in subdomain_tokens
            ):
                pts = 18
                reason = f"misleading subdomain references '{ref_label}' while hosted on '{reg_domain}' (reference: {ref})"
            else:
                pts = 0
                reason = ""

        if pts > best_points:
            best_points = pts
            best_match = ref
            best_reason = reason

    if best_points == 0:
        explanation = (
            f"Submitted domain '{reg_domain}' matches a configured reference domain directly."
            if is_exact_protected
            else "No strong typosquatting similarity to configured reference domains."
        )
        return SignalItem(
            name="typosquatting",
            category="Domain similarity",
            status="clear",
            points=0,
            max_points=25,
            explanation=explanation,
            evidence={"matched_reference": reg_domain if is_exact_protected else None},
        )

    return SignalItem(
        name="typosquatting",
        category="Domain similarity",
        status="observed",
        points=min(best_points, 25),
        max_points=25,
        explanation=f"Potential brand-similarity warning: {best_reason}.",
        evidence={"matched_reference": best_match, "registrable_domain": reg_domain},
    )
