"""IDN, punycode ('xn--'), and mixed-script homoglyph detection (Section 7.2)."""

from __future__ import annotations

import unicodedata

from app.schemas.analyze import SignalItem
from app.services.url_parser import ParsedURL

# Common Cyrillic/Greek characters visually similar to ASCII Latin letters.
CONFUSABLE_CHARS: dict[str, str] = {
    "\u0430": "a",  # Cyrillic а
    "\u0435": "e",  # Cyrillic е
    "\u043e": "o",  # Cyrillic о
    "\u0440": "p",  # Cyrillic р
    "\u0441": "c",  # Cyrillic с
    "\u0443": "y",  # Cyrillic у
    "\u0445": "x",  # Cyrillic х
    "\u0456": "i",  # Cyrillic і
    "\u0458": "j",  # Cyrillic ј
    "\u04bb": "h",  # Cyrillic һ
    "\u03b1": "a",  # Greek α
    "\u03bf": "o",  # Greek ο
    "\u03c1": "p",  # Greek ρ
    "\u03b5": "e",  # Greek ε
    "\u03b9": "i",  # Greek ι
    "\u03ba": "k",  # Greek κ
}


def _char_script(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    name = unicodedata.name(ch, "")
    if "LATIN" in name:
        return "LATIN"
    if "CYRILLIC" in name:
        return "CYRILLIC"
    if "GREEK" in name:
        return "GREEK"
    if "ARABIC" in name:
        return "ARABIC"
    if "HEBREW" in name:
        return "HEBREW"
    if "CJK" in name or "HIRAGANA" in name or "KATAKANA" in name or "HANGUL" in name:
        return "EAST_ASIAN"
    return name.split(" ")[0] if name else "OTHER"


def to_ascii_skeleton(text: str) -> str:
    """Map known Unicode confusables to ASCII equivalents for comparison."""
    return "".join(CONFUSABLE_CHARS.get(ch, ch) for ch in text.lower())


def evaluate_idn_signal(parsed: ParsedURL) -> SignalItem:
    """Detect punycode labels, mixed-script labels, and confusable Unicode characters (0–20 pts)."""
    ascii_labels = parsed.ascii_hostname.split(".")
    decoded_labels = parsed.decoded_hostname.split(".")

    punycode_labels = [lbl for lbl in ascii_labels if lbl.startswith("xn--")]
    mixed_script_labels: list[str] = []
    confusable_hits: list[str] = []
    non_ascii_scripts: set[str] = set()

    for label in decoded_labels:
        scripts = {s for ch in label if (s := _char_script(ch)) is not None}
        if len(scripts) > 1:
            mixed_script_labels.append(label)
        non_ascii_scripts.update(scripts - {"LATIN"})
        for ch in label:
            if ch in CONFUSABLE_CHARS:
                confusable_hits.append(f"{ch}->{CONFUSABLE_CHARS[ch]}")

    if not punycode_labels and not mixed_script_labels and not confusable_hits:
        return SignalItem(
            name="idn_punycode",
            category="IDN / Punycode",
            status="clear",
            points=0,
            max_points=20,
            explanation="Hostname uses standard ASCII characters with no punycode or mixed scripts.",
        )

    points = 0
    reasons: list[str] = []

    if mixed_script_labels:
        points += 15
        reasons.append(f"mixed Unicode scripts in label(s): {', '.join(mixed_script_labels)}")

    if confusable_hits:
        points += 10
        reasons.append(f"lookalike Unicode characters detected ({', '.join(sorted(set(confusable_hits))[:5])})")

    # Per Section 7.2: punycode prefix alone must not classify a URL as phishing; assign only an informational review weight.
    if punycode_labels and not mixed_script_labels and not confusable_hits:
        points += 4
        reasons.append(
            f"punycode IDN label ({', '.join(punycode_labels)}) decoded to '{parsed.decoded_hostname}'; single-script IDN requires context, not automatic suspicion"
        )
    elif punycode_labels:
        reasons.append(f"contains punycode label(s): {', '.join(punycode_labels)}")

    capped_points = min(points, 20)
    joined = "; ".join(reasons)
    explanation = (joined[0].upper() + joined[1:] + ".") if joined else ""
    return SignalItem(
        name="idn_punycode",
        category="IDN / Punycode",
        status="observed",
        points=capped_points,
        max_points=20,
        explanation=explanation,
        evidence={
            "ascii_hostname": parsed.ascii_hostname,
            "decoded_hostname": parsed.decoded_hostname,
            "punycode_labels": punycode_labels,
            "mixed_script_labels": mixed_script_labels,
            "non_latin_scripts": sorted(non_ascii_scripts),
            "confusables": sorted(set(confusable_hits)),
        },
    )
