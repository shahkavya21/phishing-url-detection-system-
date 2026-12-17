"""Explainable risk scoring engine and orchestration pipeline (Section 8)."""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from uuid import uuid4

from app.schemas.analyze import AnalyzeResponse, RiskLevel, SignalItem
from app.services.domain_intel import enrich_domain_intelligence
from app.services.idn import evaluate_idn_signal
from app.services.lexical import evaluate_lexical_signal, extract_lexical_features
from app.services.redirects import inspect_redirects
from app.services.typosquatting import evaluate_typosquatting_signal
from app.services.url_parser import parse_and_normalise_url

RISK_BANDS: tuple[tuple[int, int, RiskLevel, str], ...] = (
    (
        0,
        24,
        "Low observed risk",
        "No strong indicators were detected. Continue to verify the destination before sharing information.",
    ),
    (
        25,
        49,
        "Moderate observed risk",
        "Review the listed indicators and confirm the domain through a trusted source.",
    ),
    (
        50,
        74,
        "High observed risk",
        "Avoid entering credentials or sensitive information until independently verified.",
    ),
    (
        75,
        100,
        "Very high observed risk",
        "Do not proceed unless the destination is verified through an independent trusted channel.",
    ),
)


def classify_risk_score(score: int) -> tuple[RiskLevel, str]:
    """Map numeric risk score (0–100) to the Section 8 label and recommended action."""
    bounded = max(0, min(100, score))
    for low, high, label, action in RISK_BANDS:
        if low <= bounded <= high:
            return label, action
    return RISK_BANDS[-1][2], RISK_BANDS[-1][3]


def _build_summary(risk_level: RiskLevel, signals: list[SignalItem], limitations: list[str]) -> str:
    triggered = [sig for sig in signals if sig.points > 0]
    if not triggered:
        base = f"{risk_level} — no significant heuristic risk indicators triggered."
    else:
        top_names = ", ".join(f"{sig.category.lower()} (+{sig.points})" for sig in triggered)
        base = f"{risk_level} — contributing signals: {top_names}."

    if limitations:
        return f"{base} Some external checks were incomplete or unavailable."
    return base


async def analyze_url(raw_url: str, check_redirects: bool | None = None) -> AnalyzeResponse:
    """Execute the full 8-step URL analysis workflow and return an explainable result."""
    started = time.perf_counter()
    parsed = parse_and_normalise_url(raw_url)
    lexical_features = extract_lexical_features(parsed)

    lexical_signal = evaluate_lexical_signal(parsed, lexical_features)
    idn_signal = evaluate_idn_signal(parsed)
    typosquatting_signal = evaluate_typosquatting_signal(parsed)

    domain_task = enrich_domain_intelligence(parsed)
    redirect_task = inspect_redirects(parsed, enabled_override=check_redirects)
    (domain_summary, domain_signal, domain_limitations), (
        redirect_summary,
        redirect_signal,
        redirect_limitations,
    ) = await asyncio.gather(domain_task, redirect_task)

    signals = [
        typosquatting_signal,
        domain_signal,
        idn_signal,
        redirect_signal,
        lexical_signal,
    ]
    limitations = domain_limitations + redirect_limitations

    total_score = min(100, sum(sig.points for sig in signals))
    risk_level, recommended_action = classify_risk_score(total_score)
    summary = _build_summary(risk_level, signals, limitations)

    overall_status = (
        "partial"
        if (domain_summary.lookup_status != "available" or not redirect_summary.checked)
        else "completed"
    )
    duration_ms = round((time.perf_counter() - started) * 1000.0, 2)

    return AnalyzeResponse(
        scan_id=str(uuid4()),
        submitted_url=parsed.submitted_url,
        normalised_url=parsed.normalised_url,
        risk_score=total_score,
        risk_level=risk_level,
        recommended_action=recommended_action,
        summary=summary,
        signals=signals,
        lexical_features=lexical_features,
        domain=domain_summary,
        redirects=redirect_summary,
        limitations=limitations,
        status=overall_status,
        scanned_at=datetime.now(timezone.utc).isoformat(),
        analysis_duration_ms=duration_ms,
    )
