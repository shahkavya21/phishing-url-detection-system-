"""Pydantic request and response schemas matching Section 9 of the Milestone 1 blueprint."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

SignalStatus = Literal["observed", "unavailable", "not_checked", "clear"]
RiskLevel = Literal[
    "Low observed risk",
    "Moderate observed risk",
    "High observed risk",
    "Very high observed risk",
]
LookupStatus = Literal["available", "partial", "unavailable"]
RedirectStatus = Literal["ok", "suspicious", "blocked", "error", "not_checked"]


class AnalyzeRequest(BaseModel):
    """Input payload for URL analysis."""

    url: str = Field(..., description="Complete HTTP or HTTPS URL to analyse.")
    check_redirects: bool | None = Field(
        default=None,
        description="Optional per-request override to enable or disable bounded redirect inspection.",
    )


class BatchAnalyzeRequest(BaseModel):
    """Input payload for concurrent batch URL analysis."""

    urls: list[str] = Field(
        ...,
        min_length=1,
        max_length=20,
        description="List of HTTP/HTTPS URLs to analyse concurrently (max 20).",
    )
    check_redirects: bool | None = Field(
        default=None,
        description="Optional per-batch override to enable or disable bounded redirect inspection.",
    )


class SignalItem(BaseModel):
    """Explainable detection signal contributing to the risk assessment."""

    name: str
    category: str
    status: SignalStatus
    points: int = Field(ge=0)
    max_points: int = Field(ge=0)
    explanation: str
    evidence: dict[str, Any] | None = None


class LexicalFeatures(BaseModel):
    """Lexical and structural metrics extracted from the submitted URL."""

    url_length: int
    hostname_length: int
    subdomain_count: int
    path_depth: int
    query_param_count: int
    scheme: str
    port: int | None = None
    is_ip_literal: bool
    has_userinfo: bool
    repeated_hyphens: bool
    percent_encoded_count: int
    has_punycode: bool
    suspicious_keywords: list[str]
    is_non_standard_port: bool


class DomainIntelSummary(BaseModel):
    """Domain registration age and DNS lookup summary."""

    hostname: str
    registrable_domain: str | None = None
    creation_date: str | None = None
    age_days: int | None = None
    registrar: str | None = None
    dns_records: dict[str, list[str]] = Field(default_factory=dict)
    lookup_status: LookupStatus
    provider: str
    cache_hit: bool = False


class RedirectHop(BaseModel):
    """Single observed redirect transition."""

    hop_number: int
    source_url: str
    destination_url: str
    status_code: int
    observed_at: str


class RedirectSummary(BaseModel):
    """Summary of bounded redirect inspection."""

    checked: bool
    status: RedirectStatus
    final_url: str | None = None
    hop_count: int = 0
    destination_mismatch: bool = False
    hops: list[RedirectHop] = Field(default_factory=list)
    note: str | None = None


class AnalyzeResponse(BaseModel):
    """Full explainable risk assessment returned by POST /api/v1/analyze."""

    scan_id: str
    submitted_url: str
    normalised_url: str
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    recommended_action: str
    summary: str
    signals: list[SignalItem]
    lexical_features: LexicalFeatures
    domain: DomainIntelSummary
    redirects: RedirectSummary
    limitations: list[str]
    status: Literal["completed", "partial"]
    scanned_at: str
    analysis_duration_ms: float | None = None


class BatchAnalyzeItemResult(BaseModel):
    """Result or validation error for a single item in a batch scan."""

    submitted_url: str
    ok: bool
    result: AnalyzeResponse | None = None
    error: str | None = None


class BatchAnalyzeResponse(BaseModel):
    """Aggregated response for POST /api/v1/analyze/batch."""

    total_submitted: int
    succeeded_count: int
    failed_count: int
    total_duration_ms: float
    items: list[BatchAnalyzeItemResult]


class ScanListItem(BaseModel):
    """Compact record for scan history and dashboard overview."""

    scan_id: str
    submitted_url: str
    normalised_url: str
    hostname: str
    risk_score: int
    risk_level: RiskLevel
    status: Literal["completed", "partial"]
    lookup_status: LookupStatus
    scanned_at: str


class ScanOverviewResponse(BaseModel):
    """Recent scans and summary counts for the dashboard overview."""

    scans_today: int
    high_risk_count: int
    lookups_failed_count: int
    total_scans: int
    recent_scans: list[ScanListItem]


class HealthResponse(BaseModel):
    """Service health and configuration state."""

    status: Literal["ok"]
    service: str
    version: str
    redirect_inspection_enabled: bool
    external_lookups_enabled: bool
    persistence_enabled: bool
    rate_limit_enabled: bool = True
    cache_enabled: bool = True
    cache_entries: int = 0


class DeleteScanResponse(BaseModel):
    """Confirmation returned when deleting a stored scan."""

    deleted: bool
    scan_id: str
