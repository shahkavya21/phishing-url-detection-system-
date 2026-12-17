"""FastAPI API routes for URL analysis, health checks, and stored scans."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from app.core.config import settings
from app.db.sqlite_store import SQLiteScanStore
from app.schemas.analyze import (
    AnalyzeRequest,
    AnalyzeResponse,
    HealthResponse,
    ScanOverviewResponse,
)
from app.services.risk_engine import analyze_url
from app.services.url_parser import URLValidationError

router = APIRouter(prefix="/api/v1", tags=["v1"])

_store: SQLiteScanStore | None = None


def get_store() -> SQLiteScanStore:
    """Return singleton SQLite scan store instance."""
    global _store
    if _store is None:
        _store = SQLiteScanStore(settings.database_path)
    return _store


@router.get("/health", response_model=HealthResponse)
async def health_check() -> HealthResponse:
    """Return service health and configuration metadata."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        redirect_inspection_enabled=settings.enable_redirect_inspection,
        external_lookups_enabled=settings.enable_external_lookups,
        persistence_enabled=True,
    )


@router.post("/analyze", response_model=AnalyzeResponse, status_code=status.HTTP_200_OK)
async def analyze_submitted_url(
    payload: AnalyzeRequest,
    store: SQLiteScanStore = Depends(get_store),
) -> AnalyzeResponse:
    """Validate, enrich, and score a submitted URL."""
    try:
        result = await analyze_url(payload.url, check_redirects=payload.check_redirects)
    except URLValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    store.save_scan(result)
    return result


@router.get("/scans", response_model=ScanOverviewResponse)
async def list_scans(
    limit: int = 20,
    store: SQLiteScanStore = Depends(get_store),
) -> ScanOverviewResponse:
    """Return recent scan records and summary dashboard counters."""
    bounded_limit = max(1, min(100, limit))
    return store.get_overview(limit=bounded_limit)


@router.get("/scans/{scan_id}", response_model=AnalyzeResponse)
async def get_scan_by_id(
    scan_id: str,
    store: SQLiteScanStore = Depends(get_store),
) -> AnalyzeResponse:
    """Retrieve a previously stored scan result by scan ID."""
    record = store.get_scan(scan_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )
    return record
