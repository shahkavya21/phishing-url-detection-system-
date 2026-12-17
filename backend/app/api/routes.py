"""FastAPI API routes for single/batch URL analysis, health checks, and stored scans."""

from __future__ import annotations

import asyncio
import time

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.core.config import settings
from app.db.sqlite_store import SQLiteScanStore
from app.schemas.analyze import (
    AnalyzeRequest,
    AnalyzeResponse,
    BatchAnalyzeItemResult,
    BatchAnalyzeRequest,
    BatchAnalyzeResponse,
    DeleteScanResponse,
    HealthResponse,
    ScanOverviewResponse,
)
from app.services.domain_intel import get_domain_cache_size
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
    """Return service health, security posture, and cache configuration metadata."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        redirect_inspection_enabled=settings.enable_redirect_inspection,
        external_lookups_enabled=settings.enable_external_lookups,
        persistence_enabled=True,
        rate_limit_enabled=settings.rate_limit_enabled,
        cache_enabled=settings.cache_enabled,
        cache_entries=get_domain_cache_size(),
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


@router.post("/analyze/batch", response_model=BatchAnalyzeResponse, status_code=status.HTTP_200_OK)
async def analyze_batch_urls(
    payload: BatchAnalyzeRequest,
    store: SQLiteScanStore = Depends(get_store),
) -> BatchAnalyzeResponse:
    """Validate, enrich, and score up to 20 URLs concurrently with per-item error isolation."""
    if len(payload.urls) > settings.batch_max_urls:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Batch size exceeds maximum limit of {settings.batch_max_urls} URLs.",
        )

    started = time.perf_counter()
    semaphore = asyncio.Semaphore(max(1, settings.batch_concurrency))

    async def _run_item(raw_url: str) -> BatchAnalyzeItemResult:
        async with semaphore:
            try:
                result = await analyze_url(raw_url, check_redirects=payload.check_redirects)
            except URLValidationError as exc:
                return BatchAnalyzeItemResult(
                    submitted_url=raw_url,
                    ok=False,
                    error=str(exc),
                )
            return BatchAnalyzeItemResult(
                submitted_url=raw_url,
                ok=True,
                result=result,
            )

    items = await asyncio.gather(*(_run_item(url) for url in payload.urls))
    for item in items:
        if item.ok and item.result is not None:
            store.save_scan(item.result)

    succeeded = sum(1 for item in items if item.ok)
    total_ms = round((time.perf_counter() - started) * 1000.0, 2)
    return BatchAnalyzeResponse(
        total_submitted=len(items),
        succeeded_count=succeeded,
        failed_count=len(items) - succeeded,
        total_duration_ms=total_ms,
        items=list(items),
    )


@router.get("/scans", response_model=ScanOverviewResponse)
async def list_scans(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    q: str | None = Query(default=None, max_length=200),
    risk_level: str | None = Query(default=None, max_length=64),
    store: SQLiteScanStore = Depends(get_store),
) -> ScanOverviewResponse:
    """Return recent scan records (optionally filtered) and summary dashboard counters."""
    return store.get_overview(
        limit=limit,
        offset=offset,
        query=q,
        risk_level=risk_level,
    )


@router.get("/scans/{scan_id}", response_model=AnalyzeResponse)
async def get_scan_by_id(
    scan_id: str,
    store: SQLiteScanStore = Depends(get_store),
) -> AnalyzeResponse:
    """Retrieve a previously stored scan result by scan ID."""
    if not scan_id.strip() or len(scan_id) > 64:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid scan ID format.",
        )
    record = store.get_scan(scan_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )
    return record


@router.delete("/scans/{scan_id}", response_model=DeleteScanResponse)
async def delete_scan_by_id(
    scan_id: str,
    store: SQLiteScanStore = Depends(get_store),
) -> DeleteScanResponse:
    """Delete a stored scan record by scan ID."""
    if not scan_id.strip() or len(scan_id) > 64:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid scan ID format.",
        )
    deleted = store.delete_scan(scan_id)
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )
    return DeleteScanResponse(deleted=True, scan_id=scan_id)
