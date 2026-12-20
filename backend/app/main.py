"""FastAPI application entrypoint for the Phishing URL Detection System."""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import router as v1_router
from app.core.config import settings
from app.core.security import SecurityHardeningMiddleware, SlidingWindowRateLimiter

logger = logging.getLogger("linkcheck.api")

rate_limiter = SlidingWindowRateLimiter(
    max_requests=settings.rate_limit_requests,
    window_seconds=settings.rate_limit_window_seconds,
)

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "Automated threat-intelligence API that analyses URLs for lexical/structural "
        "anomalies, punycode/IDN, typosquatting, domain age, DNS records, and bounded "
        "redirects to return an explainable security risk assessment."
    ),
)

app.add_middleware(
    SecurityHardeningMiddleware,
    rate_limiter=rate_limiter,
    rate_limit_enabled=settings.rate_limit_enabled,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_origin_regex=settings.cors_origin_regex,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Accept", "X-Request-ID"],
    expose_headers=[
        "X-Request-ID",
        "X-Process-Time-Ms",
        "X-RateLimit-Limit",
        "X-RateLimit-Remaining",
        "Retry-After",
    ],
)


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Return a sanitized error response without leaking internal stack traces."""
    request_id = request.headers.get("x-request-id", "unknown")
    logger.exception("Unhandled server error on %s (req=%s): %s", request.url.path, request_id, exc)
    return JSONResponse(
        status_code=500,
        content={
            "detail": "An internal error occurred while processing the request.",
            "request_id": request_id,
        },
    )


app.include_router(v1_router)


@app.get("/")
async def root() -> dict[str, str]:
    """Root metadata pointing to API health and documentation."""
    return {
        "service": settings.app_name,
        "version": settings.app_version,
        "docs": "/docs",
        "health": "/api/v1/health",
    }
