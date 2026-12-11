"""FastAPI application entrypoint for the Phishing URL Detection System."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router as v1_router
from app.core.config import settings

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
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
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
