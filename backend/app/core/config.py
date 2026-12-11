"""Application configuration settings for the Phishing URL Detection System."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]


def _get_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    """Runtime settings loaded from environment variables with safe defaults."""

    app_name: str = os.getenv("APP_NAME", "Phishing URL Detection System")
    app_version: str = os.getenv("APP_VERSION", "0.2.0")
    max_url_length: int = int(os.getenv("MAX_URL_LENGTH", "2048"))
    allowed_schemes: tuple[str, ...] = ("http", "https")
    enable_external_lookups: bool = _get_bool("ENABLE_EXTERNAL_LOOKUPS", True)
    enable_redirect_inspection: bool = _get_bool("ENABLE_REDIRECT_INSPECTION", True)
    lookup_timeout_seconds: float = float(os.getenv("LOOKUP_TIMEOUT_SECONDS", "4.0"))
    redirect_timeout_seconds: float = float(os.getenv("REDIRECT_TIMEOUT_SECONDS", "3.0"))
    redirect_max_hops: int = int(os.getenv("REDIRECT_MAX_HOPS", "5"))
    redirect_max_response_bytes: int = int(os.getenv("REDIRECT_MAX_RESPONSE_BYTES", "65536"))
    new_domain_high_risk_days: int = int(os.getenv("NEW_DOMAIN_HIGH_RISK_DAYS", "30"))
    new_domain_moderate_risk_days: int = int(os.getenv("NEW_DOMAIN_MODERATE_RISK_DAYS", "90"))
    database_path: Path = Path(
        os.getenv("DATABASE_PATH", str(BASE_DIR / "data" / "scans.db"))
    )
    protected_domains_path: Path = BASE_DIR / "app" / "data" / "protected_domains.json"
    cors_origins: list[str] = field(
        default_factory=lambda: [
            origin.strip()
            for origin in os.getenv(
                "CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000"
            ).split(",")
            if origin.strip()
        ]
    )


settings = Settings()
