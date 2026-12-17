"""SQLite persistence store matching Section 9.3 logical data entities."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from app.schemas.analyze import AnalyzeResponse, ScanListItem, ScanOverviewResponse


class SQLiteScanStore:
    """Hardened SQLite store for Scan, Feature, DomainIntel, and RedirectHop records."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    submitted_url TEXT NOT NULL,
                    normalised_url TEXT NOT NULL,
                    scanned_at TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS features (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    feature_name TEXT NOT NULL,
                    feature_value TEXT NOT NULL,
                    points INTEGER NOT NULL,
                    explanation TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS domain_intel (
                    scan_id TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL,
                    creation_date TEXT,
                    age_days INTEGER,
                    dns_summary TEXT NOT NULL,
                    lookup_status TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS redirect_hops (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    hop_number INTEGER NOT NULL,
                    source_url TEXT NOT NULL,
                    destination_url TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    observed_at TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_scans_scanned_at ON scans(scanned_at DESC);
                CREATE INDEX IF NOT EXISTS idx_scans_risk_score ON scans(risk_score);
                CREATE INDEX IF NOT EXISTS idx_features_scan_id ON features(scan_id);
                CREATE INDEX IF NOT EXISTS idx_redirects_scan_id ON redirect_hops(scan_id);
                """
            )

    def save_scan(self, result: AnalyzeResponse) -> None:
        """Persist a completed scan and its relational child entities."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    scan_id, submitted_url, normalised_url, scanned_at,
                    risk_score, risk_level, status, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.scan_id,
                    result.submitted_url,
                    result.normalised_url,
                    result.scanned_at,
                    result.risk_score,
                    result.risk_level,
                    result.status,
                    result.model_dump_json(),
                ),
            )

            for sig in result.signals:
                conn.execute(
                    """
                    INSERT INTO features (scan_id, feature_name, feature_value, points, explanation)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        result.scan_id,
                        sig.name,
                        sig.status,
                        sig.points,
                        sig.explanation,
                    ),
                )

            conn.execute(
                """
                INSERT INTO domain_intel (
                    scan_id, hostname, creation_date, age_days, dns_summary, lookup_status, provider
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.scan_id,
                    result.domain.hostname,
                    result.domain.creation_date,
                    result.domain.age_days,
                    json.dumps(result.domain.dns_records),
                    result.domain.lookup_status,
                    result.domain.provider,
                ),
            )

            for hop in result.redirects.hops:
                conn.execute(
                    """
                    INSERT INTO redirect_hops (
                        scan_id, hop_number, source_url, destination_url, status_code, observed_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        result.scan_id,
                        hop.hop_number,
                        hop.source_url,
                        hop.destination_url,
                        hop.status_code,
                        hop.observed_at,
                    ),
                )

    def get_scan(self, scan_id: str) -> AnalyzeResponse | None:
        """Retrieve a full scan result by ID."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM scans WHERE scan_id = ?",
                (scan_id,),
            ).fetchone()
        if row is None:
            return None
        return AnalyzeResponse.model_validate_json(row["payload_json"])

    def delete_scan(self, scan_id: str) -> bool:
        """Delete a stored scan and its child records. Returns True if deleted."""
        with self._connect() as conn:
            conn.execute("DELETE FROM redirect_hops WHERE scan_id = ?", (scan_id,))
            conn.execute("DELETE FROM features WHERE scan_id = ?", (scan_id,))
            conn.execute("DELETE FROM domain_intel WHERE scan_id = ?", (scan_id,))
            cursor = conn.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
            return cursor.rowcount > 0

    def get_overview(
        self,
        limit: int = 20,
        offset: int = 0,
        query: str | None = None,
        risk_level: str | None = None,
    ) -> ScanOverviewResponse:
        """Return filtered recent scans and overall dashboard summary counters."""
        today_prefix = datetime.now(timezone.utc).date().isoformat()
        where_clauses: list[str] = []
        params: list[object] = []

        if query and query.strip():
            pattern = f"%{query.strip().lower()}%"
            where_clauses.append(
                "(LOWER(s.submitted_url) LIKE ? OR LOWER(s.normalised_url) LIKE ? OR LOWER(COALESCE(d.hostname, '')) LIKE ?)"
            )
            params.extend([pattern, pattern, pattern])

        if risk_level and risk_level.strip():
            where_clauses.append("s.risk_level = ?")
            params.append(risk_level.strip())

        where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT s.scan_id, s.submitted_url, s.normalised_url, s.scanned_at,
                       s.risk_score, s.risk_level, s.status,
                       COALESCE(d.hostname, '') AS hostname,
                       COALESCE(d.lookup_status, 'unavailable') AS lookup_status
                FROM scans s
                LEFT JOIN domain_intel d ON s.scan_id = d.scan_id
                {where_sql}
                ORDER BY s.scanned_at DESC
                LIMIT ? OFFSET ?
                """,
                (*params, limit, offset),
            ).fetchall()

            totals = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_scans,
                    SUM(CASE WHEN s.scanned_at LIKE ? THEN 1 ELSE 0 END) AS scans_today,
                    SUM(CASE WHEN s.risk_score >= 50 THEN 1 ELSE 0 END) AS high_risk_count,
                    SUM(CASE WHEN COALESCE(d.lookup_status, 'unavailable') = 'unavailable' THEN 1 ELSE 0 END) AS lookups_failed_count
                FROM scans s
                LEFT JOIN domain_intel d ON s.scan_id = d.scan_id
                """,
                (f"{today_prefix}%",),
            ).fetchone()

        recent = [
            ScanListItem(
                scan_id=row["scan_id"],
                submitted_url=row["submitted_url"],
                normalised_url=row["normalised_url"],
                hostname=row["hostname"] or (urlsplit(row["normalised_url"]).hostname or ""),
                risk_score=row["risk_score"],
                risk_level=row["risk_level"],
                status=row["status"],
                lookup_status=row["lookup_status"],
                scanned_at=row["scanned_at"],
            )
            for row in rows
        ]

        return ScanOverviewResponse(
            scans_today=int(totals["scans_today"] or 0),
            high_risk_count=int(totals["high_risk_count"] or 0),
            lookups_failed_count=int(totals["lookups_failed_count"] or 0),
            total_scans=int(totals["total_scans"] or 0),
            recent_scans=recent,
        )
