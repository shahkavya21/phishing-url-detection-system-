# Architecture & API Reference — LINKCHECK (v0.4.0)

## 1. High-Level System Architecture

LINKCHECK separates presentation from threat-intelligence analysis and persistence:

- **Frontend (`frontend/`):** Next.js 16 (App Router) + React 19 + Tailwind CSS dashboard (`Overview`, `New Scan`, `Batch Scan`, `Scan History`, `About`) communicating with the backend over REST JSON (`NEXT_PUBLIC_API_BASE_URL`).
- **Backend (`backend/`):** Python 3.13 + FastAPI (`v0.4.0`) service wrapped in `SecurityHardeningMiddleware` (sliding-window rate limiting, security headers, `X-Request-ID`, `X-Process-Time-Ms`) and `CORSMiddleware`.
- **Storage (`backend/app/db/sqlite_store.py`):** SQLite in WAL mode with four normalized relational tables (`scans`, `features`, `domain_intel`, `redirect_hops`) and foreign-key cascade deletes.

```mermaid
flowchart LR
    U["Analyst Browser"] --> FE["Next.js Dashboard (frontend)"]
    FE -->|REST JSON + CORS| MW["SecurityHardeningMiddleware"]
    MW --> API["FastAPI Router (/api/v1)"]
    API --> PARSE["URL Parser & Normaliser"]
    PARSE --> LEX["Lexical Extractor (0-15)"]
    PARSE --> IDN["IDN / Punycode Evaluator (0-20)"]
    PARSE --> TYPO["Typosquatting Matcher (0-25)"]
    PARSE --> DOM["RDAP + DNS Enricher + TTL Cache (0-20)"]
    PARSE --> RED["SSRF-Guarded Redirect Inspector (0-20)"]
    LEX --> ENG["Risk Scoring Engine (0-100)"]
    IDN --> ENG
    TYPO --> ENG
    DOM --> ENG
    RED --> ENG
    ENG --> DB["SQLite WAL Store (scans.db)"]
```

---

## 2. 8-Step URL Analysis Pipeline (`backend/app/services/risk_engine.py`)

1. **Parse & Normalise (`url_parser.py`):** Validates scheme (`http`/`https`), enforces `<= 2048` characters, strips whitespace rejections, normalises scheme/host casing and default ports (`80`/`443`).
2. **Lexical Feature Extraction (`lexical.py`):** Extracts URL length, hostname length, subdomain count, path depth, query parameter count, IP literal flag, `@` userinfo flag, non-standard port, repeated hyphens, percent-encoding count, punycode flag, and phishing keywords (`0–15` pts).
3. **IDN / Punycode Evaluation (`idn.py`):** Decodes `xn--` labels to Unicode and detects mixed-script homoglyphs such as Cyrillic characters inside Latin-looking brand names (`0–20` pts).
4. **Typosquatting Analysis (`typosquatting.py`):** Compares registrable labels against `40` protected domains in `backend/app/data/protected_domains.json` using Levenshtein distance, homoglyph normalisation, brand-token containment, and subdomain spoofing (`0–25` pts).
5. **Concurrent Domain Intelligence (`domain_intel.py`):** Queries RDAP registration creation date and DNS (`A`, `AAAA`, `MX`, `NS`) records concurrently, backed by a `300s` in-memory TTL cache (`max_entries=512`) (`0–20` pts). Unavailable lookups contribute `0` pts and record explicit `unavailable` status.
6. **Concurrent Bounded Redirect Inspection (`redirects.py`):** Resolves hostnames via non-blocking `getaddrinfo`, enforces SSRF IP/hostname guardrails before every hop, follows up to `5` hops (`64 KB` response limit, `trust_env=False`), and detects URL shorteners, redirect loops, cross-domain destination mismatches, and open-redirect query parameters (`0–20` pts).
7. **Explainable Aggregation:** Sums the five signal categories (capped at `100`), maps to a risk band (`Low`, `Moderate`, `High`, `Very high`), generates an analyst summary, and marks `status` as `"completed"` or `"partial"` when external checks are incomplete.
8. **Persistence (`sqlite_store.py`):** Stores scan payload, extracted signals, domain summary, and redirect hops in SQLite WAL tables.

---

## 3. REST API Reference (`/api/v1`)

Interactive OpenAPI/Swagger documentation is served at `/docs` (and ReDoc at `/redoc`).

### `GET /api/v1/health`
Returns service status, version (`0.4.0`), feature flags, and current domain TTL cache entry count. Excluded from rate limiting.

### `POST /api/v1/analyze`
Validates, enriches, scores, and persists a single URL.
- **Request Body:** `{ "url": "https://example.com/login", "check_redirects": true | false | null }`
- **Responses:**
  - `200 OK`: `AnalyzeResponse` (`scan_id`, `risk_score`, `risk_level`, `recommended_action`, `summary`, `signals[]`, `lexical_features`, `domain`, `redirects`, `limitations[]`, `status`, `scanned_at`, `analysis_duration_ms`).
  - `422 Unprocessable Content`: Malformed URL, missing host, whitespace, length `> 2048`, or unsupported scheme (`ftp:`, `javascript:`, etc.).
  - `429 Too Many Requests`: Sliding-window limit exceeded (`Retry-After` header included).

### `POST /api/v1/analyze/batch`
Analyzes `1..20` URLs concurrently (bounded by `BATCH_CONCURRENCY=5`) with per-item validation error isolation.
- **Request Body:** `{ "urls": ["https://...", "..."], "check_redirects": true | false | null }`
- **Response (`200 OK`):** `BatchAnalyzeResponse` (`total_submitted`, `succeeded_count`, `failed_count`, `total_duration_ms`, `items[]`).

### `GET /api/v1/scans`
Lists stored scans and dashboard overview counters (`scans_today`, `high_risk_count`, `lookups_failed_count`, `total_scans`).
- **Query Params:** `limit` (`1..100`, default `20`), `offset` (`>= 0`), `q` (URL/hostname substring filter), `risk_level` (exact risk band filter).

### `GET /api/v1/scans/{scan_id}` & `DELETE /api/v1/scans/{scan_id}`
Retrieves or deletes a single stored scan record (`404` if missing, `422` if `scan_id` exceeds `64` chars or is blank).

---

## 4. Database Schema (`backend/app/db/sqlite_store.py`)

| Table | Purpose | Key Columns |
| --- | --- | --- |
| `scans` | Core scan metadata & full serialized JSON payload | `scan_id` (PK), `submitted_url`, `normalised_url`, `scanned_at`, `risk_score`, `risk_level`, `status`, `payload_json` |
| `features` | Per-signal score breakdown | `id` (PK), `scan_id` (FK -> `scans`), `feature_name`, `feature_value`, `points`, `explanation` |
| `domain_intel` | RDAP & DNS observation summary | `scan_id` (PK/FK -> `scans`), `hostname`, `creation_date`, `age_days`, `dns_summary`, `lookup_status`, `provider` |
| `redirect_hops` | Ordered HTTP redirect transitions | `id` (PK), `scan_id` (FK -> `scans`), `hop_number`, `source_url`, `destination_url`, `status_code`, `observed_at` |
