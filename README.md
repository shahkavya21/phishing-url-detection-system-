# Phishing URL Detection System (LINKCHECK)

Automated threat-intelligence tool that analyses URLs for lexical/structural anomalies, IDN/punycode presentation, typosquatting, domain age/DNS observations, and bounded SSRF-safe redirects to produce an explainable security risk assessment.

> **Advisory Disclaimer:** This system is a decision-support tool, not a guarantee that a URL is safe or proof of malicious activity. Unavailable external lookups are represented explicitly as `unavailable` / `unknown` and contribute `0` points.

## Architecture

- **`backend/` — Python + FastAPI**
  - `POST /api/v1/analyze` — Validates/normalises URLs, extracts lexical features, checks IDN/punycode & typosquatting, enriches domain age (RDAP) & DNS (`A`, `AAAA`, `MX`, `NS`), inspects bounded HTTP(S) redirects with SSRF protections, and computes an explainable `0–100` risk score.
  - `GET /api/v1/health` — Service health and feature-flag state.
  - `GET /api/v1/scans` — Recent scan records and summary counts from SQLite.
  - `GET /api/v1/scans/{scan_id}` — Retrieve a stored scan result.
- **`frontend/` — Next.js (App Router) + Tailwind CSS**
  - **LINKCHECK** analyst-style dashboard implementing Overview, New Scan, Scan History, and About views with explicit `Idle`, `Validating`, `Analysing`, `Partial result`, and `Error` states.

## Quick Start

### 1. Backend (FastAPI)

```bash
cd backend
.venv/bin/uvicorn app.main:app --reload --port 8000
```

Interactive API docs: `http://127.0.0.1:8000/docs`

Run backend tests:

```bash
cd backend
.venv/bin/pytest -v
```

### 2. Frontend (Next.js + Tailwind CSS)

```bash
cd frontend
npm run dev
```

Open `http://localhost:3000`. Optionally set `NEXT_PUBLIC_API_BASE_URL` (defaults to `http://127.0.0.1:8000`).
