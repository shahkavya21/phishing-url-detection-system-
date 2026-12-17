# Phishing URL Detection System (LINKCHECK)

Automated threat-intelligence tool that analyses URLs for lexical/structural anomalies, IDN/punycode presentation, typosquatting, domain age/DNS observations, and bounded SSRF-safe redirects to produce an explainable security risk assessment.

> **Advisory Disclaimer:** This system is a decision-support tool, not a guarantee that a URL is safe or proof of malicious activity. Unavailable external lookups are represented explicitly as `unavailable` / `unknown` and contribute `0` points.

## Architecture & Features (Milestone 3 Hardened)

- **`backend/` — Python + FastAPI (v0.3.0)**
  - `POST /api/v1/analyze` — Validates/normalises URLs, extracts lexical features, checks IDN/punycode & Unicode-decoded homoglyph typosquatting, enriches domain age (RDAP) & DNS (`A`, `AAAA`, `MX`, `NS`) concurrently with in-memory TTL caching, inspects bounded HTTP(S) redirects + zero-day open-redirect/shortener indicators with SSRF guardrails, and computes an explainable `0–100` risk score.
  - `POST /api/v1/analyze/batch` — Bounded concurrent batch analysis for up to 20 URLs with per-item validation isolation.
  - `GET /api/v1/health` — Service health, security posture, and domain cache state.
  - `GET /api/v1/scans` — Recent scan records with SQLite WAL persistence, query/risk-level filtering (`q`, `risk_level`, `limit`, `offset`), and summary counters.
  - `GET /api/v1/scans/{scan_id}` & `DELETE /api/v1/scans/{scan_id}` — Retrieve or delete a stored scan result.
  - **Security Hardening:** Non-blocking SSRF checks blocking private, loopback, link-local, CGNAT, IPv4-mapped IPv6 (`::ffff:127.0.0.1`), and `.localhost`/`.local`/`.internal`/`.arpa` hosts; redirect userinfo blocking; `trust_env=False` outbound HTTP clients; sliding-window rate limiting (`429` + `Retry-After`); strict CORS; security headers (`nosniff`, `DENY`, `CSP`, `Referrer-Policy`, `no-store`); sanitized `500` handler; and `X-Request-ID` / `X-Process-Time-Ms` tracing.
- **`frontend/` — Next.js (App Router) + Tailwind CSS**
  - **LINKCHECK** analyst dashboard implementing Overview, New Scan (with JSON report export & latency/cache badges), Batch Scan (up to 20 URLs), searchable/filterable Scan History (with delete), and About views with explicit `Idle`, `Validating`, `Analysing`, `Partial result`, `Rate limited`, and `Error` states.

## Quick Start

### 1. Backend (FastAPI)

```bash
cd backend
.venv/bin/uvicorn app.main:app --reload --port 8000
```

Interactive API docs: `http://127.0.0.1:8000/docs`

### 2. Frontend (Next.js + Tailwind CSS)

```bash
cd frontend
npm run dev
```

Open `http://localhost:3000`. Optionally set `NEXT_PUBLIC_API_BASE_URL` (defaults to `http://127.0.0.1:8000`).

## Automated Testing & Simulation Run

```bash
# Backend unit, security hardening, caching, and batch integration tests (59 tests)
cd backend && .venv/bin/pytest -v

# Milestone 3 phishing simulation & performance benchmark (writes docs/milestone3-simulation-report.md)
cd backend && .venv/bin/python scripts/run_simulation.py

# Frontend unit tests, ESLint, TypeScript check, and production build
cd frontend && npm test && npm run lint && npx tsc --noEmit && npm run build
```

See [docs/milestone3-simulation-report.md](docs/milestone3-simulation-report.md) for the latest simulation results.

## Staging Deployment

- **Docker Compose:** Configure `.env` from `.env.example` and launch both services with healthchecks and persistent SQLite volume:
  ```bash
  docker compose up --build -d
  ```
- **Render Blueprint:** See `render.yaml` (`backend/Dockerfile` + `frontend/Dockerfile`).
