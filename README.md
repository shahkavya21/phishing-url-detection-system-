# Phishing URL Detection System (LINKCHECK)

Automated threat-intelligence tool that analyses URLs for lexical/structural anomalies, IDN/punycode presentation, typosquatting, domain age/DNS observations, and bounded SSRF-safe redirects to produce an explainable security risk assessment.

> **Advisory Disclaimer:** This system is a decision-support tool, not a guarantee that a URL is safe or proof of malicious activity. Unavailable external lookups are represented explicitly as `unavailable` / `unknown` and contribute `0` points.

## Architecture & Features (Milestone 4 Production Ready — v0.4.0)

- **`backend/` — Python 3.13 + FastAPI (`v0.4.0`)**
  - `POST /api/v1/analyze` — Validates/normalises URLs, extracts lexical features, checks IDN/punycode & Unicode-decoded homoglyph typosquatting, enriches domain age (RDAP) & DNS (`A`, `AAAA`, `MX`, `NS`) concurrently with in-memory TTL caching, inspects bounded HTTP(S) redirects + zero-day open-redirect/shortener indicators with SSRF guardrails, and computes an explainable `0–100` risk score.
  - `POST /api/v1/analyze/batch` — Bounded concurrent batch analysis for up to 20 URLs with per-item validation isolation.
  - `GET /api/v1/health` — Service health, security posture, and domain cache state.
  - `GET /api/v1/scans`, `GET /api/v1/scans/{scan_id}`, `DELETE /api/v1/scans/{scan_id}` — Searchable/filterable scan history with SQLite WAL persistence.
  - **Security Hardening:** Non-blocking SSRF checks blocking private, loopback, link-local, CGNAT, IPv4-mapped IPv6 (`::ffff:127.0.0.1`), and `.localhost`/`.local`/`.internal`/`.arpa` hosts; redirect userinfo blocking; `trust_env=False` outbound HTTP clients; sliding-window rate limiting (`429` + `Retry-After`); strict CORS (`CORS_ORIGINS` + `CORS_ORIGIN_REGEX`); security headers (`nosniff`, `DENY`, `CSP`, `Referrer-Policy`, `no-store`); sanitized `500` handler; and `X-Request-ID` / `X-Process-Time-Ms` tracing.
- **`frontend/` — Next.js 16 (App Router) + Tailwind CSS**
  - **LINKCHECK** analyst dashboard implementing Overview, New Scan (with JSON report export & latency/cache badges), Batch Scan (up to 20 URLs), searchable/filterable Scan History (with delete), and About views with explicit `Idle`, `Validating`, `Analysing`, `Partial result`, `Rate limited`, and `Error` states.
- **CI/CD & Cloud Readiness:** GitHub Actions pipeline (`.github/workflows/ci.yml`), `$PORT`-aware Dockerfiles, Render Blueprint (`render.yaml`), Vercel config (`frontend/vercel.json`), and live post-deployment smoke verification (`backend/scripts/smoke_check.py`).

## Documentation & Reports

- **[Technical Vulnerability & Detection Metrics Report](docs/technical-vulnerability-report.md)** — Confusion matrix, precision/recall/F1, latency percentiles, SSRF guardrail verification, and known limitations.
- **[Architecture & API Reference](docs/architecture-and-api.md)** — System diagram, 8-step pipeline, SQLite schema, and REST API contract.
- **[Cloud Deployment & Verification Guide](docs/deployment-guide.md)** — Render Blueprint, Render + Vercel split deployment, Docker Compose, and live smoke checks.
- **[Demonstration Walkthrough Script](docs/demo-walkthrough-script.md)** — Timed video walkthrough script, test URLs, and portal submission template.
- **[Milestone 3 Simulation Report](docs/milestone3-simulation-report.md)** — Hardening scenario benchmark results.

## Quick Start (Local Development)

### One-Command Launcher (`main.py`)

Run both the FastAPI backend (`:8000`) and Next.js dashboard (`:3000`) together from the project root:

```bash
python3 main.py
```

Options: `--no-browser`, `--no-reload`, `--backend-port <port>`, `--frontend-port <port>`.

### Manual Two-Terminal Startup

#### 1. Backend (FastAPI)

```bash
cd backend
.venv/bin/uvicorn app.main:app --reload --port 8000
```

Interactive API docs: `http://127.0.0.1:8000/docs`

#### 2. Frontend (Next.js + Tailwind CSS)

```bash
cd frontend
npm run dev
```

Open `http://localhost:3000`. Optionally set `NEXT_PUBLIC_API_BASE_URL` (defaults to `http://127.0.0.1:8000`).

## Automated Testing, Evaluation & Live Smoke Check

```bash
# 1. Backend unit, security hardening, CORS, caching, and batch integration tests (60 tests)
cd backend && .venv/bin/pytest -v

# 2. Milestone 4 detection metrics evaluation (writes docs/technical-vulnerability-report.md)
cd backend && .venv/bin/python scripts/run_evaluation.py

# 3. Milestone 3 phishing simulation & performance benchmark (writes docs/milestone3-simulation-report.md)
cd backend && .venv/bin/python scripts/run_simulation.py

# 4. Frontend unit tests, ESLint, Next.js typegen + TypeScript check, and production build
cd frontend && npm test && npm run lint && npx next typegen && npx tsc --noEmit && npm run build

# 5. Live smoke test against local or deployed services
cd backend && .venv/bin/python scripts/smoke_check.py --api-url http://127.0.0.1:8000 --frontend-url http://127.0.0.1:3000
```

## Cloud & Container Deployment

- **Render Blueprint:** Connect the repo in Render using [`render.yaml`](render.yaml).
- **Render (Backend) + Vercel (Frontend):** Deploy `backend/` with Docker on Render and `frontend/` on Vercel using [`frontend/vercel.json`](frontend/vercel.json) with `NEXT_PUBLIC_API_BASE_URL` pointing to the Render API.
- **Docker Compose:** Configure `.env` from `.env.example` and run:
  ```bash
  docker compose up --build -d
  ```
