# Cloud Deployment & Verification Guide — LINKCHECK (v0.4.0)

This guide covers deploying **LINKCHECK** (`backend/` FastAPI + `frontend/` Next.js 16) to cloud platforms using the production-ready Dockerfiles, Render Blueprint, or Vercel + Render split deployment, followed by live verification.

---

## Option A: One-Click Blueprint on Render (`render.yaml`)

The repository root includes [`render.yaml`](../render.yaml), defining two Docker web services:
1. `linkcheck-api` (`backend/Dockerfile`, health check `/api/v1/health`)
2. `linkcheck-dashboard` (`frontend/Dockerfile`)

### Steps
1. Push branch `feat/milestone-4-deployment-docs` (or merge to `main`) on GitHub (`https://github.com/shahkavya21/phishing-url-detection-system-`).
2. In the **Render Dashboard**, click **New + -> Blueprint** and connect the repository.
3. Render reads `render.yaml` and provisions both services (`linkcheck-api` and `linkcheck-dashboard`).
4. Once `linkcheck-api` is live, verify its assigned URL (for example `https://linkcheck-api.onrender.com`):
   - If Render assigns a suffix to the service URL, update `NEXT_PUBLIC_API_BASE_URL` on `linkcheck-dashboard` (and trigger a manual deploy so Next.js embeds the public API base URL) and add the exact dashboard origin to `CORS_ORIGINS` on `linkcheck-api`.
   - `CORS_ORIGIN_REGEX` defaults to `^https://.*\.(onrender\.com|vercel\.app)$` in `render.yaml` so standard Render/Vercel hostnames work automatically.

---

## Option B: Render (Backend API) + Vercel (Frontend Dashboard)

This split matches the standard `https://<app>.vercel.app` dashboard + FastAPI backend setup:

### 1. Deploy Backend on Render
1. Create a **New Web Service** on Render connected to the GitHub repo.
2. Set **Root Directory** to `backend` and **Runtime** to **Docker** (uses `backend/Dockerfile`).
3. Set **Health Check Path** to `/api/v1/health`.
4. Configure Environment Variables:
   - `APP_VERSION`: `0.4.0`
   - `ENABLE_EXTERNAL_LOOKUPS`: `true`
   - `ENABLE_REDIRECT_INSPECTION`: `true`
   - `CACHE_ENABLED`: `true`
   - `RATE_LIMIT_ENABLED`: `true`
   - `DATABASE_PATH`: `/app/data/scans.db`
   - `CORS_ORIGINS`: `https://<your-vercel-app>.vercel.app,http://localhost:3000`
   - `CORS_ORIGIN_REGEX`: `^https://.*\.vercel\.app$`

### 2. Deploy Frontend on Vercel
1. In **Vercel Dashboard**, import the GitHub repository.
2. Set **Root Directory** to `frontend` (uses [`frontend/vercel.json`](../frontend/vercel.json)).
3. Add Environment Variable:
   - `NEXT_PUBLIC_API_BASE_URL`: `https://<your-render-api>.onrender.com`
4. Deploy and copy the live `https://<your-vercel-app>.vercel.app` URL.

---

## Option C: Self-Hosted Docker Compose

1. Copy `.env.example` to `.env` and adjust `CORS_ORIGINS` / `NEXT_PUBLIC_API_BASE_URL` for your host:
   ```bash
   cp .env.example .env
   ```
2. Build and start both containers with healthchecks and persistent SQLite volume (`linkcheck_scans_data`):
   ```bash
   docker compose up --build -d
   ```
3. Verify container health:
   ```bash
   docker compose ps
   ```

---

## Post-Deployment Live Verification

Run the automated live smoke-check script against your deployed production URLs (it tests health, security headers, single analysis, SSRF blocking, batch isolation, frontend availability, and deletes its own test records):

```bash
cd backend
.venv/bin/python scripts/smoke_check.py \
  --api-url https://<your-api-domain> \
  --frontend-url https://<your-dashboard-domain>
```

Expected output:
```text
[1/5] Checking API health at https://.../api/v1/health ...
      OK (v0.4.0, cache_enabled=True)
[2/5] Checking single URL analysis (typosquat + lexical) ...
      OK (score=..., level=...)
[3/5] Checking SSRF protection on loopback target ...
      OK (note=...)
[4/5] Checking batch endpoint with per-item error isolation ...
      OK (succeeded=1, failed=1)
[5/5] Cleaning up smoke-test scan records ...
      Cleaned up 3 smoke-test records.
[+] Checking frontend availability at https://... ...
      Frontend OK.
All smoke checks passed.
```

> **Note on Render Free Tier:** Render free web services spin down after inactivity (~15 min) and use ephemeral container storage for SQLite (`/app/data/scans.db`). Wake the API by hitting `/api/v1/health` before recording your demo or attach a persistent disk on a paid tier for long-term scan retention.
