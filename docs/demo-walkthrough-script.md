# Demonstration Walkthrough Script & Milestone 4 Submission Guide

Use this timed **3.5–4.5 minute** script to record your final demonstration walkthrough video, followed by a ready-to-paste summary for the Milestone 4 submission portal.

---

## Pre-Recording Checklist

1. Start/wake both deployed services (or run locally: FastAPI on `:8000` and Next.js on `:3000`).
2. Confirm the top-right status pill on the dashboard shows **`API v0.4.0 Connected`** and **`MILESTONE 4 • PRODUCTION`**.
3. Have these tabs ready in your browser/terminal:
   - Tab 1: Live **LINKCHECK** Dashboard (`Overview`)
   - Tab 2: FastAPI Swagger Docs (`<API_URL>/docs`)
   - Tab 3: GitHub Repository (`docs/technical-vulnerability-report.md` + CI status)
   - Terminal (optional, for showing tests pass in < 2 seconds)

---

## Timed Recording Script

### Scene 1 — Introduction & Architecture Overview (`0:00 – 0:40`)
- **Show:** Dashboard `Overview` tab and `About` tab.
- **Narration:**
  > "Hi, I'm Kavya Shah, and this is **LINKCHECK**, my Phishing URL Detection System built with FastAPI, Next.js, Tailwind CSS, RDAP/DNS intelligence, and SQLite WAL persistence. Unlike black-box URL blockers, LINKCHECK scores URLs from 0 to 100 across five transparent signal categories—typosquatting, domain age, IDN/punycode homoglyphs, bounded redirects, and lexical structure—so analysts see exactly *why* a link is flagged."

### Scene 2 — Benign Baseline & Live RDAP/DNS Enrichment (`0:40 – 1:20`)
- **Action:** On **New Scan**, enter `https://github.com/login` and click **Analyse URL**.
- **Point out:**
  - `Low observed risk` score (`0–4/100`), normal domain registration age, DNS `A`/`NS` records, zero redirect mismatch, and `analysis_duration_ms`.
  - Click **Export JSON** to show structured analyst reporting.

### Scene 3 — Multi-Vector Phishing Detection: Typosquatting & Homoglyphs (`1:20 – 2:15`)
- **Action 1:** Scan `http://paypa1.com/login/verify-account?session=1&a=2&b=3&c=4&d=5`.
  - **Point out:** Typosquatting match against `paypal.com`, lexical warnings (`http`, suspicious keywords, high query params), and elevated risk score.
- **Action 2:** Scan a Cyrillic homoglyph attack `https://pаypal.com/signin` (note the Cyrillic `а` U+0430 — copy directly from this line!).
  - **Point out:** Punycode encoding (`xn--pypal-1qa.com`), mixed-script IDN warning (`+20` points), and typosquatting match (`+24` points) driving a `High observed risk` score.

### Scene 4 — Zero-Day Open Redirect & SSRF Protection (`2:15 – 2:55`)
- **Action 1:** Scan `https://bit.ly/3xAuthCheck?redirect=https://evil-steal.test/login`.
  - **Point out:** Shortener + open-redirect parameter warning even without relying on static blocklists.
- **Action 2:** Scan `http://127.0.0.1/admin` (or `http://169.254.169.254/latest/meta-data`).
  - **Point out:** The backend **blocks** the redirect inspection (`redirects.status = blocked`) via SSRF guardrails so the scanner itself cannot be abused to probe internal or cloud metadata networks.

### Scene 5 — Concurrent Batch Scanning & Searchable History (`2:55 – 3:35`)
- **Action:** Open **Batch Scan**, paste 4–5 URLs including one invalid scheme (`ftp://bad.example/file`), and click **Run Batch Scan**:
  ```text
  https://paypal.com/signin
  http://paypa1.com/login
  https://pаypal.com/signin
  https://bit.ly/3xAuthCheck?redirect=https://evil-steal.test/login
  ftp://bad.example/file
  ```
- **Point out:** Per-item error isolation (invalid `ftp://` rejected cleanly while valid URLs complete concurrently). Switch to **Scan History**, filter by `High observed risk` or search `paypa1`, and demonstrate deleting a test entry.

### Scene 6 — API Docs, Automated Tests & Technical Vulnerability Report (`3:35 – 4:15`)
- **Show:**
  1. FastAPI `/docs` Swagger UI (`/api/v1/analyze`, `/api/v1/analyze/batch`, `/api/v1/health`).
  2. GitHub repo `docs/technical-vulnerability-report.md` (100% precision/recall/F1 on the 18-URL benchmark, 6/6 SSRF block rate, 3x+ TTL cache speedup).
  3. Optionally run `.venv/bin/pytest -v` in terminal showing all 60 backend tests passing in < 1s.
- **Closing:**
  > "All source code, CI workflows, deployment blueprints, and the technical vulnerability report are available in the GitHub repository. Thank you for watching!"

---

## Ready-to-Paste Milestone 4 Submission Summary & Notes

Copy and adjust the placeholders (`<...>`) when submitting Milestone 4 in the portal:

- **Deliverable Access URL:** `<YOUR_LIVE_PRODUCTION_DASHBOARD_URL>` (e.g., `https://linkcheck-dashboard.vercel.app`)
- **GitHub Repo URL:** `https://github.com/shahkavya21/phishing-url-detection-system-/tree/feat/milestone-4-deployment-docs`
- **Live Demo / Video URL:** `<YOUR_WALKTHROUGH_VIDEO_LINK>`
- **Submission Summary & Notes:**
  > Completed Milestone 4 (Cloud Deployment, Comprehensive Documentation & Final Presentation) for the Phishing URL Detection System (LINKCHECK v0.4.0):
  > - Hardened production Dockerfiles (`$PORT` + `--proxy-headers`), Render Blueprint (`render.yaml`), Vercel config (`frontend/vercel.json`), and regex-aware CORS origin allowlisting for cloud hosting.
  > - Added GitHub Actions CI (`.github/workflows/ci.yml`) running all 60 backend pytest tests, simulation & evaluation scripts, and frontend unit tests, ESLint, TypeScript checks, and production build.
  > - Added `backend/scripts/run_evaluation.py` and published the formal Technical Vulnerability & Detection Metrics Report (`docs/technical-vulnerability-report.md`: 100% accuracy/precision/recall/F1 on the labeled benchmark corpus, 0% FPR, 6/6 SSRF guardrail blocks, 4/4 malformed-input rejections, 3.05x domain TTL cache speedup).
  > - Authored Architecture & API Reference (`docs/architecture-and-api.md`), Cloud Deployment & Verification Guide (`docs/deployment-guide.md` + `scripts/smoke_check.py`), and Demo Walkthrough Script (`docs/demo-walkthrough-script.md`).
