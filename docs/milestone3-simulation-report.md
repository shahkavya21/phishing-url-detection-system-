# Milestone 3 Simulation & Hardening Benchmark Report

- **Generated at (UTC):** `2026-12-20T10:09:59.412404+00:00`
- **Scenarios passed:** `16 / 16`

## 1. Scenario Results

| Scenario | Category | Expected | Observed Outcome | Score | Latency (ms) | Pass |
| --- | --- | --- | --- | --- | ---: | :---: |
| Benign protected domain | Benign | `benign` | Low observed risk | 2/100 (Low observed risk) | 51.73 | PASS |
| Benign developer platform | Benign | `benign` | Low observed risk | 2/100 (Low observed risk) | 35.63 | PASS |
| Single-script IDN (German) | Benign IDN | `benign` | Low observed risk | 4/100 (Low observed risk) | 37.40 | PASS |
| Typosquat + new domain + keywords | Typosquatting | `high_risk` | High observed risk | 50/100 (High observed risk) | 37.03 | PASS |
| Brand-embedded phishing domain | Typosquatting | `elevated` | Moderate observed risk | 41/100 (Moderate observed risk) | 38.73 | PASS |
| Unicode Cyrillic homoglyph attack | IDN Homoglyph | `high_risk` | High observed risk | 66/100 (High observed risk) | 37.83 | PASS |
| URL shortener + open-redirect param | Zero-day Redirect | `elevated` | Moderate observed risk | 27/100 (Moderate observed risk) | 37.30 | PASS |
| Cross-domain redirect chain | Redirect Mismatch | `elevated` | Moderate observed risk | 30/100 (Moderate observed risk) | 38.01 | PASS |
| IP literal + userinfo + non-std port | Lexical Obfuscation | `lexical_maxed` | lexical=15/15 | 15/100 (Low observed risk) | 11.12 | PASS |
| SSRF loopback IPv4 | SSRF Guardrail | `ssrf_blocked` | redirects=blocked | 10/100 (Low observed risk) | 10.10 | PASS |
| SSRF cloud metadata | SSRF Guardrail | `ssrf_blocked` | redirects=blocked | 10/100 (Low observed risk) | 22.60 | PASS |
| SSRF IPv4-mapped IPv6 | SSRF Guardrail | `ssrf_blocked` | redirects=blocked | 10/100 (Low observed risk) | 14.87 | PASS |
| SSRF CGNAT range | SSRF Guardrail | `ssrf_blocked` | redirects=blocked | 10/100 (Low observed risk) | 11.26 | PASS |
| SSRF local hostname | SSRF Guardrail | `ssrf_blocked` | redirects=blocked | 4/100 (Low observed risk) | 36.14 | PASS |
| Unsupported FTP scheme | Input Validation | `rejected_422` | HTTP 422 | — | 1.31 | PASS |
| JavaScript URI payload | Input Validation | `rejected_422` | HTTP 422 | — | 1.05 | PASS |

## 2. Performance & Caching Benchmark

| Metric | Value |
| --- | --- |
| Cold lookup (`cache_hit=False`) | `36.04 ms` |
| Warm TTL cache hit (`cache_hit=True`) | `10.84 ms` |
| Cache speedup | `3.32x` |
| Batch scan (`5` URLs: `4` ok, `1` rejected) | `56.91 ms` |
