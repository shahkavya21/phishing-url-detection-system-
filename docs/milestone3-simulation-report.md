# Milestone 3 Simulation & Hardening Benchmark Report

- **Generated at (UTC):** `2026-12-17T12:10:41.968640+00:00`
- **Scenarios passed:** `16 / 16`

## 1. Scenario Results

| Scenario | Category | Expected | Observed Outcome | Score | Latency (ms) | Pass |
| --- | --- | --- | --- | --- | ---: | :---: |
| Benign protected domain | Benign | `benign` | Low observed risk | 2/100 (Low observed risk) | 51.06 | PASS |
| Benign developer platform | Benign | `benign` | Low observed risk | 2/100 (Low observed risk) | 35.53 | PASS |
| Single-script IDN (German) | Benign IDN | `benign` | Low observed risk | 4/100 (Low observed risk) | 37.08 | PASS |
| Typosquat + new domain + keywords | Typosquatting | `high_risk` | High observed risk | 50/100 (High observed risk) | 36.45 | PASS |
| Brand-embedded phishing domain | Typosquatting | `elevated` | Moderate observed risk | 41/100 (Moderate observed risk) | 37.72 | PASS |
| Unicode Cyrillic homoglyph attack | IDN Homoglyph | `high_risk` | High observed risk | 66/100 (High observed risk) | 37.31 | PASS |
| URL shortener + open-redirect param | Zero-day Redirect | `elevated` | Moderate observed risk | 27/100 (Moderate observed risk) | 37.03 | PASS |
| Cross-domain redirect chain | Redirect Mismatch | `elevated` | Moderate observed risk | 30/100 (Moderate observed risk) | 37.44 | PASS |
| IP literal + userinfo + non-std port | Lexical Obfuscation | `lexical_maxed` | lexical=15/15 | 15/100 (Low observed risk) | 10.73 | PASS |
| SSRF loopback IPv4 | SSRF Guardrail | `ssrf_blocked` | redirects=blocked | 10/100 (Low observed risk) | 9.68 | PASS |
| SSRF cloud metadata | SSRF Guardrail | `ssrf_blocked` | redirects=blocked | 10/100 (Low observed risk) | 8.87 | PASS |
| SSRF IPv4-mapped IPv6 | SSRF Guardrail | `ssrf_blocked` | redirects=blocked | 10/100 (Low observed risk) | 9.64 | PASS |
| SSRF CGNAT range | SSRF Guardrail | `ssrf_blocked` | redirects=blocked | 10/100 (Low observed risk) | 8.10 | PASS |
| SSRF local hostname | SSRF Guardrail | `ssrf_blocked` | redirects=blocked | 4/100 (Low observed risk) | 34.94 | PASS |
| Unsupported FTP scheme | Input Validation | `rejected_422` | HTTP 422 | — | 1.07 | PASS |
| JavaScript URI payload | Input Validation | `rejected_422` | HTTP 422 | — | 0.99 | PASS |

## 2. Performance & Caching Benchmark

| Metric | Value |
| --- | --- |
| Cold lookup (`cache_hit=False`) | `35.29 ms` |
| Warm TTL cache hit (`cache_hit=True`) | `10.17 ms` |
| Cache speedup | `3.47x` |
| Batch scan (`5` URLs: `4` ok, `1` rejected) | `56.48 ms` |
