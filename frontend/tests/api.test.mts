import assert from "node:assert/strict";
import test from "node:test";

import {
  analyzeBatchUrls,
  analyzeUrl,
  ApiRequestError,
  deleteScanById,
  fetchHealth,
  fetchOverview,
  parseBatchUrlInput,
  validateUrlInput,
} from "../src/lib/api.ts";

test("validateUrlInput accepts valid http and https URLs", () => {
  assert.equal(validateUrlInput("https://example.com/login?a=1"), null);
  assert.equal(validateUrlInput("http://paypa1.com/verify"), null);
});

test("validateUrlInput rejects empty, whitespace, long, and non-HTTP URLs", () => {
  assert.match(validateUrlInput("   ") ?? "", /Enter a URL/);
  assert.match(validateUrlInput("ftp://example.com") ?? "", /http:\/\/ and https:\/\//);
  assert.match(validateUrlInput("https://example.com/bad path") ?? "", /whitespace/);
  assert.match(validateUrlInput(`https://${"a".repeat(2050)}.com`) ?? "", /2048/);
  assert.match(validateUrlInput("not-a-url") ?? "", /Malformed URL/);
});

test("parseBatchUrlInput parses lines and enforces 1..20 bounds", () => {
  const empty = parseBatchUrlInput("\n   \n");
  assert.equal(empty.urls.length, 0);
  assert.match(empty.error ?? "", /at least one URL/);

  const valid = parseBatchUrlInput("https://a.test/\n  https://b.test/login \n\n");
  assert.equal(valid.error, null);
  assert.deepEqual(valid.urls, ["https://a.test/", "https://b.test/login"]);

  const tooMany = Array.from({ length: 21 }, (_, i) => `https://s${i}.test/`).join("\n");
  const over = parseBatchUrlInput(tooMany);
  assert.match(over.error ?? "", /at most 20 URLs/);
});

test("API client surfaces 429 rate-limit and Retry-After metadata", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response(JSON.stringify({ detail: "Rate limit exceeded." }), {
      status: 429,
      headers: {
        "content-type": "application/json",
        "retry-after": "12",
      },
    });

  try {
    await assert.rejects(
      () => analyzeUrl("https://example.com/", true),
      (err: unknown) => {
        assert.ok(err instanceof ApiRequestError);
        assert.equal(err.status, 429);
        assert.equal(err.retryAfterSeconds, 12);
        assert.match(err.message, /Rate limit exceeded/);
        return true;
      }
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("API client calls health, batch, filtered overview, and delete endpoints", async () => {
  const calls: Array<{ url: string; method: string }> = [];
  const originalFetch = globalThis.fetch;

  globalThis.fetch = async (input, init) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    calls.push({ url, method });

    if (url.endsWith("/api/v1/health")) {
      return new Response(
        JSON.stringify({
          status: "ok",
          service: "Phishing URL Detection System",
          version: "0.3.0",
          redirect_inspection_enabled: true,
          external_lookups_enabled: true,
          persistence_enabled: true,
        }),
        { status: 200 }
      );
    }

    if (url.endsWith("/api/v1/analyze/batch")) {
      return new Response(
        JSON.stringify({
          total_submitted: 1,
          succeeded_count: 1,
          failed_count: 0,
          total_duration_ms: 4.2,
          items: [],
        }),
        { status: 200 }
      );
    }

    if (url.includes("/api/v1/scans?")) {
      return new Response(
        JSON.stringify({
          scans_today: 0,
          high_risk_count: 0,
          lookups_failed_count: 0,
          total_scans: 0,
          recent_scans: [],
        }),
        { status: 200 }
      );
    }

    return new Response(
      JSON.stringify({ deleted: true, scan_id: "abc-123" }),
      { status: 200 }
    );
  };

  try {
    const health = await fetchHealth();
    assert.equal(health.version, "0.3.0");

    const batch = await analyzeBatchUrls(["https://example.com/"], false);
    assert.equal(batch.succeeded_count, 1);

    await fetchOverview({ limit: 10, q: "paypal", riskLevel: "High observed risk" });
    assert.ok(calls.some((c) => c.url.includes("q=paypal") && c.url.includes("risk_level=High+observed+risk")));

    const del = await deleteScanById("abc-123");
    assert.equal(del.deleted, true);
    assert.ok(calls.some((c) => c.method === "DELETE" && c.url.endsWith("/api/v1/scans/abc-123")));
  } finally {
    globalThis.fetch = originalFetch;
  }
});
