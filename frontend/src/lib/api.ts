import type {
  AnalyzeResponse,
  BatchAnalyzeResponse,
  DeleteScanResponse,
  HealthResponse,
  ScanOverviewResponse,
} from "../types/scan";

const API_BASE_URL = (
  process.env.NEXT_PUBLIC_API_BASE_URL?.trim() || "http://127.0.0.1:8000"
).replace(/\/$/, "");

const DEFAULT_REQUEST_TIMEOUT_MS = 15000;

export class ApiRequestError extends Error {
  status: number;
  retryAfterSeconds?: number;

  constructor(message: string, status: number, retryAfterSeconds?: number) {
    super(message);
    this.name = "ApiRequestError";
    this.status = status;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export function validateUrlInput(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return "Enter a URL to analyse (for example, https://example.com/login).";
  }
  if (trimmed.length > 2048) {
    return "URL exceeds the 2048-character maximum limit.";
  }
  if (/\s/.test(trimmed)) {
    return "URL must not contain spaces or whitespace characters.";
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "Only http:// and https:// URLs are supported.";
    }
    if (!parsed.hostname) {
      return "URL is missing a valid hostname.";
    }
    return null;
  } catch {
    return "Malformed URL. Include the full scheme, e.g. https://example.com.";
  }
}

export function parseBatchUrlInput(rawText: string): {
  urls: string[];
  error: string | null;
} {
  const lines = rawText
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);

  if (lines.length === 0) {
    return {
      urls: [],
      error: "Enter at least one URL (one per line, up to 20 URLs).",
    };
  }
  if (lines.length > 20) {
    return {
      urls: [],
      error: `Batch limit exceeded (${lines.length} entered). Submit at most 20 URLs per batch.`,
    };
  }
  return { urls: lines, error: null };
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit = {},
  timeoutMs = DEFAULT_REQUEST_TIMEOUT_MS
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      throw new ApiRequestError(
        "Request timed out while waiting for the analysis API.",
        504
      );
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

async function parseJsonOrThrow<T>(response: Response): Promise<T> {
  if (!response.ok) {
    let detail = `Request failed with status ${response.status}.`;
    const retryHeader = response.headers.get("retry-after");
    const retryAfterSeconds = retryHeader ? Number.parseInt(retryHeader, 10) : undefined;

    try {
      const errBody = (await response.json()) as { detail?: string };
      if (typeof errBody.detail === "string" && errBody.detail.trim()) {
        detail = errBody.detail;
      }
    } catch {
      // keep fallback detail
    }
    throw new ApiRequestError(
      detail,
      response.status,
      Number.isFinite(retryAfterSeconds) ? retryAfterSeconds : undefined
    );
  }
  return (await response.json()) as T;
}

export async function fetchHealth(): Promise<HealthResponse> {
  const res = await fetchWithTimeout(`${API_BASE_URL}/api/v1/health`, {
    cache: "no-store",
  });
  return parseJsonOrThrow<HealthResponse>(res);
}

export async function analyzeUrl(
  url: string,
  checkRedirects: boolean
): Promise<AnalyzeResponse> {
  const res = await fetchWithTimeout(`${API_BASE_URL}/api/v1/analyze`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url: url.trim(), check_redirects: checkRedirects }),
  });
  return parseJsonOrThrow<AnalyzeResponse>(res);
}

export async function analyzeBatchUrls(
  urls: string[],
  checkRedirects: boolean
): Promise<BatchAnalyzeResponse> {
  const res = await fetchWithTimeout(
    `${API_BASE_URL}/api/v1/analyze/batch`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ urls, check_redirects: checkRedirects }),
    },
    30000
  );
  return parseJsonOrThrow<BatchAnalyzeResponse>(res);
}

export interface OverviewQueryOptions {
  limit?: number;
  offset?: number;
  q?: string;
  riskLevel?: string;
}

export async function fetchOverview(
  limitOrOptions: number | OverviewQueryOptions = 20
): Promise<ScanOverviewResponse> {
  const opts: OverviewQueryOptions =
    typeof limitOrOptions === "number"
      ? { limit: limitOrOptions }
      : limitOrOptions;

  const params = new URLSearchParams();
  params.set("limit", String(opts.limit ?? 20));
  if (opts.offset && opts.offset > 0) {
    params.set("offset", String(opts.offset));
  }
  if (opts.q && opts.q.trim()) {
    params.set("q", opts.q.trim());
  }
  if (opts.riskLevel && opts.riskLevel.trim()) {
    params.set("risk_level", opts.riskLevel.trim());
  }

  const res = await fetchWithTimeout(
    `${API_BASE_URL}/api/v1/scans?${params.toString()}`,
    { cache: "no-store" }
  );
  return parseJsonOrThrow<ScanOverviewResponse>(res);
}

export async function fetchScanById(scanId: string): Promise<AnalyzeResponse> {
  const res = await fetchWithTimeout(
    `${API_BASE_URL}/api/v1/scans/${encodeURIComponent(scanId)}`,
    { cache: "no-store" }
  );
  return parseJsonOrThrow<AnalyzeResponse>(res);
}

export async function deleteScanById(scanId: string): Promise<DeleteScanResponse> {
  const res = await fetchWithTimeout(
    `${API_BASE_URL}/api/v1/scans/${encodeURIComponent(scanId)}`,
    { method: "DELETE" }
  );
  return parseJsonOrThrow<DeleteScanResponse>(res);
}
