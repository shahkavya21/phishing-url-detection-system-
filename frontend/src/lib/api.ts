import type {
  AnalyzeResponse,
  HealthResponse,
  ScanOverviewResponse,
} from "../types/scan";

const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_BASE_URL?.replace(/\/$/, "") ??
  "http://127.0.0.1:8000";

export class ApiRequestError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiRequestError";
    this.status = status;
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

async function parseJsonOrThrow<T>(response: Response): Promise<T> {
  if (!response.ok) {
    let detail = `Request failed with status ${response.status}.`;
    try {
      const errBody = (await response.json()) as { detail?: string };
      if (typeof errBody.detail === "string" && errBody.detail.trim()) {
        detail = errBody.detail;
      }
    } catch {
      // keep fallback detail
    }
    throw new ApiRequestError(detail, response.status);
  }
  return (await response.json()) as T;
}

export async function fetchHealth(): Promise<HealthResponse> {
  const res = await fetch(`${API_BASE_URL}/api/v1/health`, {
    cache: "no-store",
  });
  return parseJsonOrThrow<HealthResponse>(res);
}

export async function analyzeUrl(
  url: string,
  checkRedirects: boolean
): Promise<AnalyzeResponse> {
  const res = await fetch(`${API_BASE_URL}/api/v1/analyze`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url: url.trim(), check_redirects: checkRedirects }),
  });
  return parseJsonOrThrow<AnalyzeResponse>(res);
}

export async function fetchOverview(
  limit = 20
): Promise<ScanOverviewResponse> {
  const res = await fetch(`${API_BASE_URL}/api/v1/scans?limit=${limit}`, {
    cache: "no-store",
  });
  return parseJsonOrThrow<ScanOverviewResponse>(res);
}

export async function fetchScanById(scanId: string): Promise<AnalyzeResponse> {
  const res = await fetch(
    `${API_BASE_URL}/api/v1/scans/${encodeURIComponent(scanId)}`,
    { cache: "no-store" }
  );
  return parseJsonOrThrow<AnalyzeResponse>(res);
}
