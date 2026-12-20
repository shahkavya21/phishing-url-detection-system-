"use client";

import { useCallback, useEffect, useState } from "react";
import { ScanResultView } from "../components/ScanResultView";
import { Sidebar, type NavTab } from "../components/Sidebar";
import {
  analyzeBatchUrls,
  analyzeUrl,
  ApiRequestError,
  deleteScanById,
  fetchHealth,
  fetchOverview,
  fetchScanById,
  parseBatchUrlInput,
  validateUrlInput,
} from "../lib/api";
import type {
  AnalyzeResponse,
  BatchAnalyzeResponse,
  HealthResponse,
  ScanOverviewResponse,
} from "../types/scan";

type UiState = "idle" | "validating" | "analysing" | "error";

const SAMPLE_BATCH_URLS = [
  "https://example.com/",
  "http://paypa1.com/login/verify-account?session=1",
  "https://pаypal.com/signin",
  "https://bit.ly/3xPhishTest?redirect=https://evil-login.test/auth",
  "http://127.0.0.1/admin",
].join("\n");

function riskStatusBadge(score: number): { label: string; classes: string } {
  if (score >= 75) {
    return { label: "Very High", classes: "text-red-700 bg-red-50 border-red-200" };
  }
  if (score >= 50) {
    return { label: "High", classes: "text-orange-700 bg-orange-50 border-orange-200" };
  }
  if (score >= 25) {
    return { label: "Review", classes: "text-amber-700 bg-amber-50 border-amber-200" };
  }
  return { label: "Low", classes: "text-emerald-700 bg-emerald-50 border-emerald-200" };
}

function formatApiError(err: unknown, fallback: string): string {
  if (err instanceof ApiRequestError) {
    if (err.status === 429) {
      const waitHint = err.retryAfterSeconds
        ? ` Retry after ${err.retryAfterSeconds}s.`
        : "";
      return `${err.message}${waitHint}`;
    }
    return err.message;
  }
  return err instanceof Error ? err.message : fallback;
}

export default function HomePage() {
  const [activeTab, setActiveTab] = useState<NavTab>("overview");
  const [urlInput, setUrlInput] = useState("");
  const [checkRedirects, setCheckRedirects] = useState(true);
  const [uiState, setUiState] = useState<UiState>("idle");
  const [feedbackMessage, setFeedbackMessage] = useState<string | null>(null);
  const [activeResult, setActiveResult] = useState<AnalyzeResponse | null>(null);
  const [overview, setOverview] = useState<ScanOverviewResponse | null>(null);
  const [overviewError, setOverviewError] = useState<string | null>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);

  // Batch scan state
  const [batchInput, setBatchInput] = useState("");
  const [batchCheckRedirects, setBatchCheckRedirects] = useState(true);
  const [batchState, setBatchState] = useState<UiState>("idle");
  const [batchFeedback, setBatchFeedback] = useState<string | null>(null);
  const [batchResult, setBatchResult] = useState<BatchAnalyzeResponse | null>(null);

  // History filter state
  const [historySearch, setHistorySearch] = useState("");
  const [historyRiskFilter, setHistoryRiskFilter] = useState("");
  const [historyOverview, setHistoryOverview] = useState<ScanOverviewResponse | null>(null);
  const [deletingScanId, setDeletingScanId] = useState<string | null>(null);

  const refreshDashboardData = useCallback(
    async (opts?: { q?: string; riskLevel?: string }) => {
      try {
        const [overviewData, healthData] = await Promise.all([
          fetchOverview({
            limit: 20,
            q: opts?.q,
            riskLevel: opts?.riskLevel,
          }),
          fetchHealth(),
        ]);
        if (!opts?.q && !opts?.riskLevel) {
          setOverview(overviewData);
        }
        setHistoryOverview(overviewData);
        setHealth(healthData);
        setOverviewError(null);
      } catch (err) {
        setOverviewError(
          formatApiError(err, "Unable to reach the FastAPI backend service.")
        );
      }
    },
    []
  );

  useEffect(() => {
    let cancelled = false;

    async function init() {
      try {
        const [overviewData, healthData] = await Promise.all([
          fetchOverview(20),
          fetchHealth(),
        ]);
        if (!cancelled) {
          setOverview(overviewData);
          setHistoryOverview(overviewData);
          setHealth(healthData);
          setOverviewError(null);
        }
      } catch (err) {
        if (!cancelled) {
          setOverviewError(
            formatApiError(err, "Unable to reach the FastAPI backend service.")
          );
        }
      }
    }

    void init();
    return () => {
      cancelled = true;
    };
  }, []);

  function handleUrlChange(value: string) {
    setUrlInput(value);
    if (uiState === "validating" || uiState === "error") {
      setUiState("idle");
      setFeedbackMessage(null);
    }
  }

  async function handleAnalyzeSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const validationError = validateUrlInput(urlInput);
    if (validationError) {
      setUiState("validating");
      setFeedbackMessage(validationError);
      return;
    }

    setUiState("analysing");
    setFeedbackMessage(null);
    setActiveTab("new-scan");

    try {
      const result = await analyzeUrl(urlInput, checkRedirects);
      setActiveResult(result);
      setUiState("idle");
      void refreshDashboardData({ q: historySearch, riskLevel: historyRiskFilter });
    } catch (err) {
      if (err instanceof ApiRequestError && err.status === 422) {
        setUiState("validating");
        setFeedbackMessage(err.message);
      } else {
        setUiState("error");
        setFeedbackMessage(
          formatApiError(
            err,
            "Analysis request failed. Verify the FastAPI server is running and retry."
          )
        );
      }
    }
  }

  async function handleBatchSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const { urls, error } = parseBatchUrlInput(batchInput);
    if (error) {
      setBatchState("validating");
      setBatchFeedback(error);
      return;
    }

    setBatchState("analysing");
    setBatchFeedback(null);

    try {
      const result = await analyzeBatchUrls(urls, batchCheckRedirects);
      setBatchResult(result);
      setBatchState("idle");
      void refreshDashboardData({ q: historySearch, riskLevel: historyRiskFilter });
    } catch (err) {
      if (err instanceof ApiRequestError && err.status === 422) {
        setBatchState("validating");
        setBatchFeedback(err.message);
      } else {
        setBatchState("error");
        setBatchFeedback(
          formatApiError(err, "Batch scan request failed. Verify API connectivity.")
        );
      }
    }
  }

  async function handleOpenStoredScan(scanId: string) {
    setUiState("analysing");
    setFeedbackMessage(null);
    setActiveTab("new-scan");
    try {
      const result = await fetchScanById(scanId);
      setActiveResult(result);
      setUiState("idle");
    } catch (err) {
      setUiState("error");
      setFeedbackMessage(
        formatApiError(err, "Could not load stored scan.")
      );
    }
  }

  async function handleDeleteScan(scanId: string) {
    setDeletingScanId(scanId);
    try {
      await deleteScanById(scanId);
      if (activeResult?.scan_id === scanId) {
        setActiveResult(null);
      }
      await refreshDashboardData({ q: historySearch, riskLevel: historyRiskFilter });
    } catch (err) {
      setOverviewError(formatApiError(err, "Failed to delete scan record."));
    } finally {
      setDeletingScanId(null);
    }
  }

  async function handleHistoryFilterSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    await refreshDashboardData({ q: historySearch, riskLevel: historyRiskFilter });
  }

  function renderUrlForm(compact = false) {
    return (
      <form
        onSubmit={handleAnalyzeSubmit}
        className="rounded-lg border border-slate-200 bg-white p-6"
        noValidate
      >
        <div className="text-xs font-semibold uppercase tracking-wide text-blue-800">
          New URL check
        </div>
        <label
          htmlFor={compact ? "overview-url-input" : "scan-url-input"}
          className="mt-2 block text-sm font-medium text-slate-900"
        >
          Enter the complete URL
        </label>

        <div className="mt-2 flex flex-col gap-3 sm:flex-row">
          <input
            id={compact ? "overview-url-input" : "scan-url-input"}
            type="url"
            value={urlInput}
            onChange={(e) => handleUrlChange(e.target.value)}
            placeholder="https://website-to-check.com/login"
            disabled={uiState === "analysing"}
            aria-invalid={uiState === "validating"}
            className="w-full rounded-md border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20 disabled:bg-slate-100"
          />
          <button
            type="submit"
            disabled={uiState === "analysing"}
            className="shrink-0 rounded-md bg-blue-700 px-5 py-2.5 text-sm font-semibold text-white transition hover:bg-blue-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:bg-blue-400"
          >
            {uiState === "analysing" ? "Analysing..." : "Analyse URL"}
          </button>
        </div>

        <div className="mt-3 flex flex-col justify-between gap-2 sm:flex-row sm:items-center">
          <p className="text-xs text-slate-500">
            Only submit public URLs. Do not enter passwords, tokens or private
            links.
          </p>
          <label className="inline-flex items-center gap-2 text-xs text-slate-700">
            <input
              type="checkbox"
              checked={checkRedirects}
              onChange={(e) => setCheckRedirects(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-slate-300 text-blue-700 focus:ring-blue-600"
            />
            Run bounded SSRF-safe redirect check
          </label>
        </div>

        {uiState === "validating" && feedbackMessage && (
          <div
            role="alert"
            className="mt-4 rounded-md border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-sm text-amber-900"
          >
            <span className="font-semibold">Invalid input:</span>{" "}
            {feedbackMessage}
          </div>
        )}

        {uiState === "analysing" && (
          <div
            role="status"
            className="mt-4 flex items-center gap-3 rounded-md border border-blue-200 bg-blue-50 px-3.5 py-2.5 text-sm text-blue-900"
          >
            <span className="inline-block h-4 w-4 animate-spin rounded-full border-2 border-blue-700 border-t-transparent" />
            <span>
              Analysing URL lexical structure, IDN/typosquatting, RDAP/DNS
              records, and bounded redirects...
            </span>
          </div>
        )}

        {uiState === "error" && feedbackMessage && (
          <div
            role="alert"
            className="mt-4 flex flex-col justify-between gap-2 rounded-md border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-900 sm:flex-row sm:items-center"
          >
            <div>
              <span className="font-semibold">API request failed:</span>{" "}
              {feedbackMessage}
            </div>
            <button
              type="button"
              onClick={() => {
                setUiState("idle");
                setFeedbackMessage(null);
              }}
              className="self-start rounded border border-red-300 bg-white px-2.5 py-1 text-xs font-medium text-red-800 hover:bg-red-100"
            >
              Dismiss &amp; retry
            </button>
          </div>
        )}
      </form>
    );
  }

  const displayedHistory = historyOverview ?? overview;

  return (
    <div className="flex min-h-screen flex-col md:flex-row">
      <Sidebar activeTab={activeTab} onSelect={setActiveTab} />

      <div className="flex flex-1 flex-col">
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-white px-6 py-4">
          <h1 className="text-base font-semibold text-slate-900">
            Phishing URL Detection
          </h1>
          <div className="flex items-center gap-3 text-xs">
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-medium ${
                health
                  ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                  : "border-slate-200 bg-slate-100 text-slate-600"
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  health ? "bg-emerald-600" : "bg-slate-400"
                }`}
              />
              {health ? `API v${health.version} Connected` : "API Disconnected"}
            </span>
            <span className="font-medium tracking-wide text-slate-500">
              MILESTONE 4 • PRODUCTION
            </span>
          </div>
        </header>

        <main className="mx-auto w-full max-w-5xl flex-1 px-6 py-8">
          {activeTab === "overview" && (
            <div className="space-y-6">
              <div>
                <h2 className="text-2xl font-semibold text-slate-900">
                  Overview
                </h2>
                <p className="mt-1 text-sm text-slate-600">
                  Check a URL before opening it or sharing information.
                </p>
              </div>

              {renderUrlForm(true)}

              {overviewError && (
                <div
                  role="alert"
                  className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-900"
                >
                  <span className="font-semibold">Backend unavailable:</span>{" "}
                  {overviewError}. Verify the backend API service is running and reachable, then refresh.
                </div>
              )}

              {/* Live Summary Cards */}
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                <div className="rounded-lg border border-slate-200 bg-white p-5">
                  <div className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                    Scans today
                  </div>
                  <div className="mt-3 flex items-baseline justify-between">
                    <span className="text-3xl font-bold text-slate-900">
                      {overview ? overview.scans_today : "—"}
                    </span>
                    <span className="text-xs text-slate-500">
                      Total: {overview ? overview.total_scans : "—"}
                    </span>
                  </div>
                </div>

                <div className="rounded-lg border border-slate-200 bg-white p-5">
                  <div className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                    High risk
                  </div>
                  <div className="mt-3 flex items-baseline justify-between">
                    <span className="text-3xl font-bold text-slate-900">
                      {overview ? overview.high_risk_count : "—"}
                    </span>
                    <span className="text-xs text-slate-500">
                      Score &ge; 50
                    </span>
                  </div>
                </div>

                <div className="rounded-lg border border-slate-200 bg-white p-5">
                  <div className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                    Lookups failed
                  </div>
                  <div className="mt-3 flex items-baseline justify-between">
                    <span className="text-3xl font-bold text-slate-900">
                      {overview ? overview.lookups_failed_count : "—"}
                    </span>
                    <span className="text-xs text-slate-500">
                      Provider unavailable
                    </span>
                  </div>
                </div>
              </div>

              {/* Recent Scans */}
              <section className="rounded-lg border border-slate-200 bg-white p-6">
                <div className="flex items-center justify-between">
                  <h3 className="text-base font-semibold text-slate-900">
                    Recent scans
                  </h3>
                  <button
                    type="button"
                    onClick={() => setActiveTab("history")}
                    className="text-xs font-semibold uppercase tracking-wide text-blue-700 hover:underline"
                  >
                    View history
                  </button>
                </div>

                {overview && overview.recent_scans.length > 0 ? (
                  <div className="mt-4 overflow-x-auto">
                    <table className="w-full border-collapse text-left text-sm">
                      <thead>
                        <tr className="border-b border-slate-200 text-xs font-semibold uppercase tracking-wide text-slate-500">
                          <th className="py-2.5 pr-4">URL / Host</th>
                          <th className="py-2.5 pr-4">Checked</th>
                          <th className="py-2.5 pr-4">Risk</th>
                          <th className="py-2.5 text-right">Status</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {overview.recent_scans.slice(0, 5).map((item) => {
                          const badge = riskStatusBadge(item.risk_score);
                          return (
                            <tr
                              key={item.scan_id}
                              onClick={() => void handleOpenStoredScan(item.scan_id)}
                              className="cursor-pointer hover:bg-slate-50"
                            >
                              <td className="py-3 pr-4 font-mono text-xs text-slate-900">
                                {item.hostname || item.submitted_url}
                              </td>
                              <td className="py-3 pr-4 text-xs text-slate-500">
                                {new Date(item.scanned_at).toLocaleString()}
                              </td>
                              <td className="py-3 pr-4 font-mono text-xs font-semibold text-slate-800">
                                {item.risk_score} / 100
                              </td>
                              <td className="py-3 text-right">
                                <span
                                  className={`inline-block rounded border px-2 py-0.5 text-xs font-medium ${badge.classes}`}
                                >
                                  {badge.label}
                                </span>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="mt-4 text-sm text-slate-500">
                    No live scans recorded yet. Submit a URL above to inspect it
                    and record your first result.
                  </p>
                )}
              </section>
            </div>
          )}

          {activeTab === "new-scan" && (
            <div className="space-y-6">
              <div>
                <h2 className="text-2xl font-semibold text-slate-900">
                  New scan
                </h2>
                <p className="mt-1 text-sm text-slate-600">
                  Submit a URL for explainable lexical, domain, and redirect
                  inspection.
                </p>
              </div>

              {renderUrlForm(false)}

              {activeResult ? (
                <ScanResultView result={activeResult} />
              ) : (
                <div className="rounded-lg border border-dashed border-slate-300 bg-white p-8 text-center text-sm text-slate-500">
                  Submit a URL above or select a scan from Overview / Scan
                  history to inspect its detection findings.
                </div>
              )}
            </div>
          )}

          {activeTab === "batch" && (
            <div className="space-y-6">
              <div>
                <h2 className="text-2xl font-semibold text-slate-900">
                  Batch URL scan
                </h2>
                <p className="mt-1 text-sm text-slate-600">
                  Analyse up to 20 URLs concurrently with isolated validation
                  and shared domain-intelligence caching.
                </p>
              </div>

              <form
                onSubmit={handleBatchSubmit}
                className="rounded-lg border border-slate-200 bg-white p-6"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label
                    htmlFor="batch-url-textarea"
                    className="text-sm font-medium text-slate-900"
                  >
                    URLs to analyse (one per line, max 20)
                  </label>
                  <button
                    type="button"
                    onClick={() => {
                      setBatchInput(SAMPLE_BATCH_URLS);
                      setBatchState("idle");
                      setBatchFeedback(null);
                    }}
                    className="text-xs font-semibold text-blue-700 hover:underline"
                  >
                    Load simulation sample
                  </button>
                </div>

                <textarea
                  id="batch-url-textarea"
                  rows={6}
                  value={batchInput}
                  onChange={(e) => {
                    setBatchInput(e.target.value);
                    if (batchState === "validating" || batchState === "error") {
                      setBatchState("idle");
                      setBatchFeedback(null);
                    }
                  }}
                  placeholder={"https://example.com/\nhttp://paypa1.com/login"}
                  disabled={batchState === "analysing"}
                  className="mt-2 w-full rounded-md border border-slate-300 bg-white px-3.5 py-2.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20 disabled:bg-slate-100"
                />

                <div className="mt-3 flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                  <label className="inline-flex items-center gap-2 text-xs text-slate-700">
                    <input
                      type="checkbox"
                      checked={batchCheckRedirects}
                      onChange={(e) => setBatchCheckRedirects(e.target.checked)}
                      className="h-3.5 w-3.5 rounded border-slate-300 text-blue-700 focus:ring-blue-600"
                    />
                    Run bounded SSRF-safe redirect checks
                  </label>

                  <button
                    type="submit"
                    disabled={batchState === "analysing"}
                    className="rounded-md bg-blue-700 px-5 py-2 text-sm font-semibold text-white transition hover:bg-blue-800 disabled:cursor-not-allowed disabled:bg-blue-400"
                  >
                    {batchState === "analysing" ? "Running batch..." : "Run batch scan"}
                  </button>
                </div>

                {batchState === "validating" && batchFeedback && (
                  <div
                    role="alert"
                    className="mt-4 rounded-md border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-sm text-amber-900"
                  >
                    <span className="font-semibold">Invalid batch:</span>{" "}
                    {batchFeedback}
                  </div>
                )}

                {batchState === "error" && batchFeedback && (
                  <div
                    role="alert"
                    className="mt-4 rounded-md border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-900"
                  >
                    <span className="font-semibold">Batch failed:</span>{" "}
                    {batchFeedback}
                  </div>
                )}
              </form>

              {batchResult && (
                <section className="rounded-lg border border-slate-200 bg-white p-6">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-base font-semibold text-slate-900">
                      Batch summary
                    </h3>
                    <div className="flex items-center gap-3 text-xs text-slate-600">
                      <span>Total: {batchResult.total_submitted}</span>
                      <span className="text-emerald-700">
                        Succeeded: {batchResult.succeeded_count}
                      </span>
                      {batchResult.failed_count > 0 && (
                        <span className="text-amber-700">
                          Invalid: {batchResult.failed_count}
                        </span>
                      )}
                      <span className="font-mono">
                        {batchResult.total_duration_ms.toFixed(1)} ms
                      </span>
                    </div>
                  </div>

                  <div className="mt-4 overflow-x-auto">
                    <table className="w-full border-collapse text-left text-sm">
                      <thead>
                        <tr className="border-b border-slate-200 text-xs font-semibold uppercase tracking-wide text-slate-500">
                          <th className="py-2.5 pr-4">Submitted URL</th>
                          <th className="py-2.5 pr-4">Outcome</th>
                          <th className="py-2.5 pr-4">Score</th>
                          <th className="py-2.5 text-right">Action</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {batchResult.items.map((item, idx) => {
                          if (!item.ok || !item.result) {
                            return (
                              <tr key={`${item.submitted_url}-${idx}`}>
                                <td className="max-w-xs truncate py-3 pr-4 font-mono text-xs text-slate-800">
                                  {item.submitted_url}
                                </td>
                                <td className="py-3 pr-4 text-xs text-red-700">
                                  {item.error ?? "Validation failed"}
                                </td>
                                <td className="py-3 pr-4 text-xs text-slate-400">
                                  —
                                </td>
                                <td className="py-3 text-right text-xs text-slate-400">
                                  Rejected
                                </td>
                              </tr>
                            );
                          }
                          const badge = riskStatusBadge(item.result.risk_score);
                          return (
                            <tr key={item.result.scan_id}>
                              <td className="max-w-xs truncate py-3 pr-4 font-mono text-xs text-slate-900">
                                {item.submitted_url}
                              </td>
                              <td className="py-3 pr-4">
                                <span
                                  className={`inline-block rounded border px-2 py-0.5 text-xs font-medium ${badge.classes}`}
                                >
                                  {item.result.risk_level}
                                </span>
                              </td>
                              <td className="py-3 pr-4 font-mono text-xs font-semibold text-slate-800">
                                {item.result.risk_score} / 100
                              </td>
                              <td className="py-3 text-right">
                                <button
                                  type="button"
                                  onClick={() => {
                                    setActiveResult(item.result);
                                    setActiveTab("new-scan");
                                  }}
                                  className="text-xs font-semibold text-blue-700 hover:underline"
                                >
                                  Inspect
                                </button>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </section>
              )}
            </div>
          )}

          {activeTab === "history" && (
            <div className="space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-2xl font-semibold text-slate-900">
                    Scan history
                  </h2>
                  <p className="mt-1 text-sm text-slate-600">
                    Stored URL assessments from the local SQLite database. Search,
                    filter, inspect, or delete scan records.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() =>
                    void refreshDashboardData({
                      q: historySearch,
                      riskLevel: historyRiskFilter,
                    })
                  }
                  className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  Refresh
                </button>
              </div>

              <form
                onSubmit={handleHistoryFilterSubmit}
                className="flex flex-col gap-3 rounded-lg border border-slate-200 bg-white p-4 sm:flex-row sm:items-center"
              >
                <input
                  type="text"
                  value={historySearch}
                  onChange={(e) => setHistorySearch(e.target.value)}
                  placeholder="Filter by URL or hostname..."
                  aria-label="Filter by URL or hostname"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none"
                />
                <select
                  value={historyRiskFilter}
                  onChange={(e) => {
                    const nextVal = e.target.value;
                    setHistoryRiskFilter(nextVal);
                    void refreshDashboardData({
                      q: historySearch,
                      riskLevel: nextVal,
                    });
                  }}
                  aria-label="Filter by risk level"
                  className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-800 focus:border-blue-600 focus:outline-none"
                >
                  <option value="">All risk levels</option>
                  <option value="Low observed risk">Low observed risk</option>
                  <option value="Moderate observed risk">Moderate observed risk</option>
                  <option value="High observed risk">High observed risk</option>
                  <option value="Very high observed risk">Very high observed risk</option>
                </select>
                <button
                  type="submit"
                  className="shrink-0 rounded-md bg-slate-900 px-4 py-1.5 text-xs font-semibold text-white hover:bg-slate-800"
                >
                  Apply
                </button>
              </form>

              <div className="rounded-lg border border-slate-200 bg-white p-6">
                {displayedHistory && displayedHistory.recent_scans.length > 0 ? (
                  <div className="overflow-x-auto">
                    <table className="w-full border-collapse text-left text-sm">
                      <thead>
                        <tr className="border-b border-slate-200 text-xs font-semibold uppercase tracking-wide text-slate-500">
                          <th className="py-2.5 pr-4">Submitted URL</th>
                          <th className="py-2.5 pr-4">Risk score</th>
                          <th className="py-2.5 pr-4">Lookup</th>
                          <th className="py-2.5 pr-4">Scanned at</th>
                          <th className="py-2.5 text-right">Actions</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {displayedHistory.recent_scans.map((item) => {
                          const badge = riskStatusBadge(item.risk_score);
                          return (
                            <tr key={item.scan_id}>
                              <td className="max-w-xs truncate py-3 pr-4 font-mono text-xs text-slate-900">
                                {item.submitted_url}
                              </td>
                              <td className="py-3 pr-4">
                                <span
                                  className={`inline-block rounded border px-2 py-0.5 text-xs font-medium ${badge.classes}`}
                                >
                                  {item.risk_score}/100 ({badge.label})
                                </span>
                              </td>
                              <td className="py-3 pr-4 text-xs text-slate-600">
                                {item.lookup_status}
                              </td>
                              <td className="py-3 pr-4 text-xs text-slate-500">
                                {new Date(item.scanned_at).toLocaleString()}
                              </td>
                              <td className="py-3 text-right">
                                <div className="inline-flex items-center gap-3">
                                  <button
                                    type="button"
                                    onClick={() =>
                                      void handleOpenStoredScan(item.scan_id)
                                    }
                                    className="text-xs font-semibold text-blue-700 hover:underline"
                                  >
                                    View
                                  </button>
                                  <button
                                    type="button"
                                    disabled={deletingScanId === item.scan_id}
                                    onClick={() => void handleDeleteScan(item.scan_id)}
                                    className="text-xs font-medium text-red-700 hover:underline disabled:text-slate-400"
                                  >
                                    {deletingScanId === item.scan_id
                                      ? "Deleting..."
                                      : "Delete"}
                                  </button>
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="text-sm text-slate-500">
                    No matching stored scans found.
                  </p>
                )}
              </div>
            </div>
          )}

          {activeTab === "about" && (
            <div className="space-y-5">
              <div>
                <h2 className="text-2xl font-semibold text-slate-900">About</h2>
                <p className="mt-1 text-sm text-slate-600">
                  Scope, scoring bands, security hardening, and system limitations
                  for the Phishing URL Detection System.
                </p>
              </div>

              <section className="rounded-lg border border-slate-200 bg-white p-6 space-y-3 text-sm text-slate-700">
                <h3 className="text-base font-semibold text-slate-900">
                  Decision-support scope
                </h3>
                <p>
                  LINKCHECK evaluates a submitted URL across five transparent
                  signal groups: typosquatting similarity (0–25), domain
                  registration age (0–20), IDN/punycode presentation (0–20),
                  bounded redirect behaviour (0–20), and lexical/URL structure
                  (0–15).
                </p>
                <p>
                  Missing WHOIS/RDAP or DNS data contributes 0 points and is
                  explicitly marked as <code className="font-mono">unavailable</code>{" "}
                  rather than being treated as proof of safety or risk.
                </p>
              </section>

              <section className="rounded-lg border border-slate-200 bg-white p-6">
                <h3 className="text-base font-semibold text-slate-900">
                  Score bands
                </h3>
                <div className="mt-3 overflow-x-auto">
                  <table className="w-full border-collapse text-left text-sm">
                    <thead>
                      <tr className="border-b border-slate-200 text-xs font-semibold uppercase tracking-wide text-slate-500">
                        <th className="py-2 pr-4">Range</th>
                        <th className="py-2 pr-4">Label</th>
                        <th className="py-2">Advisory guidance</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 text-xs text-slate-700">
                      <tr>
                        <td className="py-2.5 pr-4 font-mono">0–24</td>
                        <td className="py-2.5 pr-4 font-medium">Low observed risk</td>
                        <td className="py-2.5">Continue verifying destination before sharing info.</td>
                      </tr>
                      <tr>
                        <td className="py-2.5 pr-4 font-mono">25–49</td>
                        <td className="py-2.5 pr-4 font-medium">Moderate observed risk</td>
                        <td className="py-2.5">Review indicators and confirm via a trusted source.</td>
                      </tr>
                      <tr>
                        <td className="py-2.5 pr-4 font-mono">50–74</td>
                        <td className="py-2.5 pr-4 font-medium">High observed risk</td>
                        <td className="py-2.5">Avoid entering credentials until independently verified.</td>
                      </tr>
                      <tr>
                        <td className="py-2.5 pr-4 font-mono">75–100</td>
                        <td className="py-2.5 pr-4 font-medium">Very high observed risk</td>
                        <td className="py-2.5">Do not proceed unless verified through a trusted channel.</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </section>

              {health && (
                <section className="rounded-lg border border-slate-200 bg-white p-6 text-xs text-slate-600 space-y-1.5">
                  <div>
                    <span className="font-semibold text-slate-800">Service:</span>{" "}
                    {health.service} (v{health.version})
                  </div>
                  <div>
                    <span className="font-semibold text-slate-800">
                      Feature flags &amp; hardening:
                    </span>{" "}
                    Redirect inspection{" "}
                    {health.redirect_inspection_enabled ? "enabled" : "disabled"} •
                    External lookups{" "}
                    {health.external_lookups_enabled ? "enabled" : "disabled"} •
                    SQLite WAL persistence{" "}
                    {health.persistence_enabled ? "enabled" : "disabled"} •
                    Rate limiting{" "}
                    {health.rate_limit_enabled ? "enabled" : "disabled"} •
                    Domain TTL cache{" "}
                    {health.cache_enabled
                      ? `enabled (${health.cache_entries ?? 0} cached)`
                      : "disabled"}
                  </div>
                </section>
              )}
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
