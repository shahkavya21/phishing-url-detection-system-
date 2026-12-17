"use client";

import type { AnalyzeResponse, SignalItem } from "../types/scan";
import { getRiskAppearance, ScoreRing } from "./ScoreRing";

function formatSignalStatusBadge(signal: SignalItem) {
  switch (signal.status) {
    case "observed":
      return "bg-amber-50 text-amber-800 border-amber-200";
    case "unavailable":
      return "bg-slate-100 text-slate-700 border-slate-300";
    case "not_checked":
      return "bg-slate-100 text-slate-600 border-slate-200";
    case "clear":
      return "bg-emerald-50 text-emerald-800 border-emerald-200";
  }
}

function formatTimestamp(iso: string): string {
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export function ScanResultView({ result }: { result: AnalyzeResponse }) {
  const appearance = getRiskAppearance(result.risk_level);
  const dnsTypes = Object.keys(result.domain.dns_records);

  function handleExportJson() {
    const blob = new Blob([JSON.stringify(result, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `linkcheck-scan-${result.scan_id.slice(0, 8)}.json`;
    link.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-xl font-semibold text-slate-900">Scan result</h2>
          <p className="mt-1 break-all text-sm text-slate-600">
            Submitted URL:{" "}
            <span className="font-mono text-slate-800">
              {result.submitted_url}
            </span>
          </p>
          {result.normalised_url !== result.submitted_url && (
            <p className="mt-0.5 break-all text-xs text-slate-500">
              Normalised:{" "}
              <span className="font-mono">{result.normalised_url}</span>
            </p>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
          {typeof result.analysis_duration_ms === "number" && (
            <span className="rounded border border-slate-200 bg-white px-2 py-0.5 font-mono text-slate-600">
              {result.analysis_duration_ms.toFixed(1)} ms
            </span>
          )}
          {result.domain.cache_hit && (
            <span className="rounded border border-emerald-200 bg-emerald-50 px-2 py-0.5 font-medium text-emerald-700">
              Cache hit
            </span>
          )}
          <span>Scanned: {formatTimestamp(result.scanned_at)}</span>
          <button
            type="button"
            onClick={handleExportJson}
            className="rounded border border-slate-300 bg-white px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-50"
          >
            Export JSON
          </button>
        </div>
      </div>

      {result.status === "partial" && (
        <div
          role="status"
          className="rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900"
        >
          <span className="font-semibold">Partial result:</span> Some external
          intelligence checks were unavailable or not run. Missing data adds 0
          risk points and is not treated as proof of safety.
        </div>
      )}

      {/* Score Summary Card */}
      <section className="rounded-lg border border-slate-200 bg-white p-6">
        <div className="flex flex-col gap-5 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-6">
            <ScoreRing
              score={result.risk_score}
              riskLevel={result.risk_level}
            />
            <div>
              <div
                className={`text-sm font-bold uppercase tracking-wide ${appearance.headingText}`}
              >
                {result.risk_level}
              </div>
              <p className="mt-1 text-sm text-slate-700">{result.summary}</p>
              <p className="mt-2 text-xs text-slate-500">
                This score is advisory, not proof of malicious activity.
              </p>
            </div>
          </div>

          <span
            className={`inline-flex shrink-0 items-center self-start rounded-md border px-3 py-1.5 text-xs font-semibold tracking-wide sm:self-center ${appearance.badgeBg} ${appearance.badgeText}`}
          >
            {appearance.actionTag}
          </span>
        </div>
      </section>

      {/* Detection Findings Table */}
      <section className="rounded-lg border border-slate-200 bg-white p-6">
        <h3 className="text-base font-semibold text-slate-900">
          Detection findings
        </h3>
        <div className="mt-4 overflow-x-auto">
          <table className="w-full border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 text-xs font-semibold uppercase tracking-wide text-slate-500">
                <th className="py-2.5 pr-4">Signal</th>
                <th className="py-2.5 pr-4">Observation</th>
                <th className="py-2.5 pr-4">Status</th>
                <th className="py-2.5 text-right">Points</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {result.signals.map((sig) => (
                <tr key={sig.name} className="align-top">
                  <td className="py-3 pr-4 font-medium text-slate-900">
                    {sig.category}
                  </td>
                  <td className="py-3 pr-4 text-slate-600">
                    {sig.explanation}
                  </td>
                  <td className="py-3 pr-4">
                    <span
                      className={`inline-block rounded border px-2 py-0.5 text-xs font-medium ${formatSignalStatusBadge(
                        sig
                      )}`}
                    >
                      {sig.status.replace("_", " ")}
                    </span>
                  </td>
                  <td className="py-3 text-right font-mono font-semibold text-slate-800">
                    {sig.points > 0 ? `+${sig.points}` : "0"}
                    <span className="text-xs font-normal text-slate-400">
                      /{sig.max_points}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Recommended Action + Lookup Status */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <section className="rounded-lg border border-slate-200 bg-blue-50/60 p-5">
          <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            Recommended action
          </h4>
          <p className="mt-2 text-sm leading-relaxed text-slate-800">
            {result.recommended_action}
          </p>
        </section>

        <section className="rounded-lg border border-slate-200 bg-slate-50 p-5">
          <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            Lookup status
          </h4>
          <dl className="mt-2 space-y-1.5 text-sm text-slate-700">
            <div className="flex justify-between gap-2">
              <dt className="text-slate-500">WHOIS / RDAP:</dt>
              <dd className="font-medium text-slate-900">
                {result.domain.lookup_status}
                {result.domain.age_days !== null
                  ? ` (${result.domain.age_days} days old)`
                  : ""}
              </dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-500">DNS records:</dt>
              <dd className="font-medium text-slate-900">
                {dnsTypes.length > 0 ? dnsTypes.join(", ") : "unavailable"}
              </dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-500">Redirect check:</dt>
              <dd className="font-medium text-slate-900">
                {result.redirects.checked
                  ? `${result.redirects.status} (${result.redirects.hop_count} hop${
                      result.redirects.hop_count === 1 ? "" : "s"
                    })`
                  : result.redirects.status === "blocked"
                  ? "blocked by SSRF guardrail"
                  : "not run"}
              </dd>
            </div>
          </dl>
        </section>
      </div>

      {/* Technical Evidence & Limitations */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <section className="rounded-lg border border-slate-200 bg-white p-5">
          <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            Extracted URL & domain metadata
          </h4>
          <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
            <div>
              <dt className="text-slate-500">URL length</dt>
              <dd className="font-mono font-medium text-slate-900">
                {result.lexical_features.url_length} chars
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Host length / subdomains</dt>
              <dd className="font-mono font-medium text-slate-900">
                {result.lexical_features.hostname_length} chars /{" "}
                {result.lexical_features.subdomain_count}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Registrable domain</dt>
              <dd className="font-mono font-medium text-slate-900">
                {result.domain.registrable_domain ?? "IP literal"}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Registrar</dt>
              <dd className="font-medium text-slate-900">
                {result.domain.registrar ?? "unavailable"}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Scheme / IP literal</dt>
              <dd className="font-mono font-medium text-slate-900">
                {result.lexical_features.scheme.toUpperCase()} /{" "}
                {result.lexical_features.is_ip_literal ? "yes" : "no"}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Punycode label</dt>
              <dd className="font-mono font-medium text-slate-900">
                {result.lexical_features.has_punycode ? "yes" : "no"}
              </dd>
            </div>
          </dl>
        </section>

        <section className="rounded-lg border border-slate-200 bg-white p-5">
          <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            Redirects & limitations
          </h4>
          {result.redirects.hops.length > 0 && (
            <ol className="mt-2 space-y-1 text-xs text-slate-700">
              {result.redirects.hops.map((hop) => (
                <li key={hop.hop_number} className="break-all font-mono">
                  #{hop.hop_number} [{hop.status_code}] → {hop.destination_url}
                </li>
              ))}
            </ol>
          )}
          {result.limitations.length > 0 ? (
            <ul className="mt-2 list-disc space-y-1 pl-4 text-xs text-slate-600">
              {result.limitations.map((item, idx) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
          ) : (
            <p className="mt-2 text-xs text-slate-500">
              All configured checks completed without missing external data.
            </p>
          )}
        </section>
      </div>
    </div>
  );
}
