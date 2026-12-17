export type SignalStatus = "observed" | "unavailable" | "not_checked" | "clear";

export type RiskLevel =
  | "Low observed risk"
  | "Moderate observed risk"
  | "High observed risk"
  | "Very high observed risk";

export type LookupStatus = "available" | "partial" | "unavailable";
export type RedirectStatus = "ok" | "suspicious" | "blocked" | "error" | "not_checked";

export interface SignalItem {
  name: string;
  category: string;
  status: SignalStatus;
  points: number;
  max_points: number;
  explanation: string;
  evidence?: Record<string, unknown> | null;
}

export interface LexicalFeatures {
  url_length: number;
  hostname_length: number;
  subdomain_count: number;
  path_depth: number;
  query_param_count: number;
  scheme: string;
  port: number | null;
  is_ip_literal: boolean;
  has_userinfo: boolean;
  repeated_hyphens: boolean;
  percent_encoded_count: number;
  has_punycode: boolean;
  suspicious_keywords: string[];
  is_non_standard_port: boolean;
}

export interface DomainIntelSummary {
  hostname: string;
  registrable_domain: string | null;
  creation_date: string | null;
  age_days: number | null;
  registrar: string | null;
  dns_records: Record<string, string[]>;
  lookup_status: LookupStatus;
  provider: string;
  cache_hit?: boolean;
}

export interface RedirectHop {
  hop_number: number;
  source_url: string;
  destination_url: string;
  status_code: number;
  observed_at: string;
}

export interface RedirectSummary {
  checked: boolean;
  status: RedirectStatus;
  final_url: string | null;
  hop_count: number;
  destination_mismatch: boolean;
  hops: RedirectHop[];
  note: string | null;
}

export interface AnalyzeResponse {
  scan_id: string;
  submitted_url: string;
  normalised_url: string;
  risk_score: number;
  risk_level: RiskLevel;
  recommended_action: string;
  summary: string;
  signals: SignalItem[];
  lexical_features: LexicalFeatures;
  domain: DomainIntelSummary;
  redirects: RedirectSummary;
  limitations: string[];
  status: "completed" | "partial";
  scanned_at: string;
  analysis_duration_ms?: number | null;
}

export interface BatchAnalyzeItemResult {
  submitted_url: string;
  ok: boolean;
  result: AnalyzeResponse | null;
  error: string | null;
}

export interface BatchAnalyzeResponse {
  total_submitted: number;
  succeeded_count: number;
  failed_count: number;
  total_duration_ms: number;
  items: BatchAnalyzeItemResult[];
}

export interface ScanListItem {
  scan_id: string;
  submitted_url: string;
  normalised_url: string;
  hostname: string;
  risk_score: number;
  risk_level: RiskLevel;
  status: "completed" | "partial";
  lookup_status: LookupStatus;
  scanned_at: string;
}

export interface ScanOverviewResponse {
  scans_today: number;
  high_risk_count: number;
  lookups_failed_count: number;
  total_scans: number;
  recent_scans: ScanListItem[];
}

export interface HealthResponse {
  status: "ok";
  service: string;
  version: string;
  redirect_inspection_enabled: boolean;
  external_lookups_enabled: boolean;
  persistence_enabled: boolean;
  rate_limit_enabled?: boolean;
  cache_enabled?: boolean;
  cache_entries?: number;
}

export interface DeleteScanResponse {
  deleted: boolean;
  scan_id: string;
}
