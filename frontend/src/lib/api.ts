export const API_URL = (process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000").replace(/\/$/, "");

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function parseError(res: Response): Promise<ApiError> {
  let msg = `${res.status} ${res.statusText}`;
  try {
    const body = await res.json();
    if (typeof body.detail === "string") msg = body.detail;
    else if (Array.isArray(body.detail)) msg = body.detail.map((d: { msg: string }) => d.msg).join("; ");
  } catch {
    /* non-JSON error body */
  }
  return new ApiError(res.status, msg);
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const isForm = init?.body instanceof FormData;
  const res = await fetch(`${API_URL}${path}`, {
    ...init,
    headers: isForm ? init?.headers : { "Content-Type": "application/json", ...init?.headers },
  });
  if (!res.ok) throw await parseError(res);
  if (res.status === 204) return undefined as T;
  return res.json() as Promise<T>;
}

/** SWR fetcher */
export const fetcher = <T,>(path: string) => api<T>(path);

export type Page<T> = { items: T[]; total: number; page: number; page_size: number };

export type Repository = {
  id: string;
  name: string;
  source_type: "github" | "git_url" | "zip";
  url: string | null;
  default_branch: string;
  business_criticality: "low" | "medium" | "high" | "critical";
  internet_facing: boolean;
  is_demo: boolean;
  security_score: number | null;
  release_status: "ready" | "warnings" | "blocked" | null;
  last_scan_at: string | null;
  created_at: string;
};

export type AuditLog = {
  id: string;
  created_at: string;
  actor: string;
  action: string;
  entity_type: string;
  entity_id: string | null;
  repository_id: string | null;
  details: Record<string, unknown> | null;
};

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type Overview = {
  repositories: number;
  findings_total: number;
  open_by_severity: Record<Severity, number>;
  open_by_category: Record<string, number>;
  status_counts: { open: number; resolved: number; accepted: number; false_positive: number };
  security_debt: number;
  mean_time_to_remediate_hours: number | null;
  average_security_score: number | null;
  release_status_counts: Record<string, number>;
  average_readiness_score: number | null;
  last_scan: { id: string; status: string; repository_id: string; created_at: string } | null;
  scanner_status: { scanner: string; status: string; findings: number; duration_ms: number | null }[];
  recent_events: Omit<AuditLog, "details">[];
  demo_data_present: boolean;
  demo_mode: boolean;
};

export type ScannerExecution = {
  id: string;
  scanner: string;
  scanner_version: string | null;
  status: "pending" | "running" | "succeeded" | "failed" | "unavailable" | "timeout" | "skipped";
  duration_ms: number | null;
  findings_count: number;
  error: string | null;
};

export type Scan = {
  id: string;
  repository_id: string;
  status: "queued" | "running" | "completed" | "partial" | "failed";
  trigger: string;
  commit_sha: string | null;
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
  summary: Record<string, unknown> | null;
  created_at: string;
};

export type ScanDetail = Scan & { executions: ScannerExecution[] };

export type ScannerInfo = {
  name: string;
  description: string;
  enabled: boolean;
  available: boolean;
  version: string | null;
  install_hint: string | null;
};

export const isActive = (s?: { status: string }) => !!s && (s.status === "queued" || s.status === "running");

export type FindingStatus = "open" | "resolved" | "accepted" | "false_positive";

export type Finding = {
  id: string;
  repository_id: string;
  scanners: string[];
  rule_id: string;
  category: string;
  severity: Severity;
  title: string;
  file_path: string | null;
  line: number | null;
  cwe: string[] | null;
  cve: string | null;
  package_name: string | null;
  package_version: string | null;
  fixed_version: string | null;
  status: FindingStatus;
  risk_score: number | null;
  risk_category: string | null;
  occurrences: number;
  first_seen_at: string;
  last_seen_at: string;
  resolved_at: string | null;
  is_demo: boolean;
};

export type RiskFactor = { factor: string; delta: number; kind: "evidence" | "context" | "inferred"; detail: string };

export type Analysis = {
  id: string;
  provider: string;
  model: string | null;
  confidence: number;
  created_at: string;
  output: {
    explanation: string; why_it_matters: string; exploitation_scenario: string; severity_justification: string;
    remediation: string; secure_coding_recommendation: string; confidence: number; evidence: string[]; limitations: string[];
  };
};

export type Patch = {
  id: string;
  finding_id: string;
  provider: string;
  summary: string;
  explanation: string | null;
  diff: string | null;
  before_code: string | null;
  after_code: string | null;
  side_effects: string[] | null;
  validation_requirements: string[] | null;
  confidence: number;
  confidence_factors: Record<string, string> | null;
  approval_status: "pending" | "approved" | "rejected";
  created_at: string;
  validations: { check: string; result: "pass" | "fail" | "skipped"; details: string | null }[];
};

export type FindingDetail = Finding & {
  description: string | null;
  snippet: string | null;
  end_line: number | null;
  risk_factors: (RiskFactor | { evidence: Record<string, unknown> })[] | null;
  first_scan_id: string | null;
  last_scan_id: string | null;
  priority: { priority: string; category: string; action: string } | null;
  analyses: Analysis[];
  patches: Patch[];
};

export type Policy = {
  id: string; key: string; name: string; description: string | null; rule_type: string;
  params: Record<string, unknown>; action: "block" | "warn" | "require_approval"; enabled: boolean; version: number; updated_at: string;
};

export type ReleaseEvaluation = {
  id: string; repository_id: string; scan_id: string | null; status: "ready" | "warnings" | "blocked"; readiness_score: number;
  reasons: { type: "blocking" | "approval_required" | "warning"; text: string }[]; is_simulation: boolean; created_at: string;
  decisions: { policy_key: string; policy_version: number; result: string; reason: string; evidence: Record<string, unknown>; finding_ids: string[] }[];
};

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
export const CATEGORIES = ["sast", "secret", "dependency", "iac", "container"] as const;
