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
