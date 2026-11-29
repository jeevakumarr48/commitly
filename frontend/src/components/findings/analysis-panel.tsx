import type { Analysis } from "@/lib/api";
import { formatDate } from "@/lib/utils";
import { Badge } from "../ui/badge";

const SECTIONS: [keyof Analysis["output"], string][] = [
  ["explanation", "What it is"], ["why_it_matters", "Why it matters"], ["exploitation_scenario", "How it could be exploited"],
  ["severity_justification", "Severity justification"], ["remediation", "Remediation"], ["secure_coding_recommendation", "Secure coding"],
];

/** All model/text output is rendered as plain text (React escapes it); never as HTML. */
export function AnalysisPanel({ a }: { a: Analysis }) {
  return (
    <div className="space-y-4 text-sm">
      <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
        <Badge tone={a.provider === "claude" ? "demo" : "neutral"}>{a.provider === "claude" ? `Claude · ${a.model}` : "Rule-based engine"}</Badge>
        <span>Confidence {Math.round(a.confidence * 100)}%</span><span>· {formatDate(a.created_at)}</span>
      </div>
      {SECTIONS.map(([k, label]) => (
        <div key={k}><p className="text-[11px] font-semibold uppercase tracking-wider text-muted">{label}</p>
          <p className="mt-1 whitespace-pre-wrap leading-relaxed">{a.output[k] as string}</p></div>))}
      <div className="grid gap-4 md:grid-cols-2">
        <div><p className="text-[11px] font-semibold uppercase tracking-wider text-muted">Evidence used</p>
          <ul className="mt-1 list-disc space-y-1 pl-4 text-xs">{a.output.evidence.map((e) => <li key={e}>{e}</li>)}</ul></div>
        {a.output.limitations.length > 0 && <div><p className="text-[11px] font-semibold uppercase tracking-wider text-muted">Limitations</p>
          <ul className="mt-1 list-disc space-y-1 pl-4 text-xs text-sev-medium">{a.output.limitations.map((e) => <li key={e}>{e}</li>)}</ul></div>}
      </div>
    </div>
  );
}
