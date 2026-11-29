import { cn } from "@/lib/utils";

export function RiskPill({ score, category }: { score: number | null; category: string | null }) {
  if (score === null) return <span className="text-xs text-muted">—</span>;
  const tone = { critical: "text-sev-critical", high: "text-sev-high", medium: "text-sev-medium", low: "text-sev-low" }[category ?? ""] ?? "text-muted";
  return (
    <span className={cn("inline-flex items-center gap-2", tone)} title={`Risk ${score}/100 (${category})`}>
      <span className="h-1.5 w-12 overflow-hidden rounded bg-surface-2"><span className="block h-full rounded bg-current opacity-80" style={{ width: `${score}%`, color: "inherit" }} /></span>
      <span className="text-xs font-semibold tabular-nums">{Math.round(score)}</span>
    </span>
  );
}
