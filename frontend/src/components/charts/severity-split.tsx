import type { Severity } from "@/lib/api";

const ROWS: { key: Severity; label: string; bar: string }[] = [
  { key: "critical", label: "Critical", bar: "bg-sev-critical" },
  { key: "high", label: "High", bar: "bg-sev-high" },
  { key: "medium", label: "Medium", bar: "bg-sev-medium" },
  { key: "low", label: "Low", bar: "bg-sev-low" },
];

/** Compact severity summary: one stacked bar plus the four counts. Colours are a status scale, so every count is labelled. */
export function SeveritySplit({ data }: { data: Record<Severity, number> }) {
  const total = ROWS.reduce((n, r) => n + (data[r.key] ?? 0), 0);
  return (
    <div>
      <div className="flex h-3 gap-0.5 overflow-hidden rounded-full bg-border" role="img"
        aria-label={ROWS.map((r) => `${r.label}: ${data[r.key] ?? 0}`).join(", ")}>
        {total > 0 && ROWS.map((r) => (data[r.key] ?? 0) > 0 && <span key={r.key} className={r.bar} style={{ flexGrow: data[r.key] }} />)}
      </div>
      <dl className="mt-5 grid grid-cols-2 gap-x-4 gap-y-4">
        {ROWS.map((r) => (
          <div key={r.key}>
            <dt className="flex items-center gap-1.5 text-xs text-muted"><span className={`size-2 rounded-sm ${r.bar}`} />{r.label}</dt>
            <dd className="mt-0.5 text-2xl font-bold tabular-nums">{data[r.key] ?? 0}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}
