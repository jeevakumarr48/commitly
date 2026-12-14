import { Card } from "./ui/card";
import { cn } from "@/lib/utils";

/** One KPI: label, big number, optional unit, a progress bar (0..1) or a one-line hint. */
export function Stat({ label, value, unit, hint, tone, progress, barTone }: {
  label: string; value: React.ReactNode; unit?: string; hint?: string; tone?: "critical" | "good" | "warn";
  progress?: number | null; barTone?: "critical" | "high" | "good" | "accent";
}) {
  return (
    <Card className="p-5">
      <p className="text-[13px] text-muted">{label}</p>
      <p className="mt-1.5 flex items-baseline gap-2">
        <span className={cn("text-[28px] font-bold leading-none tabular-nums tracking-tight",
          tone === "critical" && "text-sev-critical", tone === "warn" && "text-sev-medium", tone === "good" && "text-emerald-400")}>{value}</span>
        {unit && <span className="text-[13px] text-muted">{unit}</span>}
      </p>
      {progress != null && (
        <div className="mt-3 h-1 rounded-full bg-border" aria-hidden>
          <div className={cn("h-1 rounded-full", barTone === "critical" ? "bg-sev-critical" : barTone === "high" ? "bg-sev-high" : barTone === "good" ? "bg-emerald-400" : "bg-accent")}
            style={{ width: `${Math.max(2, Math.min(100, progress * 100))}%` }} />
        </div>
      )}
      {hint && <p className="mt-2.5 text-xs text-muted">{hint}</p>}
    </Card>
  );
}
