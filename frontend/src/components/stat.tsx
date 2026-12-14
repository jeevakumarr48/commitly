import { ArrowDownRight, ArrowUpRight } from "lucide-react";
import { Card } from "./ui/card";
import { cn } from "@/lib/utils";

/** One KPI: label, big number, optional unit, a progress bar (0..1) or a one-line hint. */
export type Delta = { value: number; text: string; good: boolean };

/** Change since an earlier point, e.g. "+7.9 since previous scan". Up or down arrow; green when the change is good. */
export function DeltaTag({ delta, className }: { delta: Delta; className?: string }) {
  const Icon = delta.value >= 0 ? ArrowUpRight : ArrowDownRight;
  return (
    <span className={cn("inline-flex items-center gap-1 text-xs", className)}>
      <span className={cn("inline-flex items-center gap-0.5 rounded-full px-1.5 py-0.5 font-semibold tabular-nums",
        delta.good ? "bg-emerald-500/15 text-emerald-300" : "bg-sev-critical/15 text-red-300")}>
        <Icon className="size-3" strokeWidth={2.5} aria-hidden />{delta.value > 0 ? "+" : ""}{delta.value}
      </span>
      <span className="text-muted">{delta.text}</span>
    </span>
  );
}

export function Stat({ label, value, unit, hint, tone, progress, barTone, delta }: {
  label: string; value: React.ReactNode; unit?: string; hint?: string; tone?: "critical" | "good" | "warn";
  progress?: number | null; barTone?: "critical" | "high" | "good" | "accent"; delta?: Delta | null;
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
      {delta && <DeltaTag delta={delta} className="mt-2.5" />}
      {hint && <p className="mt-2.5 text-xs text-muted">{hint}</p>}
    </Card>
  );
}
