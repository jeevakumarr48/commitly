import { Card } from "./ui/card";
import { cn } from "@/lib/utils";

export function Stat({ label, value, hint, tone }: { label: string; value: React.ReactNode; hint?: string; tone?: "critical" | "good" | "warn" }) {
  return (
    <Card className="p-4">
      <p className="text-[11px] font-medium uppercase tracking-wider text-muted">{label}</p>
      <p className={cn("mt-2 text-2xl font-semibold tabular-nums",
        tone === "critical" && "text-sev-critical", tone === "warn" && "text-sev-medium", tone === "good" && "text-emerald-400")}>{value}</p>
      {hint && <p className="mt-1 text-xs text-muted">{hint}</p>}
    </Card>
  );
}
