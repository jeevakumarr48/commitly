import * as React from "react";
import { cn } from "@/lib/utils";

const tones: Record<string, string> = {
  critical: "bg-sev-critical/15 text-sev-critical border-sev-critical/30",
  high: "bg-sev-high/15 text-sev-high border-sev-high/30",
  medium: "bg-sev-medium/15 text-sev-medium border-sev-medium/30",
  low: "bg-sev-low/15 text-sev-low border-sev-low/30",
  info: "bg-sev-info/15 text-muted border-sev-info/30",
  ready: "bg-emerald-500/15 text-emerald-400 border-emerald-500/30",
  warnings: "bg-sev-medium/15 text-sev-medium border-sev-medium/30",
  blocked: "bg-sev-critical/15 text-sev-critical border-sev-critical/30",
  demo: "bg-violet/15 text-violet border-violet/40",
  neutral: "bg-surface-2 text-muted border-border",
};

export function Badge({ tone = "neutral", className, ...p }: React.HTMLAttributes<HTMLSpanElement> & { tone?: string }) {
  return (
    <span
      className={cn("inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide", tones[tone] ?? tones.neutral, className)}
      {...p}
    />
  );
}
