"use client";
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { Severity } from "@/lib/api";

const ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];
const COLOR: Record<Severity, string> = {
  critical: "var(--sev-critical)", high: "var(--sev-high)", medium: "var(--sev-medium)", low: "var(--sev-low)", info: "var(--sev-info)",
};

/** Single series: open findings per severity. Severity is a status scale, so every bar carries its text label on the axis. */
export function SeverityBar({ data }: { data: Record<Severity, number> }) {
  const rows = ORDER.map((s) => ({ severity: s, count: data[s] ?? 0 }));
  return (
    <div className="h-56" role="img" aria-label={rows.map((r) => `${r.severity}: ${r.count}`).join(", ")}>
      <ResponsiveContainer>
        <BarChart data={rows} margin={{ top: 8, right: 8, left: -16, bottom: 0 }} barCategoryGap="30%">
          <XAxis dataKey="severity" tick={{ fill: "var(--muted)", fontSize: 11 }} axisLine={{ stroke: "var(--border)" }} tickLine={false}
            tickFormatter={(v: string) => v[0].toUpperCase() + v.slice(1)} />
          <YAxis allowDecimals={false} tick={{ fill: "var(--muted)", fontSize: 11 }} axisLine={false} tickLine={false} />
          <Tooltip cursor={{ fill: "rgba(255,255,255,0.04)" }}
            contentStyle={{ background: "var(--surface-2)", border: "1px solid var(--border)", borderRadius: 6, fontSize: 12, color: "var(--foreground)" }}
            labelStyle={{ color: "var(--foreground)", textTransform: "capitalize" }} itemStyle={{ color: "var(--foreground)" }}
            formatter={(v) => [v, "Open findings"]} />
          <Bar dataKey="count" radius={[4, 4, 0, 0]} maxBarSize={44} isAnimationActive={false}>
            {rows.map((r) => <Cell key={r.severity} fill={COLOR[r.severity]} />)}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
