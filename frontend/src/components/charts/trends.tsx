"use client";
import useSWR from "swr";
import { Bar, BarChart, CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { fetcher, type Trends } from "@/lib/api";
import { useDemo } from "@/lib/demo";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, ErrorState, Skeleton } from "@/components/ui/states";

// Categorical slots from the validated palette: series 1 = blue, series 2 = orange.
const BLUE = "#257de0";
const ORANGE = "#f47230";
const axis = { fill: "var(--muted)", fontSize: 11 };
const tip = {
  contentStyle: { background: "var(--surface-2)", border: "1px solid var(--border)", borderRadius: 6, fontSize: 12, color: "var(--foreground)" },
  labelStyle: { color: "var(--foreground)" }, itemStyle: { color: "var(--foreground)" },
};

export function hours(h: number | null | undefined): string {
  if (h == null) return "No fixes yet";
  if (h < 1 / 60) return "Under 1 min";
  if (h < 1) return `${Math.round(h * 60)} min`;
  if (h < 48) return `${h.toFixed(h < 10 ? 1 : 0)} h`;
  return `${(h / 24).toFixed(1)} days`;
}

const day = (iso: string) => new Date(iso).toLocaleDateString(undefined, { month: "short", day: "numeric" });

/** Security trends: posture score after each scan, findings introduced vs fixed per period, and time to fix. */
export function TrendsCard({ repositoryId }: { repositoryId?: string }) {
  const q = repositoryId ? `?repository_id=${repositoryId}` : "";
  const { data, error, isLoading } = useSWR<Trends>(`/api/dashboard/trends${q}`, fetcher);
  const { readOnly } = useDemo();
  return (
    <Card>
      <CardHeader><CardTitle>Security trends (last {data?.days ?? 90} days)</CardTitle>
        {data && <span className="text-xs text-muted">{data.totals.introduced} introduced · {data.totals.fixed} fixed</span>}</CardHeader>
      <CardContent>
        {isLoading ? <Skeleton className="h-56" /> : error ? <ErrorState error={error} /> : !data || (data.score_series.length === 0 && data.periods.length === 0) ?
          <Empty title="No history yet" hint="Trends appear after the first completed scan; each later scan adds a point." /> : (
          <div className="space-y-6">
            <div className="grid gap-3 sm:grid-cols-4">
              <Mini label="Mean time to fix" value={hours(data.mttr_hours)} />
              {(["critical", "high", "medium"] as const).map((s) => (
                <Mini key={s} label={`${s[0].toUpperCase()}${s.slice(1)} fixed in`} value={data.mttr_by_severity[s] != null ? hours(data.mttr_by_severity[s]) : "None fixed"} />))}
            </div>
            {readOnly && <p className="-mt-3 text-xs text-muted">Demo timing: these fixes were applied seconds apart when this demo was built, so the times are not representative of real work.</p>}
            <div className="grid gap-6 lg:grid-cols-2">
              <figure>
                <figcaption className="mb-2 text-xs text-muted">Security score after each scan (0 to 100, higher is safer)</figcaption>
                <div className="h-52" role="img" aria-label={`Score: ${data.score_series.map((p) => p.score).join(", ")}`}>
                  <ResponsiveContainer>
                    <LineChart data={data.score_series} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                      <CartesianGrid stroke="var(--border)" vertical={false} />
                      <XAxis dataKey="t" tickFormatter={day} tick={axis} axisLine={{ stroke: "var(--border)" }} tickLine={false} minTickGap={24} />
                      <YAxis domain={[0, 100]} tick={axis} axisLine={false} tickLine={false} />
                      <Tooltip {...tip} labelFormatter={(v) => new Date(String(v)).toLocaleString()} formatter={(v) => [v, "Score"]} />
                      <Line type="monotone" dataKey="score" stroke={BLUE} strokeWidth={2} dot={{ r: 3, fill: BLUE }} isAnimationActive={false} />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              </figure>
              <figure>
                <figcaption className="mb-2 text-xs text-muted">Findings introduced vs fixed per {data.bucket === "week" ? "week" : "day"}</figcaption>
                <div className="h-52" role="img" aria-label={data.periods.map((p) => `${p.period}: ${p.introduced} introduced, ${p.fixed} fixed`).join("; ")}>
                  <ResponsiveContainer>
                    <BarChart data={data.periods} margin={{ top: 8, right: 12, left: -16, bottom: 0 }} barGap={2}>
                      <CartesianGrid stroke="var(--border)" vertical={false} />
                      <XAxis dataKey="period" tickFormatter={day} tick={axis} axisLine={{ stroke: "var(--border)" }} tickLine={false} />
                      <YAxis allowDecimals={false} tick={axis} axisLine={false} tickLine={false} />
                      <Tooltip {...tip} cursor={{ fill: "rgba(255,255,255,0.04)" }} labelFormatter={(v) => (data.bucket === "week" ? "Week of " : "") + day(String(v))} />
                      <Legend wrapperStyle={{ fontSize: 11, color: "var(--muted)" }} iconType="square" iconSize={8} />
                      <Bar dataKey="introduced" name="Introduced" fill={ORANGE} radius={[3, 3, 0, 0]} maxBarSize={28} isAnimationActive={false} />
                      <Bar dataKey="fixed" name="Fixed" fill={BLUE} radius={[3, 3, 0, 0]} maxBarSize={28} isAnimationActive={false} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </figure>
            </div>
          </div>)}
      </CardContent>
    </Card>
  );
}

function Mini({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-md border border-border bg-surface-2/40 px-3 py-2">
      <p className="text-[11px] uppercase tracking-wider text-muted">{label}</p>
      <p className="mt-1 text-lg font-semibold tabular-nums">{value}</p>
    </div>
  );
}
