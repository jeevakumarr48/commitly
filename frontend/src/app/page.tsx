"use client";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { toast } from "sonner";
import useSWR from "swr";
import { Activity, FlaskConical } from "lucide-react";
import { api, fetcher, type Overview, type Repository } from "@/lib/api";
import { cn, formatDate } from "@/lib/utils";
import { PageHeader } from "@/components/page-header";
import { Stat } from "@/components/stat";
import { LiveActivity, LiveIndicator } from "@/components/live-activity";
import { SeveritySplit } from "@/components/charts/severity-split";
import { TrendsCard, hours } from "@/components/charts/trends";
import { useDemo } from "@/lib/demo";
import { FixFirst, ShipOverview } from "@/components/ship-verdict";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Empty, ErrorState, Skeleton } from "@/components/ui/states";

const dash = (v: number | null | undefined, suffix = "") => (v === null || v === undefined ? "—" : `${v}${suffix}`);

export default function OverviewPage() {
  const router = useRouter();
  const { data, error, isLoading, mutate } = useSWR<Overview>("/api/dashboard/overview", fetcher, { refreshInterval: 60000 });
  const { readOnly } = useDemo();
  const loadSample = async () => {
    try {
      const repo = await api<Repository>("/api/demo/sample-repository", { method: "POST" });
      toast.success("Sample repository loaded. Scanning now.");
      router.push(`/repositories/${repo.id}`);
    } catch (e) { toast.error(e instanceof Error ? e.message : "Could not load sample"); }
  };

  return (
    <>
      <PageHeader title="Security overview" subtitle={data?.last_scan ? `Last scan ${formatDate(data.last_scan.created_at)} · ${data.scanner_status.filter((s) => s.status === "succeeded").length} of ${data.scanner_status.length} scanners healthy` : "Can each release ship, what is in the way, and what to fix first."}
        actions={<div className="flex items-center gap-3"><span className="hidden md:inline-flex"><LiveIndicator /></span>{data?.demo_data_present && <Badge tone="demo"><FlaskConical className="size-3" />Includes sample data</Badge>}</div>} />
      {error && <ErrorState error={error} onRetry={() => mutate()} />}
      {isLoading && <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">{Array.from({ length: 8 }).map((_, i) => <Skeleton key={i} className="h-28" />)}</div>}
      {data && (
        <div className="space-y-5">
          {data.repositories === 0 ? (
            <Card><Empty title="No repositories yet" hint="Register a GitHub repository or upload a ZIP archive to run your first scan.">
              <div className="flex flex-wrap justify-center gap-2"><Button asChild size="sm"><Link href="/repositories">Add repository</Link></Button>
                <Button size="sm" variant="secondary" onClick={loadSample}>Load sample repository (demo data)</Button></div>
              <p className="max-w-md text-xs text-muted">The sample is an intentionally vulnerable app with fake credentials. It is scanned for real and labeled “sample” everywhere.</p>
            </Empty></Card>
          ) : (
            <div className="grid gap-5 xl:grid-cols-3">
              <ShipOverview readiness={data.average_readiness_score} className="xl:col-span-2" />
              <Card className="min-w-0 p-5 md:p-6">
                <div className="mb-4 flex items-baseline justify-between gap-2"><h2 className="text-[15px] font-semibold">Open by severity</h2>
                  <Link href="/findings" className="text-[13px] text-accent hover:underline">{data.status_counts.open} open</Link></div>
                {data.status_counts.open ? <SeveritySplit data={data.open_by_severity} /> : <p className="text-sm text-emerald-400">No open findings.</p>}
              </Card>
            </div>
          )}

          <div className="grid grid-cols-2 gap-3 md:gap-5 lg:grid-cols-4">
            <Stat label="Security score" value={dash(data.average_security_score)} unit="/ 100" progress={data.average_security_score == null ? null : data.average_security_score / 100}
              barTone={(data.average_security_score ?? 0) < 50 ? "high" : "good"} />
            <Stat label="Security debt" value={data.security_debt} hint="crit 10 · high 5 · med 2 · low 1" />
            <Stat label="Resolved" value={data.status_counts.resolved} unit={`of ${data.findings_total}`}
              progress={data.findings_total ? data.status_counts.resolved / data.findings_total : null} barTone="good" />
            <Stat label="Time to fix" value={data.mean_time_to_remediate_hours == null ? "—" : hours(data.mean_time_to_remediate_hours)}
              hint={readOnly ? "Demo: fixes applied seconds apart" : "Mean, resolved findings"} />
          </div>

          {data.repositories > 0 && (
            <div className="grid gap-5 xl:grid-cols-3">
              <Card className="min-w-0 p-5 md:p-6 xl:col-span-2">
                <div className="mb-2 flex items-baseline justify-between gap-2"><h2 className="text-[15px] font-semibold">Fix these first</h2>
                  <Link href="/findings" className="text-[13px] text-accent hover:underline">All {data.status_counts.open} findings →</Link></div>
                <FixFirst bare limit={3} />
              </Card>
              <Card className="min-w-0 p-5 md:p-6">
                <h2 className="mb-4 text-[15px] font-semibold">Scanners <span className="font-normal text-muted">· last full scan</span></h2>
                {data.scanner_status.length === 0 ? <p className="text-sm text-muted">No scanner executions recorded.</p> : (
                  <ul className="space-y-3 text-sm">{data.scanner_status.map((s) => (
                    <li key={s.scanner} className="flex items-center gap-2.5">
                      <span className={cn("size-2 rounded-full", s.status === "succeeded" ? "bg-emerald-400" : s.status === "unavailable" ? "bg-sev-info" : "bg-sev-medium")} aria-hidden />
                      <span className="flex-1">{s.scanner}</span>
                      <span className="text-[13px] text-muted">{s.status === "succeeded" ? `${s.findings} ${s.scanner === "syft" ? "components" : "findings"}` : s.status}</span>
                    </li>))}
                  </ul>)}
              </Card>
            </div>
          )}

          {data.repositories > 0 && <TrendsCard />}

          <div className="grid gap-6 lg:grid-cols-2">
          <LiveActivity />
          <Card>
            <CardHeader><CardTitle className="flex items-center gap-2"><Activity className="size-4 text-accent" />Recent security events</CardTitle>
              <Link href="/audit" className="text-xs text-accent hover:underline">View audit log</Link></CardHeader>
            <CardContent>
              {data.recent_events.length === 0 ? <p className="text-sm text-muted">No events yet.</p> : (
                <ul className="divide-y divide-border text-sm">{data.recent_events.map((e) => (
                  <li key={e.id} className="flex items-center justify-between py-2">
                    <span><code className="text-accent">{e.action}</code> <span className="text-muted">by {e.actor}</span></span>
                    <span className="text-xs text-muted">{formatDate(e.created_at)}</span></li>))}
                </ul>)}
            </CardContent>
          </Card>
          </div>
        </div>
      )}
    </>
  );
}
