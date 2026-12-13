"use client";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { toast } from "sonner";
import useSWR from "swr";
import { Activity, FlaskConical } from "lucide-react";
import { api, fetcher, type Overview, type Repository } from "@/lib/api";
import { formatDate } from "@/lib/utils";
import { PageHeader } from "@/components/page-header";
import { Stat } from "@/components/stat";
import { LiveActivity, LiveIndicator } from "@/components/live-activity";
import { SeverityBar } from "@/components/charts/severity-bar";
import { TrendsCard, hours } from "@/components/charts/trends";
import { useDemo } from "@/lib/demo";
import { ShipOverview } from "@/components/ship-verdict";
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
      <PageHeader title="Security Overview" subtitle="Can each release ship, what is in the way, and what to fix first. Updates live as scans finish."
        actions={<div className="flex items-center gap-3"><LiveIndicator />{data?.demo_data_present && <Badge tone="demo"><FlaskConical className="size-3" />Includes sample data</Badge>}</div>} />
      {error && <ErrorState error={error} onRetry={() => mutate()} />}
      {isLoading && <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">{Array.from({ length: 8 }).map((_, i) => <Skeleton key={i} className="h-24" />)}</div>}
      {data && (
        <div className="space-y-6">
          <ShipOverview />
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <Stat label="Repositories" value={data.repositories} />
            <Stat label="Total findings" value={data.findings_total} hint={`${data.status_counts.open} open · ${data.status_counts.resolved} resolved`} />
            <Stat label="Critical + High open" value={data.open_by_severity.critical + data.open_by_severity.high}
              tone={data.open_by_severity.critical ? "critical" : undefined} hint={`${data.open_by_severity.critical} critical`} />
            <Stat label="Security debt" value={data.security_debt} hint="Weighted: crit 10 · high 5 · med 2 · low 1" />
            <Stat label="Avg security score" value={dash(data.average_security_score)} hint="0–100, from latest scans" />
            <Stat label="Mean time to remediate" value={data.mean_time_to_remediate_hours == null ? "—" : hours(data.mean_time_to_remediate_hours)} hint={readOnly ? "Demo timing: fixes were applied seconds apart when this demo was built" : "Resolved findings only"} />
            <Stat label="Releases blocked" value={data.release_status_counts.blocked ?? 0} tone={(data.release_status_counts.blocked ?? 0) > 0 ? "critical" : undefined}
              hint={`${data.release_status_counts.ready ?? 0} ready · ${data.release_status_counts.warnings ?? 0} with warnings · avg readiness ${dash(data.average_readiness_score)}`} />
            <Stat label="Last scan" value={<span className="text-base">{data.last_scan ? data.last_scan.status : "—"}</span>}
              hint={data.last_scan ? formatDate(data.last_scan.created_at) : "No scans yet"} />
          </div>

          {data.repositories === 0 ? (
            <Card><Empty title="No repositories yet" hint="Register a GitHub repository or upload a ZIP archive to run your first scan.">
              <div className="flex gap-2"><Button asChild size="sm"><Link href="/repositories">Add repository</Link></Button>
                <Button size="sm" variant="secondary" onClick={loadSample}>Load sample repository (demo data)</Button></div>
              <p className="max-w-md text-[11px] text-muted">The sample is an intentionally vulnerable app with fake credentials. It is scanned for real and labeled “sample” everywhere.</p>
            </Empty></Card>
          ) : (
            <div className="grid gap-6 lg:grid-cols-3">
              <Card className="lg:col-span-2">
                <CardHeader><CardTitle>Open findings by severity</CardTitle></CardHeader>
                <CardContent>{data.status_counts.open ? <SeverityBar data={data.open_by_severity} /> : <Empty title="No open findings" hint="Run a scan to populate this chart." />}</CardContent>
              </Card>
              <Card>
                <CardHeader><CardTitle>Scanner status (last full scan)</CardTitle></CardHeader>
                <CardContent>
                  {data.scanner_status.length === 0 ? <p className="text-sm text-muted">No scanner executions recorded.</p> : (
                    <ul className="space-y-2 text-sm">{data.scanner_status.map((s) => (
                      <li key={s.scanner} className="flex items-center justify-between"><span>{s.scanner}</span>
                        <span className="flex items-center gap-2 text-xs text-muted">{s.findings} {s.scanner === "syft" ? "components" : "findings"} <Badge tone={s.status === "succeeded" ? "ready" : s.status === "unavailable" ? "neutral" : "warnings"}>{s.status}</Badge></span></li>))}
                    </ul>)}
                </CardContent>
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
