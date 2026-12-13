"use client";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import useSWR from "swr";
import { toast } from "sonner";
import { Download } from "lucide-react";
import { download, fetcher, type OwaspReport } from "@/lib/api";
import { PageHeader } from "@/components/page-header";
import { RepoSelect } from "@/components/repo-select";
import { Stat } from "@/components/stat";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ErrorState, Loading } from "@/components/ui/states";

const TONE = { fail: "blocked", warn: "warnings", pass: "ready" } as const;
const SEGS = [["critical", "bg-sev-critical"], ["high", "bg-sev-high"], ["medium", "bg-sev-medium"], ["low", "bg-sev-low"]] as const;

export function Compliance() {
  const sp = useSearchParams();
  const router = useRouter();
  const repoId = sp.get("repository_id") ?? "";
  const q = repoId ? `?repository_id=${repoId}` : "";
  const { data, error, isLoading } = useSWR<OwaspReport>(`/api/compliance/owasp${q}`, fetcher);
  const max = Math.max(1, ...(data?.categories.map((c) => c.open) ?? [1]));

  return (
    <>
      <PageHeader title="Compliance" subtitle="Open findings mapped to the OWASP Top 10 (2021) and the CWE Top 25 (2024)." actions={<>
        <RepoSelect value={repoId} onChange={(v) => router.replace(v ? `/compliance?repository_id=${v}` : "/compliance")} className="w-56" />
        <Button size="sm" variant="outline" onClick={() => download(`/api/compliance/owasp/report.html${q}`).catch((e) => toast.error(e.message))}><Download />Export report</Button></>} />
      {isLoading ? <Loading /> : error ? <ErrorState error={error} /> : data && (
        <div className="space-y-6">
          <div className="grid gap-4 sm:grid-cols-4">
            <Stat label="Categories clear" value={`${data.categories_clear} / 10`} tone={data.categories_clear === 10 ? "good" : undefined} hint="No open findings" />
            <Stat label="Failing categories" value={data.categories.filter((c) => c.status === "fail").length} tone="critical" hint="Open critical or high" />
            <Stat label="CWE Top 25 present" value={data.cwe_top25.length} hint={data.cwe_top25.map((c) => c.cwe).slice(0, 4).join(", ") || "None"} />
            <Stat label="Mapped findings" value={`${data.mapped_by.cwe + data.mapped_by.category} / ${data.total_open}`} hint={`${data.unmapped.length} not mappable, never forced`} />
          </div>
          <Card>
            <CardHeader><CardTitle>OWASP Top 10 (2021)</CardTitle><span className="text-xs text-muted">Bar length: open findings, colored by severity</span></CardHeader>
            <CardContent>
              <ul className="divide-y divide-border">
                {data.categories.map((c) => (
                  <li key={c.id} className="grid grid-cols-[3rem_minmax(0,14rem)_5rem_minmax(0,1fr)_3rem] items-center gap-3 py-2.5 text-sm">
                    <span className="font-mono text-xs text-muted">{c.id}</span>
                    <span className="truncate" title={c.name}>{c.name}</span>
                    <Badge tone={TONE[c.status]}>{c.status}</Badge>
                    <div className="flex h-3 overflow-hidden rounded-sm bg-surface-2" role="img" aria-label={`${c.open} open: ${c.by_severity.critical} critical, ${c.by_severity.high} high, ${c.by_severity.medium} medium, ${c.by_severity.low} low`}>
                      {SEGS.map(([s, cls]) => c.by_severity[s] ? <div key={s} className={cls} style={{ width: `${(c.by_severity[s] / max) * 100}%` }} /> : null)}
                    </div>
                    <span className="text-right tabular-nums">{c.open}</span>
                  </li>))}
              </ul>
            </CardContent>
          </Card>
          <div className="grid gap-6 lg:grid-cols-2">
            {data.categories.filter((c) => c.status === "fail").slice(0, 4).map((c) => (
              <Card key={c.id}><CardHeader><CardTitle>{c.id} {c.name}</CardTitle><span className="text-xs text-muted">top by risk</span></CardHeader>
                <CardContent><ul className="space-y-1.5 text-sm">{c.findings.slice(0, 5).map((f) => (
                  <li key={f.id} className="flex items-start gap-2"><Badge tone={f.severity}>{f.severity}</Badge>
                    <Link href={`/findings/${f.id}`} className="line-clamp-1 hover:text-accent">{f.title}</Link></li>))}</ul></CardContent></Card>))}
          </div>
          <p className="text-xs text-muted">Mapping uses OWASP&apos;s published CWE list per category, then the finding type for scanners that report no CWE (dependencies → A06, infrastructure → A05, secrets → A07). It supports an assessment; it is not a certification.</p>
        </div>)}
    </>
  );
}
