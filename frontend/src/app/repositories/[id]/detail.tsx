"use client";
import Link from "next/link";
import { useState } from "react";
import { useParams, useRouter } from "next/navigation";
import useSWR from "swr";
import { toast } from "sonner";
import { ArrowLeft, FileJson, FileText, GitPullRequest, Gavel, Play, RotateCw, Trash2 } from "lucide-react";
import { api, download, fetcher, isActive, type AuditLog, type Page, type ReleaseEvaluation, type Repository, type Scan, type ScanDetail } from "@/lib/api";
import { formatDate } from "@/lib/utils";
import { PageHeader } from "@/components/page-header";
import { ScanStatus } from "@/components/scan-status";
import { LiveActivity } from "@/components/live-activity";
import { UploadZipDialog } from "@/components/upload-zip-dialog";
import { AutoFixDialog } from "@/components/autofix-dialog";
import { TrendsCard } from "@/components/charts/trends";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { Empty, ErrorState, Loading } from "@/components/ui/states";
import { Table, TD, TH, THead, TR } from "@/components/ui/table";
import { useDemo } from "@/lib/demo";
import { ShipVerdict } from "@/components/ship-verdict";
import { HistorySecrets } from "@/components/history-secrets";

const num = (s: Scan, k: string) => (typeof s.summary?.[k] === "number" ? (s.summary[k] as number) : null);

export function RepositoryDetail() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const { readOnly, scansOff } = useDemo();
  const [selected, setSelected] = useState<string | null>(null);
  const { data: repo, error, isLoading, mutate: mutateRepo } = useSWR<Repository>(`/api/repositories/${id}`, fetcher);
  const { data: scans, mutate: mutateScans } = useSWR<Page<Scan>>(`/api/scans?repository_id=${id}&page_size=20`, fetcher, {
    // Poll only while a scan is in flight; stop once it settles.
    refreshInterval: (d) => (d?.items.some(isActive) ? 3000 : 0),
    onSuccess: (d) => { if (!d.items.some(isActive)) { mutateRepo(); mutateEvals(); } },
  });
  const activeId = selected ?? scans?.items[0]?.id;
  const { data: scan } = useSWR<ScanDetail>(activeId ? `/api/scans/${activeId}` : null, fetcher, {
    refreshInterval: (d) => (isActive(d) ? 3000 : 0),
  });
  const { data: events, mutate: mutateEvents } = useSWR<Page<AuditLog>>(`/api/audit-logs?repository_id=${id}&page_size=10`, fetcher);
  const { data: evals, mutate: mutateEvals } = useSWR<Page<ReleaseEvaluation>>(`/api/repositories/${id}/release-evaluations?page_size=1`, fetcher);
  const running = scans?.items.some(isActive);
  const release = evals?.items[0];

  const evaluate = async () => {
    try {
      const ev = await api<ReleaseEvaluation>(`/api/repositories/${id}/evaluate-release`, { method: "POST" });
      toast.success(`Release decision: ${ev.status}`); mutateEvals(); mutateRepo(); mutateEvents();
    } catch (e) { toast.error(e instanceof Error ? e.message : "Evaluation failed"); }
  };

  const startScan = async (force = false) => {
    try {
      await api(`/api/repositories/${id}/scan`, { method: "POST", body: JSON.stringify({ force }) });
      toast.success(force ? "Full rescan queued" : "Scan queued");
      setSelected(null); mutateScans(); mutateEvents();
    } catch (e) { toast.error(e instanceof Error ? e.message : "Could not start scan"); }
  };

  const remove = async () => {
    try {
      await api(`/api/repositories/${id}`, { method: "DELETE" });
      toast.success("Repository removed");
      router.push("/repositories");
    } catch (e) { toast.error(e instanceof Error ? e.message : "Delete failed"); }
  };

  if (isLoading) return <Loading />;
  if (error || !repo) return <ErrorState error={error ?? new Error("Not found")} />;

  return (
    <>
      <Link href="/repositories" className="mb-3 inline-flex items-center gap-1 text-xs text-muted hover:text-foreground"><ArrowLeft className="size-3" />Repositories</Link>
      {repo.is_demo && !readOnly && <p className="mb-3 rounded border border-violet/40 bg-violet/10 px-3 py-2 text-xs text-violet">Sample data: an intentionally vulnerable demo app with fabricated credentials. Scan results are real scanner output for this sample.</p>}
      <PageHeader title={repo.name} subtitle={repo.url ?? "Uploaded ZIP archive"} actions={<>
        {repo.is_demo && !scansOff && <Button size="sm" variant="secondary" disabled={running} onClick={async () => {
          try { await api(`/api/demo/sample-repository/${id}/apply-fixes`, { method: "POST" }); toast.success("Remediated sample uploaded. Rescanning."); setSelected(null); mutateScans(); }
          catch (e) { toast.error(e instanceof Error ? e.message : "Failed"); } }}>Apply sample fixes</Button>}
        {repo.is_demo && !scansOff && <Button size="sm" variant="secondary" disabled={running} title="Scans a labeled sample pull request with the differential gate" onClick={async () => {
          try { await api(`/api/demo/sample-repository/${id}/pull-request`, { method: "POST" }); toast.info("Sample pull request opened. Watch the gate result live."); mutateScans(); }
          catch (e) { toast.error(e instanceof Error ? e.message : "Failed"); } }}><GitPullRequest />Open sample PR</Button>}
        {repo.source_type === "zip" && !readOnly && <UploadZipDialog repoId={repo.id} label="Upload new version" onDone={() => { setSelected(null); mutateScans(); }} />}
        <AutoFixDialog repoId={repo.id} disabled={running || !repo.last_scan_at} onVerify={() => mutateScans()} canVerify={!scansOff} canOpenPr={!readOnly} />
        <Button size="sm" variant="outline" title="Open findings as SARIF 2.1.0 (GitHub code scanning, IDEs)"
          onClick={() => download(`/api/repositories/${id}/sarif`).catch((e) => toast.error(e.message))}><FileJson />SARIF</Button>
        {!scansOff && <><Button size="sm" variant="outline" disabled={running} onClick={() => startScan(true)} title="Ignore the unchanged-source cache"><RotateCw />Full rescan</Button>
        <Button size="sm" disabled={running} onClick={() => startScan(false)}><Play />{running ? "Scanning…" : "Run scan"}</Button></>}
        {!readOnly && <Dialog>
          <DialogTrigger asChild><Button size="sm" variant="ghost" aria-label="Remove repository"><Trash2 /></Button></DialogTrigger>
          <DialogContent title={`Remove ${repo.name}?`} description="This deletes the repository and all of its scans and findings. The audit log keeps a record.">
            <div className="flex justify-end gap-2"><DialogClose asChild><Button variant="ghost">Cancel</Button></DialogClose>
              <Button variant="destructive" onClick={remove}>Remove repository</Button></div>
          </DialogContent>
        </Dialog>}</>} />

      <div className="mb-6"><ShipVerdict key={`${repo.id}:${repo.release_status}:${repo.last_scan_at}`} repo={repo} /></div>
      <div className="mb-6"><TrendsCard repositoryId={repo.id} /></div>

      <div className="grid gap-6 lg:grid-cols-3">
        <Card><CardHeader><CardTitle>Posture</CardTitle></CardHeader><CardContent className="space-y-2 text-sm">
          <p className="flex justify-between"><span className="text-muted">Security score</span>{repo.security_score ?? "Not scored yet"}</p>
          <p className="flex justify-between"><span className="text-muted">Release</span>{repo.release_status ? <Badge tone={repo.release_status}>{repo.release_status}</Badge> : "Not evaluated"}</p>
          <p className="flex justify-between"><span className="text-muted">Criticality</span><span className="capitalize">{repo.business_criticality}</span></p>
          <p className="flex justify-between"><span className="text-muted">Internet-facing</span>{repo.internet_facing ? "Yes" : "No"}</p>
          <p className="flex justify-between"><span className="text-muted">Last scan</span><span className="text-xs">{formatDate(repo.last_scan_at)}</span></p>
          <Link href={`/findings?repository_id=${repo.id}`} className="block pt-2 text-xs text-accent hover:underline">View findings →</Link>
          <Link href={`/supply-chain?repository_id=${repo.id}`} className="block text-xs text-accent hover:underline">Dependencies & SBOM →</Link>
        </CardContent></Card>

        <Card className="lg:col-span-2">
          <CardHeader><CardTitle>Scanner executions {scan && <span className="ml-2 font-normal text-muted">· {formatDate(scan.created_at)}</span>}</CardTitle>
            {scan && <ScanStatus status={scan.status} />}</CardHeader>
          <CardContent>
            {!scan ? <Empty title="No scans yet" hint="Run a scan to execute the installed scanners." /> : (
              <>
                {scan.error && <p className="mb-3 rounded border border-sev-critical/30 bg-sev-critical/10 p-2 text-xs text-sev-critical">{scan.error}</p>}
                <Table>
                  <THead><TR><TH>Scanner</TH><TH>Status</TH><TH>Results</TH><TH>Time</TH><TH /></TR></THead>
                  <tbody>{scan.executions.map((e) => (
                    <TR key={e.id}>
                      <TD><span className="font-medium">{e.scanner}</span>{e.scanner_version && <p className="text-[11px] text-muted">{e.scanner_version}</p>}</TD>
                      <TD><ScanStatus status={e.status} />{e.error && <p className="mt-1 max-w-xs truncate text-[11px] text-muted" title={e.error}>{e.error}</p>}</TD>
                      <TD className="tabular-nums">{e.status === "succeeded" || e.status === "skipped" ? e.findings_count : "—"}</TD>
                      <TD className="text-xs text-muted tabular-nums">{e.duration_ms ? `${(e.duration_ms / 1000).toFixed(1)}s` : "—"}</TD>
                      <TD>{e.status === "succeeded" && <button type="button" className="inline-flex items-center gap-1 text-xs text-accent hover:underline"
                        onClick={() => download(`/api/scans/${scan.id}/executions/${e.id}/raw`, undefined, true).catch((err) => toast.error(err.message))}><FileJson className="size-3" />Raw output</button>}</TD>
                    </TR>))}</tbody>
                </Table>
                {scan.summary && scan.trigger === "pull_request" && typeof scan.summary.introduced === "number" && (
                  <p className="mt-3 text-xs text-muted">
                    Pull request scan (read-only): {String(scan.summary.introduced)} new · {String(scan.summary.fixed)} fixed ·
                    gate <span className="font-medium uppercase">{String((scan.summary.pr_gate as { result?: string } | undefined)?.result ?? "—")}</span>.
                    The default branch&apos;s findings are unchanged. <Link href="/pull-requests" className="text-accent hover:underline">View PR results</Link>
                  </p>)}
                {scan.summary && scan.trigger !== "pull_request" && typeof scan.summary.unique_findings === "number" && (
                  <p className="mt-3 text-xs text-muted">
                    {String(scan.summary.raw_findings)} raw results → {String(scan.summary.unique_findings)} unique findings
                    ({String(scan.summary.duplicates_merged)} duplicates merged) · {String(scan.summary.new)} new · {String(scan.summary.auto_resolved)} resolved since last scan
                    {scan.summary.cached_from_scan ? " · source unchanged, results reused" : ""}
                  </p>)}
              </>)}
          </CardContent>
        </Card>
      </div>

      <div className="mt-6"><HistorySecrets repoId={id} /></div>

      <div className="mt-6"><LiveActivity repositoryId={id} limit={10} /></div>

      <Card className="mt-6"><CardHeader><CardTitle className="flex items-center gap-2"><Gavel className="size-4 text-accent" />Release readiness</CardTitle>
        <div className="flex items-center gap-3">{release && <><Badge tone={release.status}>{release.status}</Badge>
          <span className="text-sm tabular-nums">{release.readiness_score}/100</span></>}
          {release && <Button size="sm" variant="outline" title="Verdict, policy decisions, scanner versions, issues to fix first, licenses and history secrets, as one Markdown file"
            onClick={() => download(`/api/repositories/${id}/release-report.md`).catch((e) => toast.error(e.message))}><FileText />Release report</Button>}
          <Button size="sm" variant="outline" onClick={evaluate}>Evaluate release</Button></div></CardHeader>
        <CardContent>{!release ? <p className="text-sm text-muted">Not evaluated yet. Evaluation runs automatically after every scan.</p> : (
          <div className="grid gap-6 md:grid-cols-2">
            <div><p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-muted">Why</p>
              {release.reasons.length === 0 ? <p className="text-sm text-emerald-400">All enabled policies pass.</p> : (
                <ul className="space-y-1.5 text-sm">{release.reasons.map((r) => (
                  <li key={r.text} className="flex gap-2"><Badge tone={r.type === "blocking" ? "blocked" : r.type === "warning" ? "warnings" : "info"}>{r.type.replace("_", " ")}</Badge><span>{r.text}</span></li>))}</ul>)}
              <p className="mt-3 text-[11px] text-muted">Policy decisions override the score: any blocking policy caps it below 40. Evaluated {formatDate(release.created_at)}.</p></div>
            <div><p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-muted">Policy decisions</p>
              <ul className="divide-y divide-border text-xs">{release.decisions.map((d) => (
                <li key={d.policy_key} className="flex items-center justify-between gap-2 py-1.5"><span><code>{d.policy_key}</code> <span className="text-muted">v{d.policy_version} · {d.reason}</span></span>
                  <Badge tone={d.result === "pass" ? "ready" : d.result === "fail" ? "blocked" : d.result === "warn" ? "warnings" : "neutral"}>{d.result.replace("_", " ")}</Badge></li>))}</ul></div>
          </div>)}
        </CardContent></Card>

      <div className="mt-6 grid gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2"><CardHeader><CardTitle>Scan history</CardTitle></CardHeader><CardContent>
          {!scans?.items.length ? <p className="text-sm text-muted">No scans yet.</p> : (
            <Table>
              <THead><TR><TH>Started</TH><TH>Status</TH><TH>Trigger</TH><TH>Unique</TH><TH>New</TH><TH>Resolved</TH></TR></THead>
              <tbody>{scans.items.map((s) => (
                <TR key={s.id} onClick={() => setSelected(s.id)} className={`cursor-pointer hover:bg-surface-2/50 ${s.id === activeId ? "bg-primary/5" : ""}`}>
                  <TD className="text-xs">{formatDate(s.created_at)}</TD><TD><ScanStatus status={s.status} /></TD><TD className="text-xs text-muted">{s.trigger}</TD>
                  <TD className="tabular-nums">{num(s, "unique_findings") ?? "—"}</TD><TD className="tabular-nums">{num(s, "new") ?? "—"}</TD>
                  <TD className="tabular-nums">{num(s, "auto_resolved") ?? "—"}</TD>
                </TR>))}</tbody>
            </Table>)}
        </CardContent></Card>
        <Card><CardHeader><CardTitle>Activity</CardTitle></CardHeader><CardContent>
          <ul className="divide-y divide-border text-sm">{events?.items.map((e) => (
            <li key={e.id} className="flex justify-between gap-2 py-2"><code className="text-xs text-accent">{e.action}</code><span className="text-[11px] text-muted">{formatDate(e.created_at)}</span></li>))}</ul>
        </CardContent></Card>
      </div>
    </>
  );
}
