"use client";
import Link from "next/link";
import { useState } from "react";
import { useParams, useRouter } from "next/navigation";
import useSWR from "swr";
import { toast } from "sonner";
import { ArrowLeft, FileJson, Play, RotateCw, Trash2 } from "lucide-react";
import { API_URL, api, fetcher, isActive, type AuditLog, type Page, type Repository, type Scan, type ScanDetail } from "@/lib/api";
import { formatDate } from "@/lib/utils";
import { PageHeader } from "@/components/page-header";
import { ScanStatus } from "@/components/scan-status";
import { UploadZipDialog } from "@/components/upload-zip-dialog";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { Empty, ErrorState, Loading } from "@/components/ui/states";
import { Table, TD, TH, THead, TR } from "@/components/ui/table";

const num = (s: Scan, k: string) => (typeof s.summary?.[k] === "number" ? (s.summary[k] as number) : null);

export function RepositoryDetail() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const [selected, setSelected] = useState<string | null>(null);
  const { data: repo, error, isLoading, mutate: mutateRepo } = useSWR<Repository>(`/api/repositories/${id}`, fetcher);
  const { data: scans, mutate: mutateScans } = useSWR<Page<Scan>>(`/api/scans?repository_id=${id}&page_size=20`, fetcher, {
    // Poll only while a scan is in flight; stop once it settles.
    refreshInterval: (d) => (d?.items.some(isActive) ? 3000 : 0),
    onSuccess: (d) => { if (!d.items.some(isActive)) mutateRepo(); },
  });
  const activeId = selected ?? scans?.items[0]?.id;
  const { data: scan } = useSWR<ScanDetail>(activeId ? `/api/scans/${activeId}` : null, fetcher, {
    refreshInterval: (d) => (isActive(d) ? 3000 : 0),
  });
  const { data: events, mutate: mutateEvents } = useSWR<Page<AuditLog>>(`/api/audit-logs?repository_id=${id}&page_size=10`, fetcher);
  const running = scans?.items.some(isActive);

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
      <PageHeader title={repo.name} subtitle={repo.url ?? "Uploaded ZIP archive"} actions={<>
        {repo.source_type === "zip" && <UploadZipDialog repoId={repo.id} label="Upload new version" onDone={() => { setSelected(null); mutateScans(); }} />}
        <Button size="sm" variant="outline" disabled={running} onClick={() => startScan(true)} title="Ignore the unchanged-source cache"><RotateCw />Full rescan</Button>
        <Button size="sm" disabled={running} onClick={() => startScan(false)}><Play />{running ? "Scanning…" : "Run scan"}</Button>
        <Dialog>
          <DialogTrigger asChild><Button size="sm" variant="ghost" aria-label="Remove repository"><Trash2 /></Button></DialogTrigger>
          <DialogContent title={`Remove ${repo.name}?`} description="This deletes the repository and all of its scans and findings. The audit log keeps a record.">
            <div className="flex justify-end gap-2"><DialogClose asChild><Button variant="ghost">Cancel</Button></DialogClose>
              <Button variant="destructive" onClick={remove}>Remove repository</Button></div>
          </DialogContent>
        </Dialog></>} />

      <div className="grid gap-6 lg:grid-cols-3">
        <Card><CardHeader><CardTitle>Posture</CardTitle></CardHeader><CardContent className="space-y-2 text-sm">
          <p className="flex justify-between"><span className="text-muted">Security score</span>{repo.security_score ?? "Not scored yet"}</p>
          <p className="flex justify-between"><span className="text-muted">Release</span>{repo.release_status ? <Badge tone={repo.release_status}>{repo.release_status}</Badge> : "Not evaluated"}</p>
          <p className="flex justify-between"><span className="text-muted">Criticality</span><span className="capitalize">{repo.business_criticality}</span></p>
          <p className="flex justify-between"><span className="text-muted">Internet-facing</span>{repo.internet_facing ? "Yes" : "No"}</p>
          <p className="flex justify-between"><span className="text-muted">Last scan</span><span className="text-xs">{formatDate(repo.last_scan_at)}</span></p>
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
                      <TD>{e.status === "succeeded" && <a className="inline-flex items-center gap-1 text-xs text-accent hover:underline" target="_blank" rel="noreferrer"
                        href={`${API_URL}/api/scans/${scan.id}/executions/${e.id}/raw`}><FileJson className="size-3" />Raw output</a>}</TD>
                    </TR>))}</tbody>
                </Table>
                {scan.summary && typeof scan.summary.unique_findings === "number" && (
                  <p className="mt-3 text-xs text-muted">
                    {String(scan.summary.raw_findings)} raw results → {String(scan.summary.unique_findings)} unique findings
                    ({String(scan.summary.duplicates_merged)} duplicates merged) · {String(scan.summary.new)} new · {String(scan.summary.auto_resolved)} resolved since last scan
                    {scan.summary.cached_from_scan ? " · source unchanged, results reused" : ""}
                  </p>)}
              </>)}
          </CardContent>
        </Card>
      </div>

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
