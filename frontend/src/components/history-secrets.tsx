"use client";
import { useState } from "react";
import useSWR from "swr";
import { toast } from "sonner";
import { History, Play } from "lucide-react";
import { api, fetcher, type HistoryReport } from "@/lib/api";
import { formatDate } from "@/lib/utils";
import { useDemo } from "@/lib/demo";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Table, TD, TH, THead, TR } from "@/components/ui/table";

/** Secrets anywhere in recent git history. Deleting a key from the code does not un-leak it. */
export function HistorySecrets({ repoId }: { repoId: string }) {
  const { scansOff } = useDemo();
  const [busy, setBusy] = useState(false);
  const { data, mutate } = useSWR<HistoryReport>(`/api/repositories/${repoId}/history-secrets`, fetcher, {
    refreshInterval: (d) => (d?.latest?.status === "running" ? 2000 : 0),
  });
  if (!data) return null;
  const a = data.latest;
  const run = async () => {
    setBusy(true);
    try { await api(`/api/repositories/${repoId}/history-secrets`, { method: "POST" }); toast.success("Checking git history for secrets"); mutate(); }
    catch (e) { toast.error((e as Error).message); }
    finally { setBusy(false); }
  };
  const canRun = data.available && data.gitleaks && !scansOff && a?.status !== "running";
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><History className="size-4 text-accent" />Secrets in git history</CardTitle>
        {canRun && <Button size="sm" variant="secondary" onClick={run} disabled={busy}><Play className="size-3.5" />{a ? "Check again" : "Check history"}</Button>}
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted">Deleting a key from the code does not un-leak it: anyone with the repository can still read it in an old commit.
          This checks recent commits and tells you which keys to rotate.</p>
        {!data.available ? <p className="text-muted">Available for repositories added from GitHub or a git URL. Uploaded ZIP files have no commit history.</p>
          : !a ? <p className="text-muted">{data.gitleaks ? "Not checked yet." : "Needs Gitleaks on the server."}</p>
          : a.status === "running" ? <p className="text-muted">Checking the last {a.max_commits} commits…</p>
          : a.status === "failed" ? <p className="text-sev-high">{a.error ?? "The history check failed."}</p> : <>
            <div className="flex flex-wrap items-baseline gap-x-6 gap-y-1">
              <span><span className="text-2xl font-semibold tabular-nums">{a.deleted_in_history}</span> <span className="text-muted">deleted from the code but still in history</span></span>
              <span><span className="font-semibold tabular-nums">{a.still_in_code}</span> <span className="text-muted">still in the code (also on the Findings page)</span></span>
              <span className="text-xs text-muted">{a.commits_scanned} commits checked · {formatDate(a.finished_at ?? a.created_at)}</span>
            </div>
            {a.items.length === 0 ? <p className="text-emerald-400">No secrets found in the commits checked.</p> : (
              <Table><THead><TR><TH>What</TH><TH>Where</TH><TH>Added in</TH><TH>Now</TH></TR></THead>
                <tbody>{a.items.slice(0, 50).map((i) => (
                  <TR key={`${i.commit}:${i.file}:${i.line}:${i.rule_id}`}>
                    <TD className="font-medium">{i.rule_id}</TD>
                    <TD className="font-mono text-xs">{i.file}{i.line ? `:${i.line}` : ""}</TD>
                    <TD className="text-xs"><span className="font-mono">{i.commit}</span>{i.message && <span className="text-muted"> · {i.message}</span>}</TD>
                    <TD>{i.status === "deleted_in_history" ? <Badge tone="blocked">rotate: deleted, still leaked</Badge> : <Badge tone="warnings">still in code</Badge>}</TD>
                  </TR>))}</tbody></Table>)}
            {a.deleted_in_history > 0 && <p className="text-xs text-muted">Fix: revoke and replace each key at its provider first. Rewriting history (git filter-repo) is optional and does not help once a key has been pushed.</p>}
          </>}
      </CardContent>
    </Card>
  );
}
