"use client";
import Link from "next/link";
import { useState } from "react";
import { useParams } from "next/navigation";
import useSWR from "swr";
import { toast } from "sonner";
import { ArrowLeft, Bot, CheckCircle2, Wrench } from "lucide-react";
import { api, fetcher, type FindingDetail, type Repository, type RiskFactor } from "@/lib/api";
import { formatDate } from "@/lib/utils";
import { PageHeader } from "@/components/page-header";
import { AnalysisPanel } from "@/components/findings/analysis-panel";
import { PatchCard } from "@/components/findings/patch-card";
import { RiskPill } from "@/components/findings/risk-pill";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { Input, Label, Select } from "@/components/ui/input";
import { Empty, ErrorState, Loading } from "@/components/ui/states";

const KIND_TONE = { evidence: "ready", context: "low", inferred: "warnings" } as const;

export function FindingDetailView() {
  const { id } = useParams<{ id: string }>();
  const { data: f, error, isLoading, mutate } = useSWR<FindingDetail>(`/api/findings/${id}`, fetcher);
  const { data: repo } = useSWR<Repository>(f ? `/api/repositories/${f.repository_id}` : null, fetcher);
  const [busy, setBusy] = useState<string | null>(null);
  const [triage, setTriage] = useState({ open: false, status: "accepted", reason: "" });

  const run = async (kind: "analyze" | "remediate") => {
    setBusy(kind);
    try {
      await api(`/api/findings/${id}/${kind}`, { method: "POST", body: JSON.stringify({ provider: "auto" }) });
      toast.success(kind === "analyze" ? "Analysis ready" : "Remediation suggestion generated");
      mutate();
    } catch (e) { toast.error(e instanceof Error ? e.message : "Request failed"); }
    finally { setBusy(null); }
  };
  const setStatus = async (status: string, reason = "") => {
    try {
      await api(`/api/findings/${id}`, { method: "PATCH", body: JSON.stringify({ status, reason }) });
      toast.success(`Marked ${status.replace("_", " ")}. Release readiness re-evaluated.`);
      setTriage({ open: false, status: "accepted", reason: "" }); mutate();
    } catch (e) { toast.error(e instanceof Error ? e.message : "Update failed"); }
  };

  if (isLoading) return <Loading />;
  if (error || !f) return <ErrorState error={error ?? new Error("Not found")} />;
  const factors = (f.risk_factors ?? []).filter((x): x is RiskFactor => "factor" in x);
  const evidence = (f.risk_factors ?? []).find((x) => "evidence" in x) as { evidence: Record<string, unknown> } | undefined;
  const analysis = f.analyses[0];

  return (
    <>
      <Link href={`/findings?repository_id=${f.repository_id}`} className="mb-3 inline-flex items-center gap-1 text-xs text-muted hover:text-foreground"><ArrowLeft className="size-3" />Findings</Link>
      <PageHeader title={f.title} subtitle={`${repo?.name ?? ""} · ${f.file_path ?? ""}${f.line ? `:${f.line}` : ""}`} actions={<>
        {f.status === "open" ? <>
          <Button size="sm" variant="outline" onClick={() => setStatus("resolved")}><CheckCircle2 />Mark resolved</Button>
          <Dialog open={triage.open} onOpenChange={(o) => setTriage({ ...triage, open: o })}>
            <DialogTrigger asChild><Button size="sm" variant="ghost">Accept / false positive…</Button></DialogTrigger>
            <DialogContent title="Triage finding" description="A justification is required and recorded in the audit log. Accepted findings no longer count against release policies.">
              <div className="space-y-3">
                <div className="space-y-1"><Label>Decision</Label><Select value={triage.status} onChange={(e) => setTriage({ ...triage, status: e.target.value })}>
                  <option value="accepted">Accept risk</option><option value="false_positive">False positive</option></Select></div>
                <div className="space-y-1"><Label>Reason</Label><Input value={triage.reason} maxLength={500} onChange={(e) => setTriage({ ...triage, reason: e.target.value })} placeholder="e.g. Test fixture, not deployed" /></div>
                <div className="flex justify-end gap-2"><Button variant="ghost" onClick={() => setTriage({ ...triage, open: false })}>Cancel</Button>
                  <Button disabled={!triage.reason.trim()} onClick={() => setStatus(triage.status, triage.reason)}>Confirm</Button></div>
              </div>
            </DialogContent>
          </Dialog></> : <Button size="sm" variant="outline" onClick={() => setStatus("open")}>Reopen</Button>}
      </>} />

      <div className="grid gap-6 lg:grid-cols-3">
        <div className="space-y-6 lg:col-span-2">
          <Card><CardHeader><CardTitle>Finding</CardTitle><div className="flex gap-2"><Badge tone={f.severity}>{f.severity}</Badge>
            <Badge tone={f.status === "open" ? "warnings" : "ready"}>{f.status.replace("_", " ")}</Badge>{f.is_demo && <Badge tone="demo">sample data</Badge>}</div></CardHeader>
            <CardContent className="space-y-3 text-sm">
              {f.description && <p className="whitespace-pre-wrap text-muted">{f.description}</p>}
              {f.snippet && <pre className="overflow-x-auto rounded bg-background p-3 font-mono text-xs leading-relaxed">{f.snippet}</pre>}
              <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-xs md:grid-cols-3">
                <div><dt className="text-muted">Rule</dt><dd className="font-mono">{f.rule_id}</dd></div>
                <div><dt className="text-muted">Category</dt><dd>{f.category}</dd></div>
                <div><dt className="text-muted">Scanners</dt><dd>{f.scanners.join(" + ")}{f.occurrences > 1 && ` (${f.occurrences} reports merged)`}</dd></div>
                {f.cwe && <div><dt className="text-muted">CWE</dt><dd>{f.cwe.join(", ")}</dd></div>}
                {f.cve && <div><dt className="text-muted">CVE</dt><dd>{f.cve}</dd></div>}
                {f.package_name && <div><dt className="text-muted">Package</dt><dd>{f.package_name} {f.package_version}{f.fixed_version && <span className="text-emerald-400"> → {f.fixed_version}</span>}</dd></div>}
                <div><dt className="text-muted">First seen</dt><dd>{formatDate(f.first_seen_at)}</dd></div>
                <div><dt className="text-muted">Last seen</dt><dd>{formatDate(f.last_seen_at)}</dd></div>
              </dl>
              {Array.isArray(evidence?.evidence?.references) && (evidence.evidence.references as string[]).length > 0 && (
                <div className="text-xs"><p className="text-muted">References</p>
                  {(evidence.evidence.references as string[]).map((r) => <a key={r} href={r} target="_blank" rel="noreferrer noopener" className="block truncate text-accent hover:underline">{r}</a>)}</div>)}
            </CardContent></Card>

          <Card><CardHeader><CardTitle className="flex items-center gap-2"><Bot className="size-4 text-accent" />AI Security Analyst</CardTitle>
            <Button size="sm" onClick={() => run("analyze")} disabled={busy !== null}>{busy === "analyze" ? "Analyzing…" : analysis ? "Re-run analysis" : "Analyze"}</Button></CardHeader>
            <CardContent>{analysis ? <AnalysisPanel a={analysis} /> :
              <Empty title="Not analyzed yet" hint="Analysis runs only when requested. It sends only this finding's minimal context, never the whole repository." />}</CardContent></Card>

          <Card><CardHeader><CardTitle className="flex items-center gap-2"><Wrench className="size-4 text-accent" />Remediation</CardTitle>
            <Button size="sm" variant="secondary" onClick={() => run("remediate")} disabled={busy !== null || f.status !== "open"}>{busy === "remediate" ? "Generating…" : "Suggest fix"}</Button></CardHeader>
            <CardContent className="space-y-3">{f.patches.length ? f.patches.map((p) => <PatchCard key={p.id} p={p} onChange={() => mutate()} />) :
              <Empty title="No suggestions yet" hint="Exact patches are produced only for mechanical fixes; other suggestions are labeled illustrative." />}</CardContent></Card>
        </div>

        <Card className="h-fit"><CardHeader><CardTitle>Risk assessment</CardTitle><RiskPill score={f.risk_score} category={f.risk_category} /></CardHeader>
          <CardContent className="space-y-3 text-sm">
            {f.priority && <div className="rounded border border-border bg-surface-2 p-3"><p className="text-lg font-semibold">{f.priority.priority} · <span className="capitalize">{f.priority.category}</span></p>
              <p className="text-xs text-muted">{f.priority.action}</p></div>}
            <ul className="space-y-2">{factors.map((x) => (
              <li key={x.factor} className="text-xs"><div className="flex items-center justify-between gap-2"><span className="font-medium">{x.factor}</span>
                <span className="flex items-center gap-1"><Badge tone={KIND_TONE[x.kind]}>{x.kind}</Badge><span className="w-10 text-right tabular-nums text-muted">{x.delta > 0 ? "+" : ""}{Math.round(x.delta * 10)}</span></span></div>
                <p className="text-muted">{x.detail}</p></li>))}</ul>
            <p className="text-[11px] text-muted">Evidence = observed by a scanner. Context = declared on the repository. Inferred = SentinelForge reasoning, not proof.</p>
          </CardContent></Card>
      </div>
    </>
  );
}
