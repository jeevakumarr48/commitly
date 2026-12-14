"use client";
import Link from "next/link";
import { useState } from "react";
import useSWR from "swr";
import { toast } from "sonner";
import { Bot, ShieldCheck } from "lucide-react";
import { api, fetcher, type Finding, type Page } from "@/lib/api";
import { formatDate } from "@/lib/utils";
import { PageHeader } from "@/components/page-header";
import { RiskPill } from "@/components/findings/risk-pill";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Empty, ErrorState, Loading } from "@/components/ui/states";

type Status = { active: string; claude_configured: boolean; claude_model: string | null; local_model: string; fallback: string };
type Recent = { id: string; finding_id: string; finding_title: string; severity: string; provider: string; model: string | null; confidence: number; summary: string; created_at: string };

export default function AnalystPage() {
  const { data: status } = useSWR<Status>("/api/ai/status", fetcher);
  const { data: queue, error, isLoading } = useSWR<Page<Finding>>("/api/findings?status=open&severity=critical,high&sort=risk&page_size=10", fetcher);
  const { data: recent, mutate } = useSWR<Recent[]>("/api/ai/analyses?limit=15", fetcher);
  const [busy, setBusy] = useState<string | null>(null);

  const analyze = async (id: string) => {
    setBusy(id);
    try { await api(`/api/findings/${id}/analyze`, { method: "POST", body: "{}" }); toast.success("Analysis ready"); mutate(); }
    catch (e) { toast.error(e instanceof Error ? e.message : "Analysis failed"); }
    finally { setBusy(null); }
  };

  return (
    <>
      <PageHeader title="AI Security Analyst" subtitle="Context-aware explanations for the riskiest findings. Runs only when you ask; results are cached." />
      <div className="grid gap-6 lg:grid-cols-3">
        <Card><CardHeader><CardTitle className="flex items-center gap-2"><ShieldCheck className="size-4 text-accent" />Provider</CardTitle></CardHeader>
          <CardContent className="space-y-2 text-sm">{status ? <>
            <p className="flex justify-between gap-3"><span className="text-muted">Active</span><Badge tone={status.active === "claude" ? "demo" : "neutral"}>{status.active === "claude" ? "Claude API" : "Rule-based engine"}</Badge></p>
            <p className="flex justify-between gap-3"><span className="text-muted">Claude API</span>{status.claude_configured ? status.claude_model : "not configured"}</p>
            <p className="flex justify-between gap-3"><span className="text-muted">Local model</span><span className="min-w-0 break-all text-right text-xs">{status.local_model}</span></p>
            <p className="flex justify-between gap-3"><span className="text-muted">Fallback</span>Rule-based (always on)</p>
            <ul className="mt-3 list-disc space-y-1 pl-4 text-xs text-muted">
              <li>Only the finding, a short redacted snippet and repo metadata are sent. Never the whole repository.</li>
              <li>Repository content is fenced as untrusted data; embedded instructions are ignored.</li>
              <li>Output must match a strict schema or it is rejected and the rule-based engine answers instead.</li>
              <li>AI output never changes policy or release decisions.</li></ul></> : <Loading />}
          </CardContent></Card>

        <Card className="lg:col-span-2"><CardHeader><CardTitle>Priority queue: open critical and high findings</CardTitle></CardHeader>
          <CardContent>
            {error && <ErrorState error={error} />}{isLoading && <Loading />}
            {queue && queue.items.length === 0 && <Empty title="No open critical or high findings" />}
            <ul className="divide-y divide-border">{queue?.items.map((f) => (
              <li key={f.id} className="flex items-center justify-between gap-3 py-2.5 text-sm">
                <div className="min-w-0"><Link href={`/findings/${f.id}`} className="block truncate font-medium hover:text-accent">{f.title}</Link>
                  <p className="truncate text-[11px] text-muted">{f.file_path}{f.line ? `:${f.line}` : ""} · {f.scanners.join(" + ")}</p></div>
                <div className="flex shrink-0 items-center gap-3"><RiskPill score={f.risk_score} category={f.risk_category} />
                  <Button size="sm" variant="outline" disabled={busy !== null} onClick={() => analyze(f.id)}><Bot />{busy === f.id ? "…" : "Analyze"}</Button></div>
              </li>))}</ul>
          </CardContent></Card>
      </div>

      <Card className="mt-6"><CardHeader><CardTitle>Recent analyses</CardTitle></CardHeader><CardContent>
        {!recent?.length ? <p className="text-sm text-muted">No analyses yet.</p> : (
          <ul className="divide-y divide-border">{recent.map((r) => (
            <li key={r.id} className="py-3 text-sm"><div className="flex items-center justify-between gap-2">
              <Link href={`/findings/${r.finding_id}`} className="font-medium hover:text-accent">{r.finding_title}</Link>
              <span className="flex items-center gap-2 text-xs text-muted"><Badge tone={r.severity}>{r.severity}</Badge>{r.provider === "claude" ? "Claude" : "Rule-based"} · {Math.round(r.confidence * 100)}% · {formatDate(r.created_at)}</span></div>
              <p className="mt-1 line-clamp-2 text-xs text-muted">{r.summary}</p></li>))}</ul>)}
      </CardContent></Card>
    </>
  );
}
