"use client";
import { toast } from "sonner";
import { Check, Copy, Download, X } from "lucide-react";
import { api, download, type Patch } from "@/lib/api";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";

const RESULT_TONE = { pass: "ready", fail: "blocked", skipped: "neutral" } as const;

export function PatchCard({ p, onChange }: { p: Patch; onChange: () => void }) {
  const copy = async () => {
    await navigator.clipboard.writeText(p.diff ?? p.after_code ?? "");
    toast.success("Copied to clipboard");
  };
  const decide = async (decision: "approved" | "rejected") => {
    try { await api(`/api/patches/${p.id}/decision`, { method: "POST", body: JSON.stringify({ decision }) }); toast.success(`Suggestion ${decision}`); onChange(); }
    catch (e) { toast.error(e instanceof Error ? e.message : "Failed"); }
  };
  return (
    <div className="space-y-3 rounded-md border border-border p-4 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="font-medium">{p.summary}</p>
        <div className="flex items-center gap-2 text-xs text-muted">
          <Badge>{p.provider === "claude" ? "Claude" : "Rule-based"}</Badge>
          <span>Fix confidence {Math.round(p.confidence * 100)}%</span>
          <Badge tone={p.approval_status === "approved" ? "ready" : p.approval_status === "rejected" ? "blocked" : "info"}>{p.approval_status}</Badge>
        </div>
      </div>
      {p.explanation && <p className="text-muted">{p.explanation}</p>}
      {p.diff ? (
        <pre className="overflow-x-auto rounded bg-background p-3 font-mono text-xs leading-relaxed">{p.diff.split("\n").map((l, i) => (
          <span key={i} className={l.startsWith("+") && !l.startsWith("+++") ? "text-emerald-400" : l.startsWith("-") && !l.startsWith("---") ? "text-sev-critical" : "text-muted"}>{l + "\n"}</span>))}</pre>
      ) : (p.before_code || p.after_code) && (
        <div className="grid gap-2 md:grid-cols-2">
          <div><p className="mb-1 text-[11px] uppercase tracking-wider text-muted">Before (illustrative)</p><pre className="overflow-x-auto rounded bg-background p-3 font-mono text-xs">{p.before_code}</pre></div>
          <div><p className="mb-1 text-[11px] uppercase tracking-wider text-muted">After (illustrative)</p><pre className="overflow-x-auto rounded bg-background p-3 font-mono text-xs">{p.after_code}</pre></div>
        </div>)}
      <div className="grid gap-3 text-xs md:grid-cols-3">
        <div><p className="mb-1 font-semibold uppercase tracking-wider text-muted">Validation</p>
          <ul className="space-y-1">{p.validations.map((v) => <li key={v.check} className="flex items-start gap-2"><Badge tone={RESULT_TONE[v.result]}>{v.result}</Badge><span>{v.check.replace(/_/g, " ")}{v.details && <span className="text-muted"> · {v.details}</span>}</span></li>)}</ul></div>
        <div><p className="mb-1 font-semibold uppercase tracking-wider text-muted">Before merging</p>
          <ul className="list-disc space-y-1 pl-4">{p.validation_requirements?.map((r) => <li key={r}>{r}</li>)}</ul></div>
        <div><p className="mb-1 font-semibold uppercase tracking-wider text-muted">Side effects</p>
          <ul className="list-disc space-y-1 pl-4">{p.side_effects?.map((r) => <li key={r}>{r}</li>)}</ul></div>
      </div>
      <p className="text-[11px] text-muted">Commitly never applies, commits or merges patches. A suggestion is not safe just because it was generated; review and test it.</p>
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="outline" onClick={copy}><Copy />Copy</Button>
        <Button size="sm" variant="outline" onClick={() => download(`/api/patches/${p.id}/download`).catch((e) => toast.error(e.message))}><Download />Download .patch</Button>
        {p.approval_status === "pending" && <>
          <Button size="sm" variant="secondary" onClick={() => decide("approved")}><Check />Approve suggestion</Button>
          <Button size="sm" variant="ghost" onClick={() => decide("rejected")}><X />Reject</Button></>}
      </div>
    </div>
  );
}
