"use client";
import Link from "next/link";
import { useState } from "react";
import useSWR from "swr";
import { toast } from "sonner";
import { FlaskConical, Pencil, Plus, Trash2 } from "lucide-react";
import { api, fetcher, type Page, type Policy, type Repository } from "@/lib/api";
import { formatDate } from "@/lib/utils";
import { PageHeader } from "@/components/page-header";
import { RepoSelect } from "@/components/repo-select";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { Input, Label, Select } from "@/components/ui/input";
import { ErrorState, Loading } from "@/components/ui/states";
import { Table, TD, TH, THead, TR } from "@/components/ui/table";
import { useDemo } from "@/lib/demo";
import { ruleSentence } from "@/lib/humanize";

type RuleType = { rule_type: string; description: string; params: string[] };
type SimResult = { result: string; effect: string; reason: string; evidence: Record<string, unknown>; finding_ids: string[] };
const ACTION_TONE = { block: "blocked", warn: "warnings", require_approval: "info" } as const;
const DEFAULT_PARAMS: Record<string, object> = {
  max_findings: { severities: ["critical"], max_count: 0 }, max_risk: { min_risk_score: 65, max_count: 0 },
  required_scanners: { scanners: ["semgrep", "gitleaks"] }, prohibited_licenses: { licenses: ["AGPL-3.0"] },
  license_categories: { categories: ["network-copyleft", "proprietary"] },
};

function parseParams(text: string): Record<string, unknown> | null {
  try { const v = JSON.parse(text || "{}"); return v && typeof v === "object" && !Array.isArray(v) ? v : null; } catch { return null; }
}

function PolicyForm({ initial, onSaved, ruleTypes }: { initial?: Policy; onSaved: () => void; ruleTypes: RuleType[] }) {
  const [open, setOpen] = useState(false);
  const [f, setF] = useState({ key: initial?.key ?? "", name: initial?.name ?? "", description: initial?.description ?? "",
    rule_type: initial?.rule_type ?? "max_findings", action: initial?.action ?? "block",
    params: JSON.stringify(initial?.params ?? DEFAULT_PARAMS.max_findings, null, 2) });
  const save = async () => {
    const params = parseParams(f.params);
    if (!params) return toast.error("Parameters must be a JSON object");
    try {
      if (initial) await api(`/api/policies/${initial.id}`, { method: "PUT", body: JSON.stringify({ name: f.name, description: f.description, action: f.action, params }) });
      else await api("/api/policies", { method: "POST", body: JSON.stringify({ ...f, params }) });
      toast.success(initial ? "Policy updated (new version)" : "Policy created"); setOpen(false); onSaved();
    } catch (e) { toast.error(e instanceof Error ? e.message : "Save failed"); }
  };
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>{initial ? <Button size="icon" variant="ghost" aria-label="Edit policy"><Pencil /></Button> : <Button size="sm"><Plus />New policy</Button>}</DialogTrigger>
      <DialogContent title={initial ? `Edit ${initial.name}` : "New policy"} description="Policies are deterministic. Every change is versioned and audited.">
        <div className="space-y-3">
          {!initial && <div className="space-y-1"><Label>Key</Label><Input value={f.key} onChange={(e) => setF({ ...f, key: e.target.value })} placeholder="block-high-secrets" /></div>}
          <div className="space-y-1"><Label>Name</Label><Input value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></div>
          <div className="space-y-1"><Label>Description</Label><Input value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></div>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1"><Label>Rule</Label><Select disabled={!!initial} value={f.rule_type}
              onChange={(e) => setF({ ...f, rule_type: e.target.value, params: JSON.stringify(DEFAULT_PARAMS[e.target.value] ?? {}, null, 2) })}>
              {ruleTypes.map((r) => <option key={r.rule_type} value={r.rule_type}>{r.rule_type}</option>)}</Select></div>
            <div className="space-y-1"><Label>Action on failure</Label><Select value={f.action} onChange={(e) => setF({ ...f, action: e.target.value as Policy["action"] })}>
              <option value="block">block</option><option value="require_approval">require approval</option><option value="warn">warn</option></Select></div>
          </div>
          <p className="text-xs text-muted">{ruleTypes.find((r) => r.rule_type === f.rule_type)?.description}</p>
          <div className="space-y-1"><Label>Parameters (JSON)</Label>
            <textarea value={f.params} onChange={(e) => setF({ ...f, params: e.target.value })} rows={5}
              className="w-full rounded-md border border-border bg-background p-2 font-mono text-xs focus:outline-none focus:ring-2 focus:ring-primary" />
            {!parseParams(f.params) && <p className="text-xs text-sev-critical">Invalid JSON object</p>}</div>
          <div className="flex justify-end gap-2"><Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button onClick={save}>Save</Button></div>
        </div>
      </DialogContent>
    </Dialog>
  );
}

function Simulate({ p }: { p: Policy }) {
  const [repo, setRepo] = useState("");
  const [params, setParams] = useState(JSON.stringify(p.params, null, 2));
  const [res, setRes] = useState<SimResult | null>(null);
  const run = async () => {
    const parsed = parseParams(params);
    if (!parsed) return toast.error("Parameters must be a JSON object");
    try { setRes(await api<SimResult>(`/api/policies/${p.id}/simulate`, { method: "POST", body: JSON.stringify({ repository_id: repo, params: parsed }) })); }
    catch (e) { toast.error(e instanceof Error ? e.message : "Simulation failed"); }
  };
  return (
    <Dialog onOpenChange={() => setRes(null)}>
      <DialogTrigger asChild><Button size="icon" variant="ghost" aria-label="Simulate policy"><FlaskConical /></Button></DialogTrigger>
      <DialogContent title={`Simulate: ${p.name}`} description="Evaluates against current data with optional draft parameters. Nothing is saved and release status does not change.">
        <div className="space-y-3">
          <RepoSelect value={repo} onChange={setRepo} allowAll={false} />
          <textarea value={params} onChange={(e) => setParams(e.target.value)} rows={4} className="w-full rounded-md border border-border bg-background p-2 font-mono text-xs" />
          <Button disabled={!repo} onClick={run}>Run simulation</Button>
          {res && <div className="space-y-1 rounded border border-border bg-surface-2 p-3 text-sm">
            <p><Badge tone={res.result === "pass" ? "ready" : res.result === "fail" ? "blocked" : "neutral"}>{res.result}</Badge> <span className="ml-1">{res.reason}</span></p>
            <p className="text-xs text-muted">Effect: {res.effect}</p>
            {res.finding_ids.length > 0 && <p className="text-xs text-muted">{res.finding_ids.length} matching finding(s)</p>}
          </div>}
        </div>
      </DialogContent>
    </Dialog>
  );
}

export default function PoliciesPage() {
  const { data, error, isLoading, mutate } = useSWR<Policy[]>("/api/policies", fetcher);
  const { data: ruleTypes } = useSWR<RuleType[]>("/api/policies/rule-types", fetcher);
  const { data: repos, mutate: mutateRepos } = useSWR<Page<Repository>>("/api/repositories?page_size=200", fetcher);
  const { readOnly } = useDemo();

  const toggle = async (p: Policy) => {
    try { await api(`/api/policies/${p.id}`, { method: "PUT", body: JSON.stringify({ enabled: !p.enabled }) }); toast.success(`${p.name} ${p.enabled ? "disabled" : "enabled"}`); mutate(); }
    catch (e) { toast.error(e instanceof Error ? e.message : "Update failed"); }
  };
  const remove = async (p: Policy) => {
    try { await api(`/api/policies/${p.id}`, { method: "DELETE" }); toast.success("Policy deleted"); mutate(); }
    catch (e) { toast.error(e instanceof Error ? e.message : "Delete failed"); }
  };
  const evaluate = async (id: string) => {
    try { const ev = await api<{ status: string }>(`/api/repositories/${id}/evaluate-release`, { method: "POST" }); toast.success(`Release: ${ev.status}`); mutateRepos(); }
    catch (e) { toast.error(e instanceof Error ? e.message : "Evaluation failed"); }
  };

  return (
    <>
      <PageHeader title="Policies & Governance" subtitle="Deterministic release gates. AI can explain findings but never decides whether a release passes."
        actions={ruleTypes && !readOnly && <PolicyForm ruleTypes={ruleTypes} onSaved={() => mutate()} />} />
      {error && <ErrorState error={error} onRetry={() => mutate()} />}{isLoading && <Loading />}
      {data && ruleTypes && (
        <Card><Table>
          <THead><TR><TH>Enabled</TH><TH>Policy</TH><TH>What it checks</TH><TH>On failure</TH><TH>Version</TH><TH /></TR></THead>
          <tbody>{data.map((p) => (
            <TR key={p.id} className={p.enabled ? "" : "opacity-60"}>
              <TD><label className="inline-flex cursor-pointer items-center"><input type="checkbox" checked={p.enabled} disabled={readOnly} onChange={() => toggle(p)} aria-label={`Toggle ${p.name}`} /></label></TD>
              <TD><p className="font-medium">{p.name}</p><p className="text-xs text-muted">{p.description}</p></TD>
              <TD className="max-w-sm text-sm">{ruleSentence(p.rule_type, p.params ?? {})}<p className="mt-0.5 font-mono text-[11px] text-muted" title={JSON.stringify(p.params)}>{p.rule_type}</p></TD>
              <TD><Badge tone={ACTION_TONE[p.action]}>{p.action.replace("_", " ")}</Badge></TD>
              <TD className="text-xs text-muted">v{p.version} · {formatDate(p.updated_at)}</TD>
              <TD className="whitespace-nowrap"><Simulate p={p} />{!readOnly && <><PolicyForm initial={p} ruleTypes={ruleTypes} onSaved={() => mutate()} />
                <Dialog><DialogTrigger asChild><Button size="icon" variant="ghost" aria-label="Delete policy"><Trash2 /></Button></DialogTrigger>
                  <DialogContent title={`Delete ${p.name}?`} description="Past decisions keep their record. Disabling is usually the better choice.">
                    <div className="flex justify-end gap-2"><DialogClose asChild><Button variant="ghost">Cancel</Button></DialogClose>
                      <DialogClose asChild><Button variant="destructive" onClick={() => remove(p)}>Delete</Button></DialogClose></div>
                  </DialogContent></Dialog></>}</TD>
            </TR>))}</tbody>
        </Table></Card>
      )}
      <Card className="mt-6"><CardHeader><CardTitle>Release readiness by repository</CardTitle></CardHeader><CardContent>
        {!repos?.items.length ? <p className="text-sm text-muted">No repositories.</p> : (
          <ul className="divide-y divide-border">{repos.items.map((r) => (
            <li key={r.id} className="flex items-center justify-between py-2 text-sm">
              <Link href={`/repositories/${r.id}`} className="font-medium hover:text-accent">{r.name}</Link>
              <span className="flex items-center gap-3">{r.release_status ? <Badge tone={r.release_status}>{r.release_status}</Badge> : <span className="text-xs text-muted">not evaluated</span>}
                <Button size="sm" variant="outline" onClick={() => evaluate(r.id)}>Evaluate release</Button></span>
            </li>))}</ul>)}
      </CardContent></Card>
    </>
  );
}
