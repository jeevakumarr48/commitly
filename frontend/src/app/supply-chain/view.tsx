"use client";
import { useMemo, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import useSWR from "swr";
import { toast } from "sonner";
import { Container, Download, Search } from "lucide-react";
import { API_URL, api, fetcher, type Page, type Repository } from "@/lib/api";
import { PageHeader } from "@/components/page-header";
import { RepoSelect } from "@/components/repo-select";
import { Stat } from "@/components/stat";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Empty, ErrorState, Loading } from "@/components/ui/states";
import { Table, TD, TH, THead, TR } from "@/components/ui/table";

type Dep = { name: string; version: string | null; ecosystem: string | null; license: string | null; manifest: string | null; direct: boolean | null; vulnerabilities: number; source: string; risk: string };
type Sbom = { sbom_available: boolean; exports: Record<string, boolean>; dependencies: Dep[]; components: { name: string; version: string | null; type: string | null; purl: string | null; licenses: string[] }[];
  license_summary: Record<string, number>; vulnerable_dependencies: number };
type Changes = { available: boolean; reason?: string; added: { name: string; version: string }[]; removed: { name: string; version: string }[]; changed: { name: string; from: string; to: string }[] };
const RISK_TONE: Record<string, string> = { critical: "critical", high: "high", moderate: "medium", "none known": "neutral" };

export function SupplyChain() {
  const sp = useSearchParams();
  const router = useRouter();
  const { data: repos } = useSWR<Page<Repository>>("/api/repositories?page_size=200", fetcher);
  const repoId = sp.get("repository_id") ?? repos?.items[0]?.id ?? "";
  const { data, error, isLoading } = useSWR<Sbom>(repoId ? `/api/sbom/${repoId}` : null, fetcher);
  const { data: changes } = useSWR<Changes>(repoId ? `/api/repositories/${repoId}/dependency-changes` : null, fetcher);
  const [q, setQ] = useState("");
  const [vulnOnly, setVulnOnly] = useState(false);
  const [image, setImage] = useState("");
  const deps = useMemo(() => (data?.dependencies ?? []).filter((d) => (!vulnOnly || d.vulnerabilities > 0) && d.name.toLowerCase().includes(q.toLowerCase())), [data, q, vulnOnly]);

  const scanImage = async () => {
    try { await api(`/api/repositories/${repoId}/container-scan`, { method: "POST", body: JSON.stringify({ image }) });
      toast.success("Container scan queued. Results appear under Findings (category: container)."); setImage(""); }
    catch (e) { toast.error(e instanceof Error ? e.message : "Could not start container scan"); }
  };

  return (
    <>
      <PageHeader title="Supply Chain Security" subtitle="Dependency inventory (Trivy), SBOM (Syft) and container images. Only scanner-reported data is shown."
        actions={<RepoSelect value={repoId} allowAll={false} onChange={(v) => router.replace(`/supply-chain?repository_id=${v}`)} className="w-56" />} />
      {!repoId && <Card><Empty title="No repositories yet" hint="Upload a repository and scan it to build an inventory." /></Card>}
      {error && <ErrorState error={error} />}{isLoading && <Loading />}
      {data && (
        <div className="space-y-6">
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <Stat label="Dependencies" value={data.dependencies.length} hint="From Trivy package inventory" />
            <Stat label="Vulnerable packages" value={data.vulnerable_dependencies} tone={data.vulnerable_dependencies ? "critical" : "good"} />
            <Stat label="SBOM components" value={data.sbom_available ? data.components.length : "—"} hint={data.sbom_available ? "Syft" : "Syft not run / not installed"} />
            <Card className="p-4"><p className="text-[11px] font-medium uppercase tracking-wider text-muted">SBOM export</p>
              <div className="mt-3 flex gap-2">
                <Button size="sm" variant="outline" disabled={!data.exports.cyclonedx} asChild={data.exports.cyclonedx}>
                  {data.exports.cyclonedx ? <a href={`${API_URL}/api/sbom/${repoId}/export?format=cyclonedx`}><Download />CycloneDX</a> : <span>CycloneDX</span>}</Button>
                <Button size="sm" variant="outline" disabled={!data.exports.spdx} asChild={data.exports.spdx}>
                  {data.exports.spdx ? <a href={`${API_URL}/api/sbom/${repoId}/export?format=spdx`}><Download />SPDX</a> : <span>SPDX</span>}</Button>
              </div></Card>
          </div>

          <Card>
            <div className="flex flex-wrap items-center gap-3 border-b border-border p-3">
              <Search className="size-4 text-muted" /><Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter packages…" className="max-w-xs" />
              <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={vulnOnly} onChange={(e) => setVulnOnly(e.target.checked)} />Vulnerable only</label>
            </div>
            {deps.length === 0 ? <Empty title="No dependencies" hint="Trivy reports packages from lockfiles and manifests it recognizes." /> : (
              <Table><THead><TR><TH>Package</TH><TH>Version</TH><TH>Ecosystem</TH><TH>License</TH><TH>Vulns</TH><TH>Risk</TH><TH>Manifest</TH></TR></THead>
                <tbody>{deps.slice(0, 300).map((d) => (
                  <TR key={`${d.ecosystem}:${d.name}@${d.version}:${d.manifest}`}>
                    <TD className="font-medium">{d.name}{d.direct && <span className="ml-1 text-[10px] text-muted">direct</span>}</TD>
                    <TD className="font-mono text-xs">{d.version}</TD><TD className="text-xs">{d.ecosystem}</TD>
                    <TD className="text-xs text-muted">{d.license ?? "not reported"}</TD>
                    <TD className="tabular-nums">{d.vulnerabilities}</TD><TD><Badge tone={RISK_TONE[d.risk] ?? "neutral"}>{d.risk}</Badge></TD>
                    <TD className="font-mono text-[11px] text-muted">{d.manifest}</TD></TR>))}</tbody></Table>)}
          </Card>

          <div className="grid gap-6 lg:grid-cols-3">
            <Card><CardHeader><CardTitle>Licenses (SBOM)</CardTitle></CardHeader><CardContent>
              {Object.keys(data.license_summary).length === 0 ? <p className="text-sm text-muted">No license data reported.</p> :
                <ul className="space-y-1 text-sm">{Object.entries(data.license_summary).slice(0, 12).map(([l, n]) => (
                  <li key={l} className="flex justify-between"><span className="truncate">{l}</span><span className="tabular-nums text-muted">{n}</span></li>))}</ul>}
            </CardContent></Card>
            <Card><CardHeader><CardTitle>Changes since previous scan</CardTitle></CardHeader><CardContent className="text-sm">
              {!changes?.available ? <p className="text-muted">{changes?.reason ?? "—"}</p> : <>
                <p className="text-xs text-muted">{changes.added.length} added · {changes.removed.length} removed · {changes.changed.length} version changes</p>
                <ul className="mt-2 space-y-1 text-xs">
                  {changes.changed.slice(0, 8).map((c) => <li key={c.name}><span className="font-medium">{c.name}</span> <span className="text-muted">{c.from} → </span><span className="text-emerald-400">{c.to}</span></li>)}
                  {changes.added.slice(0, 5).map((c) => <li key={"+" + c.name} className="text-emerald-400">+ {c.name} {c.version}</li>)}
                  {changes.removed.slice(0, 5).map((c) => <li key={"-" + c.name} className="text-sev-critical">− {c.name} {c.version}</li>)}
                </ul></>}
            </CardContent></Card>
            <Card><CardHeader><CardTitle className="flex items-center gap-2"><Container className="size-4 text-accent" />Container image scan</CardTitle></CardHeader><CardContent className="space-y-2">
              <p className="text-xs text-muted">Runs <code>trivy image</code> on demand. Trivy pulls the image, so it must be reachable from the backend host.</p>
              <Input value={image} onChange={(e) => setImage(e.target.value)} placeholder="python:3.8-slim" />
              <Button size="sm" disabled={!image.trim()} onClick={scanImage}>Scan image</Button>
            </CardContent></Card>
          </div>
        </div>
      )}
    </>
  );
}
