"use client";
import Link from "next/link";
import useSWR from "swr";
import { Scale } from "lucide-react";
import { fetcher, type LicenseCategory, type LicenseReport } from "@/lib/api";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Table, TD, TH, THead, TR } from "@/components/ui/table";

const BAR: Record<LicenseCategory, string> = {
  "public-domain": "bg-emerald-500/70", permissive: "bg-emerald-500", unknown: "bg-surface-2", "weak-copyleft": "bg-sev-low",
  "strong-copyleft": "bg-sev-medium", "network-copyleft": "bg-sev-high", "source-available": "bg-sev-high", proprietary: "bg-sev-critical",
};

export function LicenseCompliance({ repoId }: { repoId: string }) {
  const { data } = useSWR<LicenseReport>(`/api/repositories/${repoId}/licenses`, fetcher);
  if (!data) return null;
  const risky = data.packages.filter((p) => p.severity);
  const shown = data.categories.filter((c) => data.by_category[c.key] > 0);
  return (
    <Card>
      <CardHeader><CardTitle className="flex items-center gap-2"><Scale className="size-4 text-accent" />License compliance</CardTitle></CardHeader>
      <CardContent className="space-y-4">
        {!data.available ? <p className="text-sm text-muted">No dependency inventory yet. Scan the repository with Trivy or Syft installed.</p> : <>
          <div className="flex flex-wrap items-baseline gap-x-6 gap-y-1 text-sm">
            <span><span className="text-2xl font-semibold tabular-nums">{data.risky}</span> <span className="text-muted">packages need attention</span></span>
            <span className="text-muted">License evidence for <span className="tabular-nums text-foreground">{data.with_evidence}/{data.total}</span> packages ({data.coverage}%)</span>
            {data.registry_filled > 0 && <span className="text-muted">{data.registry_filled} filled from PyPI / npm</span>}
          </div>
          <div className="flex h-2.5 overflow-hidden rounded-full bg-surface-2" aria-label="Packages by license category">
            {shown.map((c) => <div key={c.key} className={BAR[c.key]} style={{ width: `${(100 * data.by_category[c.key]) / data.total}%` }} title={`${c.label}: ${data.by_category[c.key]}`} />)}
          </div>
          <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
            {shown.map((c) => <li key={c.key} className="flex items-center gap-1.5"><span className={`size-2 rounded-full ${BAR[c.key]}`} />{c.label} <span className="tabular-nums text-foreground">{data.by_category[c.key]}</span></li>)}
          </ul>
          {data.by_category.unknown > 0 && !data.registry_lookup && (
            <p className="text-xs text-muted">{data.by_category.unknown} packages have no license in their metadata. Set <code>SF_LICENSE_LOOKUP=true</code> to fill them from the public PyPI and npm registries (off by default so scans stay offline).</p>)}
          {risky.length === 0 ? <p className="text-sm text-emerald-400">No copyleft, source-available or proprietary licenses found.</p> : (
            <Table><THead><TR><TH>Package</TH><TH>License</TH><TH>Category</TH><TH>Manifest</TH><TH /></TR></THead>
              <tbody>{risky.slice(0, 50).map((p) => (
                <TR key={`${p.manifest}:${p.name}@${p.version}`}>
                  <TD className="font-medium">{p.name} <span className="font-mono text-xs text-muted">{p.version}</span></TD>
                  <TD className="text-xs">{p.license}</TD>
                  <TD><Badge tone={p.severity ?? "neutral"}>{data.categories.find((c) => c.key === p.category)?.label}</Badge></TD>
                  <TD className="font-mono text-[11px] text-muted">{p.manifest}</TD>
                  <TD>{p.finding_id && <Link href={`/findings/${p.finding_id}`} className="text-xs text-accent hover:underline">Finding</Link>}</TD>
                </TR>))}</tbody></Table>)}
          <p className="text-[11px] text-muted">Dual licenses (A OR B) count as the least restrictive option; lists and AND as the most restrictive. Engineering triage, not legal advice.</p>
        </>}
      </CardContent>
    </Card>
  );
}
