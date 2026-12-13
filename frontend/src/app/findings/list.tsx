"use client";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import useSWR from "swr";
import { Search } from "lucide-react";
import { CATEGORIES, SEVERITIES, fetcher, type Finding, type Page } from "@/lib/api";
import { formatDate } from "@/lib/utils";
import { PageHeader } from "@/components/page-header";
import { RepoSelect } from "@/components/repo-select";
import { RiskPill } from "@/components/findings/risk-pill";
import { Card } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input, Select } from "@/components/ui/input";
import { Empty, ErrorState, Loading } from "@/components/ui/states";
import { Table, TD, TH, THead, TR } from "@/components/ui/table";

const PAGE_SIZE = 25;
type Key = "repository_id" | "severity" | "category" | "status" | "q" | "sort" | "page";

export function FindingsList() {
  const router = useRouter();
  const sp = useSearchParams();
  const get = (k: Key, d = "") => sp.get(k) ?? d;
  const status = get("status", "open");
  const page = Number(get("page", "1"));
  // Filters live in the URL so views are shareable and the back button works.
  const set = (k: string, v: string) => {
    const next = new URLSearchParams(sp.toString());
    if (v) next.set(k, v); else next.delete(k);
    if (k !== "page") next.delete("page");
    router.replace(`/findings?${next.toString()}`);
  };
  const qs = new URLSearchParams({ page: String(page), page_size: String(PAGE_SIZE), sort: get("sort", "risk") });
  for (const k of ["repository_id", "severity", "category", "q"] as const) if (get(k)) qs.set(k, get(k));
  if (status !== "all") qs.set("status", status);
  const { data, error, isLoading, mutate } = useSWR<Page<Finding>>(`/api/findings?${qs}`, fetcher, { keepPreviousData: true });
  const pages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1;

  return (
    <>
      <PageHeader title="Security Findings" subtitle="Normalized and deduplicated across scanners, ranked by explainable risk." />
      <Card>
        <div className="grid gap-2 border-b border-border p-3 md:grid-cols-6">
          <div className="flex items-center gap-2 md:col-span-2"><Search className="size-4 shrink-0 text-muted" />
            <Input defaultValue={get("q")} onKeyDown={(e) => e.key === "Enter" && set("q", (e.target as HTMLInputElement).value)}
              onBlur={(e) => e.target.value !== get("q") && set("q", e.target.value)} placeholder="Search title, file, rule, CVE, package…" /></div>
          <RepoSelect value={get("repository_id")} onChange={(v) => set("repository_id", v)} />
          <Select value={get("severity")} onChange={(e) => set("severity", e.target.value)} aria-label="Severity">
            <option value="">All severities</option><option value="critical,high">Critical + High</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}</Select>
          <Select value={get("category")} onChange={(e) => set("category", e.target.value)} aria-label="Category">
            <option value="">All categories</option>{CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}</Select>
          <div className="flex gap-2">
            <Select value={status} onChange={(e) => set("status", e.target.value)} aria-label="Status">
              {["open", "resolved", "accepted", "false_positive", "all"].map((s) => <option key={s} value={s}>{s.replace("_", " ")}</option>)}</Select>
            <Select value={get("sort", "risk")} onChange={(e) => set("sort", e.target.value)} aria-label="Sort">
              <option value="risk">Risk</option><option value="severity">Severity</option><option value="newest">Newest</option><option value="file">File</option></Select>
          </div>
        </div>
        {error && <div className="p-4"><ErrorState error={error} onRetry={() => mutate()} /></div>}
        {isLoading && <Loading />}
        {data && data.items.length === 0 && <Empty title="No findings match" hint="Adjust the filters, or run a scan from a repository page." />}
        {data && data.items.length > 0 && (
          <Table>
            <THead><TR><TH>Risk</TH><TH>Severity</TH><TH>Finding</TH><TH>Location</TH><TH>Scanners</TH><TH>Status</TH><TH>Last seen</TH></TR></THead>
            <tbody>{data.items.map((f) => (
              <TR key={f.id} className="hover:bg-surface-2/50">
                <TD><RiskPill score={f.risk_score} category={f.risk_category} /></TD>
                <TD><Badge tone={f.severity}>{f.severity}</Badge></TD>
                <TD className="max-w-md"><Link href={`/findings/${f.id}`} className="line-clamp-2 font-medium hover:text-accent">{f.title}</Link>
                  <p className="text-[11px] text-muted">{f.category} · {f.cve ?? f.rule_id}{f.owasp && ` · OWASP ${f.owasp}`}{f.is_demo && " · sample data"}
                    {f.reachability === "imported" && <span className="ml-1.5 rounded border border-sev-high/50 px-1 text-sev-high" title="Your code imports this package">imported</span>}
                    {f.reachability === "not_imported" && <span className="ml-1.5 rounded border border-border px-1" title="No first-party file imports this direct dependency">not imported</span>}</p></TD>
                <TD className="max-w-xs truncate font-mono text-xs text-muted" title={f.file_path ?? ""}>{f.file_path}{f.line ? `:${f.line}` : ""}</TD>
                <TD className="text-xs">{f.scanners.join(" + ")}</TD>
                <TD><Badge tone={f.status === "open" ? "warnings" : f.status === "resolved" ? "ready" : "neutral"}>{f.status.replace("_", " ")}</Badge></TD>
                <TD className="whitespace-nowrap text-xs text-muted">{formatDate(f.last_seen_at)}</TD>
              </TR>))}</tbody>
          </Table>
        )}
        {data && (
          <div className="flex items-center justify-between border-t border-border p-3 text-xs text-muted">
            <span>{data.total} finding{data.total === 1 ? "" : "s"}</span>
            {data.total > PAGE_SIZE && <span className="flex items-center gap-2">Page {page} of {pages}
              <Button size="sm" variant="outline" disabled={page <= 1} onClick={() => set("page", String(page - 1))}>Prev</Button>
              <Button size="sm" variant="outline" disabled={page >= pages} onClick={() => set("page", String(page + 1))}>Next</Button></span>}
          </div>
        )}
      </Card>
    </>
  );
}
