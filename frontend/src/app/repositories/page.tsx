"use client";
import Link from "next/link";
import { useState } from "react";
import useSWR from "swr";
import { FlaskConical, Search } from "lucide-react";
import { fetcher, type Page, type Repository } from "@/lib/api";
import { formatDate } from "@/lib/utils";
import { PageHeader } from "@/components/page-header";
import { Card } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Empty, ErrorState, Loading } from "@/components/ui/states";
import { Table, TD, TH, THead, TR } from "@/components/ui/table";
import { AddRepoDialog } from "./add-repo-dialog";
import { useDemo } from "@/lib/demo";
import { UploadZipDialog } from "@/components/upload-zip-dialog";
import { useRouter } from "next/navigation";

const PAGE_SIZE = 20;

export default function RepositoriesPage() {
  const { readOnly } = useDemo();
  const router = useRouter();
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);
  const key = `/api/repositories?page=${page}&page_size=${PAGE_SIZE}${q ? `&q=${encodeURIComponent(q)}` : ""}`;
  const { data, error, isLoading, mutate } = useSWR<Page<Repository>>(key, fetcher, { keepPreviousData: true });
  const pages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1;

  return (
    <>
      <PageHeader title="Repositories" subtitle="Registered sources and their current security posture." actions={readOnly ? undefined : <><UploadZipDialog onDone={(r) => router.push(`/repositories/${r.id}`)} /><AddRepoDialog onCreated={() => mutate()} /></>} />
      <Card>
        <div className="flex items-center gap-2 border-b border-border p-3">
          <Search className="size-4 text-muted" />
          <Input value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} placeholder="Search repositories…" className="max-w-sm border-0 bg-transparent focus:ring-0" />
        </div>
        {error && <div className="p-4"><ErrorState error={error} onRetry={() => mutate()} /></div>}
        {isLoading && <Loading />}
        {data && data.items.length === 0 && <Empty title={q ? "No matches" : "No repositories registered"} hint="Upload a ZIP archive or register a GitHub repository to get started." />}
        {data && data.items.length > 0 && (
          <Table>
            <THead><TR><TH>Name</TH><TH>Source</TH><TH>Criticality</TH><TH>Score</TH><TH>Release</TH><TH>Last scan</TH></TR></THead>
            <tbody>{data.items.map((r) => (
              <TR key={r.id} className="hover:bg-surface-2/50">
                <TD><Link href={`/repositories/${r.id}`} className="font-medium hover:text-accent">{r.name}</Link>
                  {r.is_demo && <Badge tone="demo" className="ml-2"><FlaskConical className="size-3" />sample</Badge>}
                  {r.url && <p className="text-xs text-muted">{r.url}</p>}</TD>
                <TD><Badge>{r.source_type}</Badge></TD>
                <TD className="capitalize">{r.business_criticality}{r.internet_facing && <span className="ml-1 text-xs text-muted">· internet</span>}</TD>
                <TD className="tabular-nums">{r.security_score ?? "—"}</TD>
                <TD>{r.release_status ? <Badge tone={r.release_status}>{r.release_status}</Badge> : <span className="text-muted">Not evaluated</span>}</TD>
                <TD className="text-xs text-muted">{r.last_scan_at ? formatDate(r.last_scan_at) : "Never"}</TD>
              </TR>))}
            </tbody>
          </Table>
        )}
        {data && data.total > PAGE_SIZE && (
          <div className="flex items-center justify-end gap-2 border-t border-border p-3 text-xs text-muted">
            Page {page} of {pages}
            <Button size="sm" variant="outline" disabled={page <= 1} onClick={() => setPage(page - 1)}>Prev</Button>
            <Button size="sm" variant="outline" disabled={page >= pages} onClick={() => setPage(page + 1)}>Next</Button>
          </div>
        )}
      </Card>
    </>
  );
}
