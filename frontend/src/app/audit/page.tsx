"use client";
import { toast } from "sonner";
import { useState } from "react";
import useSWR from "swr";
import { Download, Search } from "lucide-react";
import { download, fetcher, type AuditLog, type Page } from "@/lib/api";
import { formatDate } from "@/lib/utils";
import { PageHeader } from "@/components/page-header";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Empty, ErrorState, Loading } from "@/components/ui/states";
import { Table, TD, TH, THead, TR } from "@/components/ui/table";

const PAGE_SIZE = 25;

export default function AuditPage() {
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);
  const qs = q ? `&q=${encodeURIComponent(q)}` : "";
  const { data, error, isLoading, mutate } = useSWR<Page<AuditLog>>(`/api/audit-logs?page=${page}&page_size=${PAGE_SIZE}${qs}`, fetcher, { keepPreviousData: true });
  const pages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1;

  return (
    <>
      <PageHeader title="Audit & Reports" subtitle="Immutable record of scans, findings, AI analyses, policy changes and release decisions."
        actions={<>
          <Button size="sm" variant="outline" onClick={() => download(`/api/audit-logs/export?format=csv${qs}`).catch((e) => toast.error(e.message))}><Download />CSV</Button>
          <Button size="sm" variant="outline" onClick={() => download(`/api/audit-logs/export?format=json${qs}`).catch((e) => toast.error(e.message))}><Download />JSON</Button>
        </>} />
      <Card>
        <div className="flex items-center gap-2 border-b border-border p-3">
          <Search className="size-4 text-muted" />
          <Input value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} placeholder="Search action, actor, entity…" className="max-w-sm border-0 bg-transparent focus:ring-0" />
        </div>
        {error && <div className="p-4"><ErrorState error={error} onRetry={() => mutate()} /></div>}
        {isLoading && <Loading />}
        {data && data.items.length === 0 && <Empty title="No audit events" />}
        {data && data.items.length > 0 && (
          <Table>
            <THead><TR><TH>Time</TH><TH>Action</TH><TH>Actor</TH><TH>Entity</TH><TH>Details</TH></TR></THead>
            <tbody>{data.items.map((e) => (
              <TR key={e.id}>
                <TD className="whitespace-nowrap text-xs text-muted">{formatDate(e.created_at)}</TD>
                <TD><code className="text-accent">{e.action}</code></TD>
                <TD>{e.actor}</TD>
                <TD className="text-xs">{e.entity_type}<span className="text-muted"> · {e.entity_id?.slice(0, 8)}</span></TD>
                <TD className="max-w-md truncate font-mono text-xs text-muted">{JSON.stringify(e.details)}</TD>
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
