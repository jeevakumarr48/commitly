"use client";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import useSWR from "swr";
import { toast } from "sonner";
import { ArrowLeft, Trash2 } from "lucide-react";
import { api, fetcher, type AuditLog, type Page, type Repository } from "@/lib/api";
import { formatDate } from "@/lib/utils";
import { PageHeader } from "@/components/page-header";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { ErrorState, Loading } from "@/components/ui/states";

export function RepositoryDetail() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const { data: repo, error, isLoading } = useSWR<Repository>(`/api/repositories/${id}`, fetcher);
  const { data: events } = useSWR<Page<AuditLog>>(`/api/audit-logs?repository_id=${id}&page_size=10`, fetcher);

  const remove = async () => {
    try {
      await api(`/api/repositories/${id}`, { method: "DELETE" });
      toast.success("Repository removed");
      router.push("/repositories");
    } catch (e) { toast.error(e instanceof Error ? e.message : "Delete failed"); }
  };

  if (isLoading) return <Loading />;
  if (error || !repo) return <ErrorState error={error ?? new Error("Not found")} />;

  return (
    <>
      <Link href="/repositories" className="mb-3 inline-flex items-center gap-1 text-xs text-muted hover:text-foreground"><ArrowLeft className="size-3" />Repositories</Link>
      <PageHeader title={repo.name} subtitle={repo.url ?? "Uploaded archive"} actions={<>
        <Button size="sm" disabled title="Scanner orchestrator ships in Phase 2">Run scan (Phase 2)</Button>
        <Dialog>
          <DialogTrigger asChild><Button size="sm" variant="outline"><Trash2 />Remove</Button></DialogTrigger>
          <DialogContent title={`Remove ${repo.name}?`} description="This deletes the repository and all of its scans and findings. The audit log keeps a record.">
            <div className="flex justify-end gap-2"><DialogClose asChild><Button variant="ghost">Cancel</Button></DialogClose>
              <Button variant="destructive" onClick={remove}>Remove repository</Button></div>
          </DialogContent>
        </Dialog></>} />
      <div className="grid gap-6 lg:grid-cols-3">
        <Card><CardHeader><CardTitle>Posture</CardTitle></CardHeader><CardContent className="space-y-2 text-sm">
          <p className="flex justify-between"><span className="text-muted">Security score</span>{repo.security_score ?? "Not scanned"}</p>
          <p className="flex justify-between"><span className="text-muted">Release</span>{repo.release_status ? <Badge tone={repo.release_status}>{repo.release_status}</Badge> : "Not evaluated"}</p>
          <p className="flex justify-between"><span className="text-muted">Criticality</span><span className="capitalize">{repo.business_criticality}</span></p>
          <p className="flex justify-between"><span className="text-muted">Internet-facing</span>{repo.internet_facing ? "Yes" : "No"}</p>
          <p className="flex justify-between"><span className="text-muted">Branch</span>{repo.default_branch}</p>
        </CardContent></Card>
        <Card className="lg:col-span-2"><CardHeader><CardTitle>Activity</CardTitle></CardHeader><CardContent>
          <ul className="divide-y divide-border text-sm">{events?.items.map((e) => (
            <li key={e.id} className="flex justify-between py-2"><code className="text-accent">{e.action}</code><span className="text-xs text-muted">{formatDate(e.created_at)}</span></li>))}</ul>
        </CardContent></Card>
      </div>
    </>
  );
}
