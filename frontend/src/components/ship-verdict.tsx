"use client";
import Link from "next/link";
import useSWR from "swr";
import { ArrowRight, CheckCircle2, CircleAlert, ShieldAlert, TriangleAlert } from "lucide-react";
import { fetcher, type Finding, type Page, type ReleaseEvaluation, type Repository } from "@/lib/api";
import { reason, VERDICT, whatAndWhere } from "@/lib/humanize";
import { Card } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

const ICON = { blocked: ShieldAlert, warnings: TriangleAlert, ready: CheckCircle2 } as const;
const DOT: Record<string, string> = { critical: "bg-sev-critical", high: "bg-sev-high", medium: "bg-sev-medium", low: "bg-sev-low", info: "bg-sev-info" };

/** Top risks as plain sentences: what it is, where, and the one-line next step. */
export function FixFirst({ repoId, title = "Fix these first", limit = 3 }: { repoId?: string; title?: string; limit?: number }) {
  const { data } = useSWR<Page<Finding>>(`/api/findings?status=open&sort=risk&page_size=${limit}${repoId ? `&repository_id=${repoId}` : ""}`, fetcher);
  if (!data) return null;
  return (
    <div>
      <p className="mb-2 text-xs font-medium uppercase tracking-wider text-muted">{title}</p>
      {data.items.length === 0 ? <p className="text-sm text-emerald-400">Nothing open. Nice work.</p> : (
        <ol className="space-y-2">{data.items.map((f, i) => {
          const { kind, where } = whatAndWhere(f);
          return (
            <li key={f.id}>
              <Link href={`/findings/${f.id}`} className="group flex items-start gap-3 rounded-md border border-border bg-surface-2/40 p-3 transition-colors hover:border-accent/50 hover:bg-surface-2">
                <span className="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full bg-surface-2 text-xs font-semibold text-muted">{i + 1}</span>
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-2 text-xs text-muted"><span className={cn("size-2 rounded-full", DOT[f.severity])} />{kind} · {f.severity}</span>
                  <span className="mt-0.5 block truncate text-sm font-medium">{f.title}</span>
                  <span className="block truncate font-mono text-xs text-muted">{where}</span>
                </span>
                <ArrowRight className="mt-1 size-4 shrink-0 text-muted transition-transform group-hover:translate-x-0.5 group-hover:text-accent" />
              </Link>
            </li>);
        })}</ol>)}
    </div>
  );
}

/** "Can we ship?" for one repository: verdict in words, the reasons, and what to fix first. */
export function ShipVerdict({ repo }: { repo: Repository }) {
  const { data } = useSWR<Page<ReleaseEvaluation>>(`/api/repositories/${repo.id}/release-evaluations?page_size=1`, fetcher);
  const ev = data?.items[0];
  const status = (ev?.status ?? repo.release_status) as keyof typeof VERDICT | null;
  if (!status) return null;
  const v = VERDICT[status];
  const Icon = ICON[status];
  const reasons = ev?.reasons ?? [];
  return (
    <Card className={cn("p-5 ring-1", v.ring)}>
      <div className="grid gap-6 lg:grid-cols-2">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-muted">Can we ship {repo.name}?</p>
          <p className={cn("mt-2 flex items-center gap-2 text-2xl font-semibold", v.tone)}><Icon className="size-7" />{v.word}</p>
          <p className="mt-1 text-sm text-muted">{v.say}</p>
          {reasons.length > 0 && (
            <ul className="mt-4 space-y-2 text-sm">{reasons.slice(0, 5).map((r) => {
              const { title, detail } = reason(r);
              return (
                <li key={r.text} className="flex gap-2">
                  <CircleAlert className={cn("mt-0.5 size-4 shrink-0", r.type === "blocking" ? "text-sev-critical" : r.type === "warning" ? "text-sev-medium" : "text-sev-low")} />
                  <span><span className="font-medium">{title}</span>{detail && <span className="text-muted"> · {detail}</span>}
                    {r.type !== "blocking" && <Badge className="ml-2" tone={r.type === "warning" ? "warnings" : "info"}>{r.type === "warning" ? "warning" : "needs approval"}</Badge>}</span>
                </li>);
            })}</ul>)}
        </div>
        <FixFirst repoId={repo.id} />
      </div>
    </Card>
  );
}

/** Overview hero: every repository's verdict in one line each, worst first, then the top risks across all of them. */
export function ShipOverview() {
  const { data } = useSWR<Page<Repository>>("/api/repositories?page_size=50", fetcher);
  const repos = (data?.items ?? []).filter((r) => r.release_status);
  if (!repos.length) return null;
  const order = { blocked: 0, warnings: 1, ready: 2 } as const;
  repos.sort((a, b) => order[a.release_status!] - order[b.release_status!]);
  const blocked = repos.filter((r) => r.release_status === "blocked").length;
  const worst = repos[0].release_status!;
  const v = VERDICT[worst];
  const Icon = ICON[worst];
  const headline = blocked ? `${blocked} of ${repos.length} release${repos.length > 1 ? "s" : ""} can't ship yet`
    : worst === "warnings" ? "Releases can ship, with care" : "Everything is ready to ship";
  return (
    <Card className={cn("p-5 ring-1", v.ring)}>
      <div className="grid gap-6 lg:grid-cols-2">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-muted">Can we ship?</p>
          <p className={cn("mt-2 flex items-center gap-2 text-2xl font-semibold", v.tone)}><Icon className="size-7" />{headline}</p>
          <ul className="mt-4 space-y-2">{repos.map((r) => {
            const rv = VERDICT[r.release_status!];
            return (
              <li key={r.id}>
                <Link href={`/repositories/${r.id}`} className="flex items-center justify-between gap-3 rounded-md border border-border bg-surface-2/40 px-3 py-2 text-sm transition-colors hover:border-accent/50">
                  <span className="truncate font-medium">{r.name}</span>
                  <span className={cn("shrink-0 text-xs font-medium", rv.tone)}>{rv.word}{r.security_score != null && <span className="ml-2 text-muted">score {r.security_score}</span>}</span>
                </Link>
              </li>);
          })}</ul>
        </div>
        <FixFirst title="Riskiest open issues, across all repositories" />
      </div>
    </Card>
  );
}
