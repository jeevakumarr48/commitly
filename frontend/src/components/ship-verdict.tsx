"use client";
import Link from "next/link";
import useSWR from "swr";
import { ArrowRight, Check, CheckCircle2, CircleAlert, ShieldAlert, TriangleAlert, X } from "lucide-react";
import { fetcher, type Finding, type Page, type ReleaseEvaluation, type Repository } from "@/lib/api";
import { reason, VERDICT, whatAndWhere } from "@/lib/humanize";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

const ICON = { blocked: ShieldAlert, warnings: TriangleAlert, ready: CheckCircle2 } as const;
const DOT: Record<string, string> = { critical: "bg-sev-critical", high: "bg-sev-high", medium: "bg-sev-medium", low: "bg-sev-low", info: "bg-sev-info" };

/** Top risks as plain sentences: what it is, where, and the one-line next step. */
export function FixFirst({ repoId, title = "Fix these first", limit = 3, bare = false }: { repoId?: string; title?: string; limit?: number; bare?: boolean }) {
  const { data } = useSWR<Page<Finding>>(`/api/findings?status=open&sort=risk&page_size=${limit}${repoId ? `&repository_id=${repoId}` : ""}`, fetcher);
  if (!data) return null;
  return (
    <div>
      {!bare && <p className="mb-2 text-xs font-semibold uppercase tracking-[0.12em] text-muted">{title}</p>}
      {data.items.length === 0 ? <p className="text-sm text-emerald-400">Nothing open. Nice work.</p> : (
        <ol>{data.items.map((f, i) => {
          const { kind, where } = whatAndWhere(f);
          return (
            <li key={f.id} className="border-t border-border first:border-t-0">
              <Link href={`/findings/${f.id}`} className="group -mx-2 flex items-center gap-3.5 rounded-lg px-2 py-3 transition-colors hover:bg-surface-2/60">
                <span className="w-5 shrink-0 font-mono text-xs text-muted">{String(i + 1).padStart(2, "0")}</span>
                <span className={cn("h-9 w-1 shrink-0 rounded-full", DOT[f.severity])} aria-hidden />
                <span className="min-w-0 flex-1">
                  <span className="block break-words text-sm font-medium leading-snug">{f.title}</span>
                  <span className="mt-0.5 block truncate font-mono text-xs text-muted">{where} · {kind} · {f.severity}</span>
                </span>
                <ArrowRight className="size-4 shrink-0 text-muted transition-transform group-hover:translate-x-0.5 group-hover:text-accent" />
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
    <section aria-label={`Can we ship ${repo.name}?`} className={cn("min-w-0 rounded-2xl border p-5 md:p-6", HERO[status])}>
      <div className="grid grid-cols-[minmax(0,1fr)] gap-6 lg:grid-cols-2">
        <div className="min-w-0">
          <p className="text-xs font-semibold uppercase tracking-[0.12em] text-muted">Can we ship {repo.name}?</p>
          <p className={cn("mt-2 flex items-center gap-2 text-2xl font-bold tracking-tight md:text-[28px]", v.tone)}><Icon className="size-7 shrink-0" />{v.word}</p>
          <p className="mt-1 text-sm text-muted">{v.say}</p>
          <div className="mt-4"><GateRow repoId={repo.id} /></div>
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
    </section>
  );
}

const PILL: Record<string, string> = {
  blocked: "bg-sev-critical/15 text-red-300", warnings: "bg-sev-medium/15 text-yellow-200", ready: "bg-emerald-500/15 text-emerald-300",
};
const HERO: Record<string, string> = {
  blocked: "border-sev-critical/35 bg-[linear-gradient(160deg,#1c1019,#110e1b)]",
  warnings: "border-sev-medium/35 bg-[linear-gradient(160deg,#1b170e,#11111a)]",
  ready: "border-emerald-500/35 bg-[linear-gradient(160deg,#0e1b17,#0e121b)]",
};
const RING: Record<string, string> = { blocked: "#f87171", warnings: "#facc15", ready: "#34d399" };

/** Circular gauge for a 0-100 score. Size comes from className (width/height). */
export function ScoreRing({ value, label, color, className }: { value: number | null; label: string; color: string; className?: string }) {
  const r = 58, c = 2 * Math.PI * r, v = Math.max(0, Math.min(100, value ?? 0));
  return (
    <div className={cn("relative shrink-0", className)}>
      <svg viewBox="0 0 140 140" className="size-full" role="img" aria-label={`${label} ${value ?? "unknown"} of 100`}>
        <circle cx="70" cy="70" r={r} fill="none" stroke="rgba(255,255,255,0.07)" strokeWidth="12" />
        <circle cx="70" cy="70" r={r} fill="none" stroke={color} strokeWidth="12" strokeLinecap="round"
          strokeDasharray={`${(v / 100) * c} ${c}`} transform="rotate(-90 70 70)" />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-xl font-bold tabular-nums sm:text-[28px]">{value ?? "—"}</span>
        <span className="hidden text-[11px] text-muted sm:block">{label}</span>
      </div>
    </div>
  );
}

const CHECKS = [
  { label: "Secrets", category: "secret" },
  { label: "Code", category: "sast" },
  { label: "Dependencies", category: "dependency,container" },
  { label: "Infra", category: "iac" },
  { label: "Licenses", category: "license" },
] as const;
const RANK: Record<string, number> = { critical: 2, high: 2, medium: 1, low: 1, info: 0 };
const GATE = [
  { icon: Check, cls: "bg-emerald-500/15 text-emerald-300", say: "clear" },
  { icon: TriangleAlert, cls: "bg-sev-medium/15 text-yellow-200", say: "medium or low issues open" },
  { icon: X, cls: "bg-sev-critical/15 text-red-300", say: "critical or high issues open" },
] as const;

/** One check: the worst open severity in these categories for this repository. */
function Gate({ repoId, label, category }: { repoId: string; label: string; category: string }) {
  const { data } = useSWR<Page<Finding>>(`/api/findings?status=open&sort=severity&page_size=1&repository_id=${repoId}&category=${category}`, fetcher);
  const level = data ? (data.items[0] ? RANK[data.items[0].severity] ?? 0 : 0) : null;
  const g = level == null ? null : GATE[level];
  const Icon = g?.icon;
  return (
    <span className="inline-flex items-center gap-1.5 text-xs text-muted" title={g ? `${label}: ${g.say}` : label}>
      <span className={cn("flex size-5 items-center justify-center rounded-full", g ? g.cls : "bg-border")}>
        {Icon && <Icon className="size-3" strokeWidth={3} aria-hidden />}
      </span>
      {label}<span className="sr-only">{g ? `: ${g.say}` : ""}</span>
    </span>
  );
}

/** The five release checks for a repository, from its open findings. */
export function GateRow({ repoId }: { repoId: string }) {
  return (
    <span className="flex flex-wrap items-center gap-x-3.5 gap-y-1.5" aria-label="Checks">
      {CHECKS.map((c) => <Gate key={c.label} repoId={repoId} label={c.label} category={c.category} />)}
    </span>
  );
}

/** Overview hero: overall verdict with a readiness ring, then every repository's verdict, worst first. */
export function ShipOverview({ readiness, className }: { readiness?: number | null; className?: string }) {
  const { data } = useSWR<Page<Repository>>("/api/repositories?page_size=50", fetcher);
  const repos = (data?.items ?? []).filter((r) => r.release_status);
  if (!repos.length) return null;
  const order = { blocked: 0, warnings: 1, ready: 2 } as const;
  repos.sort((a, b) => order[a.release_status!] - order[b.release_status!]);
  const blocked = repos.filter((r) => r.release_status === "blocked").length;
  const worst = repos[0].release_status!;
  const v = VERDICT[worst];
  const headline = blocked ? `${blocked} of ${repos.length} release${repos.length > 1 ? "s" : ""} can't ship yet`
    : worst === "warnings" ? "Releases can ship, with care" : "Everything is ready to ship";
  return (
    <section aria-label="Can we ship?" className={cn("grid min-w-0 grid-cols-[auto_minmax(0,1fr)] items-center gap-x-4 gap-y-4 rounded-2xl border p-5 sm:gap-x-7 md:p-6", HERO[worst], className)}>
      <ScoreRing value={readiness ?? null} label="readiness" color={RING[worst]} className="size-[84px] sm:row-span-2 sm:size-[132px]" />
      <div className="min-w-0">
        <p className="text-xs font-semibold uppercase tracking-[0.12em] text-muted">Can we ship?</p>
        <p className={cn("mt-1.5 text-[21px] font-bold leading-tight tracking-tight md:text-[30px]", v.tone)}>{headline}</p>
      </div>
      <div className="col-span-2 min-w-0 sm:col-span-1 sm:col-start-2">
        <ul className="space-y-2">{repos.map((r) => {
          const rv = VERDICT[r.release_status!];
          return (
            <li key={r.id}>
              <Link href={`/repositories/${r.id}`} className="block rounded-lg bg-black/25 px-3.5 py-3 text-sm transition-colors hover:bg-black/40">
                <span className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
                  <span className="min-w-0 flex-1 basis-40 truncate font-medium">{r.name}</span>
                  <span className={cn("rounded-full px-2.5 py-0.5 text-xs font-semibold", PILL[r.release_status!])}>{rv.word}</span>
                  {r.security_score != null && <span className="font-mono text-xs tabular-nums text-muted" title="Security score">{r.security_score}</span>}
                </span>
                <span className="mt-2.5 block"><GateRow repoId={r.id} /></span>
              </Link>
            </li>);
        })}</ul>
      </div>
    </section>
  );
}
