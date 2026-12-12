"use client";
import useSWR from "swr";
import { CheckCircle2, ExternalLink, GitPullRequest, Webhook, XCircle } from "lucide-react";
import { API_URL, fetcher, type Page, type Repository, type Scan } from "@/lib/api";
import { formatDate } from "@/lib/utils";
import { PageHeader } from "@/components/page-header";
import { LiveIndicator } from "@/components/live-activity";
import { ScanStatus } from "@/components/scan-status";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, ErrorState, Loading } from "@/components/ui/states";
import { Table, TD, TH, THead, TR } from "@/components/ui/table";

type Integration = { webhook_enabled: boolean; webhook_path: string; events: string[]; commit_status_enabled: boolean; status_context: string; pr_max_new_high: number };
type PR = { demo?: boolean; number?: number | null; title?: string; url?: string; head_ref?: string; base_ref?: string; head_sha?: string };
type Item = { title: string; severity: string; category: string; file?: string | null; line?: number | null };

const flag = (on: boolean, yes: string, no: string) => (
  <span className="flex items-center gap-1.5">{on ? <CheckCircle2 className="size-4 text-emerald-400" /> : <XCircle className="size-4 text-muted" />}{on ? yes : no}</span>
);

export function PullRequestsView() {
  const { data: integ } = useSWR<Integration>("/api/integrations/github", fetcher);
  const { data: scans, error, isLoading, mutate } = useSWR<Page<Scan>>("/api/scans?trigger=pull_request&page_size=50", fetcher);
  const { data: repos } = useSWR<Page<Repository>>("/api/repositories?page_size=200", fetcher);
  const names = Object.fromEntries((repos?.items ?? []).map((r) => [r.id, r.name]));

  return (
    <>
      <PageHeader title="Pull Request Security" subtitle="Every pull request is scanned on open and on each push. Only issues the change introduces can fail the gate."
        actions={<LiveIndicator />} />
      <div className="grid gap-6 lg:grid-cols-3">
        <Card>
          <CardHeader><CardTitle className="flex items-center gap-2"><Webhook className="size-4 text-accent" />GitHub integration</CardTitle></CardHeader>
          <CardContent className="space-y-2 text-sm">
            {!integ ? <Loading /> : <>
              {flag(integ.webhook_enabled, "Webhook receiver enabled", "Webhook disabled: set SF_GITHUB_WEBHOOK_SECRET")}
              {flag(integ.commit_status_enabled, `Posts "${integ.status_context}" status to PRs`, "Commit status off: set SF_GITHUB_TOKEN (optional)")}
              <p className="text-xs text-muted">Gate: fail on any new critical or new secret, or more than {integ.pr_max_new_high} new high finding(s).</p>
            </>}
          </CardContent>
        </Card>
        <Card className="lg:col-span-2">
          <CardHeader><CardTitle>Connect a repository</CardTitle></CardHeader>
          <CardContent className="space-y-2 text-xs text-muted">
            <ol className="list-decimal space-y-1 pl-4">
              <li>Register the GitHub repository on the Repositories page.</li>
              <li>In GitHub: Settings → Webhooks → Add webhook. Payload URL <code className="text-accent">{API_URL}{integ?.webhook_path ?? "/api/webhooks/github"}</code>, content type <code>application/json</code>, the same secret as <code>SF_GITHUB_WEBHOOK_SECRET</code>, events: Pushes and Pull requests.</li>
              <li>No public server? Use the bundled GitHub Action instead (<code>.github/workflows/commitly-gate.yml</code>). It runs Commitly inside CI and uploads SARIF to code scanning.</li>
            </ol>
            <p>Signatures are verified with HMAC-SHA256, replays are ignored, and pull request scans never change the default branch&apos;s findings.</p>
          </CardContent>
        </Card>
      </div>

      <Card className="mt-6">
        <CardHeader><CardTitle className="flex items-center gap-2"><GitPullRequest className="size-4 text-accent" />Pull request gate results</CardTitle></CardHeader>
        <CardContent>
          {error && <ErrorState error={error} onRetry={() => mutate()} />}
          {isLoading && <Loading />}
          {scans && scans.items.length === 0 && <Empty title="No pull requests scanned yet" hint="Results appear here live as soon as GitHub sends a pull request event." />}
          {scans && scans.items.length > 0 && (
            <Table>
              <THead><TR><TH>Pull request</TH><TH>Repository</TH><TH>Gate</TH><TH>New</TH><TH>Fixed</TH><TH>Top new issues</TH><TH>When</TH></TR></THead>
              <tbody>{scans.items.map((s) => {
                const sum = (s.summary ?? {}) as Record<string, unknown>;
                const pr = (sum.pull_request ?? {}) as PR;
                const gate = sum.pr_gate as { result: string; reasons: string[] } | undefined;
                const items = (sum.introduced_items ?? []) as Item[];
                return (
                  <TR key={s.id}>
                    <TD className="max-w-xs">
                      {pr.url ? <a href={pr.url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-accent hover:underline">#{pr.number} {pr.title}<ExternalLink className="size-3" /></a>
                        : <span>{pr.number ? `#${pr.number}` : "CI run"} {pr.title}</span>}
                      {pr.demo && <Badge tone="demo" className="ml-1">sample</Badge>}
                      {pr.head_ref && <p className="text-[11px] text-muted">{pr.head_ref} → {pr.base_ref || "default"}{pr.head_sha ? ` · ${pr.head_sha.slice(0, 7)}` : ""}</p>}
                    </TD>
                    <TD className="text-xs">{names[s.repository_id] ?? s.repository_id.slice(0, 8)}</TD>
                    <TD>{gate ? <div><Badge tone={gate.result === "pass" ? "ready" : "blocked"}>{gate.result}</Badge><p className="mt-1 text-[11px] text-muted">{gate.reasons.join("; ")}</p></div> : <ScanStatus status={s.status} />}</TD>
                    <TD className="tabular-nums">{typeof sum.introduced === "number" ? sum.introduced : "—"}</TD>
                    <TD className="tabular-nums">{typeof sum.fixed === "number" ? sum.fixed : "—"}</TD>
                    <TD className="max-w-sm text-xs">{items.slice(0, 3).map((x, i) => (
                      <p key={i} className="truncate"><Badge tone={x.severity} className="mr-1">{x.severity}</Badge>{x.title} <span className="text-muted">{x.file}{x.line ? `:${x.line}` : ""}</span></p>))}
                      {items.length === 0 && gate && <span className="text-muted">None</span>}</TD>
                    <TD className="text-xs text-muted">{formatDate(s.created_at)}</TD>
                  </TR>
                );
              })}</tbody>
            </Table>
          )}
        </CardContent>
      </Card>
    </>
  );
}
