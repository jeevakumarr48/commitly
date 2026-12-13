"use client";
import { useState } from "react";
import useSWR from "swr";
import { toast } from "sonner";
import { Download, GitPullRequest, ShieldCheck, Wand2 } from "lucide-react";
import { api, download, fetcher, type AutoFix } from "@/lib/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { ErrorState, Loading } from "@/components/ui/states";

/** Previews the deterministic fix set; the user chooses to download it, verify it by rescan, or open a PR. Nothing merges. */
export function AutoFixDialog({ repoId, disabled, onVerify, canVerify = true, canOpenPr = true }: { repoId: string; disabled?: boolean; onVerify?: () => void; canVerify?: boolean; canOpenPr?: boolean }) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState<"verify" | "pr" | null>(null);
  const { data, error, isLoading } = useSWR<AutoFix>(open ? `/api/repositories/${repoId}/autofix` : null, fetcher);
  const none = !!data && data.items.length === 0;

  const verify = async () => {
    setBusy("verify");
    try {
      await api(`/api/repositories/${repoId}/autofix/verify`, { method: "POST" });
      toast.info("Verifying fixes: rescanning a patched copy. The gate result will appear live.");
      setOpen(false); onVerify?.();
    } catch (e) { toast.error(e instanceof Error ? e.message : "Verify failed"); } finally { setBusy(null); }
  };
  const openPr = async () => {
    setBusy("pr");
    try {
      const r = await api<{ url: string; number: number }>(`/api/repositories/${repoId}/autofix/pull-request`, { method: "POST" });
      toast.success(`Pull request #${r.number} opened for review`, { action: { label: "Open", onClick: () => window.open(r.url, "_blank", "noopener") } });
      setOpen(false);
    } catch (e) { toast.error(e instanceof Error ? e.message : "Could not open the pull request"); } finally { setBusy(null); }
  };

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild><Button size="sm" variant="secondary" disabled={disabled} title="Bump vulnerable packages and apply safe code fixes"><Wand2 />Auto-fix</Button></DialogTrigger>
      <DialogContent className="max-w-3xl" title="Auto-fix"
        description="Deterministic fixes only: dependency upgrades to the lowest version that clears every advisory, and exact rewrites for known-safe patterns. Review before merging; nothing is merged for you.">
        {isLoading ? <Loading /> : error ? <ErrorState error={error} /> : data && (
          <div className="space-y-4">
            {none ? <p className="text-sm text-muted">No automatic fixes are available for the open findings.</p> : (
              <>
                <p className="text-sm">{data.items.length} change{data.items.length === 1 ? "" : "s"} in {data.files_changed.length} file{data.files_changed.length === 1 ? "" : "s"}, addressing {data.fixes_findings} finding{data.fixes_findings === 1 ? "" : "s"}.</p>
                <ul className="max-h-48 space-y-1 overflow-auto text-sm">
                  {data.items.map((i, n) => (
                    <li key={n} className="flex items-start gap-2">
                      <Badge tone={i.kind === "dependency" ? "neutral" : "warnings"}>{i.kind}</Badge>
                      <span><span className="font-medium">{i.title}</span> <span className="text-xs text-muted">{i.file}{i.line ? `:${i.line}` : ""}</span>
                        {i.note && <span className="block text-xs text-sev-medium">{i.note}</span>}</span>
                    </li>))}
                </ul>
                <pre className="max-h-56 overflow-auto rounded border border-border bg-background p-3 text-[11px] leading-relaxed">
                  {data.diff.split("\n").map((l, n) => (
                    <span key={n} className={l.startsWith("+") && !l.startsWith("+++") ? "text-emerald-400" : l.startsWith("-") && !l.startsWith("---") ? "text-sev-critical" : l.startsWith("@@") ? "text-accent" : "text-muted"}>{l}{"\n"}</span>))}
                </pre>
              </>)}
            {data.manual.length > 0 && (
              <details className="text-xs text-muted"><summary className="cursor-pointer">{data.manual.length} item{data.manual.length === 1 ? "" : "s"} need a human</summary>
                <ul className="mt-2 space-y-1">{data.manual.map((m, n) => <li key={n}><span className="text-foreground">{m.title}</span> in {m.file}: {m.reason}</li>)}</ul></details>)}
            {!none && (
              <div className="flex flex-wrap items-center justify-end gap-2 border-t border-border pt-4">
                <Button size="sm" variant="outline" onClick={() => download(`/api/repositories/${repoId}/autofix.patch`).catch((e) => toast.error(e.message))}><Download />Download patch</Button>
                {canVerify && <Button size="sm" variant="secondary" disabled={!!busy} onClick={verify} title="Rescan a patched copy with the PR gate"><ShieldCheck />{busy === "verify" ? "Starting…" : "Verify by rescan"}</Button>}
                {canOpenPr && <Button size="sm" disabled={!!busy || !data.can_open_pr} onClick={openPr} title={data.pr_unavailable_reason ?? "Create a branch and open a pull request on GitHub"}><GitPullRequest />{busy === "pr" ? "Opening…" : "Open pull request"}</Button>}
              </div>)}
            {!none && data.pr_unavailable_reason && <p className="text-right text-[11px] text-muted">{data.pr_unavailable_reason}</p>}
          </div>)}
      </DialogContent>
    </Dialog>
  );
}
