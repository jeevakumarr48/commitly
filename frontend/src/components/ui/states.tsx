import { AlertTriangle, Inbox, Loader2 } from "lucide-react";
import { cn } from "@/lib/utils";

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn("animate-pulse rounded bg-surface-2", className)} />;
}

export function Loading({ label = "Loading…" }: { label?: string }) {
  return <div className="flex items-center gap-2 p-6 text-sm text-muted"><Loader2 className="size-4 animate-spin" />{label}</div>;
}

export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const msg = error instanceof Error ? error.message : "Request failed";
  const status = (error as { status?: number } | null)?.status;
  const hint = status === 401 || status === 403 ? "" : " Is the backend running?";
  return (
    <div className="flex items-center justify-between gap-3 rounded-md border border-sev-critical/30 bg-sev-critical/10 p-4 text-sm">
      <span className="flex items-center gap-2 text-sev-critical"><AlertTriangle className="size-4" />{msg.replace(/\.$/, "")}.{hint}</span>
      {onRetry && <button className="text-xs underline" onClick={onRetry}>Retry</button>}
    </div>
  );
}

export function Empty({ title, hint, children }: { title: string; hint?: string; children?: React.ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-2 p-10 text-center">
      <Inbox className="size-8 text-muted" />
      <p className="text-sm font-medium">{title}</p>
      {hint && <p className="max-w-md text-xs text-muted">{hint}</p>}
      {children}
    </div>
  );
}
