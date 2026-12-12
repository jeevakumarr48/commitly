"use client";
import useSWR from "swr";
import { Radio } from "lucide-react";
import { fetcher } from "@/lib/api";
import { describe, useLive, type LiveEvent } from "@/lib/live";
import { Badge } from "./ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "./ui/card";

export function LiveIndicator() {
  const { connected } = useLive();
  return (
    <span className="inline-flex items-center gap-1.5 text-[11px] text-muted" role="status" aria-live="polite">
      <span className={`size-2 rounded-full ${connected ? "animate-pulse bg-emerald-400" : "bg-sev-medium"}`} />
      {connected ? "Live" : "Reconnecting…"}
    </span>
  );
}

/** Real-time feed: events from the stream, seeded with recent history so it is never blank after a reload. */
export function LiveActivity({ repositoryId, limit = 12 }: { repositoryId?: string; limit?: number }) {
  const { events } = useLive();
  const q = repositoryId ? `?repository_id=${repositoryId}&limit=${limit}` : `?limit=${limit}`;
  const { data } = useSWR<{ items: LiveEvent[] }>(`/api/events/recent${q}`, fetcher);
  const seen = new Set<number>();
  const merged = [...events.filter((e) => !repositoryId || e.repository_id === repositoryId), ...(data?.items ?? [])]
    .filter((e) => (seen.has(e.id) ? false : (seen.add(e.id), true)))
    .sort((a, b) => b.id - a.id)
    .slice(0, limit);
  return (
    <Card>
      <CardHeader><CardTitle className="flex items-center gap-2"><Radio className="size-4 text-accent" />Live activity</CardTitle><LiveIndicator /></CardHeader>
      <CardContent>
        {merged.length === 0 ? <p className="text-xs text-muted">No activity yet. Start a scan and progress streams here as each scanner finishes.</p> : (
          <ol className="space-y-1.5" aria-live="polite">
            {merged.map((e) => {
              const { text, tone } = describe(e);
              return (
                <li key={e.id} className="flex items-start gap-2 text-xs">
                  <span className="w-20 shrink-0 whitespace-nowrap tabular-nums text-muted">{new Date(e.ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })}</span>
                  <Badge tone={tone} className="shrink-0">{e.type.split(".")[1]}</Badge>
                  <span className="min-w-0 break-words">{text}</span>
                </li>
              );
            })}
          </ol>
        )}
      </CardContent>
    </Card>
  );
}
