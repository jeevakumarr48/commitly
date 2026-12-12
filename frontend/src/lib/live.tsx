"use client";
import { createContext, useContext, useEffect, useRef, useState } from "react";
import { useSWRConfig } from "swr";
import { toast } from "sonner";
import { API_URL, authHeaders } from "./api";

export type LiveEvent = {
  id: number;
  type: string;
  repository_id: string | null;
  ts: number;
  data: Record<string, unknown> & {
    scan_id?: string; repository?: string; scanner?: string; status?: string; findings?: number; duration_ms?: number;
    release_status?: string | null; unique_findings?: number; new?: number; auto_resolved?: number; cached?: boolean;
    trigger?: string; error?: string | null; pr_gate?: { result: string; reasons: string[] } | null; introduced?: number; fixed?: number;
    pull_request?: { number?: number | null; title?: string; url?: string } | null;
    by_severity?: Record<string, number>; components?: number | null; preview?: { title: string; severity: string; file?: string | null; line?: number | null }[];
  };
};

type LiveState = { connected: boolean; events: LiveEvent[] };
const LiveCtx = createContext<LiveState>({ connected: false, events: [] });
export const EVENT_TYPES = ["scan.queued", "scan.started", "scanner.started", "scanner.finished", "scan.finished"] as const;

/** One live stream per browser tab. Revalidates every SWR key under /api/ when a scan changes,
 *  so every open page updates in real time without polling. Reconnects with exponential backoff and
 *  resends Last-Event-ID, so events published during a short network drop are replayed. */
export function LiveProvider({ children }: { children: React.ReactNode }) {
  const { mutate } = useSWRConfig();
  const [state, setState] = useState<LiveState>({ connected: false, events: [] });
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    const ctrl = new AbortController();
    let lastId = 0;
    let retry = 1000;
    const refresh = () => {
      if (timer.current) clearTimeout(timer.current);
      timer.current = setTimeout(() => mutate((k) => typeof k === "string" && k.startsWith("/api/") && !k.startsWith("/api/events")), 250);
    };
    const onEvent = (ev: LiveEvent) => {
      lastId = Math.max(lastId, ev.id);
      setState((s) => ({ connected: true, events: [ev, ...s.events].slice(0, 100) }));
      refresh();
      if (ev.type === "scan.finished") notify(ev);
    };
    // fetch-based Server-Sent Events: unlike EventSource it can send the API key header.
    const run = async () => {
      while (!ctrl.signal.aborted) {
        try {
          const res = await fetch(`${API_URL}/api/events`, {
            headers: { Accept: "text/event-stream", ...authHeaders(), ...(lastId ? { "Last-Event-ID": String(lastId) } : {}) },
            signal: ctrl.signal, cache: "no-store",
          });
          if (!res.ok || !res.body) throw new Error(`stream ${res.status}`);
          setState((s) => ({ ...s, connected: true }));
          retry = 1000;
          const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
          let buf = "";
          for (;;) {
            const { value, done } = await reader.read();
            if (done) break;
            buf += value;
            let i;
            while ((i = buf.indexOf("\n\n")) >= 0) {
              const frame = buf.slice(0, i); buf = buf.slice(i + 2);
              const data = frame.split("\n").filter((l) => l.startsWith("data: ")).map((l) => l.slice(6)).join("\n");
              if (data) { try { onEvent(JSON.parse(data)); } catch { /* ignore malformed frame */ } }
            }
          }
        } catch { /* network drop or abort: fall through to retry */ }
        if (ctrl.signal.aborted) return;
        setState((s) => ({ ...s, connected: false }));
        await new Promise((r) => setTimeout(r, retry));
        retry = Math.min(retry * 2, 15000);  // exponential backoff
      }
    };
    run();
    return () => { ctrl.abort(); if (timer.current) clearTimeout(timer.current); };
  }, [mutate]);

  return <LiveCtx.Provider value={state}>{children}</LiveCtx.Provider>;
}

export const useLive = () => useContext(LiveCtx);

function notify(ev: LiveEvent) {
  const d = ev.data;
  const name = d.repository ?? "Repository";
  if (d.status === "failed") return toast.error(`${name}: scan failed`, { description: d.error ?? undefined });
  if (d.pr_gate) {
    const pr = d.pull_request?.number ? `PR #${d.pull_request.number}` : "Pull request";
    const msg = `${name} ${pr}: gate ${d.pr_gate.result.toUpperCase()}`;
    const desc = `${d.introduced ?? 0} new, ${d.fixed ?? 0} fixed. ${d.pr_gate.reasons.join("; ")}`;
    return d.pr_gate.result === "pass" ? toast.success(msg, { description: desc }) : toast.error(msg, { description: desc });
  }
  const rel = (d.release_status ?? "unknown").toUpperCase();
  const desc = d.cached ? "Source unchanged, results reused" : `${d.unique_findings ?? 0} findings · ${d.new ?? 0} new · ${d.auto_resolved ?? 0} auto-resolved`;
  if (d.release_status === "blocked") toast.error(`${name}: release ${rel}`, { description: desc });
  else if (d.release_status === "warnings") toast.warning(`${name}: release ${rel}`, { description: desc });
  else toast.success(`${name}: release ${rel}`, { description: desc });
}

/** Plain-language line for an event, used by the activity feed. */
export function describe(ev: LiveEvent): { text: string; tone: string } {
  const d = ev.data;
  switch (ev.type) {
    case "scan.queued": return { text: `${d.repository ?? "Scan"} queued (${d.trigger ?? "manual"})`, tone: "info" };
    case "scan.started": return { text: `${d.repository ?? "Scan"} started`, tone: "low" };
    case "scanner.started": return { text: `${d.scanner} running…`, tone: "neutral" };
    case "scanner.finished": {
      if (d.status !== "succeeded") return { text: `${d.scanner}: ${d.status}${d.error ? ` (${d.error})` : ""}`, tone: d.status === "unavailable" ? "neutral" : "blocked" };
      if (typeof d.components === "number") return { text: `${d.scanner}: SBOM with ${d.components} components in ${((d.duration_ms ?? 0) / 1000).toFixed(1)} s`, tone: "ready" };
      const sev = d.by_severity ?? {};
      const top = ["critical", "high"].filter((s) => sev[s]).map((s) => `${sev[s]} ${s}`).join(", ");
      return { text: `${d.scanner}: ${d.findings ?? 0} results in ${((d.duration_ms ?? 0) / 1000).toFixed(1)} s${top ? ` (${top})` : ""}`, tone: sev.critical ? "critical" : sev.high ? "high" : "ready" };
    }
    case "scan.finished": {
      if (d.status === "failed") return { text: `${d.repository ?? "Scan"} failed`, tone: "blocked" };
      if (d.pr_gate) return { text: `PR #${d.pull_request?.number ?? "?"} gate ${d.pr_gate.result.toUpperCase()}: ${d.introduced ?? 0} new, ${d.fixed ?? 0} fixed`, tone: d.pr_gate.result === "pass" ? "ready" : "blocked" };
      return { text: `${d.repository ?? "Scan"} done: release ${(d.release_status ?? "—").toUpperCase()}${d.cached ? " (cached)" : ""}`, tone: d.release_status ?? "neutral" };
    }
    default: return { text: ev.type, tone: "neutral" };
  }
}
