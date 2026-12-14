"use client";
import { useState } from "react";
import useSWR from "swr";
import { toast } from "sonner";
import { BellRing } from "lucide-react";
import { api, fetcher, type AlertConfig } from "@/lib/api";
import { useDemo } from "@/lib/demo";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

/** Slack or webhook alerts: configured on the server only, so the URL never reaches the browser. */
export function AlertsCard() {
  const { data } = useSWR<AlertConfig>("/api/alerts", fetcher);
  const { readOnly } = useDemo();
  const [busy, setBusy] = useState(false);
  if (!data) return null;
  const test = async () => {
    setBusy(true);
    try { await api("/api/alerts/test", { method: "POST" }); toast.success("Test alert sent"); }
    catch (e) { toast.error((e as Error).message); }
    finally { setBusy(false); }
  };
  return (
    <Card className="mt-6">
      <CardHeader><CardTitle className="flex items-center gap-2"><BellRing className="size-4 text-accent" />Alerts</CardTitle>
        {data.enabled && !readOnly && <Button size="sm" variant="secondary" onClick={test} disabled={busy}>Send test alert</Button>}</CardHeader>
      <CardContent className="space-y-2 text-sm">
        <p className="flex justify-between"><span className="text-muted">Destination</span>
          <Badge tone={data.enabled ? "ready" : "neutral"}>{data.enabled ? (data.kind === "slack" ? "Slack" : "webhook") + (data.signed ? ", signed" : "") : "off"}</Badge></p>
        <p className="text-xs text-muted">Commitly posts a message when a release changes verdict (for example Ship with care → Not ready to ship) or a pull request fails
          its security gate. It sends names, verdicts, counts and reasons, never code or secret values. Set <code>SF_ALERT_WEBHOOK_URL</code> to a
          free Slack incoming webhook or any https endpoint; add <code>SF_ALERT_WEBHOOK_SECRET</code> to sign each alert (HMAC-SHA256).</p>
      </CardContent>
    </Card>
  );
}
