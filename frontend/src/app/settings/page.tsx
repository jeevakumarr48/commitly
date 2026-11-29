"use client";
import useSWR from "swr";
import { API_URL, fetcher } from "@/lib/api";
import { PageHeader } from "@/components/page-header";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { ErrorState, Loading } from "@/components/ui/states";

type Health = { status: string; app: string; ai_provider: string };

export default function SettingsPage() {
  const { data, error, isLoading } = useSWR<Health>("/api/health", fetcher);
  return (
    <>
      <PageHeader title="Settings" subtitle="Runtime configuration. Secrets are set via backend environment variables and are never sent to the browser." />
      {isLoading && <Loading />}
      {error && <ErrorState error={error} />}
      {data && (
        <Card><CardHeader><CardTitle>Backend</CardTitle></CardHeader><CardContent className="space-y-2 text-sm">
          <p className="flex justify-between"><span className="text-muted">API endpoint</span><code>{API_URL}</code></p>
          <p className="flex justify-between"><span className="text-muted">Status</span><Badge tone="ready">{data.status}</Badge></p>
          <p className="flex justify-between"><span className="text-muted">AI provider</span><Badge>{data.ai_provider}</Badge></p>
          <p className="text-xs text-muted">Set <code>SF_ANTHROPIC_API_KEY</code> in <code>backend/.env</code> to enable the Claude provider. Without it, the deterministic rule-based analyst is used.</p>
        </CardContent></Card>
      )}
    </>
  );
}
