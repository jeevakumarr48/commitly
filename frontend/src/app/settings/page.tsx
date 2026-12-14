"use client";
import useSWR from "swr";
import { API_URL, fetcher, type ScannerInfo } from "@/lib/api";
import { Table, TD, TH, THead, TR } from "@/components/ui/table";
import { PageHeader } from "@/components/page-header";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { ErrorState, Loading } from "@/components/ui/states";
import { ApiKeyCard } from "@/components/api-key-card";
import { AlertsCard } from "@/components/alerts-card";
import { useDemo } from "@/lib/demo";

type Health = { status: string; app: string; ai_provider: string };

export default function SettingsPage() {
  const { data, error, isLoading } = useSWR<Health>("/api/health", fetcher);
  const { data: scanners } = useSWR<ScannerInfo[]>("/api/scanners", fetcher);
  const { readOnly } = useDemo();
  const endpoint = API_URL || "this site (/api, same origin)";
  return (
    <>
      <PageHeader title="Settings" subtitle="Runtime configuration. Secrets are set via backend environment variables and are never sent to the browser." />
      {isLoading && <Loading />}
      {error && <ErrorState error={error} />}
      {data && (
        <Card><CardHeader><CardTitle>Backend</CardTitle></CardHeader><CardContent className="space-y-2 text-sm">
          <p className="flex justify-between"><span className="text-muted">API endpoint</span><code>{endpoint}</code></p>
          <p className="flex justify-between"><span className="text-muted">Status</span><Badge tone="ready">{data.status}</Badge></p>
          <p className="flex justify-between"><span className="text-muted">AI analyst</span><Badge>{data.ai_provider === "rule_based" ? "rule-based (free, offline)" : data.ai_provider}</Badge></p>
          <p className="text-xs text-muted">{data.ai_provider === "rule_based"
            ? <>The built-in rule-based analyst explains findings and suggests fixes with no external AI service. Self-hosters can optionally add Claude by setting <code>SF_ANTHROPIC_API_KEY</code> on the server. AI never decides a release.</>
            : <>Claude explains findings; its output is schema-validated, and AI never decides a release.</>}</p>
        </CardContent></Card>
      )}
      {!readOnly && <ApiKeyCard />}
      <AlertsCard />
      {!scanners && <Card className="mt-6"><CardHeader><CardTitle>Scanners</CardTitle></CardHeader><CardContent><Loading /></CardContent></Card>}
      {scanners && (
        <Card className="mt-6"><CardHeader><CardTitle>Scanners</CardTitle></CardHeader><CardContent>
          <p className="mb-3 text-xs text-muted">Detected on the backend host. Unavailable scanners are skipped and reported as such; Commitly never invents their results.
            Enable or disable with <code>SF_ENABLED_SCANNERS</code>.</p>
          <Table>
            <THead><TR><TH>Scanner</TH><TH>Purpose</TH><TH>Status</TH><TH>Version / install</TH></TR></THead>
            <tbody>{scanners.map((s) => (
              <TR key={s.name}>
                <TD className="font-medium">{s.name}</TD><TD className="text-xs text-muted">{s.description}</TD>
                <TD><Badge tone={!s.enabled ? "neutral" : s.available ? "ready" : "warnings"}>{!s.enabled ? "disabled" : s.available ? "available" : "not installed"}</Badge></TD>
                <TD className="text-xs text-muted">{s.version ?? s.install_hint}</TD>
              </TR>))}</tbody>
          </Table>
        </CardContent></Card>
      )}
    </>
  );
}
