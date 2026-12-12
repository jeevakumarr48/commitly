"use client";
import { useState, useSyncExternalStore } from "react";
import { toast } from "sonner";
import { KeyRound } from "lucide-react";
import { api, apiKey } from "@/lib/api";
import { Button } from "./ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "./ui/card";
import { Input } from "./ui/input";

/** Only needed when the backend sets SF_API_KEYS. The key stays in this browser tab's session storage. */
export function ApiKeyCard() {
  const [value, setValue] = useState("");
  const stored = useSyncExternalStore(() => () => {}, () => !!apiKey.get(), () => false);
  const [override, setSaved] = useState<boolean | null>(null);
  const saved = override ?? stored;
  const save = async () => {
    apiKey.set(value.trim() || null);
    try {
      await api("/api/repositories?page_size=1");
      toast.success(value.trim() ? "API key accepted" : "API key cleared");
      setSaved(!!value.trim()); setValue("");
      window.location.reload();  // restart the live stream with the new credentials
    } catch (e) {
      apiKey.set(null); setSaved(false);
      toast.error(e instanceof Error ? e.message : "Key rejected");
    }
  };
  return (
    <Card className="mt-6"><CardHeader><CardTitle className="flex items-center gap-2"><KeyRound className="size-4 text-accent" />Access</CardTitle>
      <span className="text-xs text-muted">{saved ? "API key set for this tab" : "Local mode (no key)"}</span></CardHeader>
      <CardContent className="space-y-2">
        <p className="text-xs text-muted">If the server sets <code>SF_API_KEYS</code>, paste your key here. Admin keys can change things; viewer keys are read-only. The key is kept only in this tab&apos;s session storage.</p>
        <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); save(); }}>
          <Input type="password" autoComplete="off" placeholder="API key" value={value} onChange={(e) => setValue(e.target.value)} aria-label="API key" />
          <Button size="sm" type="submit">{value.trim() ? "Save" : "Clear"}</Button>
        </form>
      </CardContent></Card>
  );
}
