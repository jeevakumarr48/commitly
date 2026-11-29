import { Loader2 } from "lucide-react";
import { Badge } from "./ui/badge";

const TONE: Record<string, string> = {
  completed: "ready", succeeded: "ready", partial: "warnings", skipped: "neutral", failed: "blocked", timeout: "blocked",
  unavailable: "neutral", queued: "info", running: "low", pending: "info",
};

export function ScanStatus({ status }: { status: string }) {
  return (
    <Badge tone={TONE[status] ?? "neutral"}>
      {(status === "running" || status === "queued") && <Loader2 className="size-3 animate-spin" />}{status}
    </Badge>
  );
}
