import { Construction } from "lucide-react";
import { PageHeader } from "./page-header";
import { Card } from "./ui/card";

/** Honest placeholder for modules not built yet. No fake data, no dead buttons. */
export function ComingSoon({ title, subtitle, phase, items }: { title: string; subtitle: string; phase: string; items: string[] }) {
  return (
    <>
      <PageHeader title={title} subtitle={subtitle} />
      <Card className="p-8">
        <div className="flex items-start gap-4">
          <Construction className="mt-0.5 size-6 text-sev-medium" />
          <div>
            <p className="text-sm font-semibold">Not implemented yet. Scheduled for {phase}.</p>
            <p className="mt-1 text-sm text-muted">This screen will show real backend data once the module ships. Planned capabilities:</p>
            <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-muted">{items.map((i) => <li key={i}>{i}</li>)}</ul>
          </div>
        </div>
      </Card>
    </>
  );
}
