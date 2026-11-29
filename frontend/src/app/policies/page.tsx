import { ComingSoon } from "@/components/coming-soon";

export default function Page() {
  return <ComingSoon title="Policies & Governance" subtitle="Deterministic release policies and decision history." phase="Phase 5" items={["Policy CRUD with enable/disable and versioning", "Policy simulation against current findings", "Release readiness: ready, warnings, blocked", "Decision history with evidence"]} />;
}
