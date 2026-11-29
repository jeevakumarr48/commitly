import { ComingSoon } from "@/components/coming-soon";

export default function Page() {
  return <ComingSoon title="Security Findings" subtitle="Normalized, deduplicated findings across all scanners." phase="Phase 3" items={["Unified finding schema across Semgrep, Gitleaks, Trivy, Checkov", "Cross-scanner deduplication by fingerprint", "Explainable risk score with evidence", "Status workflow: open, resolved, accepted, false positive"]} />;
}
