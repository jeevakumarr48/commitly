import { ComingSoon } from "@/components/coming-soon";

export default function Page() {
  return <ComingSoon title="AI Security Analyst" subtitle="Context-aware explanations of prioritized findings." phase="Phase 3" items={["Rule-based analyst (always available, no API needed)", "Optional Claude provider when an API key is configured", "Structured, validated JSON output with confidence and evidence", "Prompt-injection safe: repository content treated as untrusted data"]} />;
}
