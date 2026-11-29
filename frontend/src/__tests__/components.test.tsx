import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { AnalysisPanel } from "@/components/findings/analysis-panel";
import { RiskPill } from "@/components/findings/risk-pill";
import { ErrorState, Empty } from "@/components/ui/states";
import type { Analysis } from "@/lib/api";

const analysis: Analysis = {
  id: "a", provider: "rule_based", model: null, confidence: 0.75, created_at: "2026-11-29T07:00:00",
  output: { explanation: "<img src=x onerror=alert(1)> SQL injection", why_it_matters: "w", exploitation_scenario: "e",
    severity_justification: "s", remediation: "r", secure_coding_recommendation: "c", confidence: 0.75,
    evidence: ["semgrep matched"], limitations: ["data flow not traced"] },
};

describe("components", () => {
  it("renders analysis text without interpreting HTML", () => {
    const { container } = render(<AnalysisPanel a={analysis} />);
    expect(screen.getByText(/SQL injection/)).toBeTruthy();
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getByText("Rule-based engine")).toBeTruthy();
    expect(screen.getByText("data flow not traced")).toBeTruthy();
  });
  it("shows a dash when no risk score exists", () => {
    render(<RiskPill score={null} category={null} />);
    expect(screen.getByText("—")).toBeTruthy();
  });
  it("renders error and empty states", () => {
    render(<><ErrorState error={new Error("Network down")} /><Empty title="Nothing here" /></>);
    expect(screen.getByText(/Network down/)).toBeTruthy();
    expect(screen.getByText("Nothing here")).toBeTruthy();
  });
});
