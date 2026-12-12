import { describe as d, expect, it } from "vitest";
import { describe, type LiveEvent } from "@/lib/live";

const ev = (type: string, data: LiveEvent["data"]): LiveEvent => ({ id: 1, type, repository_id: "r", ts: 0, data });

d("live event descriptions", () => {
  it("summarizes a scanner result with its worst severities", () => {
    const r = describe(ev("scanner.finished", { scanner: "semgrep", status: "succeeded", findings: 12, duration_ms: 1700, by_severity: { critical: 1, high: 4, low: 7 } }));
    expect(r.text).toBe("semgrep: 12 results in 1.7 s (1 critical, 4 high)");
    expect(r.tone).toBe("critical");
  });
  it("reports a failed pull request gate", () => {
    const r = describe(ev("scan.finished", { status: "completed", pr_gate: { result: "fail", reasons: ["1 new exposed secret(s)"] }, introduced: 1, fixed: 0, pull_request: { number: 7 } }));
    expect(r).toEqual({ text: "PR #7 gate FAIL: 1 new, 0 fixed", tone: "blocked" });
  });
  it("shows the release decision when a scan finishes", () => {
    expect(describe(ev("scan.finished", { repository: "shop", status: "completed", release_status: "blocked" })).text).toBe("shop done: release BLOCKED");
  });
});
