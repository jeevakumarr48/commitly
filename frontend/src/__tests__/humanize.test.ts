import { describe, expect, it } from "vitest";
import { plural, reason, ruleSentence } from "@/lib/humanize";

describe("humanize", () => {
  it("keeps numbers and drops engine jargon", () => {
    expect(plural("4 open critical finding(s); limit 0")).toBe("4 open critical findings");
    expect(plural("1 package(s) with strong-copyleft license")).toBe("1 package with strong-copyleft license");
    expect(plural("3 new high finding(s); limit 2")).toBe("3 new high findings (limit 2)");
  });
  it("splits a release reason into policy and detail", () => {
    expect(reason({ type: "blocking", text: "Reject exposed secrets: 3 exposed secret(s) open" }))
      .toEqual({ title: "Reject exposed secrets", detail: "3 exposed secrets open" });
  });
  it("describes rules in plain words", () => {
    expect(ruleSentence("max_findings", { severities: ["critical"], max_count: 0 })).toBe("Fails if there are any open critical findings.");
    expect(ruleSentence("license_categories", { categories: ["strong-copyleft"] })).toContain("GPL");
    expect(ruleSentence("unknown_rule", { a: 1 })).toBe('{"a":1}');
  });
});
