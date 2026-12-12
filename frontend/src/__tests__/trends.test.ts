import { describe, expect, it } from "vitest";
import { hours } from "@/components/charts/trends";

describe("hours", () => {
  it("formats time to fix for people", () => {
    expect(hours(null)).toBe("No fixes yet");
    expect(hours(0.25)).toBe("15 min");
    expect(hours(0)).toBe("Under 1 min");
    expect(hours(3.25)).toBe("3.3 h");
    expect(hours(30)).toBe("30 h");
    expect(hours(72)).toBe("3.0 days");
  });
});
