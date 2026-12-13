import type { Finding, ReleaseEvaluation } from "@/lib/api";

/** "4 open critical finding(s); limit 0" -> "4 open critical findings" (keeps every number, drops engine jargon). */
export function plural(text: string): string {
  return text
    .replace(/\b1 ([\w/ -]+?)\(s\)/g, "1 $1")
    .replace(/\(s\)/g, "s")
    .replace(/; limit 0\b/, "")
    .replace(/; limit (\d+)/, " (limit $1)");
}

/** A release reason "Policy name: detail" split for display. */
export function reason(r: ReleaseEvaluation["reasons"][number]): { title: string; detail: string } {
  const i = r.text.indexOf(": ");
  return i < 0 ? { title: plural(r.text), detail: "" } : { title: r.text.slice(0, i), detail: plural(r.text.slice(i + 2)) };
}

export const VERDICT = {
  blocked: { word: "Not ready to ship", tone: "text-sev-critical", ring: "ring-sev-critical/40 bg-sev-critical/5",
    say: "Something here must be fixed (or formally accepted) before this can be released." },
  warnings: { word: "Ship with care", tone: "text-sev-medium", ring: "ring-sev-medium/40 bg-sev-medium/5",
    say: "Nothing blocks the release, but a security owner should look at the items below." },
  ready: { word: "Ready to ship", tone: "text-emerald-400", ring: "ring-emerald-500/40 bg-emerald-500/5",
    say: "Every release policy passes. Keep scanning each pull request to stay here." },
} as const;

const KIND: Record<string, string> = {
  sast: "Code flaw", secret: "Exposed secret", dependency: "Vulnerable package", iac: "Infrastructure setting",
  container: "Container image", license: "License risk",
};

/** One plain sentence: what it is and where. */
export function whatAndWhere(f: Finding): { kind: string; where: string } {
  const where = f.package_name ? `${f.package_name}${f.package_version ? ` ${f.package_version}` : ""} in ${f.file_path ?? "a manifest"}`
    : f.file_path ? `${f.file_path}${f.line ? `, line ${f.line}` : ""}` : "location not reported";
  return { kind: KIND[f.category] ?? f.category, where };
}

const LIC: Record<string, string> = { "network-copyleft": "network copyleft (AGPL, SSPL)", "source-available": "source-available",
  proprietary: "proprietary", "strong-copyleft": "strong copyleft (GPL)", "weak-copyleft": "weak copyleft (LGPL, MPL)" };

/** A policy rule as a sentence a non-developer can read. Falls back to the raw parameters for unknown rules. */
export function ruleSentence(rule: string, p: Record<string, unknown>): string {
  const list = (k: string) => ((p[k] as string[] | undefined) ?? []);
  const n = Number(p.max_count ?? 0);
  const atMost = n === 0 ? "any" : `more than ${n}`;
  switch (rule) {
    case "max_findings": return `Fails if there are ${atMost} open ${list("severities").join(" or ")} findings.`;
    case "max_risk": return `Fails if ${atMost} open findings score ${p.min_risk_score ?? 65} or higher on risk.`;
    case "no_secrets": return "Fails if any committed secret (key, token, password) is still open.";
    case "require_sbom": return "Fails if the latest scan did not produce a software bill of materials.";
    case "require_scan_complete": return "Fails if the latest scan did not finish with every scanner succeeding.";
    case "required_scanners": return `Fails unless ${list("scanners").join(", ")} ran successfully.`;
    case "prohibited_licenses": return `Fails if any dependency uses ${list("licenses").join(", ") || "a listed license"}.`;
    case "license_categories": return `Fails if any dependency has a ${list("categories").map((c) => LIC[c] ?? c).join(", ")} license.`;
    default: return JSON.stringify(p);
  }
}
