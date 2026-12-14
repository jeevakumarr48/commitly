"use client";
import { Eye } from "lucide-react";
import { useDemo } from "@/lib/demo";

export function DemoBanner() {
  const { readOnly, scansOff } = useDemo();
  if (!readOnly) return null;
  return (
    <div className="border-b border-violet/40 bg-violet/10 px-4 py-1.5 text-center text-xs leading-relaxed text-violet md:truncate"
      title={scansOff ? "The sample apps were scanned by the real scanners when this demo was built. New scans are off on this free 512 MB host." : undefined}>
      <Eye className="mr-1.5 inline size-3.5 align-[-2px]" />
      Public demo{scansOff ? " (read-only)" : ""} · intentionally vulnerable sample apps with fake credentials, real scanner results ·{" "}
      <a href="https://github.com/jeevakumarr48/commitly#quick-start-about-10-minutes" className="font-medium underline hover:text-foreground">Run your own</a>
    </div>
  );
}
