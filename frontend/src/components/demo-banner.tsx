"use client";
import { Eye } from "lucide-react";
import { useDemo } from "@/lib/demo";

export function DemoBanner() {
  const { readOnly, scansOff } = useDemo();
  if (!readOnly) return null;
  return (
    <div className="border-b border-violet/40 bg-violet/10 px-4 py-2 text-center text-xs text-violet">
      <Eye className="mr-1.5 inline size-3.5 align-[-2px]" />
      Public demo{scansOff ? ", read-only" : ""}: an intentionally vulnerable sample app, scanned by the real scanners
      {scansOff ? " when this demo was built. New scans are off on this free 512 MB host." : "."} Everything else is fully interactive.{" "}
      <a href="https://github.com/jeevakumarr48/commitly#quick-start-about-10-minutes" className="underline hover:text-foreground">Run your own</a>
    </div>
  );
}
