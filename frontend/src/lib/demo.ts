"use client";
import useSWR from "swr";
import { fetcher } from "@/lib/api";

type Health = { public_demo?: boolean; live_scans?: boolean };

/** Public-demo flags from /api/health. readOnly: no uploads, deletes or policy edits; scansOff: results were baked at build. */
export function useDemo() {
  const { data } = useSWR<Health>("/api/health", fetcher, { revalidateOnFocus: false });
  return { readOnly: !!data?.public_demo, scansOff: data?.live_scans === false };
}
