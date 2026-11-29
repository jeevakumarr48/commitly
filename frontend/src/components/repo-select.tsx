"use client";
import useSWR from "swr";
import { fetcher, type Page, type Repository } from "@/lib/api";
import { Select } from "./ui/input";

export function RepoSelect({ value, onChange, allowAll = true, className }: { value: string; onChange: (v: string) => void; allowAll?: boolean; className?: string }) {
  const { data } = useSWR<Page<Repository>>("/api/repositories?page_size=200", fetcher);
  return (
    <Select value={value} onChange={(e) => onChange(e.target.value)} className={className} aria-label="Repository">
      {allowAll ? <option value="">All repositories</option> : <option value="" disabled>Select a repository…</option>}
      {data?.items.map((r) => <option key={r.id} value={r.id}>{r.name}{r.is_demo ? " (sample)" : ""}</option>)}
    </Select>
  );
}
