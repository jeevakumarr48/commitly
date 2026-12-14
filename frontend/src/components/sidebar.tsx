"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { Menu, ShieldCheck, X } from "lucide-react";
import { NAV_GROUPS } from "./nav";
import { LiveIndicator } from "./live-activity";
import { cn } from "@/lib/utils";

const isActive = (path: string, href: string) => (href === "/" ? path === "/" : path.startsWith(href));

function Brand() {
  return (
    <Link href="/" className="flex items-center gap-2.5">
      <ShieldCheck className="size-7 text-accent" strokeWidth={1.8} />
      <span>
        <span className="block text-[15px] font-bold leading-tight tracking-tight">Commitly</span>
        <span className="block text-[11px] uppercase tracking-[0.12em] text-muted">Secure SDLC</span>
      </span>
    </Link>
  );
}

function NavList({ onNavigate }: { onNavigate?: () => void }) {
  const path = usePathname();
  return (
    <nav aria-label="Main" className="flex flex-col gap-5">
      {NAV_GROUPS.map((g) => (
        <div key={g.title} className="flex flex-col gap-0.5">
          <p className="px-3 pb-1.5 text-[11px] font-medium uppercase tracking-[0.12em] text-muted/80">{g.title}</p>
          {g.items.map(({ href, label, icon: Icon }) => {
            const active = isActive(path, href);
            return (
              <Link key={href} href={href} onClick={onNavigate} aria-current={active ? "page" : undefined}
                className={cn("flex min-h-10 items-center gap-3 rounded-lg px-3 text-sm text-[#b4bfd4] transition-colors hover:bg-surface-2/70 hover:text-foreground",
                  active && "bg-surface-2 font-medium text-foreground")}>
                <Icon className={cn("size-4 shrink-0", active ? "text-accent" : "text-muted")} />{label}
              </Link>
            );
          })}
        </div>
      ))}
    </nav>
  );
}

export function Sidebar() {
  return (
    <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col gap-7 overflow-y-auto border-r border-border bg-[#0b1120] px-3 py-5 md:flex">
      <div className="px-2"><Brand /></div>
      <NavList />
      <p className="mt-auto px-3 text-[11px] text-muted">v0.2 · self-hosted</p>
    </aside>
  );
}

export function MobileNav() {
  const [open, setOpen] = useState(false);
  const path = usePathname();
  useEffect(() => { document.body.style.overflow = open ? "hidden" : ""; }, [open]);
  const current = NAV_GROUPS.flatMap((g) => g.items).find((i) => isActive(path, i.href));
  return (
    <div className="md:hidden">
      <div className="flex items-center gap-3 border-b border-border bg-[#0b1120] px-4 py-2.5">
        <button type="button" aria-label="Open menu" aria-expanded={open} onClick={() => setOpen(true)}
          className="flex size-11 items-center justify-center rounded-lg border border-border text-foreground">
          <Menu className="size-5" />
        </button>
        <div className="min-w-0 flex-1"><Brand /></div>
        <LiveIndicator />
      </div>
      {current && <p className="sr-only">Current page: {current.label}</p>}
      {open && (
        <div className="fixed inset-0 z-50 flex" role="dialog" aria-modal="true" aria-label="Menu">
          <div className="flex w-72 max-w-[85vw] flex-col gap-7 overflow-y-auto border-r border-border bg-[#0b1120] px-3 py-4">
            <div className="flex items-center justify-between px-2"><Brand />
              <button type="button" aria-label="Close menu" onClick={() => setOpen(false)} className="flex size-11 items-center justify-center rounded-lg text-muted hover:text-foreground"><X className="size-5" /></button>
            </div>
            <NavList onNavigate={() => setOpen(false)} />
          </div>
          <button type="button" aria-label="Close menu" className="flex-1 bg-black/60" onClick={() => setOpen(false)} />
        </div>
      )}
    </div>
  );
}
