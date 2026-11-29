"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { ShieldCheck } from "lucide-react";
import { NAV } from "./nav";
import { cn } from "@/lib/utils";

export function Sidebar() {
  const path = usePathname();
  return (
    <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col border-r border-border bg-surface md:flex">
      <div className="flex items-center gap-2 px-5 py-5">
        <ShieldCheck className="size-6 text-accent" />
        <div>
          <p className="text-sm font-semibold tracking-wide">SentinelForge</p>
          <p className="text-[10px] uppercase tracking-widest text-muted">Secure SDLC</p>
        </div>
      </div>
      <nav className="flex flex-1 flex-col gap-0.5 px-3">
        {NAV.map(({ href, label, icon: Icon }) => {
          const active = href === "/" ? path === "/" : path.startsWith(href);
          return (
            <Link key={href} href={href}
              className={cn("flex items-center gap-3 rounded-md px-3 py-2 text-sm text-muted transition-colors hover:bg-surface-2 hover:text-foreground",
                active && "bg-primary/10 text-foreground ring-1 ring-primary/30")}>
              <Icon className={cn("size-4", active && "text-accent")} />{label}
            </Link>
          );
        })}
      </nav>
      <p className="px-5 py-4 text-[10px] text-muted">v0.1 · local mode</p>
    </aside>
  );
}

export function MobileNav() {
  const path = usePathname();
  return (
    <nav className="flex gap-1 overflow-x-auto border-b border-border bg-surface px-3 py-2 md:hidden">
      {NAV.map(({ href, label }) => (
        <Link key={href} href={href}
          className={cn("whitespace-nowrap rounded px-2 py-1 text-xs text-muted", (href === "/" ? path === "/" : path.startsWith(href)) && "bg-primary/15 text-foreground")}>
          {label}
        </Link>
      ))}
    </nav>
  );
}
