import type { LucideIcon } from "lucide-react";
import { Bot, ClipboardCheck, GitBranch, GitPullRequest, LayoutDashboard, Package, Scale, ScrollText, Settings, ShieldAlert } from "lucide-react";

export type NavItem = { href: string; label: string; icon: LucideIcon };

export const NAV_GROUPS: { title: string; items: NavItem[] }[] = [
  { title: "Ship", items: [
    { href: "/", label: "Overview", icon: LayoutDashboard },
    { href: "/repositories", label: "Repositories", icon: GitBranch },
    { href: "/pull-requests", label: "Pull Request Security", icon: GitPullRequest },
  ] },
  { title: "Investigate", items: [
    { href: "/findings", label: "Security Findings", icon: ShieldAlert },
    { href: "/analyst", label: "AI Security Analyst", icon: Bot },
    { href: "/supply-chain", label: "Supply Chain Security", icon: Package },
  ] },
  { title: "Govern", items: [
    { href: "/policies", label: "Policies & Governance", icon: Scale },
    { href: "/compliance", label: "Compliance (OWASP)", icon: ClipboardCheck },
    { href: "/audit", label: "Audit & Reports", icon: ScrollText },
    { href: "/settings", label: "Settings", icon: Settings },
  ] },
];

export const NAV: NavItem[] = NAV_GROUPS.flatMap((g) => g.items);
