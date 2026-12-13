import { Bot, ClipboardCheck, GitBranch, GitPullRequest, LayoutDashboard, Package, Scale, ScrollText, Settings, ShieldAlert } from "lucide-react";

export const NAV = [
  { href: "/", label: "Overview", icon: LayoutDashboard },
  { href: "/repositories", label: "Repositories", icon: GitBranch },
  { href: "/findings", label: "Security Findings", icon: ShieldAlert },
  { href: "/analyst", label: "AI Security Analyst", icon: Bot },
  { href: "/supply-chain", label: "Supply Chain Security", icon: Package },
  { href: "/policies", label: "Policies & Governance", icon: Scale },
  { href: "/pull-requests", label: "Pull Request Security", icon: GitPullRequest },
  { href: "/compliance", label: "Compliance (OWASP)", icon: ClipboardCheck },
  { href: "/audit", label: "Audit & Reports", icon: ScrollText },
  { href: "/settings", label: "Settings", icon: Settings },
] as const;
