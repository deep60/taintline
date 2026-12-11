"use client";

import React, { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  BookOpen,
  FileText,
  Globe2,
  GitCompare,
  LayoutDashboard,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  Search,
  Server,
  Settings,
  X,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useWorkspace } from "@/contexts/workspace-context";
import { DOCS_URL, MARKETING_URL } from "@/lib/site-links";

interface NavItem {
  label: string;
  href: string;
  icon: React.ComponentType<{ className?: string }>;
  matchPrefix?: string;
  badge?: string;
  badgeTone?: "live" | "alert";
}

function TaintlineMark() {
  return (
    <svg
      width="24"
      height="24"
      viewBox="0 0 28 28"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className="shrink-0"
    >
      <rect
        x="0.5"
        y="0.5"
        width="27"
        height="27"
        rx="5.5"
        fill="var(--bg-surface)"
        stroke="var(--border-strong)"
      />
      <path
        d="M7 9.5H13.5L16.5 14L13.5 18.5H7"
        stroke="var(--accent-chalk)"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M16.5 14H20.5"
        stroke="var(--signal-critical)"
        strokeWidth="1.8"
        strokeLinecap="round"
      />
      <circle cx="21" cy="14" r="2.1" fill="var(--signal-critical)" />
    </svg>
  );
}

function SidebarNavLinks({
  navItems,
  isCompact,
  onNavigate,
}: {
  navItems: NavItem[];
  isCompact: boolean;
  onNavigate: () => void;
}) {
  const pathname = usePathname();

  const isActive = (item: NavItem) => {
    if (item.href === "/") return pathname === "/";
    return pathname.startsWith(item.matchPrefix ?? item.href);
  };

  return (
    <nav
      aria-label="Primary navigation"
      className="flex-1 space-y-1 overflow-y-auto px-2.5 py-4"
    >
      {navItems.map((item) => {
        const Icon = item.icon;
        const active = isActive(item);
        return (
          <Link
            key={item.href}
            href={item.href}
            onClick={onNavigate}
            title={isCompact ? item.label : undefined}
            aria-current={active ? "page" : undefined}
            className={cn(
              "sidebar-nav-link flex items-center rounded-md py-2.5 text-sm font-medium transition-colors",
              isCompact ? "justify-center px-2" : "justify-between px-2.5",
              active
                ? "bg-elevated text-primary shadow-[inset_2px_0_0_var(--accent-chalk)]"
                : "text-secondary hover:bg-surface hover:text-primary"
            )}
          >
            <span className="flex items-center gap-2.5">
              <Icon
                className={cn(
                  "h-4 w-4 shrink-0",
                  active ? "text-chalk" : "text-muted"
                )}
              />
              {!isCompact && <span>{item.label}</span>}
            </span>
            {!isCompact && item.badge && (
              <span
                className={cn(
                  "rounded px-1.5 py-0.5 font-mono text-[10px] font-medium",
                  item.badgeTone === "live"
                    ? "border border-clean/30 bg-clean/15 text-clean-soft"
                    : "border border-critical/30 bg-critical/15 text-critical-soft"
                )}
              >
                {item.badge}
              </span>
            )}
          </Link>
        );
      })}
    </nav>
  );
}

function SidebarNavFallback({
  navItems,
  isCompact,
}: {
  navItems: NavItem[];
  isCompact: boolean;
}) {
  return (
    <nav
      aria-label="Primary navigation"
      className="flex-1 space-y-1 overflow-y-auto px-2.5 py-4"
    >
      {navItems.map((item) => {
        const Icon = item.icon;
        return (
          <Link
            key={item.href}
            href={item.href}
            className={cn(
              "sidebar-nav-link flex items-center rounded-md py-2.5 text-sm font-medium text-secondary",
              isCompact ? "justify-center px-2" : "justify-between px-2.5"
            )}
          >
            <span className="flex items-center gap-2.5">
              <Icon className="h-4 w-4 shrink-0 text-muted" />
              {!isCompact && <span>{item.label}</span>}
            </span>
          </Link>
        );
      })}
    </nav>
  );
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const { assessments, findings, source, apiUrl } = useWorkspace();
  const live = source === "live";
  const [mobileOpen, setMobileOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [quickOpen, setQuickOpen] = useState(false);
  const [quickQuery, setQuickQuery] = useState("");

  const runningCount = assessments.filter((a) => a.status === "running").length;
  const openFindingsCount = findings.filter(
    (f) => f.status === "open" || f.status === "investigating"
  ).length;

  const navItems: NavItem[] = [
    { label: "Overview", href: "/", icon: LayoutDashboard },
    {
      label: "Assessments",
      href: "/assessments",
      icon: Activity,
      matchPrefix: "/assessments",
      badge: runningCount > 0 ? `${runningCount} LIVE` : undefined,
      badgeTone: "live",
    },
    {
      label: "Targets",
      href: "/targets",
      icon: Server,
      matchPrefix: "/targets",
    },
    { label: "Test Library", href: "/tests", icon: BookOpen },
    {
      label: "Findings",
      href: "/findings",
      icon: AlertTriangle,
      matchPrefix: "/findings",
      badge: openFindingsCount > 0 ? String(openFindingsCount) : undefined,
      badgeTone: "alert",
    },
    { label: "Reports", href: "/reports", icon: FileText },
    { label: "Compare", href: "/compare", icon: GitCompare },
    { label: "Settings", href: "/settings", icon: Settings },
  ];

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setQuickOpen((v) => !v);
      } else if (e.key === "Escape") {
        setQuickOpen(false);
        setMobileOpen(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const quickRoutes = [
    { label: "Overview", href: "/" },
    { label: "New Assessment Wizard", href: "/assessments/new" },
    { label: "Assessments", href: "/assessments" },
    { label: "Targets", href: "/targets" },
    { label: "Test Library", href: "/tests" },
    { label: "Findings", href: "/findings" },
    { label: "Reports", href: "/reports" },
    { label: "Compare", href: "/compare" },
    { label: "Settings", href: "/settings" },
  ].filter((r) =>
    r.label.toLowerCase().includes(quickQuery.trim().toLowerCase())
  );

  const renderSidebar = (isCompact: boolean) => (
    <div className="sidebar-shell flex h-full flex-col text-secondary">
      <div
        className={cn(
          "flex h-14 items-center border-b border-subtle",
          isCompact ? "justify-center px-2" : "justify-between px-4"
        )}
      >
        <Link
          href="/"
          onClick={() => setMobileOpen(false)}
          className="flex items-center gap-2.5"
          title="Taintline"
        >
          <TaintlineMark />
          {!isCompact && (
            <div className="leading-none">
              <div className="font-mono text-sm font-semibold tracking-tight text-primary">
                taintline
              </div>
              <div className="mt-0.5 font-mono text-[11px] uppercase tracking-wider text-muted">
                Red Team Console
              </div>
            </div>
          )}
        </Link>
        {!isCompact && (
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            aria-label="Close sidebar"
            className="rounded p-1 text-muted hover:bg-elevated hover:text-primary lg:hidden"
          >
            <X className="h-4 w-4" />
          </button>
        )}
      </div>

      <Suspense
        fallback={
          <SidebarNavFallback navItems={navItems} isCompact={isCompact} />
        }
      >
        <SidebarNavLinks
          navItems={navItems}
          isCompact={isCompact}
          onNavigate={() => setMobileOpen(false)}
        />
      </Suspense>

      {(DOCS_URL || MARKETING_URL) && (
        <div className="space-y-1 border-t border-subtle px-2.5 py-3">
          {MARKETING_URL && (
            <a
              href={MARKETING_URL}
              target="_blank"
              rel="noopener noreferrer"
              title={isCompact ? "Taintline website" : undefined}
              className={cn(
                "flex items-center rounded-md py-2 text-sm font-medium text-secondary transition-colors hover:bg-elevated hover:text-primary",
                isCompact ? "justify-center px-2" : "justify-between px-2.5"
              )}
            >
              <span className="flex items-center gap-2.5">
                <Globe2 className="h-4 w-4 shrink-0" />
                {!isCompact && <span>Taintline website</span>}
              </span>
              {!isCompact && <ArrowUpRight className="h-3.5 w-3.5" />}
            </a>
          )}
          {DOCS_URL && (
            <a
              href={DOCS_URL}
              target="_blank"
              rel="noopener noreferrer"
              title={isCompact ? "Docs" : undefined}
              className={cn(
                "flex items-center rounded-md py-2 text-sm font-medium text-secondary transition-colors hover:bg-elevated hover:text-primary",
                isCompact ? "justify-center px-2" : "justify-between px-2.5"
              )}
            >
              <span className="flex items-center gap-2.5">
                <BookOpen className="h-4 w-4 shrink-0" />
                {!isCompact && <span>Docs</span>}
              </span>
              {!isCompact && <ArrowUpRight className="h-3.5 w-3.5" />}
            </a>
          )}
        </div>
      )}

      <div className="border-t border-subtle p-2.5">
        {!isCompact && (
          <div className="mb-2 rounded-md border border-subtle bg-surface p-2.5">
            <div className="flex items-center justify-between font-mono text-[11px] text-secondary">
              <span>ORACLE</span>
              {live ? (
                <span className="text-clean-soft">LIVE RUNS</span>
              ) : (
                <span className="text-warning-soft">MOCK DATA</span>
              )}
            </div>
            <p className="mt-1 text-[11px] leading-relaxed text-muted">
              {live
                ? `Real runs from the run history at ${apiUrl}.`
                : "Local mock telemetry. Start `taintline serve out/` to see your real runs."}
            </p>
          </div>
        )}
        <button
          type="button"
          onClick={() => setCollapsed((c) => !c)}
          aria-label={isCompact ? "Expand sidebar" : "Collapse sidebar"}
          className={cn(
            "hidden w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-xs text-muted transition hover:bg-elevated hover:text-primary lg:flex",
            isCompact ? "justify-center" : "justify-between"
          )}
        >
          {!isCompact && <span>Collapse sidebar</span>}
          {isCompact ? (
            <PanelLeftOpen className="h-4 w-4" />
          ) : (
            <PanelLeftClose className="h-4 w-4" />
          )}
        </button>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-canvas text-primary">
      {/* Fixed Collapsible Desktop Sidebar */}
      <aside
        className={cn(
          "sidebar-shell hidden shrink-0 border-r border-subtle transition-[width] duration-200 lg:block",
          collapsed ? "w-16" : "w-[232px]"
        )}
      >
        <div className="sticky top-0 h-screen">{renderSidebar(collapsed)}</div>
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-50 flex lg:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="Mobile navigation"
        >
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-xs"
            onClick={() => setMobileOpen(false)}
          />
          <div className="sidebar-shell relative z-10 w-[250px] border-r border-subtle">
            {renderSidebar(false)}
          </div>
        </div>
      )}

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-3 border-b border-subtle bg-canvas/95 px-4 backdrop-blur-md sm:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation"
              className="rounded-md border border-subtle bg-surface p-1.5 text-secondary hover:text-primary lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>

            <button
              type="button"
              onClick={() => {
                setQuickQuery("");
                setQuickOpen(true);
              }}
              className="flex items-center gap-2 rounded-md border border-subtle bg-surface px-3 py-1.5 text-xs text-muted transition hover:border-strong hover:text-primary sm:w-64"
            >
              <Search className="h-3.5 w-3.5" />
              <span className="hidden flex-1 text-left sm:inline">
                Jump to view...
              </span>
              <kbd className="rounded border border-strong bg-chrome px-1.5 py-0.5 font-mono text-[11px] text-secondary">
                ⌘K
              </kbd>
            </button>
          </div>

          <div className="flex items-center gap-2.5">
            <Badge
              variant={live ? "clean" : "mock"}
              className="hidden sm:inline-flex"
              title={live ? `Run history at ${apiUrl}` : "taintline serve is not running"}
            >
              {live ? "LIVE WORKSPACE" : "MOCK WORKSPACE"}
            </Badge>
            <Link href="/assessments/new">
              <Button variant="primary" size="sm">
                <Plus className="h-3.5 w-3.5" />
                New Assessment
              </Button>
            </Link>
          </div>
        </header>

        <main id="main-content" className="mx-auto w-full max-w-[1360px] flex-1 px-4 py-7 sm:px-6 sm:py-8">
          {children}
        </main>
      </div>

      {/* Command Jump Modal */}
      {quickOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Quick navigation"
          onClick={() => setQuickOpen(false)}
          className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 px-4 pt-[14vh] backdrop-blur-xs"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md overflow-hidden rounded-lg border border-strong bg-surface shadow-2xl"
          >
            <div className="flex items-center gap-2 border-b border-subtle px-3.5 py-2.5">
              <Search className="h-4 w-4 text-muted" />
              <input
                autoFocus
                value={quickQuery}
                onChange={(e) => setQuickQuery(e.target.value)}
                placeholder="Navigate to any Taintline view..."
                className="w-full bg-transparent text-xs text-primary placeholder:text-muted focus:outline-none"
              />
              <kbd className="rounded border border-strong bg-chrome px-1.5 py-0.5 font-mono text-[11px] text-muted">
                ESC
              </kbd>
            </div>
            <div className="max-h-72 overflow-y-auto p-1.5">
              {quickRoutes.length === 0 ? (
                <div className="px-3 py-6 text-center text-xs text-muted">
                  No matching views.
                </div>
              ) : (
                quickRoutes.map((r) => (
                  <button
                    key={r.href + r.label}
                    type="button"
                    onClick={() => {
                      setQuickOpen(false);
                      router.push(r.href);
                    }}
                    className="flex w-full items-center justify-between rounded-md px-3 py-2 text-left text-xs text-primary hover:bg-elevated"
                  >
                    <span>{r.label}</span>
                    <span className="font-mono text-[11px] text-muted">
                      {r.href}
                    </span>
                  </button>
                ))
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
