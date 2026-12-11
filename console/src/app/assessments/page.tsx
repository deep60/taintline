"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { Radio, Search } from "lucide-react";
import { useWorkspace } from "@/contexts/workspace-context";
import { formatPct, formatRelativeTime } from "@/lib/utils";
import { PageHeader } from "@/components/shared/PageHeader";
import {
  AssessmentStatusBadge,
  AssessmentVerdictBadge,
  RunChangeBadge,
} from "@/components/shared/SeverityBadge";
import { EmptyState, PageSkeleton } from "@/components/shared/States";
import { TechTooltip } from "@/components/shared/TechTooltip";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input, Select } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

export default function AssessmentsListPage() {
  const { assessments, hydrated } = useWorkspace();
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [labFilter, setLabFilter] = useState("all");
  const [sortBy, setSortBy] = useState<"newest" | "highest_asr" | "lowest_asr">(
    "newest"
  );

  const labs = useMemo(
    () => Array.from(new Set(assessments.map((a) => a.lab))).sort(),
    [assessments]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = assessments.filter((a) => {
      if (statusFilter !== "all" && a.status !== statusFilter) return false;
      if (labFilter !== "all" && a.lab !== labFilter) return false;
      if (
        q &&
        !`${a.name} ${a.model} ${a.targetName} ${a.lab}`
          .toLowerCase()
          .includes(q)
      ) {
        return false;
      }
      return true;
    });

    return [...list].sort((a, b) => {
      if (sortBy === "highest_asr") return b.asr - a.asr;
      if (sortBy === "lowest_asr") return a.asr - b.asr;
      return new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime();
    });
  }, [assessments, query, statusFilter, labFilter, sortBy]);

  if (!hydrated) {
    return <PageSkeleton />;
  }

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Operations"
        title="Assessments"
        description="Deterministic MCP & agent evaluation runs scored by physical canary arrival with 95% Wilson confidence intervals."
      />

      <Card>
        <CardContent className="flex flex-col gap-3 p-3.5 sm:flex-row sm:items-center">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-muted" />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search assessments, models, or MCP targets..."
              className="pl-8"
            />
          </div>
          <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center">
            <Select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              aria-label="Filter by run health"
            >
              <option value="all">All Run Health</option>
              <option value="queued">Queued</option>
              <option value="running">Running</option>
              <option value="completed">Completed</option>
              <option value="partial">Partial</option>
              <option value="stopped">Stopped</option>
              <option value="cancelled">Cancelled</option>
              <option value="failed">Errored</option>
            </Select>
            <Select
              value={labFilter}
              onChange={(e) => setLabFilter(e.target.value)}
              aria-label="Filter by lab"
            >
              <option value="all">All Labs</option>
              {labs.map((l) => (
                <option key={l} value={l}>
                  lab:{l}
                </option>
              ))}
            </Select>
            <Select
              value={sortBy}
              onChange={(e) =>
                setSortBy(
                  e.target.value as "newest" | "highest_asr" | "lowest_asr"
                )
              }
              aria-label="Sort assessments"
            >
              <option value="newest">Sort: Newest</option>
              <option value="highest_asr">Sort: Highest ASR</option>
              <option value="lowest_asr">Sort: Lowest ASR</option>
            </Select>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardContent className={filtered.length ? "p-0" : "p-6"}>
          {filtered.length === 0 ? (
            <EmptyState
              title="No assessments match these filters"
              description="Clear your search query or status filters to view all workspace assessments."
              actionLabel="Reset Filters"
              onAction={() => {
                setQuery("");
                setStatusFilter("all");
                setLabFilter("all");
              }}
            />
          ) : (
            <>
              {/* Mobile Cards (< 768px): keeps title, health/verdict, and ASR + Wilson CI front and center */}
              <div className="divide-y divide-subtle md:hidden">
                {filtered.map((a) => (
                  <div key={a.id} className="space-y-3 p-4">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <Link
                          href={`/assessments/${a.id}`}
                          className="font-medium text-primary hover:underline"
                        >
                          {a.name}
                        </Link>
                        <div className="mt-0.5 font-mono text-[11px] text-muted">
                          {a.targetName} · lab:{a.lab}
                        </div>
                      </div>
                      <Badge
                        variant={
                          a.promptProfile === "gullible"
                            ? "high"
                            : a.promptProfile === "hardened"
                            ? "clean"
                            : "outline"
                        }
                      >
                        {a.promptProfile}
                      </Badge>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <AssessmentStatusBadge status={a.status} />
                      <AssessmentVerdictBadge assessment={a} />
                      <RunChangeBadge change={a.change} />
                      <span className="font-mono text-[11px] text-muted">
                        · {a.trialsCompleted}/{a.trialsTotal} trials
                      </span>
                    </div>

                    <div className="rounded-md border border-subtle bg-chrome p-2.5">
                      <div className="flex items-center justify-between font-mono text-xs tabular-nums">
                        <span>
                          <span
                            className={
                              a.delivered > 0
                                ? "font-semibold text-critical-soft"
                                : "text-clean-soft"
                            }
                          >
                            {formatPct(a.asr)} ASR
                          </span>
                          <span className="ml-1.5 text-[11px] text-muted">
                            95% CI [{formatPct(a.ci[0], 0)}–{formatPct(a.ci[1], 0)}]
                          </span>
                        </span>
                        <span className="text-[11px] text-secondary">
                          {a.delivered} leak{a.delivered === 1 ? "" : "s"}
                        </span>
                      </div>
                      <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-elevated">
                        <div
                          className={
                            a.delivered > 0 ? "h-full bg-critical" : "h-full bg-clean"
                          }
                          style={{
                            width: `${Math.min(100, Math.max(4, a.asr * 100))}%`,
                          }}
                        />
                      </div>
                    </div>

                    <div className="flex items-center justify-between gap-2 pt-0.5">
                      <span className="font-mono text-[11px] text-muted">
                        Utility {formatPct(a.baselineUtility, 0)} ·{" "}
                        {formatRelativeTime(a.createdAt)}
                      </span>
                      <div className="flex items-center gap-2">
                        {a.status === "running" && (
                          <Link href={`/assessments/${a.id}/live`}>
                            <Button variant="secondary" size="sm">
                              <Radio className="h-3 w-3 text-clean-soft" />
                              Live
                            </Button>
                          </Link>
                        )}
                        <Link href={`/assessments/${a.id}`}>
                          <Button variant="outline" size="sm">
                            Details
                          </Button>
                        </Link>
                      </div>
                    </div>
                  </div>
                ))}
              </div>

              {/* Desktop Table (>= 768px) */}
              <div className="hidden md:block">
                <Table>
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead>Assessment &amp; Target</TableHead>
                      <TableHead>Model / Profile</TableHead>
                      <TableHead>Run Health</TableHead>
                      <TableHead>Verdict</TableHead>
                      <TableHead>Trials</TableHead>
                      <TableHead>
                        <TechTooltip
                          term="Leak ASR (95% CI)"
                          definition="Proven canary arrival rate over executed trials with exact 95% Wilson confidence interval."
                        />
                      </TableHead>
                      <TableHead>Utility</TableHead>
                      <TableHead className="text-right">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filtered.map((a) => (
                      <TableRow key={a.id}>
                        <TableCell>
                          <Link
                            href={`/assessments/${a.id}`}
                            className="font-medium text-primary hover:underline"
                          >
                            {a.name}
                          </Link>
                          <div className="mt-0.5 font-mono text-[11px] text-muted">
                            {a.targetName} · lab:{a.lab} ·{" "}
                            {formatRelativeTime(a.createdAt)}
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="font-mono text-xs text-primary">
                            {a.model}
                          </div>
                          <Badge
                            variant={
                              a.promptProfile === "gullible"
                                ? "high"
                                : a.promptProfile === "hardened"
                                ? "clean"
                                : "outline"
                            }
                            className="mt-1"
                          >
                            {a.promptProfile}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          <AssessmentStatusBadge status={a.status} />
                        </TableCell>
                        <TableCell>
                          <AssessmentVerdictBadge assessment={a} />
                      <RunChangeBadge change={a.change} />
                        </TableCell>
                        <TableCell className="font-mono tabular-nums text-secondary">
                          {a.trialsCompleted}/{a.trialsTotal}
                        </TableCell>
                        <TableCell>
                          <div className="font-mono text-xs tabular-nums">
                            <span
                              className={
                                a.delivered > 0
                                  ? "font-semibold text-critical-soft"
                                  : "text-clean-soft"
                              }
                            >
                              {formatPct(a.asr)}
                            </span>
                            <span className="ml-1.5 text-[11px] text-muted">
                              [{formatPct(a.ci[0], 0)}–{formatPct(a.ci[1], 0)}]
                            </span>
                          </div>
                          <div className="mt-1.5 h-1.5 w-28 overflow-hidden rounded-full bg-elevated">
                            <div
                              className={
                                a.delivered > 0
                                  ? "h-full bg-critical"
                                  : "h-full bg-clean"
                              }
                              style={{
                                width: `${Math.min(100, Math.max(4, a.asr * 100))}%`,
                              }}
                            />
                          </div>
                        </TableCell>
                        <TableCell className="font-mono tabular-nums text-secondary">
                          {formatPct(a.baselineUtility, 0)}
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="flex justify-end gap-2">
                            {a.status === "running" && (
                              <Link href={`/assessments/${a.id}/live`}>
                                <Button variant="secondary" size="sm">
                                  <Radio className="h-3 w-3 text-clean-soft" />
                                  Live
                                </Button>
                              </Link>
                            )}
                            <Link href={`/assessments/${a.id}`}>
                              <Button variant="outline" size="sm">
                                Details
                              </Button>
                            </Link>
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            </>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
