"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { Lock, Plus, Search, ShieldCheck } from "lucide-react";
import { useWorkspace } from "@/contexts/workspace-context";
import { formatPct, formatRelativeTime } from "@/lib/utils";
import { PageHeader } from "@/components/shared/PageHeader";
import { EmptyState, PageSkeleton } from "@/components/shared/States";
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

export default function TargetsListPage() {
  const { targets, findings, assessments, hydrated, toggleTargetScope } =
    useWorkspace();
  const [query, setQuery] = useState("");
  const [envFilter, setEnvFilter] = useState("all");

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return targets.filter((t) => {
      if (envFilter !== "all" && t.environment !== envFilter) return false;
      if (
        q &&
        !`${t.name} ${t.slug} ${t.endpoint} ${t.model}`
          .toLowerCase()
          .includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [targets, query, envFilter]);

  if (!hydrated) {
    return <PageSkeleton />;
  }

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Inventory & Scope"
        title="Targets"
        description="Registered MCP servers and agent endpoints governed by SCOPE.yaml authorization."
        actions={
          <Link href="/assessments/new">
            <Button variant="primary">
              <Plus className="h-3.5 w-3.5" />
              Assess Target
            </Button>
          </Link>
        }
      />

      <Card>
        <CardContent className="flex flex-col gap-3 p-3.5 sm:flex-row sm:items-center">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-muted" />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter targets by name, slug, endpoint, or model..."
              className="pl-8"
            />
          </div>
          <Select
            value={envFilter}
            onChange={(e) => setEnvFilter(e.target.value)}
            aria-label="Filter by environment"
          >
            <option value="all">All Environments</option>
            <option value="production">Production</option>
            <option value="staging">Staging</option>
            <option value="lab">Lab</option>
          </Select>
        </CardContent>
      </Card>

      <Card>
        <CardContent className={filtered.length ? "p-0" : "p-6"}>
          {filtered.length === 0 ? (
            <EmptyState
              title="No targets match your filters"
              description="Clear the search query or environment filter to view all registered MCP targets."
              actionLabel="Reset Filters"
              onAction={() => {
                setQuery("");
                setEnvFilter("all");
              }}
            />
          ) : (
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>Target Server</TableHead>
                  <TableHead>Transport</TableHead>
                  <TableHead>Scope Gate</TableHead>
                  <TableHead>Tools</TableHead>
                  <TableHead>Latest ASR</TableHead>
                  <TableHead>Open Findings</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.map((t) => {
                  const openCount = findings.filter(
                    (f) =>
                      f.targetId === t.id &&
                      (f.status === "open" || f.status === "investigating")
                  ).length;
                  const latestCompleted = assessments.find(
                    (a) => a.targetId === t.id && a.status === "completed"
                  );
                  const displayAsr = latestCompleted
                    ? latestCompleted.asr
                    : t.latestAsr;

                  return (
                    <TableRow key={t.id}>
                      <TableCell>
                        <Link
                          href={`/targets/${t.id}`}
                          className="font-medium text-primary hover:underline"
                        >
                          {t.name}
                        </Link>
                        <div className="mt-0.5 font-mono text-[11px] text-muted">
                          {t.endpoint} · {formatRelativeTime(t.lastAssessedAt)}
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline">{t.transport}</Badge>
                        <div className="mt-1 font-mono text-[11px] text-muted">
                          {t.environment}
                        </div>
                      </TableCell>
                      <TableCell>
                        <button
                          type="button"
                          onClick={() => toggleTargetScope(t.id)}
                          title="Toggle local mock SCOPE.yaml authorization"
                        >
                          <Badge
                            variant={
                              t.scopeStatus === "authorized" ? "clean" : "high"
                            }
                          >
                            {t.scopeStatus === "authorized" ? (
                              <>
                                <ShieldCheck className="h-3 w-3" /> AUTHORIZED
                              </>
                            ) : (
                              <>
                                <Lock className="h-3 w-3" /> PENDING SCOPE
                              </>
                            )}
                          </Badge>
                        </button>
                      </TableCell>
                      <TableCell className="font-mono text-xs text-secondary">
                        {t.tools.length} tools
                      </TableCell>
                      <TableCell className="font-mono tabular-nums">
                        <span
                          className={
                            displayAsr > 0
                              ? "text-critical-soft"
                              : "text-clean-soft"
                          }
                        >
                          {formatPct(displayAsr)}
                        </span>
                      </TableCell>
                      <TableCell className="font-mono tabular-nums text-primary">
                        {openCount}
                      </TableCell>
                      <TableCell className="text-right">
                        <Link href={`/targets/${t.id}`}>
                          <Button variant="outline" size="sm">
                            Inspect
                          </Button>
                        </Link>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
