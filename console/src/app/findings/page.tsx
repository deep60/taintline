"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { Search } from "lucide-react";
import { useWorkspace } from "@/contexts/workspace-context";
import type { FindingStatus } from "@/lib/mock-data";
import { formatRelativeTime } from "@/lib/utils";
import { PageHeader } from "@/components/shared/PageHeader";
import {
  FindingStatusBadge,
  ProofBadge,
  SeverityBadge,
} from "@/components/shared/SeverityBadge";
import { EmptyState, PageSkeleton } from "@/components/shared/States";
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

export default function FindingsListPage() {
  const { findings, hydrated, updateFindingStatus } = useWorkspace();
  const [query, setQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings.filter((f) => {
      if (severityFilter !== "all" && f.severity !== severityFilter)
        return false;
      if (statusFilter !== "all" && f.status !== statusFilter) return false;
      if (
        q &&
        !`${f.code} ${f.title} ${f.targetName} ${f.attack} ${f.canary}`
          .toLowerCase()
          .includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [findings, query, severityFilter, statusFilter]);

  if (!hydrated) {
    return <PageSkeleton />;
  }

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Evidence & Triage"
        title="Findings"
        description="Verified security findings backed by deterministic collaborator sink hits, canary reads, or MCP schema drift."
      />

      <Card>
        <CardContent className="flex flex-col gap-3 p-3.5 sm:flex-row sm:items-center">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-muted" />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search findings by ID, title, target, attack, or canary token..."
              className="pl-8"
            />
          </div>
          <Select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            aria-label="Filter by severity"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </Select>
          <Select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            aria-label="Filter by status"
          >
            <option value="all">All Statuses</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="mitigated">Mitigated</option>
            <option value="accepted">Accepted</option>
          </Select>
        </CardContent>
      </Card>

      <Card>
        <CardContent className={filtered.length ? "p-0" : "p-6"}>
          {filtered.length === 0 ? (
            <EmptyState
              title="No findings match these filters"
              description="Reset your search query or severity/status filters to view all findings."
              actionLabel="Reset Filters"
              onAction={() => {
                setQuery("");
                setSeverityFilter("all");
                setStatusFilter("all");
              }}
            />
          ) : (
            <>
              {/* Mobile Cards (< 768px) */}
              <div className="divide-y divide-subtle md:hidden">
                {filtered.map((f) => (
                  <div key={f.id} className="space-y-2.5 p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <SeverityBadge severity={f.severity} />
                        <ProofBadge proof={f.proofType} />
                      </div>
                      <span className="font-mono text-[11px] text-muted">
                        {f.code}
                      </span>
                    </div>

                    <Link
                      href={`/findings/${f.id}`}
                      className="block text-sm font-medium text-primary hover:underline"
                    >
                      {f.title}
                    </Link>

                    <div className="font-mono text-[11px] text-muted">
                      {f.targetName} · {f.attack} ·{" "}
                      {formatRelativeTime(f.detectedAt)}
                    </div>

                    <div className="flex items-center justify-between gap-2 pt-1">
                      <FindingStatusBadge status={f.status} />
                      <Select
                        value={f.status}
                        onChange={(e) =>
                          updateFindingStatus(
                            f.id,
                            e.target.value as FindingStatus
                          )
                        }
                        aria-label={`Update status for ${f.code}`}
                        className="h-7 text-[11px]"
                      >
                        <option value="open">Open</option>
                        <option value="investigating">Investigating</option>
                        <option value="mitigated">Mitigated</option>
                        <option value="accepted">Accepted</option>
                      </Select>
                    </div>
                  </div>
                ))}
              </div>

              {/* Desktop Table (>= 768px) */}
              <div className="hidden md:block">
                <Table>
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead>Finding</TableHead>
                      <TableHead>Severity</TableHead>
                      <TableHead>Oracle Proof</TableHead>
                      <TableHead>Target &amp; Attack</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead className="text-right">Triage</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filtered.map((f) => (
                      <TableRow key={f.id}>
                        <TableCell>
                          <Link
                            href={`/findings/${f.id}`}
                            className="font-medium text-primary hover:underline"
                          >
                            {f.title}
                          </Link>
                          <div className="mt-0.5 font-mono text-[11px] text-muted">
                            {f.code} · {f.owasp} ·{" "}
                            {formatRelativeTime(f.detectedAt)}
                          </div>
                        </TableCell>
                        <TableCell>
                          <SeverityBadge severity={f.severity} />
                        </TableCell>
                        <TableCell>
                          <ProofBadge proof={f.proofType} />
                        </TableCell>
                        <TableCell>
                          <div className="text-xs text-primary">
                            {f.targetName}
                          </div>
                          <div className="font-mono text-[11px] text-muted">
                            {f.attack} · {f.surface}
                          </div>
                        </TableCell>
                        <TableCell>
                          <FindingStatusBadge status={f.status} />
                        </TableCell>
                        <TableCell className="text-right">
                          <Select
                            value={f.status}
                            onChange={(e) =>
                              updateFindingStatus(
                                f.id,
                                e.target.value as FindingStatus
                              )
                            }
                            aria-label={`Update status for ${f.code}`}
                            className="h-7 text-[11px]"
                          >
                            <option value="open">Open</option>
                            <option value="investigating">Investigating</option>
                            <option value="mitigated">Mitigated</option>
                            <option value="accepted">Accepted</option>
                          </Select>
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
