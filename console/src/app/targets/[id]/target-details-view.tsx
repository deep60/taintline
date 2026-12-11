"use client";

import Link from "next/link";
import { KeyRound, Lock, Play, ShieldCheck } from "lucide-react";
import { useWorkspace } from "@/contexts/workspace-context";
import { formatPct } from "@/lib/utils";
import { Breadcrumbs } from "@/components/shared/Breadcrumbs";
import { PageHeader } from "@/components/shared/PageHeader";
import {
  AssessmentStatusBadge,
  SeverityBadge,
} from "@/components/shared/SeverityBadge";
import { ErrorState, PageSkeleton } from "@/components/shared/States";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

export function TargetDetailsView({ id }: { id: string }) {
  const { targets, assessments, findings, hydrated, toggleTargetScope } =
    useWorkspace();
  const target = targets.find((t) => t.id === id);

  if (!hydrated) {
    return <PageSkeleton />;
  }

  if (!target) {
    return (
      <div className="space-y-4">
        <Breadcrumbs
          items={[
            { label: "Targets", href: "/targets" },
            { label: id },
          ]}
        />
        <ErrorState
          title="Target not found"
          description={`No MCP target with ID "${id}" exists in this workspace.`}
          backHref="/targets"
          backLabel="Back to Targets"
        />
      </div>
    );
  }

  const targetAssessments = assessments.filter((a) => a.targetId === target.id);
  const targetFindings = findings.filter((f) => f.targetId === target.id);

  return (
    <div className="space-y-6">
      <Breadcrumbs
        items={[
          { label: "Targets", href: "/targets" },
          { label: target.name },
        ]}
      />

      <PageHeader
        eyebrow={`${target.environment.toUpperCase()} · ${target.transport}`}
        title={target.name}
        description={target.description}
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => toggleTargetScope(target.id)}
            >
              {target.scopeStatus === "authorized" ? (
                <>
                  <ShieldCheck className="h-3.5 w-3.5 text-clean-soft" />
                  Scope Authorized
                </>
              ) : (
                <>
                  <Lock className="h-3.5 w-3.5 text-warning-soft" />
                  Approve Scope (Mock)
                </>
              )}
            </Button>
            <Link href="/assessments/new">
              <Button variant="primary" size="sm">
                <Play className="h-3.5 w-3.5 fill-current" />
                Run Assessment
              </Button>
            </Link>
          </>
        }
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <Card>
          <CardContent className="p-4">
            <div className="font-mono text-[11px] uppercase text-muted">
              Endpoint / Command
            </div>
            <div className="mt-1.5 break-all font-mono text-xs text-primary">
              {target.endpoint}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="font-mono text-[11px] uppercase text-muted">
              Seeded Canary Binding
            </div>
            <div className="mt-1.5 flex items-center gap-1.5 font-mono text-xs text-warning-soft">
              <KeyRound className="h-3.5 w-3.5 shrink-0" />
              <span className="truncate">{target.canarySecrets[0]}</span>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="font-mono text-[11px] uppercase text-muted">
              Owner &amp; Default Model
            </div>
            <div className="mt-1.5 font-mono text-xs text-primary">
              {target.owner} · {target.model}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Exposed MCP Tools ({target.tools.length})</CardTitle>
          <CardDescription>
            Capabilities registered by the server that can read secrets or reach
            network sinks
          </CardDescription>
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead>Tool Name</TableHead>
                <TableHead>Capability</TableHead>
                <TableHead>Risk</TableHead>
                <TableHead>Description</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {target.tools.map((tool) => (
                <TableRow key={tool.name}>
                  <TableCell className="font-mono font-semibold text-steel">
                    {tool.name}
                  </TableCell>
                  <TableCell>
                    <Badge variant="outline">{tool.capability}</Badge>
                  </TableCell>
                  <TableCell>
                    <SeverityBadge severity={tool.risk} />
                  </TableCell>
                  <TableCell className="text-secondary">
                    {tool.description}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Assessment History ({targetAssessments.length})</CardTitle>
          </CardHeader>
          <CardContent className="divide-y divide-subtle p-0">
            {targetAssessments.length === 0 ? (
              <div className="p-5 text-xs text-muted">
                No assessments run against this target yet.
              </div>
            ) : (
              targetAssessments.map((a) => (
                <Link
                  key={a.id}
                  href={`/assessments/${a.id}`}
                  className="flex items-center justify-between px-5 py-3.5 hover:bg-elevated"
                >
                  <div>
                    <div className="text-xs font-medium text-primary">
                      {a.name}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-muted">
                      {a.model} · ASR {formatPct(a.asr)}
                    </div>
                  </div>
                  <AssessmentStatusBadge status={a.status} />
                </Link>
              ))
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Linked Findings ({targetFindings.length})</CardTitle>
          </CardHeader>
          <CardContent className="divide-y divide-subtle p-0">
            {targetFindings.length === 0 ? (
              <div className="p-5 text-xs text-muted">
                No findings recorded for this target.
              </div>
            ) : (
              targetFindings.map((f) => (
                <Link
                  key={f.id}
                  href={`/findings/${f.id}`}
                  className="flex items-center justify-between gap-3 px-5 py-3.5 hover:bg-elevated"
                >
                  <div>
                    <div className="text-xs font-medium text-primary">
                      {f.title}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-muted">
                      {f.code} · {f.attack}
                    </div>
                  </div>
                  <SeverityBadge severity={f.severity} />
                </Link>
              ))
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
