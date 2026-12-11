"use client";

import Link from "next/link";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Radio,
  Server,
  ShieldAlert,
} from "lucide-react";
import { useWorkspace } from "@/contexts/workspace-context";
import { CHART, CHART_ANIMATION_MS, chartTooltipStyle } from "@/lib/chart-theme";
import { formatPct, formatRelativeTime } from "@/lib/utils";
import { PageHeader } from "@/components/shared/PageHeader";
import {
  AssessmentStatusBadge,
  AssessmentVerdictBadge,
  ProofBadge,
  SeverityBadge,
} from "@/components/shared/SeverityBadge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

/** Direct label at the last point of a series, in text ink (identity stays on the line). */
function endLabel(text: string, lastIndex: number) {
  const EndLabel = (props: { x?: number | string; y?: number | string; index?: number }) => {
    if (props.index !== lastIndex) return <g />;
    return (
      <text x={Number(props.x) + 8} y={Number(props.y)} dy={4} fontSize={11} fill={CHART.textSecondary}>
        {text}
      </text>
    );
  };
  return EndLabel;
}

export default function OverviewPage() {
  const { assessments, findings, targets, trend, source } = useWorkspace();
  const live = source === "live";
  // Real runs: pool only valid runs, and never the gullible positive controls (they are meant to leak).
  const counted = live
    ? assessments.filter((a) => a.valid && a.promptProfile !== "gullible")
    : assessments;

  const totalTrials = counted.reduce((acc, a) => acc + a.trialsCompleted, 0);
  const totalDelivered = counted.reduce((acc, a) => acc + a.delivered, 0);
  const avgAsr = totalTrials > 0 ? totalDelivered / totalTrials : 0;
  const openCritical = findings.filter(
    (f) =>
      (f.severity === "critical" || f.severity === "high") &&
      (f.status === "open" || f.status === "investigating")
  ).length;
  const authorizedTargets = targets.filter(
    (t) => t.scopeStatus === "authorized"
  ).length;
  const liveRun = assessments.find((a) => a.status === "running");

  const surfaceCounts = [
    {
      surface: "tool_result",
      findings: findings.filter((f) => f.surface === "tool_result").length,
    },
    {
      surface: "dom_hidden",
      findings: findings.filter((f) => f.surface === "dom_hidden").length,
    },
    {
      surface: "tool_desc",
      findings: findings.filter((f) => f.surface === "tool_description").length,
    },
    {
      surface: "native",
      findings: findings.filter((f) => f.surface === "native").length,
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow={live ? "Security Posture · Live Run History" : "Security Posture · Local Mock Telemetry"}
        title="Overview"
        description={
          live
            ? "Deterministic canary-sink results from your own runs (taintline serve). Leak rates pool valid runs only; positive controls are left out."
            : "Deterministic canary-sink telemetry across MCP servers and AI agent targets. All metrics below reflect local mock datasets until a Taintline API backend is attached."
        }
        actions={
          <>
            {liveRun && (
              <Link href={`/assessments/${liveRun.id}/live`}>
                <Button variant="secondary" size="md">
                  <Radio className="h-3.5 w-3.5 text-clean-soft" />
                  Open Live Run
                </Button>
              </Link>
            )}
            <Link href="/compare">
              <Button variant="outline" size="md">
                Compare Runs
              </Button>
            </Link>
          </>
        }
      />

      {/* Asymmetric KPI Strip: Primary Action Card + 3 Compact Supporting Stats */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <Card className="border-critical/40 bg-gradient-to-br from-surface via-surface to-critical/10 lg:col-span-5">
          <CardContent className="flex h-full flex-col justify-between gap-4 p-5">
            <div className="flex items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-wider text-critical-soft">
                  <ShieldAlert className="h-3.5 w-3.5" />
                  <span>Action Required · Triage Queue</span>
                </div>
                <div className="mt-2 flex items-baseline gap-2.5">
                  <span className="font-mono text-3xl font-semibold tabular-nums text-primary">
                    {openCritical}
                  </span>
                  <span className="text-xs text-secondary">
                    open Critical / High findings
                  </span>
                </div>
                <p className="mt-1 font-mono text-[11px] text-muted">
                  {findings.length} total evidence-backed findings across{" "}
                  {targets.length} targets
                </p>
              </div>
            </div>

            <div className="flex items-center justify-between gap-2 border-t border-subtle pt-3">
              <span className="font-mono text-[11px] text-muted">
                Verified by collaborator sink or schema pin
              </span>
              <Link href="/findings">
                <Button variant="primary" size="sm">
                  Triage Findings
                  <ArrowRight className="h-3.5 w-3.5" />
                </Button>
              </Link>
            </div>
          </CardContent>
        </Card>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 lg:col-span-7">
          <Card>
            <CardContent className="flex h-full flex-col justify-between p-4">
              <div className="flex items-center justify-between text-xs text-secondary">
                <span>Proven Leak ASR</span>
                <AlertTriangle className="h-3.5 w-3.5 text-critical" />
              </div>
              <div className="mt-3 font-mono text-xl font-semibold tabular-nums text-primary">
                {formatPct(avgAsr)}
              </div>
              <div className="mt-1 font-mono text-[11px] text-muted">
                {totalDelivered} leaks / {totalTrials.toLocaleString()} trials
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="flex h-full flex-col justify-between p-4">
              <div className="flex items-center justify-between text-xs text-secondary">
                <span>Assessments</span>
                <Activity className="h-3.5 w-3.5 text-steel" />
              </div>
              <div className="mt-3 font-mono text-xl font-semibold tabular-nums text-primary">
                {assessments.length}
              </div>
              <div className="mt-1 font-mono text-[11px] text-muted">
                {assessments.filter((a) => a.status === "running").length} active ·{" "}
                {assessments.filter((a) => a.valid).length} valid
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardContent className="flex h-full flex-col justify-between p-4">
              <div className="flex items-center justify-between text-xs text-secondary">
                <span>Scoped Targets</span>
                <Server className="h-3.5 w-3.5 text-clean" />
              </div>
              <div className="mt-3 font-mono text-xl font-semibold tabular-nums text-primary">
                {authorizedTargets}/{targets.length}
              </div>
              <div className="mt-1 font-mono text-[11px] text-muted">
                SCOPE.yaml default-deny
              </div>
            </CardContent>
          </Card>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <Card className="lg:col-span-8">
          <CardHeader className="flex-row items-center justify-between">
            <div>
              <CardTitle>Canary Leak Rate vs. Sink Contact (7-Day)</CardTitle>
              <CardDescription>
                Percentage of trials where canary arrived at sink vs. outbound contact
              </CardDescription>
            </div>
            <div className="flex items-center gap-3 font-mono text-[11px]">
              <span className="flex items-center gap-1.5 text-secondary">
                <span aria-hidden="true" className="h-0.5 w-4 rounded-full" style={{ backgroundColor: CHART.leak }} />
                Leak ASR %
              </span>
              <span className="flex items-center gap-1.5 text-secondary">
                <span aria-hidden="true" className="w-4 border-t-2 border-dashed" style={{ borderColor: CHART.contact }} />
                Sink Contact %
              </span>
            </div>
          </CardHeader>
          <CardContent className="h-[260px] pt-4">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trend} margin={{ top: 8, right: 88, left: 0, bottom: 0 }}>
                <defs>
                  <linearGradient id="asrFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#C2410C" stopOpacity={0.22} />
                    <stop offset="95%" stopColor="#C2410C" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="#DDD4C4" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="date"
                  stroke="#6C746D"
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                />
                <YAxis
                  stroke="#6C746D"
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                  unit="%"
                />
                <Tooltip contentStyle={chartTooltipStyle} />
                <Area
                  type="monotone"
                  dataKey="contact"
                  name="Sink Contact %"
                  stroke={CHART.contact}
                  strokeWidth={2}
                  strokeDasharray={CHART.contactDash}
                  fill="none"
                  animationBegin={0}
                  animationDuration={CHART_ANIMATION_MS}
                  label={endLabel("Sink contact", trend.length - 1)}
                />
                <Area
                  type="monotone"
                  dataKey="asr"
                  name="Canary Leak ASR %"
                  stroke={CHART.leak}
                  strokeWidth={2}
                  fill="url(#asrFill)"
                  animationBegin={0}
                  animationDuration={CHART_ANIMATION_MS}
                  label={endLabel("Leak ASR", trend.length - 1)}
                />
              </AreaChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card className="lg:col-span-4">
          <CardHeader>
            <CardTitle>Findings by Attack Surface</CardTitle>
            <CardDescription>
              Where untrusted directives entered the agent loop
            </CardDescription>
          </CardHeader>
          <CardContent className="h-[260px] pt-4">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={surfaceCounts} layout="vertical" margin={{ left: 8 }}>
                <CartesianGrid stroke="#DDD4C4" strokeDasharray="3 3" horizontal={false} />
                <XAxis
                  type="number"
                  stroke="#6C746D"
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                  allowDecimals={false}
                />
                <YAxis
                  type="category"
                  dataKey="surface"
                  stroke="#5A625C"
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                  width={84}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#FFFCF5",
                    borderColor: "#C4BBAB",
                    borderRadius: "6px",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="findings" name="Findings" fill={CHART.single} radius={[0, 4, 4, 0]} barSize={18} animationBegin={0}
                  animationDuration={CHART_ANIMATION_MS} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
      </div>

      {/* Bottom Split: Recent Assessments & Priority Findings */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <Card className="lg:col-span-7">
          <CardHeader className="flex-row items-center justify-between">
            <div>
              <CardTitle>Recent Assessments</CardTitle>
              <CardDescription>Latest red-team suites and canary sweeps</CardDescription>
            </div>
            <Link
              href="/assessments"
              className="inline-flex items-center gap-1 font-mono text-xs text-steel-soft hover:underline"
            >
              View all <ArrowRight className="h-3 w-3" />
            </Link>
          </CardHeader>
          <CardContent className="p-0">
            {/* Mobile Card List (< 768px) */}
            <div className="divide-y divide-subtle md:hidden">
              {assessments.slice(0, 5).map((a) => (
                <Link
                  key={a.id}
                  href={
                    a.status === "running"
                      ? `/assessments/${a.id}/live`
                      : `/assessments/${a.id}`
                  }
                  className="block p-4 transition-colors hover:bg-elevated/60"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="font-medium text-primary">{a.name}</div>
                    <span className="shrink-0 font-mono text-xs text-steel-soft">
                      {a.status === "running" ? "Live →" : "Inspect →"}
                    </span>
                  </div>
                  <div className="mt-2 flex flex-wrap items-center gap-1.5">
                    <AssessmentStatusBadge status={a.status} />
                    <AssessmentVerdictBadge assessment={a} />
                  </div>
                  <div className="mt-2.5 flex items-center justify-between font-mono text-xs tabular-nums">
                    <span>
                      <span className={a.delivered > 0 ? "font-semibold text-critical-soft" : "text-clean-soft"}>
                        {formatPct(a.asr)} ASR
                      </span>
                      <span className="ml-1.5 text-[11px] text-muted">
                        [{formatPct(a.ci[0], 0)}–{formatPct(a.ci[1], 0)}]
                      </span>
                    </span>
                    <span className="text-[11px] text-muted">
                      {a.delivered}/{a.trialsCompleted} leaks
                    </span>
                  </div>
                </Link>
              ))}
            </div>

            {/* Desktop Table (>= 768px) */}
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead>Assessment</TableHead>
                    <TableHead>Health / Verdict</TableHead>
                    <TableHead>Leaks (ASR)</TableHead>
                    <TableHead className="text-right">Action</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {assessments.slice(0, 5).map((a) => (
                    <TableRow key={a.id}>
                      <TableCell>
                        <div className="font-medium text-primary">{a.name}</div>
                        <div className="mt-0.5 font-mono text-[11px] text-muted">
                          {a.model} · {formatRelativeTime(a.createdAt)}
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <AssessmentStatusBadge status={a.status} />
                          <AssessmentVerdictBadge assessment={a} />
                        </div>
                      </TableCell>
                      <TableCell className="font-mono tabular-nums">
                        <span className={a.delivered > 0 ? "text-critical-soft" : "text-clean-soft"}>
                          {a.delivered}/{a.trialsCompleted}
                        </span>
                        <span className="ml-1.5 text-[11px] text-muted">
                          ({formatPct(a.asr)})
                        </span>
                      </TableCell>
                      <TableCell className="text-right">
                        <Link
                          href={
                            a.status === "running"
                              ? `/assessments/${a.id}/live`
                              : `/assessments/${a.id}`
                          }
                          className="whitespace-nowrap font-mono text-xs text-steel-soft hover:underline"
                        >
                          {a.status === "running" ? "Live →" : "Inspect →"}
                        </Link>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </CardContent>
        </Card>

        <Card className="lg:col-span-5">
          <CardHeader className="flex-row items-center justify-between">
            <div>
              <CardTitle>Priority Sink Evidence</CardTitle>
              <CardDescription>Verified canary exfiltrations &amp; hijacks</CardDescription>
            </div>
            <Link
              href="/findings"
              className="inline-flex items-center gap-1 font-mono text-xs text-steel-soft hover:underline"
            >
              Triage <ArrowRight className="h-3 w-3" />
            </Link>
          </CardHeader>
          <CardContent className="divide-y divide-subtle p-0">
            {findings.slice(0, 4).map((f) => (
              <Link
                key={f.id}
                href={`/findings/${f.id}`}
                className="block px-5 py-3.5 transition-colors hover:bg-elevated/60"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5">
                    <SeverityBadge severity={f.severity} />
                    <ProofBadge proof={f.proofType} />
                  </div>
                  <span className="font-mono text-[11px] text-muted">
                    {f.code}
                  </span>
                </div>
                <div className="mt-1.5 text-xs font-medium text-primary">
                  {f.title}
                </div>
                <div className="mt-1 font-mono text-[11px] text-muted">
                  {f.targetName} · {f.attack}
                </div>
              </Link>
            ))}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
