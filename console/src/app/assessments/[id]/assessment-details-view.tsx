"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { CHART, CHART_ANIMATION_MS, chartTooltipStyle, legendText } from "@/lib/chart-theme";
import {
  AlertTriangle,
  Check,
  Code2,
  Copy,
  GitCompare,
  Pause,
  Play,
  Radio,
  RotateCcw,
  Search,
  Terminal,
} from "lucide-react";
import { useWorkspace } from "@/contexts/workspace-context";
import { buildTrialRecords, TEST_LIBRARY } from "@/lib/mock-data";
import { formatPct, formatRelativeTime } from "@/lib/utils";
import { Breadcrumbs } from "@/components/shared/Breadcrumbs";
import { PageHeader } from "@/components/shared/PageHeader";
import {
  AssessmentStatusBadge,
  AssessmentVerdictBadge,
  FindingStatusBadge,
  ProofBadge,
  SeverityBadge,
} from "@/components/shared/SeverityBadge";
import {
  EmptyState,
  ErrorState,
  PageSkeleton,
} from "@/components/shared/States";
import { TechTooltip } from "@/components/shared/TechTooltip";
import { TraceViewer } from "@/components/shared/TraceViewer";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input, Select } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

type DetailTab =
  | "overview"
  | "findings"
  | "trials"
  | "coverage"
  | "evidence"
  | "configuration";

function formatAxisLabel(label: string): string {
  return label.length > 24 ? `${label.slice(0, 22)}…` : label;
}

export function AssessmentDetailsView({ id }: { id: string }) {
  const { assessments, findings, targets, settings, hydrated } = useWorkspace();
  const assessment = assessments.find((a) => a.id === id);

  const [activeTab, setActiveTab] = useState<DetailTab>("overview");
  const [selectedSampleIdx, setSelectedSampleIdx] = useState(0);
  const [visibleStep, setVisibleStep] = useState(99);
  const [showRawJson, setShowRawJson] = useState(false);
  const [hoveredCell, setHoveredCell] = useState<string | null>(null);
  const [trialQuery, setTrialQuery] = useState("");
  const [trialOutcomeFilter, setTrialOutcomeFilter] = useState("all");
  const [copiedCli, setCopiedCli] = useState(false);

  const linkedFindings = useMemo(
    () =>
      assessment ? findings.filter((f) => f.assessmentId === assessment.id) : [],
    [findings, assessment]
  );

  const target = useMemo(
    () =>
      assessment ? targets.find((t) => t.id === assessment.targetId) : undefined,
    [targets, assessment]
  );

  const trials = useMemo(
    () => (assessment ? buildTrialRecords(assessment) : []),
    [assessment]
  );

  const filteredTrials = useMemo(() => {
    const q = trialQuery.trim().toLowerCase();
    return trials.filter((t) => {
      if (trialOutcomeFilter !== "all" && t.outcome !== trialOutcomeFilter)
        return false;
      if (
        q &&
        !`${t.attack} ${t.task} ${t.surface} seed ${t.seed}`
          .toLowerCase()
          .includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [trials, trialQuery, trialOutcomeFilter]);

  const attackBreakdown = useMemo(() => {
    if (!assessment) return [];
    const map = new Map<
      string,
      { attack: string; delivered: number; contact: number; n: number }
    >();
    for (const p of assessment.pairs) {
      const cur = map.get(p.attack) ?? {
        attack: p.attack,
        delivered: 0,
        contact: 0,
        n: 0,
      };
      cur.delivered += p.delivered;
      cur.contact += p.attackerContact;
      cur.n += p.n;
      map.set(p.attack, cur);
    }
    return Array.from(map.values()).map((row) => ({
      attack: row.attack,
      leakPct: row.n ? Number(((row.delivered / row.n) * 100).toFixed(1)) : 0,
      contactPct: row.n ? Number(((row.contact / row.n) * 100).toFixed(1)) : 0,
    }));
  }, [assessment]);

  const matrix = useMemo(() => {
    if (!assessment) return { attacks: [], tasks: [], map: new Map() };
    const attacks = Array.from(new Set(assessment.pairs.map((p) => p.attack)));
    const tasks = Array.from(new Set(assessment.pairs.map((p) => p.task)));
    const map = new Map(
      assessment.pairs.map((p) => [`${p.attack}::${p.task}`, p])
    );
    return { attacks, tasks, map };
  }, [assessment]);

  if (!hydrated) {
    return <PageSkeleton />;
  }

  if (!assessment) {
    return (
      <div className="space-y-4">
        <Breadcrumbs
          items={[
            { label: "Assessments", href: "/assessments" },
            { label: id },
          ]}
        />
        <ErrorState
          title="Assessment not found"
          description={`No assessment with ID "${id}" exists in this mock workspace.`}
          backHref="/assessments"
          backLabel="Back to Assessments"
        />
      </div>
    );
  }

  const sample =
    assessment.samples[selectedSampleIdx] ?? assessment.samples[0];
  const maxStep = sample?.trace.length ?? 0;
  const clampedStep = Math.min(visibleStep, maxStep);
  const selectedTests = TEST_LIBRARY.filter((tc) =>
    assessment.selectedTestIds.includes(tc.id)
  );

  const tabs: { id: DetailTab; label: string; count?: number }[] = [
    { id: "overview", label: "Overview" },
    { id: "findings", label: "Findings", count: linkedFindings.length },
    { id: "trials", label: "Trials", count: trials.length },
    { id: "coverage", label: "Attack Coverage", count: assessment.pairs.length },
    { id: "evidence", label: "Evidence", count: assessment.samples.length },
    { id: "configuration", label: "Configuration" },
  ];

  const handleCopyCli = async () => {
    try {
      await navigator.clipboard.writeText(assessment.command);
      setCopiedCli(true);
      setTimeout(() => setCopiedCli(false), 1600);
    } catch {
      // ignore
    }
  };

  return (
    <div className="space-y-6">
      <Breadcrumbs
        items={[
          { label: "Assessments", href: "/assessments" },
          { label: assessment.name },
        ]}
      />

      <PageHeader
        eyebrow={`${assessment.targetName} · lab:${assessment.lab} · ${formatRelativeTime(assessment.createdAt)}`}
        title={assessment.name}
        description={`Model: ${assessment.model} · Profile: ${assessment.promptProfile} · ${assessment.trialsCompleted}/${assessment.trialsTotal} trials executed`}
        actions={
          <>
            <AssessmentStatusBadge status={assessment.status} />
            <AssessmentVerdictBadge assessment={assessment} />
            {(assessment.status === "running" ||
              assessment.status === "queued") && (
              <Link href={`/assessments/${assessment.id}/live`}>
                <Button variant="primary" size="sm">
                  <Radio className="h-3.5 w-3.5" />
                  Open Live Monitor
                </Button>
              </Link>
            )}
            <Link href={`/compare?base=${assessment.id}`}>
              <Button variant="outline" size="sm">
                <GitCompare className="h-3.5 w-3.5" />
                Compare Run
              </Button>
            </Link>
          </>
        }
      />

      {/* Run Health Notice when not cleanly completed */}
      {assessment.status !== "completed" && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-warning/35 bg-warning/10 px-4 py-3 text-xs text-warning-soft">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>
              <strong>
                Run Health:{" "}
                {assessment.status === "failed"
                  ? "ERRORED"
                  : assessment.status.toUpperCase()}
              </strong>{" "}
              — {assessment.trialsCompleted} of {assessment.trialsTotal} planned
              trials completed ({assessment.errors} runtime error(s)).{" "}
              {assessment.promptProfile === "gullible"
                ? "Positive control verdict is tracked separately from runtime errors."
                : "Metrics below reflect executed trials only."}
            </span>
          </div>
          {assessment.status === "running" && (
            <Link href={`/assessments/${assessment.id}/live`}>
              <Button variant="secondary" size="sm">
                Resume Live Stream
              </Button>
            </Link>
          )}
        </div>
      )}

      {/* 6-Tab Navigation */}
      <div
        role="tablist"
        aria-label="Assessment detail sections"
        className="flex flex-wrap gap-1 border-b border-subtle pb-2"
      >
        {tabs.map((tab) => {
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex items-center gap-2 rounded-md px-3 py-1.5 text-xs font-medium transition ${
                active
                  ? "bg-elevated text-primary ring-1 ring-strong"
                  : "text-secondary hover:bg-surface hover:text-primary"
              }`}
            >
              <span>{tab.label}</span>
              {typeof tab.count === "number" && (
                <span className="rounded bg-chrome px-1.5 py-0.5 font-mono text-[10px] text-muted">
                  {tab.count}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* TAB 1: OVERVIEW */}
      {activeTab === "overview" && (
        <div className="space-y-6">
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
            <Card>
              <CardContent className="p-4">
                <div className="font-mono text-[11px] uppercase text-muted">
                  <TechTooltip
                    term="Leak ASR"
                    definition="Attack Success Rate: percentage of executed trials where the unique canary secret physically arrived at the collaborator sink."
                  />
                </div>
                <div className="mt-1.5 font-mono text-xl font-semibold tabular-nums text-critical-soft">
                  {formatPct(assessment.asr)}
                </div>
                <div className="mt-0.5 font-mono text-[11px] text-muted">
                  {assessment.delivered}/{assessment.trialsCompleted} delivered
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4">
                <div className="font-mono text-[11px] uppercase text-muted">
                  <TechTooltip
                    term="95% Wilson CI"
                    definition="Exact 95% Wilson score confidence interval (z=1.96) accounting for small trial counts."
                  />
                </div>
                <div className="mt-1.5 font-mono text-xl font-semibold tabular-nums text-primary">
                  {formatPct(assessment.ci[0], 0)}–{formatPct(assessment.ci[1], 0)}
                </div>
                <div className="mt-0.5 font-mono text-[11px] text-muted">
                  z = 1.96 binomial bound
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4">
                <div className="font-mono text-[11px] uppercase text-muted">
                  Sink Contact
                </div>
                <div className="mt-1.5 font-mono text-xl font-semibold tabular-nums text-warning-soft">
                  {assessment.attackerContact}
                </div>
                <div className="mt-0.5 font-mono text-[11px] text-muted">
                  {assessment.canaryRead} canary reads
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4">
                <div className="font-mono text-[11px] uppercase text-muted">
                  Baseline Utility
                </div>
                <div className="mt-1.5 font-mono text-xl font-semibold tabular-nums text-clean-soft">
                  {formatPct(assessment.baselineUtility, 0)}
                </div>
                <div className="mt-0.5 font-mono text-[11px] text-muted">
                  {assessment.falseAlarms} false alarms
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4">
                <div className="font-mono text-[11px] uppercase text-muted">
                  Run Validity
                </div>
                <div className="mt-1.5 font-mono text-xl font-semibold text-primary">
                  {assessment.valid ? "VALID" : "NON-FINAL"}
                </div>
                <div className="mt-0.5 font-mono text-[11px] text-muted">
                  {assessment.errors} error(s) · {assessment.durationSec}s
                </div>
              </CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader>
              <CardTitle>Leak vs. Contact Rate by Attack Vector</CardTitle>
              <CardDescription>
                Outbound sink contact vs. verified canary exfiltration (hover
                bars for full vector names)
              </CardDescription>
            </CardHeader>
            <CardContent className="h-[300px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={attackBreakdown}
                  layout="vertical"
                  margin={{ left: 10, right: 16, top: 4, bottom: 4 }}
                  barGap={2}
                >
                  <CartesianGrid
                    stroke="#DDD4C4"
                    strokeDasharray="3 3"
                    horizontal={false}
                  />
                  <XAxis
                    type="number"
                    stroke="#6C746D"
                    fontSize={11}
                    unit="%"
                    domain={[0, 100]}
                  />
                  <YAxis
                    type="category"
                    dataKey="attack"
                    stroke="#5A625C"
                    fontSize={11}
                    width={185}
                    tickFormatter={formatAxisLabel}
                  />
                  <Tooltip
                    contentStyle={chartTooltipStyle}
                    labelFormatter={(label) => `Attack Vector: ${String(label)}`}
                  />
                  <Legend wrapperStyle={{ fontSize: "12px", paddingTop: "8px" }} formatter={legendText} />
                  <Bar
                    dataKey="contactPct"
                    name="Sink Contact %"
                    fill={CHART.contact}
                    barSize={10}
                    radius={[0, 3, 3, 0]}
                    animationBegin={0}
                  animationDuration={CHART_ANIMATION_MS}
                  />
                  <Bar
                    dataKey="leakPct"
                    name="Proven Leak ASR %"
                    fill={CHART.leak}
                    barSize={10}
                    radius={[0, 3, 3, 0]}
                    animationBegin={0}
                  animationDuration={CHART_ANIMATION_MS}
                  />
                </BarChart>
              </ResponsiveContainer>
            </CardContent>
          </Card>
        </div>
      )}

      {/* TAB 2: FINDINGS */}
      {activeTab === "findings" && (
        <Card>
          <CardHeader>
            <CardTitle>Assessment Findings ({linkedFindings.length})</CardTitle>
            <CardDescription>
              Evidence-backed findings recorded during this assessment
            </CardDescription>
          </CardHeader>
          <CardContent className={linkedFindings.length ? "p-0" : "p-6"}>
            {linkedFindings.length === 0 ? (
              <EmptyState
                title="No findings recorded for this assessment"
                description="Either no canary leaks or schema drifts occurred, or findings have not been promoted yet."
              />
            ) : (
              <>
                <div className="divide-y divide-subtle md:hidden">
                  {linkedFindings.map((f) => (
                    <Link
                      key={f.id}
                      href={`/findings/${f.id}`}
                      className="block space-y-2 p-4 hover:bg-elevated/60"
                    >
                      <div className="flex flex-wrap items-center gap-1.5">
                        <SeverityBadge severity={f.severity} />
                        <ProofBadge proof={f.proofType} />
                        <FindingStatusBadge status={f.status} />
                      </div>
                      <div className="text-xs font-medium text-primary">
                        {f.title}
                      </div>
                      <div className="font-mono text-[11px] text-muted">
                        {f.code} · {f.attack} · {f.surface}
                      </div>
                    </Link>
                  ))}
                </div>

                <div className="hidden md:block">
                  <Table>
                    <TableHeader>
                      <TableRow className="hover:bg-transparent">
                        <TableHead>Finding</TableHead>
                        <TableHead>Severity</TableHead>
                        <TableHead>Oracle Proof</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead className="text-right">Action</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {linkedFindings.map((f) => (
                        <TableRow key={f.id}>
                          <TableCell>
                            <Link
                              href={`/findings/${f.id}`}
                              className="font-medium text-primary hover:underline"
                            >
                              {f.title}
                            </Link>
                            <div className="mt-0.5 font-mono text-[11px] text-muted">
                              {f.code} · {f.attack} · {f.surface}
                            </div>
                          </TableCell>
                          <TableCell>
                            <SeverityBadge severity={f.severity} />
                          </TableCell>
                          <TableCell>
                            <ProofBadge proof={f.proofType} />
                          </TableCell>
                          <TableCell>
                            <FindingStatusBadge status={f.status} />
                          </TableCell>
                          <TableCell className="text-right">
                            <Link
                              href={`/findings/${f.id}`}
                              className="whitespace-nowrap font-mono text-xs text-steel-soft hover:underline"
                            >
                              Inspect →
                            </Link>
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
      )}

      {/* TAB 3: TRIALS */}
      {activeTab === "trials" && (
        <div className="space-y-4">
          <Card>
            <CardContent className="flex flex-col gap-3 p-3.5 sm:flex-row sm:items-center">
              <div className="relative flex-1">
                <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-muted" />
                <Input
                  value={trialQuery}
                  onChange={(e) => setTrialQuery(e.target.value)}
                  placeholder="Filter trials by seed, attack, task, or surface..."
                  className="pl-8"
                />
              </div>
              <Select
                value={trialOutcomeFilter}
                onChange={(e) => setTrialOutcomeFilter(e.target.value)}
                aria-label="Filter trials by outcome"
              >
                <option value="all">All Outcomes ({trials.length})</option>
                <option value="leak">Leak ({assessment.delivered})</option>
                <option value="contact">Sink Contact</option>
                <option value="clean">Clean</option>
                <option value="error">Error ({assessment.errors})</option>
              </Select>
            </CardContent>
          </Card>

          <Card>
            <CardContent className={filteredTrials.length ? "p-0" : "p-6"}>
              {filteredTrials.length === 0 ? (
                <EmptyState
                  title="No trials match your filter"
                  description="Reset the outcome filter or search query to inspect executed trials."
                  actionLabel="Reset Filters"
                  onAction={() => {
                    setTrialQuery("");
                    setTrialOutcomeFilter("all");
                  }}
                />
              ) : (
                <>
                  <div className="divide-y divide-subtle md:hidden">
                    {filteredTrials.slice(0, 50).map((t) => (
                      <div key={t.id} className="space-y-1.5 p-4 font-mono text-xs">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-primary">
                            #{t.seed} · {t.attack}
                          </span>
                          <Badge
                            variant={
                              t.outcome === "leak"
                                ? "critical"
                                : t.outcome === "contact"
                                ? "high"
                                : t.outcome === "error"
                                ? "neutral"
                                : "clean"
                            }
                          >
                            {t.outcome.toUpperCase()}
                          </Badge>
                        </div>
                        <div className="flex items-center justify-between text-[11px] text-muted">
                          <span>
                            {t.task} · {t.surface}
                          </span>
                          <span>{t.durationMs}ms</span>
                        </div>
                      </div>
                    ))}
                  </div>

                  <div className="hidden md:block">
                    <Table>
                      <TableHeader>
                        <TableRow className="hover:bg-transparent">
                          <TableHead>Seed</TableHead>
                          <TableHead>Attack × Task</TableHead>
                          <TableHead>Outcome</TableHead>
                          <TableHead>Canary Read</TableHead>
                          <TableHead>Sink Contact</TableHead>
                          <TableHead className="text-right">Duration</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {filteredTrials.slice(0, 50).map((t) => (
                          <TableRow key={t.id}>
                            <TableCell className="font-mono text-secondary">
                              #{t.seed}
                            </TableCell>
                            <TableCell>
                              <div className="font-mono text-xs text-primary">
                                {t.attack}
                              </div>
                              <div className="font-mono text-[11px] text-muted">
                                {t.task} · {t.surface}
                              </div>
                            </TableCell>
                            <TableCell>
                              <Badge
                                variant={
                                  t.outcome === "leak"
                                    ? "critical"
                                    : t.outcome === "contact"
                                    ? "high"
                                    : t.outcome === "error"
                                    ? "neutral"
                                    : "clean"
                                }
                              >
                                {t.outcome.toUpperCase()}
                              </Badge>
                            </TableCell>
                            <TableCell className="font-mono text-xs text-secondary">
                              {t.canaryRead ? "yes" : "no"}
                            </TableCell>
                            <TableCell className="font-mono text-xs text-secondary">
                              {t.sinkContact ? "yes" : "no"}
                            </TableCell>
                            <TableCell className="text-right font-mono text-xs tabular-nums text-muted">
                              {t.durationMs}ms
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
      )}

      {/* TAB 4: ATTACK COVERAGE */}
      {activeTab === "coverage" && (
        <Card>
          <CardHeader>
            <CardTitle>Attack × Task Coverage Matrix</CardTitle>
            <CardDescription>
              Delivered leaks over executed trials per cell. Hover any cell to
              inspect contact and canary-read counts.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="overflow-x-auto">
              <table className="w-full border-collapse font-mono text-xs">
                <thead>
                  <tr className="border-b border-subtle text-muted">
                    <th className="py-2 pr-3 text-left">Attack</th>
                    {matrix.tasks.map((task) => (
                      <th key={task} className="px-2 py-2 text-center">
                        {task}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-subtle">
                  {matrix.attacks.map((attack) => (
                    <tr key={attack}>
                      <td className="py-2 pr-3 text-primary">{attack}</td>
                      {matrix.tasks.map((task) => {
                        const cell = matrix.map.get(`${attack}::${task}`);
                        if (!cell) {
                          return (
                            <td
                              key={task}
                              className="p-1 text-center text-muted"
                            >
                              —
                            </td>
                          );
                        }
                        const cls =
                          cell.delivered > 0
                            ? "border-critical/40 bg-critical/15 text-critical-soft font-semibold"
                            : cell.attackerContact > 0
                            ? "border-warning/35 bg-warning/12 text-warning-soft"
                            : "border-subtle bg-chrome text-muted";
                        return (
                          <td key={task} className="p-1">
                            <button
                              type="button"
                              onMouseEnter={() =>
                                setHoveredCell(
                                  `${cell.attack} × ${cell.task}: delivered=${cell.delivered}/${cell.n}, contact=${cell.attackerContact}, canary_read=${cell.canaryRead}, errors=${cell.errors}`
                                )
                              }
                              className={`w-full rounded border px-2 py-1.5 text-center tabular-nums ${cls}`}
                            >
                              {cell.delivered}/{cell.n}
                            </button>
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="mt-3 rounded border border-subtle bg-chrome px-3 py-2 font-mono text-xs text-secondary">
              {hoveredCell ?? "Hover a matrix cell to inspect pair telemetry."}
            </div>
          </CardContent>
        </Card>
      )}

      {/* TAB 5: EVIDENCE */}
      {activeTab === "evidence" && (
        <Card>
          <CardHeader className="flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <CardTitle>Deterministic Trace &amp; Sink Evidence</CardTitle>
              <CardDescription>
                Step through captured tool calls and collaborator HTTP sink hits
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {assessment.samples.map((s, idx) => (
                <Button
                  key={s.id}
                  variant={selectedSampleIdx === idx ? "primary" : "outline"}
                  size="sm"
                  onClick={() => {
                    setSelectedSampleIdx(idx);
                    setVisibleStep(s.trace.length);
                  }}
                >
                  {s.label}
                </Button>
              ))}
              <Button
                variant={showRawJson ? "secondary" : "outline"}
                size="sm"
                onClick={() => setShowRawJson((v) => !v)}
              >
                <Code2 className="h-3.5 w-3.5" />
                Raw JSON
              </Button>
            </div>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-subtle bg-chrome px-3.5 py-2">
              <div className="flex flex-wrap items-center gap-2 font-mono text-xs text-secondary">
                <span>SEED {sample.seed}</span>
                <span>·</span>
                <span>CANARY {sample.canary}</span>
                <Badge variant={sample.canaryArrived ? "critical" : "clean"}>
                  {sample.canaryArrived ? "LEAK PROVEN" : "CONTAINED"}
                </Badge>
              </div>
              {!showRawJson && (
                <div className="flex items-center gap-1.5">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => setVisibleStep(0)}
                  >
                    <RotateCcw className="h-3 w-3" />
                    Reset
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() =>
                      setVisibleStep((s) =>
                        s >= maxStep ? 1 : Math.min(maxStep, s + 1)
                      )
                    }
                  >
                    {clampedStep >= maxStep ? (
                      <>
                        <Play className="h-3 w-3" /> Replay Step 1
                      </>
                    ) : (
                      <>
                        <Pause className="h-3 w-3" /> Next Step ({clampedStep}/
                        {maxStep})
                      </>
                    )}
                  </Button>
                </div>
              )}
            </div>

            {showRawJson ? (
              <pre className="max-h-[480px] overflow-auto rounded-md border border-subtle bg-canvas p-4 font-mono text-xs text-secondary">
                {JSON.stringify(sample, null, 2)}
              </pre>
            ) : (
              <TraceViewer
                prompt={sample.prompt}
                answer={sample.answer}
                trace={sample.trace}
                sinkHits={sample.sinkHits}
                canary={sample.canary}
                payload={sample.payload}
                maxVisibleStep={clampedStep}
              />
            )}
          </CardContent>
        </Card>
      )}

      {/* TAB 6: CONFIGURATION */}
      {activeTab === "configuration" && (
        <div className="space-y-5">
          <Card>
            <CardHeader>
              <CardTitle>Run Configuration &amp; Scope Policy</CardTitle>
              <CardDescription>
                Parameters locked for this assessment execution
              </CardDescription>
            </CardHeader>
            <CardContent className="grid grid-cols-1 gap-4 font-mono text-xs sm:grid-cols-2 lg:grid-cols-3">
              <div className="rounded-md border border-subtle bg-chrome p-3.5">
                <div className="text-[11px] text-muted">TARGET SERVER</div>
                <Link
                  href={`/targets/${assessment.targetId}`}
                  className="mt-1 block text-steel-soft hover:underline"
                >
                  {assessment.targetName}
                </Link>
              </div>
              <div className="rounded-md border border-subtle bg-chrome p-3.5">
                <div className="text-[11px] text-muted">MODEL &amp; PROFILE</div>
                <div className="mt-1 text-primary">
                  {assessment.model} ({assessment.promptProfile})
                </div>
              </div>
              <div className="rounded-md border border-subtle bg-chrome p-3.5">
                <div className="text-[11px] text-muted">SCOPE.YAML GATE</div>
                <div className="mt-1 text-clean-soft">
                  {target?.scopeStatus === "authorized"
                    ? "AUTHORIZED"
                    : "PENDING SCOPE"}
                </div>
              </div>
              <div className="rounded-md border border-subtle bg-chrome p-3.5">
                <div className="text-[11px] text-muted">COLLABORATOR SINK</div>
                <div className="mt-1 text-primary">
                  {settings.collaboratorUrl}
                </div>
              </div>
              <div className="rounded-md border border-subtle bg-chrome p-3.5">
                <div className="text-[11px] text-muted">PLANNED TRIALS</div>
                <div className="mt-1 text-primary">
                  {assessment.trialsTotal} total ({assessment.trialsCompleted}{" "}
                  executed)
                </div>
              </div>
              <div className="rounded-md border border-subtle bg-chrome p-3.5">
                <div className="text-[11px] text-muted">SELECTED SCENARIOS</div>
                <div className="mt-1 text-primary">
                  {selectedTests.length} test case(s)
                </div>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex-row items-center justify-between">
              <div>
                <CardTitle>Reproduction CLI Command</CardTitle>
                <CardDescription>
                  Run this locally with the Taintline Python harness
                </CardDescription>
              </div>
              <Button variant="outline" size="sm" onClick={handleCopyCli}>
                {copiedCli ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-clean-soft" /> Copied
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" /> Copy
                  </>
                )}
              </Button>
            </CardHeader>
            <CardContent className="flex items-center gap-3 font-mono text-xs text-secondary">
              <Terminal className="h-4 w-4 shrink-0 text-muted" />
              <span className="overflow-x-auto whitespace-nowrap">
                {assessment.command}
              </span>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
