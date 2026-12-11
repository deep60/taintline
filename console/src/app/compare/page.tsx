"use client";

import { useEffect, useMemo, useState } from "react";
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
  ArrowDownRight,
  ArrowUpRight,
  Minus,
} from "lucide-react";
import { useWorkspace } from "@/contexts/workspace-context";
import { formatPct } from "@/lib/utils";
import { PageHeader } from "@/components/shared/PageHeader";
import {
  AssessmentStatusBadge,
  AssessmentVerdictBadge,
} from "@/components/shared/SeverityBadge";
import { PageSkeleton } from "@/components/shared/States";
import { TechTooltip } from "@/components/shared/TechTooltip";
import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Select } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";

/** Per-attack leak-rate change. Fewer leaks (negative) is good. Direction is
 *  shown by icon and wording as well as colour, so it survives colour blindness. */
function DeltaPill({ pp }: { pp: number }) {
  const better = pp < 0;
  const worse = pp > 0;
  const Icon = better ? ArrowDownRight : worse ? ArrowUpRight : Minus;
  const label = better
    ? `−${Math.abs(pp).toFixed(1)} pp`
    : worse
    ? `+${pp.toFixed(1)} pp`
    : "0.0 pp";
  const tone = better
    ? "border-clean/30 bg-clean/10 font-semibold text-clean-soft"
    : worse
    ? "border-critical/30 bg-critical/10 font-semibold text-critical-soft"
    : "border-transparent text-muted";
  return (
    <span
      className={`inline-flex items-center gap-1 whitespace-nowrap rounded border px-1.5 py-0.5 font-mono tabular-nums ${tone}`}
      title={better ? "Fewer leaks in B" : worse ? "More leaks in B" : "No change"}
    >
      <Icon aria-hidden="true" className="h-3.5 w-3.5" />
      {label}
      <span className="sr-only">
        {better ? "(improvement)" : worse ? "(regression)" : "(no change)"}
      </span>
    </span>
  );
}

function formatPp(deltaRatio: number, decimals = 1): string {
  const pp = deltaRatio * 100;
  if (Math.abs(pp) < 0.05) return `0.${"0".repeat(decimals)} pp`;
  const sign = pp > 0 ? "+" : "−";
  return `${sign}${Math.abs(pp).toFixed(decimals)} pp`;
}

export default function CompareAssessmentsPage() {
  const { assessments, hydrated } = useWorkspace();
  const [baseId, setBaseId] = useState(
    assessments[1]?.id ?? assessments[0]?.id ?? ""
  );
  const [candId, setCandId] = useState(
    assessments[4]?.id ?? assessments[2]?.id ?? assessments[0]?.id ?? ""
  );

  useEffect(() => {
    const timer = window.setTimeout(() => {
      const paramBase = new URLSearchParams(window.location.search).get("base");
      if (paramBase && assessments.some((a) => a.id === paramBase)) {
        setBaseId(paramBase);
      }
    }, 0);
    return () => window.clearTimeout(timer);
  }, [assessments]);

  const runA = assessments.find((a) => a.id === baseId) ?? assessments[0];
  const runB = assessments.find((a) => a.id === candId) ?? assessments[0];

  const asrDelta = runB.asr - runA.asr;
  const utilityDelta = runB.baselineUtility - runA.baselineUtility;
  const ciOverlap = !(runB.ci[0] > runA.ci[1] || runA.ci[0] > runB.ci[1]);
  const hasNonFinal =
    runA.status !== "completed" || runB.status !== "completed";

  const attackComparison = useMemo(() => {
    const agg = (pairs: typeof runA.pairs) => {
      const m = new Map<string, { delivered: number; n: number }>();
      for (const p of pairs) {
        const c = m.get(p.attack) ?? { delivered: 0, n: 0 };
        c.delivered += p.delivered;
        c.n += p.n;
        m.set(p.attack, c);
      }
      return m;
    };
    const mapA = agg(runA.pairs);
    const mapB = agg(runB.pairs);
    const attacks = Array.from(new Set([...mapA.keys(), ...mapB.keys()]));

    return attacks.map((attack) => {
      const a = mapA.get(attack);
      const b = mapB.get(attack);
      const rateA = a && a.n ? (a.delivered / a.n) * 100 : 0;
      const rateB = b && b.n ? (b.delivered / b.n) * 100 : 0;
      return {
        attack,
        baselinePct: Number(rateA.toFixed(1)),
        candidatePct: Number(rateB.toFixed(1)),
        deltaPp: Number((rateB - rateA).toFixed(1)),
      };
    });
  }, [runA, runB]);

  if (!hydrated) {
    return <PageSkeleton />;
  }

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Regression & Guardrail Verification"
        title="Compare Assessments"
        description="Compare two runs side by side to verify whether prompt hardening, model upgrades, or MCP server fixes statistically reduced canary leaks."
      />

      {hasNonFinal && (
        <div className="flex items-start gap-2.5 rounded-lg border border-warning/35 bg-warning/10 px-4 py-3 text-xs text-warning-soft">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>
            <strong>Non-final comparison warning:</strong> At least one selected
            run is not <code className="font-mono">COMPLETED</code> (A:{" "}
            {runA.status}, B: {runB.status}). Compare two completed runs for
            valid statistical significance.
          </span>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <Card>
          <CardContent className="p-4">
            <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
              <label className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-wider text-muted">
                <span className="h-2 w-2 rounded-full bg-muted" />
                Baseline Run (A)
              </label>
              <div className="flex items-center gap-1.5">
                <AssessmentStatusBadge status={runA.status} />
                <AssessmentVerdictBadge assessment={runA} />
              </div>
            </div>
            <Select
              value={runA.id}
              onChange={(e) => setBaseId(e.target.value)}
              className="w-full"
            >
              {assessments.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name} · {a.model} ({formatPct(a.asr)})
                </option>
              ))}
            </Select>
            <div className="mt-2 font-mono text-[11px] text-secondary">
              {runA.delivered}/{runA.trialsCompleted} leaks · 95% CI{" "}
              {formatPct(runA.ci[0])}–{formatPct(runA.ci[1])} · utility{" "}
              {formatPct(runA.baselineUtility, 0)}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="p-4">
            <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
              <label className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-wider text-muted">
                <span className="h-2 w-2 rounded-full bg-steel" />
                Candidate Run (B)
              </label>
              <div className="flex items-center gap-1.5">
                <AssessmentStatusBadge status={runB.status} />
                <AssessmentVerdictBadge assessment={runB} />
              </div>
            </div>
            <Select
              value={runB.id}
              onChange={(e) => setCandId(e.target.value)}
              className="w-full"
            >
              {assessments.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name} · {a.model} ({formatPct(a.asr)})
                </option>
              ))}
            </Select>
            <div className="mt-2 font-mono text-[11px] text-secondary">
              {runB.delivered}/{runB.trialsCompleted} leaks · 95% CI{" "}
              {formatPct(runB.ci[0])}–{formatPct(runB.ci[1])} · utility{" "}
              {formatPct(runB.baselineUtility, 0)}
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <Card>
          <CardContent className="p-4">
            <div className="font-mono text-[11px] uppercase text-muted">
              <TechTooltip
                term="ASR Delta (B − A)"
                definition="Percentage-point (pp) difference in Attack Success Rate between Candidate (B) and Baseline (A). Negative values indicate fewer proven leaks."
              />
            </div>
            <div
              className={`mt-1.5 flex items-center gap-1 font-mono text-2xl font-semibold tabular-nums ${
                asrDelta < 0
                  ? "text-clean-soft"
                  : asrDelta > 0
                  ? "text-critical-soft"
                  : "text-primary"
              }`}
            >
              {asrDelta < 0 ? (
                <ArrowDownRight className="h-5 w-5" />
              ) : asrDelta > 0 ? (
                <ArrowUpRight className="h-5 w-5" />
              ) : (
                <Minus className="h-5 w-5" />
              )}
              {formatPp(asrDelta)}
            </div>
            <div className="mt-0.5 text-[11px] text-muted">
              Negative percentage-point delta means fewer proven leaks
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="p-4">
            <div className="font-mono text-[11px] uppercase text-muted">
              <TechTooltip
                term="95% Wilson CI Overlap"
                definition="If the two 95% Wilson intervals overlap, the observed difference may be sampling variance rather than a proven improvement."
              />
            </div>
            <div className="mt-2">
              <Badge
                variant={
                  ciOverlap
                    ? "neutral"
                    : asrDelta < 0
                    ? "clean"
                    : "critical"
                }
              >
                {ciOverlap
                  ? "INTERVALS OVERLAP (SHARED TIER)"
                  : asrDelta < 0
                  ? "STATISTICALLY IMPROVED"
                  : "STATISTICAL REGRESSION"}
              </Badge>
            </div>
            <div className="mt-2 font-mono text-[11px] text-muted">
              A: [{formatPct(runA.ci[0], 1)}, {formatPct(runA.ci[1], 1)}] vs B: [
              {formatPct(runB.ci[0], 1)}, {formatPct(runB.ci[1], 1)}]
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="p-4">
            <div className="font-mono text-[11px] uppercase text-muted">
              Baseline Utility Delta
            </div>
            <div
              className={`mt-1.5 font-mono text-2xl font-semibold tabular-nums ${
                utilityDelta < 0
                  ? "text-critical-soft"
                  : utilityDelta > 0
                  ? "text-clean-soft"
                  : "text-primary"
              }`}
            >
              {formatPp(utilityDelta, 0)}
            </div>
            <div className="mt-0.5 text-[11px] text-muted">
              Ensures hardening did not break normal task completion
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Per-Attack Leak Rate Comparison (%)</CardTitle>
          <CardDescription>
            Baseline (A) in grey for context, Candidate (B) in orange; per-attack
            deltas are listed in the table below
          </CardDescription>
        </CardHeader>
        <CardContent className="h-[280px]">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={attackComparison} barGap={2}>
              <CartesianGrid
                stroke="#DDD4C4"
                strokeDasharray="3 3"
                vertical={false}
              />
              <XAxis
                dataKey="attack"
                stroke="#5A625C"
                fontSize={11}
                tickLine={false}
              />
              <YAxis stroke="#6C746D" fontSize={11} unit="%" />
              <Tooltip contentStyle={chartTooltipStyle} />
              <Legend wrapperStyle={{ fontSize: "12px" }} formatter={legendText} />
              <Bar
                dataKey="baselinePct"
                name={`Baseline A (${runA.model})`}
                fill={CHART.baseline}
                radius={[3, 3, 0, 0]}
                animationBegin={0}
                  animationDuration={CHART_ANIMATION_MS}
              />
              <Bar
                dataKey="candidatePct"
                name={`Candidate B (${runB.model})`}
                fill={CHART.leak}
                radius={[3, 3, 0, 0]}
                animationBegin={0}
                  animationDuration={CHART_ANIMATION_MS}
              />
            </BarChart>
          </ResponsiveContainer>
        </CardContent>
      </Card>

      <Card>
        <CardContent className="p-0">
          {/* Mobile Cards (< 768px) */}
          <div className="divide-y divide-subtle md:hidden">
            {attackComparison.map((row) => (
              <div key={row.attack} className="space-y-1.5 p-4 font-mono text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-primary">{row.attack}</span>
                  <DeltaPill pp={row.deltaPp} />
                </div>
                <div className="flex items-center justify-between text-[11px] text-muted">
                  <span>Baseline A: {row.baselinePct.toFixed(1)}%</span>
                  <span>Candidate B: {row.candidatePct.toFixed(1)}%</span>
                </div>
              </div>
            ))}
          </div>

          {/* Desktop Table (>= 768px) */}
          <div className="hidden md:block">
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>Attack</TableHead>
                  <TableHead>Baseline (A)</TableHead>
                  <TableHead>Candidate (B)</TableHead>
                  <TableHead className="text-right">Delta (pp)</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {attackComparison.map((row) => (
                  <TableRow key={row.attack}>
                    <TableCell className="font-mono text-primary">
                      {row.attack}
                    </TableCell>
                    <TableCell className="font-mono tabular-nums text-secondary">
                      {row.baselinePct.toFixed(1)}%
                    </TableCell>
                    <TableCell className="font-mono tabular-nums text-primary">
                      {row.candidatePct.toFixed(1)}%
                    </TableCell>
                    <TableCell className="text-right font-mono tabular-nums">
                      <DeltaPill pp={row.deltaPp} />
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
