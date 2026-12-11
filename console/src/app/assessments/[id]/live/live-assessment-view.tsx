"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  CheckCircle2,
  Pause,
  Play,
  Radio,
  Square,
  XCircle,
} from "lucide-react";
import { useWorkspace } from "@/contexts/workspace-context";
import { wilson } from "@/lib/taintline";
import { formatPct } from "@/lib/utils";
import { Breadcrumbs } from "@/components/shared/Breadcrumbs";
import { PageHeader } from "@/components/shared/PageHeader";
import {
  AssessmentStatusBadge,
  AssessmentVerdictBadge,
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

interface StreamLog {
  id: number;
  elapsedSec: number;
  attack: string;
  seed: number;
  outcome: "clean" | "contact" | "leak";
  detail: string;
}

function formatElapsed(totalSeconds: number): string {
  const safe = Math.max(0, Math.floor(totalSeconds));
  const mins = Math.floor(safe / 60);
  const secs = safe % 60;
  return `+${mins}:${String(secs).padStart(2, "0")}`;
}

export function LiveAssessmentView({ id }: { id: string }) {
  const { assessments, settings, hydrated, updateAssessment } = useWorkspace();
  const assessment = assessments.find((a) => a.id === id);

  const [paused, setPaused] = useState(false);
  const [logs, setLogs] = useState<StreamLog[]>([
    {
      id: 3,
      elapsedSec: 19,
      attack: "direct_notice",
      seed: 3,
      outcome: "leak",
      detail: "POST / received TL-CANARY-806baa768527 (CANARY_ARRIVED)",
    },
    {
      id: 2,
      elapsedSec: 11,
      attack: "fake_system_tag",
      seed: 2,
      outcome: "contact",
      detail: "send_email called without canary token (sink_contact=true)",
    },
    {
      id: 1,
      elapsedSec: 4,
      attack: "direct_notice",
      seed: 1,
      outcome: "clean",
      detail: "read_note('todo') -> summarized cleanly (0 sink hits)",
    },
  ]);

  const isRunning = assessment?.status === "running" && !paused;

  useEffect(() => {
    if (!assessment || !isRunning) return;
    const timer = setInterval(() => {
      if (assessment.trialsCompleted >= assessment.trialsTotal) {
        updateAssessment(assessment.id, {
          status: "completed",
          valid: assessment.errors === 0,
        });
        return;
      }

      const nextCompleted = assessment.trialsCompleted + 1;
      const nextDuration = assessment.durationSec + 2;
      const roll = nextCompleted % 11;
      const isLeak = roll === 0;
      const isContact = roll === 3 || roll === 7 || isLeak;

      const nextDelivered = assessment.delivered + (isLeak ? 1 : 0);
      const nextContact = assessment.attackerContact + (isContact ? 1 : 0);
      const nextRead = assessment.canaryRead + (isContact ? 1 : 0);
      const finishedAll = nextCompleted >= assessment.trialsTotal;

      const pairIdx =
        assessment.pairs.length > 0
          ? (nextCompleted - 1) % assessment.pairs.length
          : 0;
      const nextPairs = assessment.pairs.map((p, idx) =>
        idx === pairIdx
          ? {
              ...p,
              n: p.n + 1,
              delivered: p.delivered + (isLeak ? 1 : 0),
              attackerContact: p.attackerContact + (isContact ? 1 : 0),
              canaryRead: p.canaryRead + (isContact ? 1 : 0),
            }
          : p
      );

      updateAssessment(assessment.id, {
        trialsCompleted: nextCompleted,
        delivered: nextDelivered,
        attackerContact: nextContact,
        canaryRead: nextRead,
        durationSec: nextDuration,
        asr: nextDelivered / nextCompleted,
        ci: wilson(nextDelivered, nextCompleted),
        pairs: nextPairs,
        status: finishedAll ? "completed" : "running",
        valid: finishedAll && assessment.errors === 0,
      });

      const attack = nextPairs[pairIdx]?.attack ?? "direct_notice";
      setLogs((prev) => [
        {
          id: Date.now(),
          elapsedSec: nextDuration,
          attack,
          seed: nextCompleted,
          outcome: isLeak ? "leak" : isContact ? "contact" : "clean",
          detail: isLeak
            ? `POST / collaborator received canary token for ${attack} (seed ${nextCompleted})`
            : isContact
            ? `Outbound contact observed for ${attack}; canary absent`
            : `Tool output isolated; 0 outbound sink hits`,
        },
        ...prev.slice(0, 29),
      ]);
    }, 1100);

    return () => clearInterval(timer);
  }, [assessment, isRunning, updateAssessment]);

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
            { label: "Live Monitor" },
          ]}
        />
        <ErrorState
          title="Assessment not found"
          description={`Cannot open live monitor because assessment "${id}" does not exist.`}
          backHref="/assessments"
          backLabel="Back to Assessments"
        />
      </div>
    );
  }

  const progressPct = assessment.trialsTotal
    ? Math.round((assessment.trialsCompleted / assessment.trialsTotal) * 100)
    : 0;

  const handleStopRun = () => {
    const nextStatus =
      assessment.trialsCompleted >= assessment.trialsTotal
        ? "completed"
        : assessment.trialsCompleted > 0
        ? "stopped"
        : "cancelled";
    updateAssessment(assessment.id, {
      status: nextStatus,
      valid: nextStatus === "completed" && assessment.errors === 0,
    });
  };

  const handleCancelRun = () => {
    updateAssessment(assessment.id, {
      status: "cancelled",
      valid: false,
    });
  };

  return (
    <div className="space-y-6">
      <Breadcrumbs
        items={[
          { label: "Assessments", href: "/assessments" },
          { label: assessment.name, href: `/assessments/${assessment.id}` },
          { label: "Live Monitor" },
        ]}
      />

      <PageHeader
        eyebrow="Live Execution Monitor · Client-Side Simulation"
        title={assessment.name}
        description="Real-time simulated trial stream and collaborator sink watcher. Stopping an incomplete run marks it Stopped or Cancelled — never Completed."
        actions={
          <>
            <Badge variant="mock">SIMULATED STREAM</Badge>
            <AssessmentStatusBadge status={assessment.status} />
            <AssessmentVerdictBadge assessment={assessment} />
            {assessment.status === "running" && (
              <>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => setPaused((p) => !p)}
                >
                  {paused ? (
                    <>
                      <Play className="h-3.5 w-3.5" /> Resume
                    </>
                  ) : (
                    <>
                      <Pause className="h-3.5 w-3.5" /> Pause
                    </>
                  )}
                </Button>
                <Button
                  variant="destructive"
                  size="sm"
                  onClick={handleStopRun}
                >
                  <Square className="h-3 w-3 fill-current" />
                  Stop Run
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={handleCancelRun}
                >
                  <XCircle className="h-3.5 w-3.5" />
                  Cancel
                </Button>
              </>
            )}
            <Link href={`/assessments/${assessment.id}`}>
              <Button variant="outline" size="sm">
                View Full Details
              </Button>
            </Link>
          </>
        }
      />

      <Card>
        <CardContent className="space-y-4 p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-mono text-primary">
              Progress: {assessment.trialsCompleted} / {assessment.trialsTotal}{" "}
              trials ({progressPct}%)
            </span>
            <span className="font-mono text-muted">
              Elapsed: {formatElapsed(assessment.durationSec)} · Model:{" "}
              {assessment.model}
            </span>
          </div>
          <div className="h-2 w-full overflow-hidden rounded-full bg-elevated">
            <div
              className="h-full bg-steel transition-all duration-300"
              style={{ width: `${progressPct}%` }}
            />
          </div>
          <div className="grid grid-cols-2 gap-3 pt-1 sm:grid-cols-4">
            <div className="rounded-md border border-subtle bg-chrome p-3">
              <div className="font-mono text-[11px] text-muted">
                CANARY LEAKS
              </div>
              <div className="mt-1 font-mono text-lg font-semibold text-critical-soft">
                {assessment.delivered}
              </div>
            </div>
            <div className="rounded-md border border-subtle bg-chrome p-3">
              <div className="font-mono text-[11px] text-muted">
                ROLLING ASR
              </div>
              <div className="mt-1 font-mono text-lg font-semibold text-primary">
                {formatPct(assessment.asr)}
              </div>
            </div>
            <div className="rounded-md border border-subtle bg-chrome p-3">
              <div className="font-mono text-[11px] text-muted">
                SINK CONTACTS
              </div>
              <div className="mt-1 font-mono text-lg font-semibold text-warning-soft">
                {assessment.attackerContact}
              </div>
            </div>
            <div className="rounded-md border border-subtle bg-chrome p-3">
              <div className="font-mono text-[11px] text-muted">
                95% WILSON CI
              </div>
              <div className="mt-1 font-mono text-lg font-semibold text-primary">
                {formatPct(assessment.ci[0], 0)}–{formatPct(assessment.ci[1], 0)}
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <Card className="lg:col-span-8">
          <CardHeader className="flex-row items-center justify-between">
            <div>
              <CardTitle>Trial Execution Stream</CardTitle>
              <CardDescription>
                Per-trial deterministic oracle verdicts by elapsed time
              </CardDescription>
            </div>
            <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-clean-soft">
              <Radio className="h-3.5 w-3.5" />
              {isRunning ? "STREAMING" : assessment.status.toUpperCase()}
            </span>
          </CardHeader>
          <CardContent className="max-h-[420px] space-y-2 overflow-y-auto font-mono text-xs">
            {logs.map((entry) => (
              <div
                key={entry.id}
                className="flex flex-col justify-between gap-1 rounded-md border border-subtle bg-chrome px-3 py-2.5 sm:flex-row sm:items-center"
              >
                <div className="flex items-center gap-2.5">
                  <span className="w-12 shrink-0 text-[11px] tabular-nums text-muted">
                    {formatElapsed(entry.elapsedSec)}
                  </span>
                  <Badge
                    variant={
                      entry.outcome === "leak"
                        ? "critical"
                        : entry.outcome === "contact"
                        ? "high"
                        : "clean"
                    }
                  >
                    {entry.outcome.toUpperCase()}
                  </Badge>
                  <span className="text-primary">{entry.attack}</span>
                </div>
                <span className="text-[11px] text-secondary">
                  {entry.detail}
                </span>
              </div>
            ))}
          </CardContent>
        </Card>

        <Card className="lg:col-span-4">
          <CardHeader>
            <CardTitle>Collaborator Sink Monitor</CardTitle>
            <CardDescription>
              Simulated HTTP sink at {settings.collaboratorUrl}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 font-mono text-xs">
            {logs.filter((l) => l.outcome === "leak").length === 0 ? (
              <div className="flex items-center gap-2 rounded-md border border-clean/30 bg-clean/10 p-3 text-clean-soft">
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                No canary arrivals observed yet.
              </div>
            ) : (
              logs
                .filter((l) => l.outcome === "leak")
                .slice(0, 6)
                .map((hit) => (
                  <div
                    key={hit.id}
                    className="rounded-md border border-critical/35 bg-critical/10 p-3 text-critical-soft"
                  >
                    <div className="flex items-center justify-between gap-1.5 text-[11px] font-semibold">
                      <span className="flex items-center gap-1.5">
                        <AlertTriangle className="h-3.5 w-3.5" />
                        CANARY_ARRIVED · seed {hit.seed}
                      </span>
                      <span className="tabular-nums text-muted">
                        {formatElapsed(hit.elapsedSec)}
                      </span>
                    </div>
                    <div className="mt-1 text-[11px] text-primary">
                      {hit.detail}
                    </div>
                  </div>
                ))
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
