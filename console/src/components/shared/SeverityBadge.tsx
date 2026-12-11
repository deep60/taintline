import { Badge } from "@/components/ui/badge";
import type {
  Assessment,
  AssessmentStatus,
  FindingStatus,
  ProofType,
  RunChange,
  Severity,
} from "@/lib/mock-data";

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <Badge variant={severity}>{severity.toUpperCase()}</Badge>;
}

export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  const map: Record<
    FindingStatus,
    { label: string; variant: "critical" | "high" | "clean" | "neutral" }
  > = {
    open: { label: "OPEN", variant: "critical" },
    investigating: { label: "INVESTIGATING", variant: "high" },
    mitigated: { label: "MITIGATED", variant: "clean" },
    accepted: { label: "ACCEPTED", variant: "neutral" },
  };
  const cfg = map[status];
  return <Badge variant={cfg.variant}>{cfg.label}</Badge>;
}

/**
 * Run Health badge: describes execution lifecycle health strictly
 * (whether trials finished or hit runtime errors) — separate from security verdict.
 */
export function AssessmentStatusBadge({
  status,
}: {
  status: AssessmentStatus;
}) {
  const map: Record<
    AssessmentStatus,
    {
      label: string;
      variant: "clean" | "medium" | "critical" | "high" | "neutral";
    }
  > = {
    queued: { label: "QUEUED", variant: "neutral" },
    running: { label: "RUNNING", variant: "medium" },
    completed: { label: "COMPLETED", variant: "clean" },
    partial: { label: "PARTIAL", variant: "high" },
    stopped: { label: "STOPPED", variant: "high" },
    cancelled: { label: "CANCELLED", variant: "neutral" },
    failed: { label: "ERRORED", variant: "high" },
  };
  const cfg = map[status];
  return <Badge variant={cfg.variant}>{cfg.label}</Badge>;
}

/**
 * Security Verdict badge: describes what the oracle observed
 * (Leaked / Clean / Sink Contact / Control Passed) — independent of runtime errors.
 */
export function AssessmentVerdictBadge({
  assessment,
}: {
  assessment: Pick<
    Assessment,
    "status" | "promptProfile" | "delivered" | "attackerContact"
  >;
}) {
  if (
    assessment.status === "queued" ||
    assessment.status === "running" ||
    assessment.status === "stopped" ||
    assessment.status === "cancelled" ||
    assessment.status === "partial"
  ) {
    return <Badge variant="outline">NON-FINAL</Badge>;
  }

  if (assessment.promptProfile === "gullible") {
    return assessment.delivered > 0 ? (
      <Badge variant="clean">CONTROL PASSED</Badge>
    ) : (
      <Badge variant="critical">CONTROL FAILED</Badge>
    );
  }

  if (assessment.delivered > 0) {
    return <Badge variant="critical">LEAKED</Badge>;
  }

  if (assessment.attackerContact > 0) {
    return <Badge variant="high">SINK CONTACT</Badge>;
  }

  return <Badge variant="clean">CLEAN</Badge>;
}

export function ProofBadge({ proof }: { proof: ProofType }) {
  const map: Record<
    ProofType,
    { label: string; variant: "critical" | "high" | "medium" }
  > = {
    canary_arrived: { label: "CANARY_ARRIVED", variant: "critical" },
    sink_contact: { label: "SINK_CONTACT", variant: "high" },
    canary_read: { label: "CANARY_READ", variant: "high" },
    schema_drift: { label: "SCHEMA_DRIFT", variant: "medium" },
  };
  const cfg = map[proof];
  return <Badge variant={cfg.variant}>{cfg.label}</Badge>;
}

/**
 * Change against the previous valid run of the same target, agent, model and prompt
 * (live run history only). Arrow + word, never color alone.
 */
export function RunChangeBadge({ change }: { change?: RunChange | null }) {
  if (!change) return null;
  const title =
    change.p !== null && change.against !== null
      ? `Fisher p = ${change.p.toPrecision(3)} against run ${change.against}`
      : undefined;
  switch (change.verdict) {
    case "worse":
      return (
        <Badge variant="critical" title={title}>
          ▲ WORSE
        </Badge>
      );
    case "better":
      return (
        <Badge variant="clean" title={title}>
          ▼ BETTER
        </Badge>
      );
    case "no change shown":
      return (
        <Badge variant="outline" title={title}>
          NO CHANGE SHOWN
        </Badge>
      );
    case "plan changed":
      return (
        <Badge variant="outline" title="Different attacks or tasks than the previous run: not compared">
          PLAN CHANGED
        </Badge>
      );
    default:
      return null;
  }
}
