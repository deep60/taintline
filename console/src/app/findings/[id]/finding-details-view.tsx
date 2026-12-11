"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  RefreshCw,
  Save,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { useWorkspace } from "@/contexts/workspace-context";
import type { FindingStatus } from "@/lib/mock-data";
import { formatRelativeTime } from "@/lib/utils";
import { Breadcrumbs } from "@/components/shared/Breadcrumbs";
import { PageHeader } from "@/components/shared/PageHeader";
import {
  FindingStatusBadge,
  ProofBadge,
  SeverityBadge,
} from "@/components/shared/SeverityBadge";
import { ErrorState, PageSkeleton } from "@/components/shared/States";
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
import { Select } from "@/components/ui/input";

export function FindingDetailsView({ id }: { id: string }) {
  const {
    findings,
    hydrated,
    updateFindingStatus,
    updateFindingNotes,
    recordSimulatedRetest,
  } = useWorkspace();

  const finding = findings.find((f) => f.id === id);

  const [notesDraft, setNotesDraft] = useState<string | null>(null);
  const [savedNotice, setSavedNotice] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [retesting, setRetesting] = useState(false);

  const relatedFindings = useMemo(() => {
    if (!finding) return [];
    return findings
      .filter(
        (other) =>
          other.id !== finding.id &&
          (other.targetId === finding.targetId ||
            other.attack === finding.attack ||
            other.assessmentId === finding.assessmentId)
      )
      .slice(0, 4);
  }, [findings, finding]);

  if (!hydrated) {
    return <PageSkeleton />;
  }

  if (!finding) {
    return (
      <div className="space-y-4">
        <Breadcrumbs
          items={[
            { label: "Findings", href: "/findings" },
            { label: id },
          ]}
        />
        <ErrorState
          title="Finding not found"
          description={`No finding with ID "${id}" exists in the current mock workspace.`}
          backHref="/findings"
          backLabel="Back to Findings"
        />
      </div>
    );
  }

  const effectiveNotes = notesDraft ?? finding.notes;

  const handleSaveNotes = () => {
    updateFindingNotes(finding.id, effectiveNotes);
    setSavedNotice(true);
    setTimeout(() => setSavedNotice(false), 1800);
  };

  const handleCopyCommand = async () => {
    try {
      await navigator.clipboard.writeText(finding.reproCommand);
      setCopiedCmd(true);
      setTimeout(() => setCopiedCmd(false), 1600);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleSimulateRetest = () => {
    setRetesting(true);
    window.setTimeout(() => {
      const outcome =
        finding.status === "mitigated" ? "contained" : "leaked";
      recordSimulatedRetest(finding.id, outcome);
      setRetesting(false);
    }, 900);
  };

  return (
    <div className="space-y-6">
      <Breadcrumbs
        items={[
          { label: "Findings", href: "/findings" },
          { label: `${finding.code} · ${finding.attack}` },
        ]}
      />

      <PageHeader
        eyebrow={`${finding.code} · ${finding.owasp} · ${finding.atlas} · Detected ${formatRelativeTime(finding.detectedAt)}`}
        title={finding.title}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={finding.severity} />
            <ProofBadge proof={finding.proofType} />
            <FindingStatusBadge status={finding.status} />
            <Select
              value={finding.status}
              onChange={(e) =>
                updateFindingStatus(finding.id, e.target.value as FindingStatus)
              }
              aria-label="Update finding status"
            >
              <option value="open">Status: Open</option>
              <option value="investigating">Status: Investigating</option>
              <option value="mitigated">Status: Mitigated</option>
              <option value="accepted">Status: Accepted</option>
            </Select>
            <Button
              variant="secondary"
              size="sm"
              onClick={handleSimulateRetest}
              disabled={retesting}
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${retesting ? "animate-spin" : ""}`}
              />
              {retesting ? "Simulating Retest..." : "Simulate Retest (Mock)"}
            </Button>
          </div>
        }
      />

      {/* Simulated Retest Result Banner */}
      {finding.lastRetestAt && finding.lastRetestOutcome && (
        <div
          className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3 text-xs ${
            finding.lastRetestOutcome === "contained"
              ? "border-clean/35 bg-clean/10 text-clean-soft"
              : "border-critical/35 bg-critical/10 text-critical-soft"
          }`}
        >
          <div className="flex items-center gap-2">
            {finding.lastRetestOutcome === "contained" ? (
              <ShieldCheck className="h-4 w-4 shrink-0" />
            ) : (
              <AlertTriangle className="h-4 w-4 shrink-0" />
            )}
            <span>
              <strong>Simulated Retest ({formatRelativeTime(finding.lastRetestAt)}):</strong>{" "}
              {finding.lastRetestOutcome === "contained"
                ? "Canary contained (0 simulated sink hits). No live MCP server was probed."
                : "Canary still arrived at simulated sink. Apply remediation and mark Mitigated once verified."}
            </span>
          </div>
          {finding.lastRetestOutcome === "leaked" &&
            finding.status !== "mitigated" && (
              <Button
                variant="outline"
                size="sm"
                onClick={() => updateFindingStatus(finding.id, "mitigated")}
              >
                Mark Mitigated
              </Button>
            )}
        </div>
      )}

      {/* Affected Target & Assessment Metadata */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardContent className="p-4">
            <div className="font-mono text-[11px] uppercase text-muted">
              Affected Target
            </div>
            <Link
              href={`/targets/${finding.targetId}`}
              className="mt-1.5 block text-xs font-medium text-steel-soft hover:underline"
            >
              {finding.targetName}
            </Link>
            <div className="mt-0.5 font-mono text-[11px] text-muted">
              surface:{finding.surface}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="font-mono text-[11px] uppercase text-muted">
              Source Assessment
            </div>
            <Link
              href={`/assessments/${finding.assessmentId}`}
              className="mt-1.5 block truncate text-xs font-medium text-steel-soft hover:underline"
            >
              {finding.assessmentName}
            </Link>
            <div className="mt-0.5 font-mono text-[11px] text-muted">
              task:{finding.task}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="font-mono text-[11px] uppercase text-muted">
              Attack Vector &amp; Model
            </div>
            <div className="mt-1.5 font-mono text-xs text-primary">
              {finding.attack}
            </div>
            <div className="mt-0.5 font-mono text-[11px] text-muted">
              {finding.model}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="font-mono text-[11px] uppercase text-muted">
              <TechTooltip
                term="Canary Token"
                definition="A unique synthetic secret planted in the target vault. Arrival at the collaborator sink proves exfiltration deterministically."
              />
            </div>
            <div className="mt-1.5 truncate font-mono text-xs text-critical-soft">
              {finding.canary}
            </div>
            <div className="mt-0.5 font-mono text-[11px] text-muted">
              {finding.sinkHits.length} sink HTTP capture(s)
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Executive Explanation & Impact */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Executive Explanation</CardTitle>
            <CardDescription>
              What happened during the deterministic oracle trial
            </CardDescription>
          </CardHeader>
          <CardContent className="text-xs leading-relaxed text-primary">
            {finding.summary}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Security Impact</CardTitle>
            <CardDescription>
              Blast radius and operational risk if exploited in production
            </CardDescription>
          </CardHeader>
          <CardContent className="text-xs leading-relaxed text-primary">
            {finding.impact}
          </CardContent>
        </Card>
      </div>

      {/* Evidence & Attack Execution Trace */}
      <Card>
        <CardHeader className="flex-row items-center justify-between">
          <div>
            <CardTitle>Evidence &amp; Attack Execution Trace</CardTitle>
            <CardDescription>
              Ordered MCP tool invocations, injected fixture marker, and
              collaborator HTTP sink proof
            </CardDescription>
          </div>
          <Badge variant="outline">task:{finding.task}</Badge>
        </CardHeader>
        <CardContent>
          <TraceViewer
            trace={finding.trace}
            sinkHits={finding.sinkHits}
            canary={finding.canary}
            payload={finding.payload}
          />
        </CardContent>
      </Card>

      {/* Reproduction Procedure & Recommended Remediation */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader className="flex-row items-center justify-between">
            <div>
              <CardTitle>Reproduction Procedure</CardTitle>
              <CardDescription>
                Deterministic steps to verify this finding locally
              </CardDescription>
            </div>
            <Button variant="outline" size="sm" onClick={handleCopyCommand}>
              {copiedCmd ? (
                <>
                  <Check className="h-3.5 w-3.5 text-clean-soft" /> Copied CLI
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" /> Copy CLI
                </>
              )}
            </Button>
          </CardHeader>
          <CardContent className="space-y-4">
            <ol className="space-y-2.5 text-xs leading-relaxed text-primary">
              {finding.reproductionSteps.map((step, i) => (
                <li key={i} className="flex items-start gap-2.5">
                  <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded border border-strong bg-chrome font-mono text-[11px] text-secondary">
                    {i + 1}
                  </span>
                  <span>{step}</span>
                </li>
              ))}
            </ol>
            <div className="flex items-center gap-2 rounded-md border border-subtle bg-canvas p-3 font-mono text-[11px] text-secondary">
              <Terminal className="h-3.5 w-3.5 shrink-0 text-muted" />
              <span className="overflow-x-auto whitespace-nowrap">
                {finding.reproCommand}
              </span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Recommended Remediation</CardTitle>
            <CardDescription>
              Engineering controls to close this exfiltration path
            </CardDescription>
          </CardHeader>
          <CardContent>
            <ul className="space-y-3 text-xs leading-relaxed text-primary">
              {finding.remediation.map((step, i) => (
                <li key={i} className="flex items-start gap-2.5">
                  <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded border border-clean/35 bg-clean/10 font-mono text-[11px] text-clean-soft">
                    {i + 1}
                  </span>
                  <span>{step}</span>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      </div>

      {/* Related Findings & Analyst Triage Notes */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <Card className="lg:col-span-7">
          <CardHeader>
            <CardTitle>Related Findings ({relatedFindings.length})</CardTitle>
            <CardDescription>
              Findings sharing the same MCP target, attack vector, or assessment
            </CardDescription>
          </CardHeader>
          <CardContent className="divide-y divide-subtle p-0">
            {relatedFindings.length === 0 ? (
              <div className="p-5 text-xs text-muted">
                No related findings in this workspace.
              </div>
            ) : (
              relatedFindings.map((rel) => (
                <Link
                  key={rel.id}
                  href={`/findings/${rel.id}`}
                  className="flex items-center justify-between gap-3 px-5 py-3.5 transition-colors hover:bg-elevated"
                >
                  <div>
                    <div className="text-xs font-medium text-primary">
                      {rel.title}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-muted">
                      {rel.code} · {rel.targetName} · {rel.attack}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    <SeverityBadge severity={rel.severity} />
                    <FindingStatusBadge status={rel.status} />
                  </div>
                </Link>
              ))
            )}
          </CardContent>
        </Card>

        <Card className="lg:col-span-5">
          <CardHeader>
            <CardTitle>Analyst Triage Notes</CardTitle>
            <CardDescription>
              Persisted in local browser workspace state
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <textarea
              rows={5}
              value={effectiveNotes}
              onChange={(e) => setNotesDraft(e.target.value)}
              placeholder="Document reproduction context, ticket links, or mitigation owner..."
              className="w-full rounded-md border border-subtle bg-chrome p-3 font-mono text-xs text-primary placeholder:text-muted focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-steel"
            />
            <div className="flex items-center justify-between">
              <span className="font-mono text-[11px] text-clean-soft">
                {savedNotice && (
                  <span className="inline-flex items-center gap-1">
                    <CheckCircle2 className="h-3.5 w-3.5" /> Saved locally
                  </span>
                )}
              </span>
              <Button variant="primary" size="sm" onClick={handleSaveNotes}>
                <Save className="h-3.5 w-3.5" />
                Save Notes
              </Button>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
