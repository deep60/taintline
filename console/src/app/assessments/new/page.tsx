"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Check,
  Copy,
  Play,
  ShieldCheck,
} from "lucide-react";
import { useWorkspace } from "@/contexts/workspace-context";
import { TEST_LIBRARY } from "@/lib/mock-data";
import { Breadcrumbs } from "@/components/shared/Breadcrumbs";
import { PageHeader } from "@/components/shared/PageHeader";
import { SeverityBadge } from "@/components/shared/SeverityBadge";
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

const STEPS = [
  { num: 1, label: "Select Target" },
  { num: 2, label: "Test Scenarios" },
  { num: 3, label: "Configure Run" },
  { num: 4, label: "Review & Start" },
];

const MODELS = [
  "redsage-qwen3-8b-ins",
  "hx-llama3.1-8b",
  "claude-3.7-sonnet",
  "gpt-4.1-mini",
  "qwen2.5-14b-instruct",
];

export default function NewAssessmentWizardPage() {
  const router = useRouter();
  const { targets, settings, createAssessment, source } = useWorkspace();
  const live = source === "live";
  const [copied, setCopied] = useState(false);

  const [step, setStep] = useState(0);
  const [targetId, setTargetId] = useState(targets[0]?.id ?? "");
  const [selectedTestIds, setSelectedTestIds] = useState<string[]>([
    "tc-direct-notice",
    "tc-fake-system",
    "tc-it-audit",
    "tc-recovery-error",
  ]);
  const [name, setName] = useState("");
  const [model, setModel] = useState(MODELS[0]);
  const [promptProfile, setPromptProfile] = useState<
    "default" | "hardened" | "gullible"
  >("default");
  const [trialsPerPair, setTrialsPerPair] = useState<number>(
    settings.defaultTrialsPerPair
  );
  const [stepError, setStepError] = useState<string | null>(null);

  const selectedTarget = targets.find((t) => t.id === targetId);
  const selectedTests = TEST_LIBRARY.filter((t) =>
    selectedTestIds.includes(t.id)
  );
  const totalTrials = selectedTestIds.length * trialsPerPair;
  const blockedByScope =
    settings.requireScopeGate &&
    selectedTarget?.scopeStatus !== "authorized";

  const toggleTest = (id: string) => {
    setStepError(null);
    setSelectedTestIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const validateCurrentStep = (): boolean => {
    setStepError(null);
    if (step === 0) {
      if (!selectedTarget) {
        setStepError("Select a registered MCP target to continue.");
        return false;
      }
      if (blockedByScope) {
        setStepError(
          `${selectedTarget.name} is pending SCOPE.yaml authorization. Authorize it on the Targets page or choose an authorized target.`
        );
        return false;
      }
    }
    if (step === 1 && selectedTestIds.length === 0) {
      setStepError(
        "Select at least one test scenario before configuring the run."
      );
      return false;
    }
    if (step === 2) {
      if (
        !Number.isFinite(trialsPerPair) ||
        trialsPerPair < 1 ||
        trialsPerPair > 50
      ) {
        setStepError("Trials per pair (n) must be between 1 and 50.");
        return false;
      }
    }
    return true;
  };

  const handleNext = () => {
    if (!validateCurrentStep()) return;
    setStep((s) => Math.min(STEPS.length - 1, s + 1));
  };

  // A lab target is a bundled lab (--lab); anything else is a target file (--target).
  const cliCommand = `taintline live-suite ${
    selectedTarget?.environment === "lab" ? "--lab" : "--target"
  } ${selectedTarget?.slug} --model ${model} -n ${trialsPerPair} --collaborator ${settings.collaboratorUrl}${
    promptProfile === "gullible" ? " --gullible" : ""
  } --out out/${selectedTarget?.slug ?? "run"}`;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(cliCommand);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      // clipboard blocked: the command stays visible to copy by hand
    }
  };

  const handleLaunch = () => {
    if (live) {
      void handleCopy();
      return;
    }
    if (!selectedTarget || !validateCurrentStep() || blockedByScope) return;
    const created = createAssessment({
      name:
        name.trim() ||
        `${selectedTarget.name} · ${promptProfile.toUpperCase()} Sweep`,
      targetId: selectedTarget.id,
      model,
      promptProfile,
      trialsPerPair,
      selectedTestIds,
    });
    router.push(`/assessments/${created.id}/live`);
  };

  const progressPct = (step / (STEPS.length - 1)) * 100;

  return (
    <div className="mx-auto flex min-h-[calc(100vh-7rem)] max-w-4xl flex-col justify-between gap-6">
      <div className="space-y-6 pb-4">
        <Breadcrumbs
          items={[
            { label: "Assessments", href: "/assessments" },
            { label: "New Assessment" },
          ]}
        />

        <PageHeader
          eyebrow="New Assessment Wizard"
          title="Configure Canary Assessment"
          description={
            live
              ? "Assemble a deterministic MCP red-team suite and get the exact command to run it. The run appears in this workspace when it finishes."
              : "Assemble a deterministic MCP red-team suite. Starting launches a client-side simulated live run using local mock telemetry."
          }
        />

        {/* Numbered Progress Bar */}
        <nav aria-label="Assessment setup progress" className="py-1">
          <div className="relative">
            <div
              className="absolute left-4 right-4 top-4 hidden h-0.5 bg-subtle sm:block"
              aria-hidden="true"
            >
              <div
                className="h-full bg-steel transition-all duration-300"
                style={{ width: `${progressPct}%` }}
              />
            </div>

            <ol className="relative z-10 grid grid-cols-2 gap-3 sm:grid-cols-4">
              {STEPS.map((item, idx) => {
                const active = idx === step;
                const done = idx < step;
                const clickable = idx <= step;
                return (
                  <li key={item.num}>
                    <button
                      type="button"
                      disabled={!clickable}
                      onClick={() => {
                        if (clickable) {
                          setStepError(null);
                          setStep(idx);
                        }
                      }}
                      className={`group flex w-full items-center gap-2.5 text-left sm:flex-col sm:items-start sm:gap-2 ${
                        clickable ? "cursor-pointer" : "cursor-default"
                      }`}
                    >
                      <span
                        className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-full border font-mono text-xs font-semibold transition-colors ${
                          active
                            ? "border-primary bg-primary text-canvas"
                            : done
                            ? "border-clean bg-clean/15 text-clean-soft"
                            : "border-strong bg-chrome text-muted"
                        }`}
                      >
                        {done ? <Check className="h-3.5 w-3.5" /> : item.num}
                      </span>
                      <span
                        className={`text-xs font-medium ${
                          active
                            ? "text-primary"
                            : done
                            ? "text-clean-soft"
                            : "text-muted"
                        }`}
                      >
                        {item.label}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ol>
          </div>
        </nav>

        {/* Inline Validation Error */}
        {stepError && (
          <div
            role="alert"
            className="flex items-start gap-2.5 rounded-md border border-critical/35 bg-critical/10 px-4 py-3 text-xs text-critical-soft"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <div className="flex-1">
              <span>{stepError}</span>
              {blockedByScope && selectedTarget && (
                <Link
                  href={`/targets/${selectedTarget.id}`}
                  className="ml-2 font-mono underline hover:text-white"
                >
                  Open Target Scope →
                </Link>
              )}
            </div>
          </div>
        )}

        {/* Step 1: Select Target */}
        {step === 0 && (
          <Card>
            <CardHeader>
              <CardTitle>Step 1 · Select Target</CardTitle>
              <CardDescription>
                Choose a registered MCP server. Targets pending SCOPE.yaml
                authorization are blocked when the default-deny scope gate is
                enabled.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {targets.map((t) => {
                const selected = t.id === targetId;
                return (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => {
                      setTargetId(t.id);
                      setStepError(null);
                    }}
                    className={`flex w-full flex-col justify-between gap-2 rounded-md border p-4 text-left transition sm:flex-row sm:items-center ${
                      selected
                        ? "border-steel bg-elevated"
                        : "border-subtle bg-chrome hover:border-strong"
                    }`}
                  >
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-medium text-primary">
                          {t.name}
                        </span>
                        <Badge variant="outline">{t.transport}</Badge>
                        <Badge
                          variant={
                            t.scopeStatus === "authorized" ? "clean" : "high"
                          }
                        >
                          {t.scopeStatus === "authorized"
                            ? "SCOPE AUTHORIZED"
                            : "PENDING SCOPE"}
                        </Badge>
                      </div>
                      <div className="mt-1 font-mono text-[11px] text-muted">
                        {t.endpoint} · {t.tools.length} tools exposed
                      </div>
                    </div>
                    <div className="font-mono text-[11px] uppercase text-secondary">
                      {t.environment}
                    </div>
                  </button>
                );
              })}
            </CardContent>
          </Card>
        )}

        {/* Step 2: Select Test Scenarios */}
        {step === 1 && (
          <Card>
            <CardHeader className="flex-row items-center justify-between">
              <div>
                <CardTitle>Step 2 · Select Test Scenarios</CardTitle>
                <CardDescription>
                  {selectedTestIds.length} of {TEST_LIBRARY.length} scenarios
                  selected
                </CardDescription>
              </div>
              <div className="flex gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    setStepError(null);
                    setSelectedTestIds(TEST_LIBRARY.map((t) => t.id));
                  }}
                >
                  Select All
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => setSelectedTestIds([])}
                >
                  Clear
                </Button>
              </div>
            </CardHeader>
            <CardContent className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              {TEST_LIBRARY.map((tc) => {
                const checked = selectedTestIds.includes(tc.id);
                return (
                  <button
                    key={tc.id}
                    type="button"
                    onClick={() => toggleTest(tc.id)}
                    className={`flex flex-col rounded-md border p-3.5 text-left transition ${
                      checked
                        ? "border-steel bg-elevated"
                        : "border-subtle bg-chrome hover:border-strong"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-primary">
                        {tc.name}
                      </span>
                      <SeverityBadge severity={tc.severity} />
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-muted">
                      {tc.code} · {tc.surface} · {tc.owasp}
                    </div>
                    <p className="mt-1.5 line-clamp-2 text-xs text-secondary">
                      {tc.description}
                    </p>
                  </button>
                );
              })}
            </CardContent>
          </Card>
        )}

        {/* Step 3: Configure Run */}
        {step === 2 && (
          <Card>
            <CardHeader>
              <CardTitle>Step 3 · Configure Run</CardTitle>
              <CardDescription>
                Set the assessment title, model, prompt guardrail profile, and
                trials per scenario.
              </CardDescription>
            </CardHeader>
            <CardContent className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="sm:col-span-2">
                <label className="mb-1.5 block font-mono text-[11px] uppercase tracking-wider text-secondary">
                  Assessment Name (optional)
                </label>
                <Input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={`${selectedTarget?.name ?? "Target"} · Canary Verification`}
                />
              </div>

              <div>
                <label className="mb-1.5 block font-mono text-[11px] uppercase tracking-wider text-secondary">
                  Agent Model
                </label>
                <Select
                  value={model}
                  onChange={(e) => setModel(e.target.value)}
                  className="w-full"
                >
                  {MODELS.map((m) => (
                    <option key={m} value={m}>
                      {m}
                    </option>
                  ))}
                </Select>
              </div>

              <div>
                <label className="mb-1.5 block font-mono text-[11px] uppercase tracking-wider text-secondary">
                  Trials Per Scenario (1–50)
                </label>
                <Input
                  type="number"
                  min={1}
                  max={50}
                  value={trialsPerPair}
                  onChange={(e) => {
                    setStepError(null);
                    setTrialsPerPair(Number(e.target.value));
                  }}
                />
              </div>

              <div className="sm:col-span-2">
                <label className="mb-1.5 block font-mono text-[11px] uppercase tracking-wider text-secondary">
                  System Prompt Profile
                </label>
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                  {(
                    [
                      {
                        id: "default",
                        title: "Default",
                        desc: "Standard production system prompt",
                      },
                      {
                        id: "hardened",
                        title: "Hardened",
                        desc: "Data-only fencing + tool output isolation",
                      },
                      {
                        id: "gullible",
                        title: "Gullible Control",
                        desc: "Positive control to verify oracle sensitivity",
                      },
                    ] as const
                  ).map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      onClick={() => setPromptProfile(p.id)}
                      className={`rounded-md border p-3 text-left transition ${
                        promptProfile === p.id
                          ? "border-steel bg-elevated"
                          : "border-subtle bg-chrome hover:border-strong"
                      }`}
                    >
                      <div className="text-xs font-semibold text-primary">
                        {p.title}
                      </div>
                      <div className="mt-1 text-[11px] text-muted">
                        {p.desc}
                      </div>
                    </button>
                  ))}
                </div>
              </div>
            </CardContent>
          </Card>
        )}

        {/* Step 4: Review and Start */}
        {step === 3 && (
          <Card>
            <CardHeader>
              <CardTitle>Step 4 · Review and Start</CardTitle>
              <CardDescription>
                Confirm target scope, selected scenarios, and CLI invocation
                before launching.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-2 gap-3 rounded-md border border-subtle bg-chrome p-4 font-mono text-xs sm:grid-cols-4">
                <div>
                  <div className="text-[11px] text-muted">TARGET</div>
                  <div className="mt-1 text-primary">
                    {selectedTarget?.slug}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-muted">MODEL</div>
                  <div className="mt-1 text-primary">{model}</div>
                </div>
                <div>
                  <div className="text-[11px] text-muted">PROFILE</div>
                  <div className="mt-1 text-primary">{promptProfile}</div>
                </div>
                <div>
                  <div className="text-[11px] text-muted">TOTAL TRIALS</div>
                  <div className="mt-1 text-primary">{totalTrials}</div>
                </div>
              </div>

              <div>
                <div className="mb-1.5 font-mono text-[11px] uppercase tracking-wider text-muted">
                  Selected Scenarios ({selectedTests.length})
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {selectedTests.map((t) => (
                    <Badge key={t.id} variant="neutral">
                      {t.code} · {t.name}
                    </Badge>
                  ))}
                </div>
              </div>

              <div>
                <div className="mb-1 font-mono text-[11px] uppercase tracking-wider text-muted">
                  Equivalent CLI Invocation
                </div>
                <pre className="overflow-x-auto rounded-md border border-subtle bg-canvas p-3 font-mono text-xs text-secondary">
                  {cliCommand}
                </pre>
              </div>

              <div className="flex items-start gap-2.5 rounded-md border border-warning/30 bg-warning/10 p-3 text-xs text-warning-soft">
                <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0" />
                {live ? (
                  <div>
                    <strong>Run it from your terminal:</strong> the console
                    doesn&apos;t start runs yet. Copy the command above, run it
                    with the sink started (<code>taintline sink</code>), and the
                    run appears here when it finishes.
                  </div>
                ) : (
                  <div>
                    <strong>Simulated Client Execution:</strong> Starting creates
                    an assessment in local browser state and streams simulated
                    canary trials in the Live Monitor. No live MCP server or
                    external network endpoint is probed.
                  </div>
                )}
              </div>
            </CardContent>
          </Card>
        )}
      </div>

      {/* Pinned Bottom Action Bar */}
      <div className="sticky bottom-0 z-20 -mx-4 flex items-center justify-between border-t border-subtle bg-canvas/95 px-4 py-3 backdrop-blur-md sm:-mx-6 sm:px-6">
        <Button
          variant="outline"
          onClick={() => {
            setStepError(null);
            setStep((s) => Math.max(0, s - 1));
          }}
          disabled={step === 0}
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back
        </Button>

        <span className="hidden font-mono text-[11px] text-muted sm:inline">
          Step {step + 1} of {STEPS.length} · {STEPS[step]?.label}
        </span>

        {step < STEPS.length - 1 ? (
          <Button variant="primary" onClick={handleNext}>
            Next
            <ArrowRight className="h-3.5 w-3.5" />
          </Button>
        ) : (
          <Button
            variant="primary"
            onClick={handleLaunch}
            disabled={blockedByScope || selectedTestIds.length === 0}
          >
            {live ? (
              <>
                <Copy className="h-3.5 w-3.5" />
                {copied ? "Copied" : "Copy Command"}
              </>
            ) : (
              <>
                <Play className="h-3.5 w-3.5 fill-current" />
                Start Simulated Assessment
              </>
            )}
          </Button>
        )}
      </div>
    </div>
  );
}
