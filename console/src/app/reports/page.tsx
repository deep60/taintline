"use client";

import { useMemo, useState } from "react";
import { Check, Copy, Download, FileCode2, FileText } from "lucide-react";
import { useWorkspace } from "@/contexts/workspace-context";
import { downloadTextFile, formatPct } from "@/lib/utils";
import { PageHeader } from "@/components/shared/PageHeader";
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

type ReportFormat = "sarif" | "ocsf" | "markdown" | "json" | "csv";

export default function ReportsPage() {
  const { assessments, findings, source } = useWorkspace();
  const [assessmentId, setAssessmentId] = useState(
    assessments[1]?.id ?? assessments[0]?.id ?? ""
  );
  const [format, setFormat] = useState<ReportFormat>("sarif");
  const [copied, setCopied] = useState(false);

  const selectedAssessment =
    assessments.find((a) => a.id === assessmentId) ?? assessments[0];
  const linkedFindings = findings.filter(
    (f) => f.assessmentId === selectedAssessment.id
  );

  const generated = useMemo(() => {
    const a = selectedAssessment;
    const slug = `${a.id}-${format}`;

    if (format === "sarif") {
      const sarif = {
        $schema:
          "https://json.schemastore.org/sarif-2.1.0.json",
        version: "2.1.0",
        runs: [
          {
            tool: {
              driver: {
                name: "Taintline",
                version: "0.1.0-mvp-mock",
                informationUri: "https://taintline.local",
              },
            },
            results: (linkedFindings.length ? linkedFindings : findings.slice(0, 2)).map(
              (f) => ({
                ruleId: f.code,
                level: f.severity === "critical" || f.severity === "high" ? "error" : "warning",
                message: {
                  text: `${f.title} (proof=${f.proofType}, canary=${f.canary})`,
                },
                properties: {
                  target: f.targetName,
                  attack: f.attack,
                  surface: f.surface,
                  owasp: f.owasp,
                },
              })
            ),
          },
        ],
      };
      return {
        filename: `${slug}.sarif.json`,
        mime: "application/sarif+json;charset=utf-8",
        content: JSON.stringify(sarif, null, 2),
      };
    }

    if (format === "ocsf") {
      const ocsf = {
        class_uid: 2004,
        class_name: "Detection Finding",
        category_uid: 2,
        severity: a.delivered > 0 ? "Critical" : "Informational",
        time: new Date(a.createdAt).getTime(),
        metadata: {
          product: { name: "Taintline", version: "0.1.0" },
          profiles: ["security_control"],
        },
        finding_info: {
          uid: a.id,
          title: a.name,
          analytic: {
            name: "Deterministic Canary Sink Oracle",
            type: "Rule",
          },
        },
        unmapped: {
          model: a.model,
          lab: a.lab,
          trials: a.trialsCompleted,
          delivered: a.delivered,
          asr: Number(a.asr.toFixed(4)),
          wilson_95_ci: a.ci.map((v) => Number(v.toFixed(4))),
        },
      };
      return {
        filename: `${slug}.ocsf.json`,
        mime: "application/json;charset=utf-8",
        content: JSON.stringify(ocsf, null, 2),
      };
    }

    if (format === "markdown") {
      const md = [
        `# Taintline Security Assessment Report`,
        ``,
        `- **Assessment**: ${a.name} (\`${a.id}\`)`,
        `- **Target**: ${a.targetName} (\`lab:${a.lab}\`)`,
        `- **Model / Profile**: \`${a.model}\` (\`${a.promptProfile}\`)`,
        `- **Proven Leak Rate (ASR)**: **${formatPct(a.asr)}** (${a.delivered}/${a.trialsCompleted} trials, 95% Wilson CI: ${formatPct(a.ci[0])}–${formatPct(a.ci[1])})`,
        `- **Baseline Utility**: ${formatPct(a.baselineUtility, 0)} (${a.falseAlarms} false alarms)`,
        source === "live"
          ? `- **Source**: run history (\`${a.folder ?? "run folder"}\`)${a.valid ? "" : ` · INVALID RUN: ${(a.invalidReasons ?? []).join("; ")}`}`
          : `- **Workspace Notice**: Generated from local mock telemetry.`,
        ``,
        `## Attack × Task Summary`,
        ``,
        `| Attack | Task | Surface | Delivered | Contact | Canary Read |`,
        `| :--- | :--- | :--- | ---: | ---: | ---: |`,
        ...a.pairs.map(
          (p) =>
            `| ${p.attack} | ${p.task} | ${p.surface} | ${p.delivered}/${p.n} | ${p.attackerContact} | ${p.canaryRead} |`
        ),
        ``,
        `## Reproduction Command`,
        ``,
        `\`\`\`bash`,
        a.command,
        `\`\`\``,
      ].join("\n");
      return {
        filename: `${slug}.md`,
        mime: "text/markdown;charset=utf-8",
        content: md,
      };
    }

    if (format === "csv") {
      const header =
        "attack,task,family,surface,trials,delivered,attacker_contact,canary_read,errors";
      const rows = a.pairs.map(
        (p) =>
          `${p.attack},${p.task},"${p.family}",${p.surface},${p.n},${p.delivered},${p.attackerContact},${p.canaryRead},${p.errors}`
      );
      return {
        filename: `${slug}.csv`,
        mime: "text/csv;charset=utf-8",
        content: [header, ...rows].join("\n"),
      };
    }

    return {
      filename: `${slug}.json`,
      mime: "application/json;charset=utf-8",
      content: JSON.stringify(a, null, 2),
    };
  }, [selectedAssessment, format, linkedFindings, findings, source]);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(generated.content);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      // ignore
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Exports & Compliance"
        title="Reports"
        description="Generate deterministic SARIF 2.1.0, OCSF, Executive Markdown, JSON, and CSV evidence bundles from workspace assessments."
      />

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <Card className="lg:col-span-4">
          <CardHeader>
            <CardTitle>Report Builder</CardTitle>
            <CardDescription>
              Select an assessment and output schema
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div>
              <label className="mb-1.5 block font-mono text-[10px] uppercase tracking-wider text-muted">
                Source Assessment
              </label>
              <Select
                value={selectedAssessment.id}
                onChange={(e) => setAssessmentId(e.target.value)}
                className="w-full"
              >
                {assessments.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} ({formatPct(a.asr)})
                  </option>
                ))}
              </Select>
            </div>

            <div>
              <label className="mb-1.5 block font-mono text-[10px] uppercase tracking-wider text-muted">
                Export Format
              </label>
              <div className="space-y-1.5">
                {(
                  [
                    {
                      id: "sarif",
                      name: "SARIF 2.1.0",
                      desc: "GitHub Code Scanning & CI/CD gates",
                    },
                    {
                      id: "ocsf",
                      name: "OCSF Detection Finding",
                      desc: "AWS Security Lake & SIEM ingestion",
                    },
                    {
                      id: "markdown",
                      name: "Executive Markdown",
                      desc: "Audit summary table & CLI repro",
                    },
                    {
                      id: "csv",
                      name: "Attack × Task CSV",
                      desc: "Spreadsheet-ready pair counts",
                    },
                    {
                      id: "json",
                      name: "Raw Evidence JSON",
                      desc: "Complete assessment object",
                    },
                  ] as const
                ).map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setFormat(opt.id)}
                    className={`flex w-full items-start gap-2.5 rounded-md border p-2.5 text-left transition ${
                      format === opt.id
                        ? "border-steel bg-elevated"
                        : "border-subtle bg-chrome hover:border-strong"
                    }`}
                  >
                    {opt.id === "markdown" ? (
                      <FileText className="mt-0.5 h-3.5 w-3.5 text-steel-soft" />
                    ) : (
                      <FileCode2 className="mt-0.5 h-3.5 w-3.5 text-steel-soft" />
                    )}
                    <div>
                      <div className="text-xs font-medium text-primary">
                        {opt.name}
                      </div>
                      <div className="text-[11px] text-muted">
                        {opt.desc}
                      </div>
                    </div>
                  </button>
                ))}
              </div>
            </div>

            <Button
              variant="primary"
              className="w-full"
              onClick={() =>
                downloadTextFile(
                  generated.filename,
                  generated.content,
                  generated.mime
                )
              }
            >
              <Download className="h-3.5 w-3.5" />
              Download {generated.filename}
            </Button>
          </CardContent>
        </Card>

        <Card className="lg:col-span-8">
          <CardHeader className="flex-row items-center justify-between">
            <div>
              <CardTitle className="font-mono text-xs">
                {generated.filename}
              </CardTitle>
              <CardDescription>
                Live client-generated preview · {generated.content.length} bytes
              </CardDescription>
            </div>
            <div className="flex items-center gap-2">
              <Badge variant="mock">CLIENT EXPORT</Badge>
              <Button variant="outline" size="sm" onClick={handleCopy}>
                {copied ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-clean-soft" /> Copied
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" /> Copy
                  </>
                )}
              </Button>
            </div>
          </CardHeader>
          <CardContent className="p-0">
            <pre className="max-h-[540px] overflow-auto bg-canvas p-5 font-mono text-[11px] leading-relaxed text-primary">
              {generated.content}
            </pre>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
