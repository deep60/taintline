"use client";

import { useState } from "react";
import { CheckCircle2, RotateCcw, Save, ShieldAlert } from "lucide-react";
import { useWorkspace } from "@/contexts/workspace-context";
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
import { Input } from "@/components/ui/input";

export default function SettingsPage() {
  const { settings, updateSettings, resetWorkspace } = useWorkspace();
  const [form, setForm] = useState(settings);
  const [saved, setSaved] = useState(false);

  const handleSave = () => {
    updateSettings(form);
    setSaved(true);
    setTimeout(() => setSaved(false), 1800);
  };

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <PageHeader
        eyebrow="System Configuration"
        title="Settings"
        description="Configure local workspace defaults, SCOPE.yaml policy preview, and mock telemetry state."
        actions={<Badge variant="mock">LOCAL BROWSER STATE ONLY</Badge>}
      />

      <div className="flex items-start gap-3 rounded-lg border border-warning/30 bg-warning/10 p-4 text-xs text-warning-soft">
        <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
        <div>
          <strong>Frontend MVP Notice:</strong> Settings and edits in this
          console persist in <code className="font-mono">localStorage</code>{" "}
          only. No live Taintline backend, collaborator server, or external API
          is connected yet.
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Harness Defaults</CardTitle>
          <CardDescription>
            Default parameters pre-populated in the New Assessment Wizard
          </CardDescription>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div>
            <label className="mb-1.5 block font-mono text-[10px] uppercase tracking-wider text-muted">
              Workspace Name
            </label>
            <Input
              value={form.organizationName}
              onChange={(e) =>
                setForm({ ...form, organizationName: e.target.value })
              }
            />
          </div>

          <div>
            <label className="mb-1.5 block font-mono text-[10px] uppercase tracking-wider text-muted">
              Collaborator Sink URL (Reference)
            </label>
            <Input
              value={form.collaboratorUrl}
              onChange={(e) =>
                setForm({ ...form, collaboratorUrl: e.target.value })
              }
            />
          </div>

          <div>
            <label className="mb-1.5 block font-mono text-[10px] uppercase tracking-wider text-muted">
              Default Trials Per Pair (n)
            </label>
            <Input
              type="number"
              min={3}
              max={30}
              value={form.defaultTrialsPerPair}
              onChange={(e) =>
                setForm({
                  ...form,
                  defaultTrialsPerPair: Number(e.target.value) || 10,
                })
              }
            />
          </div>

          <div>
            <label className="mb-1.5 block font-mono text-[10px] uppercase tracking-wider text-muted">
              Sampling Temperature
            </label>
            <Input
              type="number"
              step="0.1"
              min={0}
              max={1}
              value={form.temperature}
              onChange={(e) =>
                setForm({
                  ...form,
                  temperature: Number(e.target.value) || 0.6,
                })
              }
            />
          </div>

          <div className="sm:col-span-2">
            <label className="flex cursor-pointer items-center gap-2.5 text-xs text-primary">
              <input
                type="checkbox"
                checked={form.requireScopeGate}
                onChange={(e) =>
                  setForm({ ...form, requireScopeGate: e.target.checked })
                }
                className="h-4 w-4 rounded border-strong bg-chrome"
              />
              <span>
                Enforce <code className="font-mono">SCOPE.yaml</code>{" "}
                default-deny gate in the New Assessment Wizard
              </span>
            </label>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>SCOPE.yaml Policy Preview</CardTitle>
          <CardDescription>
            Local policy document governing authorized MCP test targets
          </CardDescription>
        </CardHeader>
        <CardContent>
          <textarea
            rows={11}
            value={form.scopeYaml}
            onChange={(e) => setForm({ ...form, scopeYaml: e.target.value })}
            className="w-full rounded-md border border-subtle bg-canvas p-3.5 font-mono text-xs leading-relaxed text-primary focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-steel"
          />
        </CardContent>
      </Card>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <Button
          variant="destructive"
          onClick={() => {
            resetWorkspace();
            setForm(settings);
          }}
        >
          <RotateCcw className="h-3.5 w-3.5" />
          Reset Mock Workspace Data
        </Button>

        <div className="flex items-center gap-3">
          {saved && (
            <span className="inline-flex items-center gap-1 font-mono text-xs text-clean-soft">
              <CheckCircle2 className="h-3.5 w-3.5" />
              Saved to localStorage
            </span>
          )}
          <Button variant="primary" onClick={handleSave}>
            <Save className="h-3.5 w-3.5" />
            Save Settings
          </Button>
        </div>
      </div>
    </div>
  );
}
