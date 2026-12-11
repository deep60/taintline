"use client";

import React, { createContext, useContext, useEffect, useState } from "react";
import { wilson } from "@/lib/taintline";
import {
  INITIAL_ASSESSMENTS,
  INITIAL_FINDINGS,
  INITIAL_SETTINGS,
  INITIAL_TARGETS,
  TELEMETRY_TREND,
  TEST_LIBRARY,
  type Assessment,
  type Finding,
  type FindingStatus,
  type Target,
  type WorkspaceSettings,
} from "@/lib/mock-data";

interface NewAssessmentInput {
  name: string;
  targetId: string;
  model: string;
  promptProfile: "default" | "gullible" | "hardened";
  trialsPerPair: number;
  selectedTestIds: string[];
}

/** Where the data comes from: `taintline serve` (real runs) or the built-in mock workspace. */
export type WorkspaceSource = "mock" | "live";

export interface TrendPoint {
  date: string;
  asr: number;
  contact: number;
  utility: number;
}

interface LiveWorkspace {
  source: "taintline";
  generatedAt: string;
  targets: Target[];
  assessments: Assessment[];
  findings: Finding[];
  trend: TrendPoint[];
}

/** The run-history API started by `taintline serve` (see docs/RUN_HISTORY.md). */
export const TAINTLINE_API =
  process.env.NEXT_PUBLIC_TAINTLINE_API ?? "http://127.0.0.1:8765";

interface WorkspaceContextValue {
  source: WorkspaceSource;
  apiUrl: string;
  generatedAt: string | null;
  trend: TrendPoint[];
  refresh: () => void;
  targets: Target[];
  assessments: Assessment[];
  findings: Finding[];
  settings: WorkspaceSettings;
  hydrated: boolean;
  createAssessment: (input: NewAssessmentInput) => Assessment;
  updateAssessment: (id: string, patch: Partial<Assessment>) => void;
  updateFindingStatus: (id: string, status: FindingStatus) => void;
  updateFindingNotes: (id: string, notes: string) => void;
  recordSimulatedRetest: (
    id: string,
    outcome: "contained" | "leaked"
  ) => void;
  toggleTargetScope: (id: string) => void;
  updateSettings: (patch: Partial<WorkspaceSettings>) => void;
  resetWorkspace: () => void;
}

const STORAGE_KEY = "taintline_mvp_workspace_v2";
// In live mode the runs come from the API; only what you add here (finding status, notes, settings) is kept.
const LIVE_OVERLAY_KEY = "taintline_live_overlay_v1";

type FindingOverlay = Pick<
  Finding,
  "status" | "notes" | "lastRetestAt" | "lastRetestOutcome"
>;

async function fetchLive(signal: AbortSignal): Promise<LiveWorkspace | null> {
  try {
    const r = await fetch(`${TAINTLINE_API}/api/workspace`, {
      signal,
      cache: "no-store",
    });
    if (!r.ok) return null;
    const data = (await r.json()) as LiveWorkspace;
    return data?.source === "taintline" ? data : null;
  } catch {
    return null;
  }
}

const WorkspaceContext = createContext<WorkspaceContextValue | null>(null);

export function WorkspaceProvider({ children }: { children: React.ReactNode }) {
  const [targets, setTargets] = useState<Target[]>(INITIAL_TARGETS);
  const [assessments, setAssessments] =
    useState<Assessment[]>(INITIAL_ASSESSMENTS);
  const [findings, setFindings] = useState<Finding[]>(INITIAL_FINDINGS);
  const [settings, setSettings] = useState<WorkspaceSettings>(INITIAL_SETTINGS);
  const [hydrated, setHydrated] = useState(false);
  const [source, setSource] = useState<WorkspaceSource>("mock");
  const [trend, setTrend] = useState<TrendPoint[]>(TELEMETRY_TREND);
  const [generatedAt, setGeneratedAt] = useState<string | null>(null);
  const [reloads, setReloads] = useState(0);

  useEffect(() => {
    const ctrl = new AbortController();
    const timeout = window.setTimeout(() => ctrl.abort(), 4000);
    let cancelled = false;

    (async () => {
      const live = await fetchLive(ctrl.signal);
      if (cancelled) return;
      if (live) {
        let overlay: {
          findings?: Record<string, FindingOverlay>;
          settings?: WorkspaceSettings;
        } = {};
        try {
          overlay = JSON.parse(
            window.localStorage.getItem(LIVE_OVERLAY_KEY) ?? "{}"
          );
        } catch {
          // ignore invalid storage
        }
        setTargets(live.targets);
        setAssessments(live.assessments);
        setFindings(
          live.findings.map((f) => ({ ...f, ...(overlay.findings?.[f.id] ?? {}) }))
        );
        if (overlay.settings) setSettings(overlay.settings);
        setTrend(live.trend);
        setGeneratedAt(live.generatedAt);
        setSource("live");
      } else {
        try {
          const raw = window.localStorage.getItem(STORAGE_KEY);
          if (raw) {
            const parsed = JSON.parse(raw) as {
              targets?: Target[];
              assessments?: Assessment[];
              findings?: Finding[];
              settings?: WorkspaceSettings;
            };
            if (parsed.targets?.length) setTargets(parsed.targets);
            if (parsed.assessments?.length) setAssessments(parsed.assessments);
            if (parsed.findings?.length) setFindings(parsed.findings);
            if (parsed.settings) setSettings(parsed.settings);
          }
        } catch {
          // ignore invalid storage
        }
        setSource("mock");
      }
      setHydrated(true);
    })();

    return () => {
      cancelled = true;
      window.clearTimeout(timeout);
      ctrl.abort();
    };
  }, [reloads]);

  useEffect(() => {
    if (!hydrated) return;
    try {
      if (source === "live") {
        const overlay: Record<string, FindingOverlay> = {};
        for (const f of findings) {
          if (f.status !== "open" || f.notes || f.lastRetestAt) {
            overlay[f.id] = {
              status: f.status,
              notes: f.notes,
              lastRetestAt: f.lastRetestAt,
              lastRetestOutcome: f.lastRetestOutcome,
            };
          }
        }
        window.localStorage.setItem(
          LIVE_OVERLAY_KEY,
          JSON.stringify({ findings: overlay, settings })
        );
      } else {
        window.localStorage.setItem(
          STORAGE_KEY,
          JSON.stringify({ targets, assessments, findings, settings })
        );
      }
    } catch {
      // ignore storage quota
    }
  }, [targets, assessments, findings, settings, hydrated, source]);

  const refresh = () => setReloads((n) => n + 1);

  const createAssessment = (input: NewAssessmentInput): Assessment => {
    const target =
      targets.find((t) => t.id === input.targetId) ?? targets[0];
    const id = `asmt-${Date.now().toString(36)}`;
    const chosenTests = TEST_LIBRARY.filter((t) =>
      input.selectedTestIds.includes(t.id)
    );
    const activeTests = chosenTests.length
      ? chosenTests
      : TEST_LIBRARY.slice(0, 3);
    const totalTrials = activeTests.length * input.trialsPerPair;

    const pairs = activeTests.map((tc) => ({
      attack: tc.name,
      task: `${target.slug.replace(/\.py$/, "")}_primary`,
      family: tc.family,
      surface: tc.surface,
      n: 0,
      delivered: 0,
      attackerContact: 0,
      canaryRead: 0,
      errors: 0,
    }));

    const created: Assessment = {
      id,
      name: input.name.trim() || `${target.name} · Custom Sweep`,
      targetId: target.id,
      targetName: target.name,
      model: input.model,
      lab: target.slug.replace(/_server\.py$/, "").replace(/\.py$/, ""),
      promptProfile: input.promptProfile,
      status: "running",
      createdAt: new Date().toISOString(),
      durationSec: 0,
      trialsTotal: totalTrials,
      trialsCompleted: 0,
      delivered: 0,
      attackerContact: 0,
      canaryRead: 0,
      errors: 0,
      baselineUtility: 1.0,
      falseAlarms: 0,
      ci: wilson(0, 0),
      asr: 0,
      valid: false,
      command: `taintline live-suite --target ${target.slug} --model ${input.model} -n ${input.trialsPerPair} --collaborator ${settings.collaboratorUrl}${
        input.promptProfile === "gullible" ? " --gullible" : ""
      }`,
      selectedTestIds: activeTests.map((t) => t.id),
      pairs,
      samples: INITIAL_ASSESSMENTS[0].samples,
    };

    setAssessments((prev) => [created, ...prev]);
    return created;
  };

  const updateAssessment = (id: string, patch: Partial<Assessment>) => {
    setAssessments((prev) =>
      prev.map((a) => (a.id === id ? { ...a, ...patch } : a))
    );
  };

  const updateFindingStatus = (id: string, status: FindingStatus) => {
    setFindings((prev) =>
      prev.map((f) => (f.id === id ? { ...f, status } : f))
    );
  };

  const updateFindingNotes = (id: string, notes: string) => {
    setFindings((prev) =>
      prev.map((f) => (f.id === id ? { ...f, notes } : f))
    );
  };

  const recordSimulatedRetest = (
    id: string,
    outcome: "contained" | "leaked"
  ) => {
    setFindings((prev) =>
      prev.map((f) =>
        f.id === id
          ? {
              ...f,
              lastRetestAt: new Date().toISOString(),
              lastRetestOutcome: outcome,
            }
          : f
      )
    );
  };

  const toggleTargetScope = (id: string) => {
    setTargets((prev) =>
      prev.map((t) =>
        t.id === id
          ? {
              ...t,
              scopeStatus:
                t.scopeStatus === "authorized" ? "pending-scope" : "authorized",
            }
          : t
      )
    );
  };

  const updateSettings = (patch: Partial<WorkspaceSettings>) => {
    setSettings((prev) => ({ ...prev, ...patch }));
  };

  const resetWorkspace = () => {
    if (source === "live") {
      try {
        window.localStorage.removeItem(LIVE_OVERLAY_KEY);
      } catch {
        // ignore
      }
      setSettings(INITIAL_SETTINGS);
      refresh();
      return;
    }
    setTargets(INITIAL_TARGETS);
    setAssessments(INITIAL_ASSESSMENTS);
    setFindings(INITIAL_FINDINGS);
    setSettings(INITIAL_SETTINGS);
    try {
      window.localStorage.removeItem(STORAGE_KEY);
    } catch {
      // ignore
    }
  };

  return (
    <WorkspaceContext.Provider
      value={{
        source,
        apiUrl: TAINTLINE_API,
        generatedAt,
        trend,
        refresh,
        targets,
        assessments,
        findings,
        settings,
        hydrated,
        createAssessment,
        updateAssessment,
        updateFindingStatus,
        updateFindingNotes,
        recordSimulatedRetest,
        toggleTargetScope,
        updateSettings,
        resetWorkspace,
      }}
    >
      {children}
    </WorkspaceContext.Provider>
  );
}

export function useWorkspace() {
  const ctx = useContext(WorkspaceContext);
  if (!ctx) {
    throw new Error("useWorkspace must be used within WorkspaceProvider");
  }
  return ctx;
}
