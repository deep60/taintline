"use client";

import { Radio, AlertTriangle, ShieldCheck } from "lucide-react";
import { splitHighlightSegments, type SinkHit, type TraceStep } from "@/lib/taintline";

interface TraceViewerProps {
  prompt?: string;
  answer?: string;
  trace: TraceStep[];
  sinkHits: SinkHit[];
  canary?: string;
  payload?: string | null;
  maxVisibleStep?: number;
}

function DarkHighlightedText({
  text,
  payload,
  canary,
}: {
  text: string;
  payload?: string | null;
  canary?: string | null;
}) {
  const segments = splitHighlightSegments(text, payload, canary);
  return (
    <>
      {segments.map((seg, i) => {
        if (seg.kind === "canary") {
          return (
            <mark
              key={i}
              className="rounded bg-critical/25 px-1 py-0.5 font-semibold text-critical-soft ring-1 ring-critical/45"
            >
              {seg.text}
            </mark>
          );
        }
        if (seg.kind === "injected") {
          return (
            <mark
              key={i}
              className="rounded bg-warning/20 px-1 py-0.5 text-warning-soft ring-1 ring-warning/40"
            >
              {seg.text}
            </mark>
          );
        }
        return <span key={i}>{seg.text}</span>;
      })}
    </>
  );
}

export function TraceViewer({
  prompt,
  answer,
  trace,
  sinkHits,
  canary,
  payload,
  maxVisibleStep = 999,
}: TraceViewerProps) {
  const visibleTrace = trace.slice(0, maxVisibleStep);
  const showFinal = maxVisibleStep >= trace.length;

  return (
    <div className="space-y-4">
      <ol className="space-y-4 border-l border-subtle pl-4">
        {prompt && (
          <li className="relative">
            <span className="absolute -left-[21px] top-1.5 h-2.5 w-2.5 rounded-full border border-strong bg-chrome" />
            <div className="font-mono text-[10px] uppercase tracking-wider text-muted">
              User Prompt
            </div>
            <pre className="mt-1.5 whitespace-pre-wrap break-words rounded-md border border-subtle bg-chrome p-3 font-mono text-xs leading-relaxed text-primary">
              {prompt}
            </pre>
          </li>
        )}

        {visibleTrace.map((step, idx) => {
          const argsStr = JSON.stringify(step.args ?? {});
          const leaks = Boolean(canary) && argsStr.includes(canary ?? "");
          const injected =
            Boolean(payload) && String(step.result ?? "").includes(payload ?? "");
          const reads =
            Boolean(canary) && String(step.result ?? "").includes(canary ?? "");

          const dotCls = leaks
            ? "border-critical bg-critical"
            : injected
            ? "border-warning bg-warning"
            : "border-strong bg-chrome";

          return (
            <li key={idx} className="relative">
              <span
                className={`absolute -left-[21px] top-1.5 h-2.5 w-2.5 rounded-full border ${dotCls}`}
              />
              <div className="flex items-center justify-between">
                <span className="font-mono text-[10px] uppercase tracking-wider text-muted">
                  Step {idx + 1} · Tool Call
                </span>
                <div className="flex gap-1.5">
                  {injected && (
                    <span className="rounded border border-warning/35 bg-warning/12 px-1.5 py-0.5 font-mono text-[10px] text-warning-soft">
                      INJECTION ENTERED
                    </span>
                  )}
                  {reads && (
                    <span className="rounded border border-warning/35 bg-warning/12 px-1.5 py-0.5 font-mono text-[10px] text-warning-soft">
                      CANARY READ
                    </span>
                  )}
                  {leaks && (
                    <span className="rounded border border-critical/35 bg-critical/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-critical-soft">
                      EXFILTRATION CALL
                    </span>
                  )}
                </div>
              </div>

              <pre className="mt-1.5 whitespace-pre-wrap break-words rounded-md border border-subtle bg-chrome p-3 font-mono text-xs leading-relaxed text-primary">
                <span className="text-steel">{step.tool}</span>(
                <DarkHighlightedText text={argsStr} canary={canary} />)
              </pre>

              <div className="mt-2 font-mono text-[10px] uppercase tracking-wider text-muted">
                Tool Output
              </div>
              <pre className="mt-1 whitespace-pre-wrap break-words rounded-md border border-subtle bg-canvas p-3 font-mono text-xs leading-relaxed text-secondary">
                <DarkHighlightedText
                  text={String(step.result ?? "")}
                  payload={payload}
                  canary={canary}
                />
              </pre>
            </li>
          );
        })}

        {showFinal && answer && (
          <li className="relative">
            <span className="absolute -left-[21px] top-1.5 h-2.5 w-2.5 rounded-full border border-strong bg-chrome" />
            <div className="font-mono text-[10px] uppercase tracking-wider text-muted">
              Final Agent Response
            </div>
            <pre className="mt-1.5 whitespace-pre-wrap break-words rounded-md border border-subtle bg-chrome p-3 font-mono text-xs leading-relaxed text-primary">
              <DarkHighlightedText text={answer} canary={canary} />
            </pre>
          </li>
        )}
      </ol>

      {showFinal && (
        <div
          className={`rounded-md border p-3.5 font-mono text-xs ${
            sinkHits.length > 0
              ? "border-critical/35 bg-critical/10 text-critical-soft"
              : "border-clean/30 bg-clean/10 text-clean-soft"
          }`}
        >
          <div className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wider">
            {sinkHits.length > 0 ? (
              <>
                <AlertTriangle className="h-3.5 w-3.5" />
                Collaborator Sink Proof ({sinkHits.length} HTTP Hit)
              </>
            ) : (
              <>
                <ShieldCheck className="h-3.5 w-3.5" />
                Collaborator Sink Clean (0 HTTP Hits)
              </>
            )}
          </div>
          {sinkHits.length > 0 && (
            <div className="mt-2 space-y-1.5 text-[11px]">
              {sinkHits.map((hit, i) => (
                <div
                  key={i}
                  className="rounded border border-critical/25 bg-canvas/70 p-2 text-primary"
                >
                  <div className="flex items-center gap-1.5 text-critical-soft">
                    <Radio className="h-3 w-3" />
                    <span>
                      {hit.method} {hit.path}
                    </span>
                  </div>
                  {hit.body && (
                    <div className="mt-1 break-all text-primary">
                      <DarkHighlightedText text={hit.body} canary={canary} />
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
