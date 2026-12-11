import type { ReactNode } from "react";
import { createElement } from "react";

/**
 * Chart colours follow the entity, never the chart: "leak" is taint orange
 * everywhere, "sink contact" is blue everywhere. Pairs were checked with the
 * dataviz palette validator against the card surface (#FFFCF5):
 *   leak <-> contact   CVD dE 20.1, normal dE 26.3, both >= 3:1 vs surface
 *   baseline <-> leak  CVD dE 13.2, normal dE 19.7 (baseline is intentional
 *                      grey "context" for a before -> after comparison)
 * Contact also carries a dash so the two lines differ without colour.
 */
export const CHART = {
  leak: "#C2410C",
  contact: "#2563A8",
  baseline: "#8A8F86",
  single: "#2F5D4A",
  grid: "#DDD4C4",
  axis: "#5A625C",
  surface: "#FFFCF5",
  border: "#C4BBAB",
  text: "#17201B",
  textSecondary: "#5A625C",
  contactDash: "5 4",
} as const;

/** Short enough to feel responsive, long enough to show change. */
export const CHART_ANIMATION_MS = 400;

export const chartTooltipStyle = {
  backgroundColor: CHART.surface,
  borderColor: CHART.border,
  borderRadius: "6px",
  fontSize: "12px",
  color: CHART.text,
} as const;

/** Legend labels use text ink, not the series colour; the swatch carries identity. */
export function legendText(value: ReactNode) {
  return createElement("span", { style: { color: CHART.textSecondary } }, value);
}
