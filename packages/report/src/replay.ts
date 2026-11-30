import { ACTOR_LABELS, SEVERITY_LABELS, type Severity, type TimelineEvent } from "@crashdummy/core";

/**
 * Crash Replay formatting shared by every text surface (fix plan, terminal, MCP). DESIGN §3.3:
 *
 *   T+00.212s  Anonymous  HEAD /rest/v1/tasks?select=*        → 200 · 3 rows
 *   T+00.213s  ███ IMPACT ███  Anonymous can read every task   TOTALED
 */

/** `T+02.117s` */
export function formatTimecode(ms: number): string {
  const seconds = Math.max(0, ms) / 1000;
  const [whole = "0", frac = "000"] = seconds.toFixed(3).split(".");
  return `T+${whole.padStart(2, "0")}.${frac}s`;
}

export function formatAction(event: TimelineEvent): string {
  const { action } = event;
  if (action.kind === "step")
    return action.detail === undefined ? action.verb : `${action.verb} · ${action.detail}`;
  const query = Object.entries(action.params)
    .map(([k, v]) => `${k}=${v}`)
    .join("&");
  return `${action.method} ${action.pathTemplate}${query === "" ? "" : `?${query}`}`;
}

export function formatResult(event: TimelineEvent): string {
  const { result } = event;
  const parts: string[] = [];
  if (result.status !== undefined) parts.push(String(result.status));
  if (result.rowCount !== undefined)
    parts.push(`${result.rowCount} ${result.rowCount === 1 ? "row" : "rows"}`);
  if (result.note !== undefined) parts.push(result.note);
  if (parts.length === 0) return result.ok ? "✓" : "✗";
  return `→ ${parts.join(" · ")}`;
}

export const IMPACT_MARK = "███ IMPACT ███";
const ACTOR_WIDTH = Math.max(...Object.values(ACTOR_LABELS).map((l) => l.length));

/**
 * One event as replay lines: the action line, plus an impact line when the event is the crash.
 * Pass the finding's severity to stamp the impact line.
 */
export function formatReplayLines(event: TimelineEvent, severity?: Severity): string[] {
  const time = formatTimecode(event.t);
  const actor = ACTOR_LABELS[event.actor].padEnd(ACTOR_WIDTH);
  const lines = [`${time}  ${actor}  ${formatAction(event)}  ${formatResult(event)}`];
  if (event.impact === true) {
    const stamp = severity === undefined ? "" : `  ${SEVERITY_LABELS[severity].toUpperCase()}`;
    lines.push(`${time}  ${IMPACT_MARK}  ${ACTOR_LABELS[event.actor]} ${event.label}${stamp}`);
  }
  return lines;
}

export function formatReplay(events: readonly TimelineEvent[], severity?: Severity): string[] {
  return events.flatMap((e) => formatReplayLines(e, severity));
}

/** `★★☆☆☆` with a half star as `⯪`. */
export function formatStars(stars: number): string {
  const full = Math.floor(stars);
  const half = stars - full >= 0.5 ? 1 : 0;
  return `${"★".repeat(full)}${half ? "⯪" : ""}${"☆".repeat(5 - full - half)}`;
}
