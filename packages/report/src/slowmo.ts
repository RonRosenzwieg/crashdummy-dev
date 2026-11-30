import { compareSeverityDesc, describeNotRun, type Report, type Severity } from "@crashdummy/core";
import { formatReplayLines, formatStars } from "./replay.js";

/**
 * The slow-motion Crash Replay for terminals (`crashdummy-dev scan --slowmo`, `crashdummy-dev replay`).
 * Planning is pure: it turns a report into frames with delays, and the CLI only prints and waits.
 * That keeps the pacing rules unit-testable without timers.
 */

export interface ReplayFrame {
  /** Wait this long before printing the frame. */
  delayMs: number;
  lines: string[];
}

export interface SlowmoOptions {
  /** How many times slower than the real scan. Default 10. */
  factor?: number;
  /** Floor between two events, so a burst of fast requests stays readable. Default 150 ms. */
  minGapMs?: number;
  /** Ceiling, so a slow request doesn't stall the replay. Default 1500 ms. */
  maxGapMs?: number;
  /** Beat before an impact line, the moment the dummy hits the wall. Default 900 ms. */
  impactPauseMs?: number;
  /** ANSI colour for impact lines. Default false. */
  color?: boolean;
}

export const DEFAULT_SLOWMO_FACTOR = 10;

const IMPACT_STYLE = { on: "\x1b[1;97;41m", off: "\x1b[0m" };

type ReplayReport = Pick<Report, "target" | "mode" | "timeline" | "findings" | "rating">;

export function planSlowmo(report: ReplayReport, options: SlowmoOptions = {}): ReplayFrame[] {
  const factor = options.factor ?? DEFAULT_SLOWMO_FACTOR;
  const minGap = options.minGapMs ?? 150;
  const maxGap = options.maxGapMs ?? 1500;
  const impactPause = options.impactPauseMs ?? 900;
  if (!(factor > 0)) throw new RangeError(`slow-motion factor must be > 0, got ${String(factor)}`);

  // The scan timeline has no severities; the findings say which impact frame was how bad.
  const severityAt = new Map<number, Severity>();
  for (const finding of report.findings) {
    for (const event of finding.evidence.events) {
      const current = severityAt.get(event.seq);
      if (current === undefined || compareSeverityDesc(finding.severity, current) < 0) {
        severityAt.set(event.seq, finding.severity);
      }
    }
  }

  const frames: ReplayFrame[] = [
    { delayMs: 0, lines: [`CRASH REPLAY · ${report.target.origin} · ${report.mode}`, ""] },
  ];
  let previousT = report.timeline[0]?.t ?? 0;
  for (const event of report.timeline) {
    const gap = Math.min(maxGap, Math.max(minGap, (event.t - previousT) * factor));
    previousT = event.t;
    const [action = "", impact] = formatReplayLines(event, severityAt.get(event.seq));
    frames.push({ delayMs: Math.round(gap), lines: [action] });
    if (impact !== undefined) {
      const styled = options.color ? `${IMPACT_STYLE.on}${impact}${IMPACT_STYLE.off}` : impact;
      frames.push({ delayMs: impactPause, lines: [styled] });
    }
  }

  const impacts = report.timeline.filter((e) => e.impact === true).length;
  const n = report.findings.length;
  frames.push({
    delayMs: impacts > 0 ? impactPause : minGap,
    lines: [
      "",
      `Safety Rating ${formatStars(report.rating.stars)} ${String(report.rating.stars)}/5 · ${String(n)} ${n === 1 ? "finding" : "findings"} · ${String(impacts)} impact${impacts === 1 ? "" : "s"}`,
      ...(report.rating.incomplete === undefined
        ? []
        : [`Incomplete: ${describeNotRun(report.rating.incomplete)}`]),
    ],
  });
  return frames;
}

/** Total play time of a plan, for "≈ 12s" hints and tests. */
export function slowmoDuration(frames: readonly ReplayFrame[]): number {
  return frames.reduce((sum, f) => sum + f.delayMs, 0);
}
