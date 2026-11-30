import type { Finding } from "./schemas/finding.js";
import type { NotRun, SafetyRating } from "./schemas/report.js";
import type { Severity } from "./schemas/severity.js";

/** Each Scratch costs half a star, but Scratches together never cost more than one star. */
export const SCRATCH_STEP = 0.5;
export const MAX_SCRATCH_DEDUCTION = 1;

/**
 * Deterministic Safety Rating (DESIGN §3.2). Only `confirmed` findings count.
 *
 * Start at 5 stars. Then cap: any Totaled → 1, any Crash → 2, two or more Dents → 3, one Dent → 4.
 * Then each Scratch removes a half-step from the cap (one star at most), never going below 1.
 *
 * `notRun` lists checks that should have run but didn't. The stars stay what the tested part
 * earned, and the rating is marked incomplete so no renderer presents it as the whole picture.
 */
/** "authz.cross-account didn't run (needs Dummy A and Dummy B signed in …)" */
export function describeNotRun(notRun: readonly NotRun[]): string {
  return notRun
    .map((n) =>
      n.reason.startsWith("inconclusive: ")
        ? `${n.checkId} ran only in part (${n.reason.slice("inconclusive: ".length)})`
        : `${n.checkId} didn't run (${n.reason})`,
    )
    .join("; ");
}

export function computeSafetyRating(
  findings: readonly Pick<Finding, "severity" | "confidence">[],
  notRun: readonly NotRun[] = [],
): SafetyRating {
  const confirmed = findings.filter((f) => f.confidence === "confirmed");
  const count = (severity: Severity): number =>
    confirmed.filter((f) => f.severity === severity).length;

  let cap = 5;
  let cappedBy: Severity | null = null;
  if (count("totaled") > 0) {
    cap = 1;
    cappedBy = "totaled";
  } else if (count("crash") > 0) {
    cap = 2;
    cappedBy = "crash";
  } else if (count("dent") >= 2) {
    cap = 3;
    cappedBy = "dent";
  } else if (count("dent") === 1) {
    cap = 4;
    cappedBy = "dent";
  }

  const scratchDeduction = Math.min(count("scratch") * SCRATCH_STEP, MAX_SCRATCH_DEDUCTION);
  if (cappedBy === null && scratchDeduction > 0) cappedBy = "scratch";
  const stars = Math.max(1, cap - scratchDeduction);

  return {
    stars,
    cappedBy,
    confirmedFindings: confirmed.length,
    ...(notRun.length === 0 ? {} : { incomplete: [...notRun] }),
  };
}
