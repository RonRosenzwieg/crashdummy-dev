import { z } from "zod";

/**
 * Crash-test severities, lowest to highest. See DESIGN §3.2.
 * - scratch: hygiene issues
 * - dent: abuse vectors, weak auth flows
 * - crash: privilege escalation, public private files, payment bypass
 * - totaled: anyone can read or modify other users' data, or a privileged secret leaked
 */
export const SEVERITIES = ["scratch", "dent", "crash", "totaled"] as const;
export const Severity = z.enum(SEVERITIES);
export type Severity = z.infer<typeof Severity>;

export const SEVERITY_LABELS: Readonly<Record<Severity, string>> = {
  scratch: "Scratch",
  dent: "Dent",
  crash: "Crash",
  totaled: "Totaled",
};

/** Numeric rank: scratch = 0 … totaled = 3. */
export function severityRank(severity: Severity): number {
  return SEVERITIES.indexOf(severity);
}

/** Sort comparator: most severe first. */
export function compareSeverityDesc(a: Severity, b: Severity): number {
  return severityRank(b) - severityRank(a);
}

export const CONFIDENCES = ["confirmed", "likely"] as const;
export const Confidence = z.enum(CONFIDENCES);
export type Confidence = z.infer<typeof Confidence>;
