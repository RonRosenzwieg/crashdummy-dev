import { z } from "zod";
import { CheckId, ResponseHash, Timeline } from "./evidence.js";
import { Finding } from "./finding.js";
import { Mode } from "./scan-config.js";
import { Severity } from "./severity.js";
import { StackFingerprint } from "./stack.js";

export const OWNERSHIP_METHODS = ["meta-tag", "well-known", "dns-txt"] as const;
export const OwnershipMethod = z.enum(OWNERSHIP_METHODS);
export type OwnershipMethod = z.infer<typeof OwnershipMethod>;

export const CHECK_RUN_STATUSES = ["passed", "failed", "error", "timeout", "skipped"] as const;
export const CheckRunStatus = z.enum(CHECK_RUN_STATUSES);
export type CheckRunStatus = z.infer<typeof CheckRunStatus>;

export const CheckRun = z
  .object({
    checkId: CheckId,
    title: z.string(),
    status: CheckRunStatus,
    findings: z.int().nonnegative(),
    requests: z.int().nonnegative(),
    durationMs: z.number().nonnegative(),
    /** Error message for `error`/`timeout`, or the reason for `skipped`. */
    message: z.string().max(500).optional(),
    /**
     * Set when the check ran but couldn't judge some requests (5xx, 429, no response): its clean
     * verdict wasn't observed for those, so the rating is incomplete and a re-crash can't call a
     * finding fixed on it.
     */
    inconclusive: z.string().max(500).optional(),
  })
  .strict();
export type CheckRun = z.infer<typeof CheckRun>;

/**
 * One line of the evidence ledger (issue #36): what one run observed for one finding id. The
 * ledger is append-only (the engine appends each run's entries to `ledger.jsonl`) and monotonic
 * within a run: `found` always beats `safe` for the same id (`mergeLedger`).
 *
 * - `found`: the finding was proven in this run (its own evidence).
 * - `safe`: the same check re-ran with its preconditions met (the dummies signed in, Dummy A's
 *   own read worked, the route answered) and positively observed the safe behavior, e.g. a
 *   replay as Dummy B answered 403 or carried none of Dummy A's data. Only `safe` lets a
 *   re-crash call a previous finding fixed.
 * - `scope: "check"`: the observation covers the check's whole input (the full bundle searched
 *   for secrets), so it answers for any of that check's finding ids.
 */
export const LedgerEntry = z
  .object({
    findingId: z.string().min(1).max(200),
    checkId: CheckId,
    outcome: z.enum(["found", "safe"]),
    scope: z.literal("check").optional(),
    /** Hash of the observation (its timeline frames' actions and results), for tamper-evidence. */
    evidenceHash: ResponseHash,
    /** What was observed, in one redacted sentence: "signed out: 401; as Dummy B: 403". */
    observed: z.string().min(1).max(300),
    /** The timeline frames (`seq`) that show it, in this run's report. */
    events: z.array(z.int().nonnegative()).min(1).max(12),
    /** More frames showed it than are listed: the displayed proof is partial. */
    partial: z.literal(true).optional(),
    /**
     * The inputs it covers, as hashed keys (`inputKey`): the request shape, the RPC call with its
     * arguments, the storage object, the script. A re-crash calls a finding fixed only when the
     * safe entry covers every input the finding was proven on (PR #42 review).
     */
    inputs: z
      .array(z.string().regex(/^[0-9a-f]{16}$/))
      .max(1000)
      .optional(),
  })
  .strict();
export type LedgerEntry = z.infer<typeof LedgerEntry>;

export const SafetyRating = z
  .object({
    /** 1 to 5 in half steps. */
    stars: z.number().min(1).max(5).multipleOf(0.5),
    /** The highest confirmed severity that capped the rating, if any. */
    cappedBy: Severity.nullable(),
    confirmedFindings: z.int().nonnegative(),
    /**
     * Checks that should have run but didn't (an error, a timeout, a failed sign-in, a stopped
     * scan). Absent when everything ran. When present, the stars only count what was tested and
     * can be too high: renderers must say so (Lab #1: 4.5 stars while authz never ran).
     */
    incomplete: z
      .array(z.object({ checkId: CheckId, reason: z.string().max(500) }).strict())
      .min(1)
      .optional(),
  })
  .strict();
export type SafetyRating = z.infer<typeof SafetyRating>;
export type NotRun = NonNullable<SafetyRating["incomplete"]>[number];

export const REPORT_SCHEMA_VERSION = 1;

export const Report = z
  .object({
    schemaVersion: z.literal(REPORT_SCHEMA_VERSION),
    engine: z
      .object({
        name: z.string(),
        version: z.string(),
        /** The commit the engine was built from (DESIGN §3.10). Absent in older reports. */
        commit: z
          .string()
          .regex(/^[0-9a-f]{7,40}$/)
          .optional(),
        /** The engine ran with uncommitted changes. */
        dirty: z.literal(true).optional(),
      })
      .strict(),
    scanId: z.uuid(),
    target: z.object({ url: z.string(), origin: z.string() }).strict(),
    mode: Mode,
    ownership: z.object({ method: OwnershipMethod, verifiedAt: z.iso.datetime() }).strict(),
    startedAt: z.iso.datetime(),
    finishedAt: z.iso.datetime(),
    durationMs: z.number().nonnegative(),
    stack: StackFingerprint,
    checks: z.array(CheckRun),
    findings: z.array(Finding),
    /** Scan-wide Crash Replay. Findings carry their own slice in `evidence.events`. */
    timeline: Timeline,
    rating: SafetyRating,
    stats: z
      .object({
        requests: z.int().nonnegative(),
        blocked: z.int().nonnegative(),
        budgetExhausted: z.boolean(),
      })
      .strict(),
    /** Present when the kill switch or the scan timeout stopped the scan. */
    aborted: z.object({ reason: z.string() }).strict().optional(),
    /** This run's evidence ledger: one entry per finding id it found or re-verified (#36). */
    ledger: z.array(LedgerEntry).optional(),
  })
  .strict();
export type Report = z.infer<typeof Report>;
