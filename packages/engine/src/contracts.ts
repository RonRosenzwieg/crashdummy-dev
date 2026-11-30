import {
  FormWaitMs,
  Authorization,
  Builder,
  CheckId,
  CheckRunStatus,
  FixPlan,
  Mode,
  SafetyRating,
  Severity,
} from "@crashdummy/core";
import { z } from "zod";
import { EngineErrorShape } from "./errors.js";

/**
 * Inputs and outputs of every engine operation. Surfaces publish these as-is: the MCP server
 * registers them as tool schemas, the CLI validates flags against them. `.describe()` texts are
 * written for coding agents, because they are what an agent reads in the tool definition.
 */

export const ScanState = z.enum(["running", "finished", "failed", "cancelled"]);
export type ScanState = z.infer<typeof ScanState>;

const ScanId = z.uuid().describe("The scanId returned by crash_test or recrash.");

export const ScanSummary = z
  .object({
    rating: SafetyRating,
    findings: z
      .object({
        total: z.int().nonnegative(),
        confirmed: z.int().nonnegative(),
        bySeverity: z.record(Severity, z.int().nonnegative()),
      })
      .strict(),
    checks: z.record(CheckRunStatus, z.int().nonnegative()),
    aborted: z.string().optional(),
  })
  .strict();
export type ScanSummary = z.infer<typeof ScanSummary>;

export const ScanPaths = z
  .object({
    dir: z.string(),
    report: z.string(),
    audit: z.string(),
    fixPlanMarkdown: z.string(),
    fixPlanJson: z.string(),
  })
  .strict();
export type ScanPaths = z.infer<typeof ScanPaths>;

// --- verify -----------------------------------------------------------------------------------

export const VerifyInitInput = z
  .object({ url: z.string().describe("The app's URL, e.g. https://myapp.lovable.app") })
  .strict();
export const VerifyInitOutput = z
  .object({
    origin: z.string(),
    token: z.string(),
    instructions: z.string().describe("Publish the token one of these ways, then call crash_test."),
  })
  .strict();

export type VerifyInitInput = z.input<typeof VerifyInitInput>;
export type VerifyInitOutput = z.infer<typeof VerifyInitOutput>;

export const VerifyCheckInput = VerifyInitInput;
export type VerifyCheckInput = VerifyInitInput;
export const VerifyCheckOutput = z
  .object({
    origin: z.string(),
    verified: z.literal(true),
    method: z.enum(["meta-tag", "well-known", "dns-txt"]),
  })
  .strict();
export type VerifyCheckOutput = z.infer<typeof VerifyCheckOutput>;

export const VerifyOwnershipInput = VerifyInitInput;
export type VerifyOwnershipInput = VerifyInitInput;
export const VerifyOwnershipOutput = z
  .object({
    origin: z.string(),
    verified: z.boolean(),
    method: z.enum(["meta-tag", "well-known", "dns-txt"]).optional(),
    token: z.string().optional().describe("Set when not verified yet: the token to publish."),
    instructions: z.string().optional().describe("Set when not verified yet: how to publish it."),
    next: z.string().describe("What to do next."),
  })
  .strict();
export type VerifyOwnershipOutput = z.infer<typeof VerifyOwnershipOutput>;

// --- crash_test -------------------------------------------------------------------------------

export const CrashTestInput = z
  .object({
    url: z
      .string()
      .describe("The app's URL. You may only crash-test apps you own; ownership is verified."),
    mode: Mode.default("passive").describe(
      "passive: what any stranger can see, no accounts. full: also sends Dummy A and Dummy B in (needs accountsFile and authorization).",
    ),
    accountsFile: z
      .string()
      .optional()
      .describe(
        'Path to a JSON file {"dummyA":{"email","password","markers"?,"shared"?:{"dummyB"?,"anyone"?}},"dummyB":{…}} with two test accounts. markers: text only Dummy A\'s private data has. shared: text of data Dummy A shares on purpose. full mode only.',
      ),
    authorization: Authorization.optional().describe(
      "The owner's signed authorization. full mode only.",
    ),
    builder: Builder.optional().describe("The tool that built the app, so repair prompts fit it."),
    only: z.array(CheckId).optional().describe("Run only these checks."),
    formWaitMs: FormWaitMs.optional().describe(
      "full mode: how long sign-in waits for the app's form to appear, in ms (1000–60000, clamped). Default 30000.",
    ),
    wait: z
      .boolean()
      .default(true)
      .describe("Wait for the scan to finish. If false, returns at once; poll get_status."),
  })
  .strict();
export type CrashTestInput = z.input<typeof CrashTestInput>;

export const CrashTestOutput = z
  .object({
    scanId: z.uuid(),
    state: ScanState,
    summary: ScanSummary.optional(),
    paths: ScanPaths,
    error: EngineErrorShape.optional(),
    next: z.string().describe("What to do next."),
  })
  .strict();
export type CrashTestOutput = z.infer<typeof CrashTestOutput>;

// --- findings diff (recrash) ------------------------------------------------------------------

export const FindingRef = z
  .object({ id: z.string(), checkId: z.string(), severity: Severity, title: z.string() })
  .strict();
export type FindingRef = z.infer<typeof FindingRef>;

/** One frame of a fix's proof, already redacted: who sent what, and what came back. */
export const ProofStep = z
  .object({
    actor: z.string(),
    /** "GET /rest/v1/tasks on https://…" or a step's verb ("inspects the bundle"). */
    what: z.string(),
    status: z.int().optional(),
    label: z.string(),
  })
  .strict();

/** A previous finding the re-crash re-verified as fixed, with the proof (issue #36). */
export const FixedRef = FindingRef.extend({
  proof: z
    .object({
      /** The run that observed it (the re-crash's scan). */
      scanId: z.uuid(),
      observed: z.string(),
      evidenceHash: z.string(),
      steps: z.array(ProofStep),
      /** More frames showed it than are listed here. */
      partial: z.literal(true).optional(),
    })
    .strict(),
}).strict();
export type FixedRef = z.infer<typeof FixedRef>;

export const FindingsDiff = z
  .object({
    /**
     * Re-verified as fixed (issue #36): the same check re-ran in this scan with its
     * preconditions met and positively observed the safe behavior (a `safe` ledger entry). Each
     * carries its proof: the scan, what was observed, and the redacted frames that show it.
     */
    fixed: z.array(FixedRef),
    /** Still reported. */
    remaining: z.array(FindingRef),
    /** Reported now, not before. */
    introduced: z.array(FindingRef),
    /**
     * In the previous scan, not seen in this one, but not re-verified: no positive observation
     * of the safe behavior (the leg didn't run, sign-in failed, the route was unreachable, the
     * answer couldn't be judged). Shown as "not seen in this run (not re-verified)".
     */
    unverified: z.array(FindingRef),
    ratingBefore: SafetyRating,
    ratingAfter: SafetyRating,
  })
  .strict();
export type FindingsDiff = z.infer<typeof FindingsDiff>;

// --- get_status -------------------------------------------------------------------------------

export const GetStatusInput = z.object({ scanId: ScanId }).strict();
export type GetStatusInput = z.input<typeof GetStatusInput>;
export const GetStatusOutput = z
  .object({
    scanId: z.uuid(),
    state: ScanState,
    target: z.string(),
    mode: Mode,
    startedAt: z.iso.datetime(),
    finishedAt: z.iso.datetime().optional(),
    progress: z
      .object({
        completed: z.int().nonnegative(),
        total: z.int().nonnegative(),
        current: z.string().optional(),
      })
      .strict(),
    summary: ScanSummary.optional(),
    error: EngineErrorShape.optional(),
    /** Set when this scan is a re-crash. */
    previousScanId: z.uuid().optional(),
    /** Set when this scan is a finished re-crash. */
    diff: FindingsDiff.optional(),
    next: z.string(),
  })
  .strict();
export type GetStatusOutput = z.infer<typeof GetStatusOutput>;

// --- get_fix_plan -----------------------------------------------------------------------------

export const GetFixPlanInput = z
  .object({
    scanId: ScanId,
    builder: Builder.optional().describe("Pick repair prompts for this builder."),
  })
  .strict();
export type GetFixPlanInput = z.input<typeof GetFixPlanInput>;

export const GetFixPlanOutput = z
  .object({
    scanId: z.uuid(),
    plan: FixPlan,
    markdown: z.string().describe("crashdummy-fix-plan.md: hand this to the coding agent."),
    paths: z.object({ markdown: z.string(), json: z.string() }).strict(),
  })
  .strict();
export type GetFixPlanOutput = z.infer<typeof GetFixPlanOutput>;

// --- recrash ----------------------------------------------------------------------------------

export const RecrashInput = z
  .object({
    scanId: ScanId.describe("The scan to repeat."),
    only: z
      .array(CheckId)
      .optional()
      .describe("Re-run only these checks (e.g. the one an item came from)."),
    wait: z.boolean().default(true),
  })
  .strict();
export type RecrashInput = z.input<typeof RecrashInput>;

export const RecrashOutput = CrashTestOutput.extend({
  previousScanId: z.uuid(),
  diff: FindingsDiff.optional(),
}).strict();
export type RecrashOutput = z.infer<typeof RecrashOutput>;
