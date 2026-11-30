import { z } from "zod";
import { CheckId, Evidence } from "./evidence.js";
import { Builder, ChangeTarget, FindingId } from "./finding.js";
import { SafetyRating } from "./report.js";
import { Confidence, SEVERITIES, Severity } from "./severity.js";

/**
 * The agent-first deliverable (positioning §7): an ordered plan a coding agent (Claude Code,
 * Cursor, Lovable's agent) can execute on its own. Rendered to `crashdummy-fix-plan.md` and JSON,
 * and returned by the MCP tool `get_fix_plan`.
 */

export const FIX_PLAN_SCHEMA_VERSION = 1;
export const FIX_PLAN_KIND = "crashdummy.fix-plan";

/** How to re-run the crash test, for a shell and for an MCP client. */
export const RecrashInstruction = z
  .object({
    command: z.string().min(1),
    mcp: z
      .object({
        tool: z.literal("recrash"),
        arguments: z.object({ scanId: z.uuid(), only: z.array(CheckId).optional() }).strict(),
      })
      .strict(),
  })
  .strict();
export type RecrashInstruction = z.infer<typeof RecrashInstruction>;

export const FixPlanItem = z
  .object({
    /** 1-based position. Agents work through items in this order. */
    order: z.int().positive(),
    findingId: FindingId,
    checkId: CheckId,
    severity: Severity,
    confidence: Confidence,
    title: z.string().min(1),
    /** Why it matters, in plain English. */
    why: z.string().min(1),
    change: z
      .object({
        summary: z.string().min(1),
        targets: z.array(ChangeTarget),
      })
      .strict(),
    /** The exact prompt to give the agent or paste into the builder. */
    repairPrompt: z.string().min(1),
    /** Builder-specific variants, when the check provides them. */
    prompts: z.partialRecord(Builder, z.string().min(1)),
    verification: z
      .object({
        steps: z.array(z.string().min(1)).min(1),
        /** Re-runs only the check that found this item. */
        recrash: RecrashInstruction,
      })
      .strict(),
    /** The Crash Replay that proves the finding. */
    evidence: Evidence,
  })
  .strict();
export type FixPlanItem = z.infer<typeof FixPlanItem>;

export const FixPlan = z
  .object({
    schemaVersion: z.literal(FIX_PLAN_SCHEMA_VERSION),
    kind: z.literal(FIX_PLAN_KIND),
    scanId: z.uuid(),
    target: z.object({ origin: z.string() }).strict(),
    generatedAt: z.iso.datetime(),
    /** The builder the prompts were chosen for, if known. */
    builder: Builder.optional(),
    rating: SafetyRating,
    summary: z
      .object({
        total: z.int().nonnegative(),
        confirmed: z.int().nonnegative(),
        bySeverity: z.record(Severity, z.int().nonnegative()),
      })
      .strict(),
    /** Guardrails for the agent applying the plan. */
    instructions: z.array(z.string().min(1)).min(1),
    items: z.array(FixPlanItem),
    /** Re-runs the whole crash test once every item is done. */
    recrash: RecrashInstruction,
  })
  .strict()
  .refine((plan) => plan.items.every((item, i) => item.order === i + 1), {
    message: "items must be ordered 1..n",
    path: ["items"],
  })
  .refine((plan) => plan.summary.total === plan.items.length, {
    message: "summary.total must match items",
    path: ["summary", "total"],
  });
export type FixPlan = z.infer<typeof FixPlan>;

export function emptySeverityCounts(): Record<Severity, number> {
  return Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
}
