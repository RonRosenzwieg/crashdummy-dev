import { z } from "zod";
import { CheckId, Evidence } from "./evidence.js";
import { Confidence, Severity } from "./severity.js";

export const BUILDERS = ["lovable", "bolt", "replit", "cursor", "v0", "base44"] as const;
export const Builder = z.enum(BUILDERS);
export type Builder = z.infer<typeof Builder>;

/** Stable finding ID: `<checkId>:<12 hex>`, derived from the check and the location. */
export const FindingId = z
  .string()
  .regex(/^[a-z][a-z0-9-]*(\.[a-z0-9-]+)*:[0-9a-f]{12}$/, "expected <checkId>:<12 hex>");

export const CHANGE_TARGET_KINDS = [
  "table",
  "policy",
  "bucket",
  "function",
  "auth-config",
  "file",
  "route",
  "header",
  "secret",
  "env",
] as const;
export const ChangeTargetKind = z.enum(CHANGE_TARGET_KINDS);
export type ChangeTargetKind = z.infer<typeof ChangeTargetKind>;

/** Something an agent should change: a table, a policy, a file… with an optional hint. */
export const ChangeTarget = z
  .object({
    kind: ChangeTargetKind,
    /** e.g. `public.tasks`, `storage.objects`, `src/lib/admin.ts`, `SUPABASE_SERVICE_ROLE_KEY`. */
    name: z.string().min(1).max(200),
    hint: z.string().min(1).max(300).optional(),
  })
  .strict();
export type ChangeTarget = z.infer<typeof ChangeTarget>;

export const Fix = z
  .object({
    /** Builder-agnostic description of the fix. */
    generic: z.string().min(1),
    /** Exact repair prompts to paste back into the builder tool. */
    prompts: z.partialRecord(Builder, z.string().min(1)),
    /** What to change. Feeds the agent-actionable FixPlan. */
    changes: z.array(ChangeTarget),
    /** How to confirm the fix, beyond re-running the crash test. */
    verify: z.array(z.string().min(1).max(300)),
  })
  .strict();
export type Fix = z.infer<typeof Fix>;

export const Finding = z
  .object({
    id: FindingId,
    checkId: CheckId,
    severity: Severity,
    /** Only "confirmed" findings affect the Safety Rating. */
    confidence: Confidence,
    title: z.string().min(1).max(120),
    plainEnglish: z.string().min(1).max(600),
    /** What the finding is about, e.g. a table name or a path. Never user data. */
    location: z.string().max(200).optional(),
    evidence: Evidence,
    fix: Fix,
  })
  .strict()
  .refine((f) => f.id.startsWith(`${f.checkId}:`), {
    message: "finding id must start with its checkId",
    path: ["id"],
  })
  .refine((f) => f.evidence.events.some((e) => e.impact === true), {
    message: "evidence must contain an impact event",
    path: ["evidence", "events"],
  });
export type Finding = z.infer<typeof Finding>;
