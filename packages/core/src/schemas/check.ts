import { z } from "zod";
import { CheckId } from "./evidence.js";
import { Mode } from "./scan-config.js";

/** The static, serializable part of a check. The `run` function lives on `Check` (runner). */
export const CheckMeta = z
  .object({
    id: CheckId,
    title: z.string().min(1).max(120),
    modes: z.array(Mode).min(1),
    /** Per-check request cap. Abuse probes declare 10 (DESIGN §2). */
    maxRequests: z.int().positive().optional(),
    /** Overrides the scan's per-check timeout. */
    timeoutMs: z.int().positive().optional(),
    /**
     * The check judges what recon collected (the bundle, the entry page). When recon couldn't
     * fetch some of it, the check's verdict is incomplete too, so a re-crash never calls its
     * absent findings fixed (PR #35 review).
     */
    readsRecon: z.boolean().optional(),
  })
  .strict();
export type CheckMeta = z.infer<typeof CheckMeta>;
