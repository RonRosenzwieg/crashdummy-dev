import { z } from "zod";

export const BACKEND_KINDS = [
  "supabase",
  "firebase",
  "clerk",
  "stripe",
  "convex",
  "appwrite",
  "custom",
] as const;
export const BackendKind = z.enum(BACKEND_KINDS);
export type BackendKind = z.infer<typeof BackendKind>;

export const DetectedBackend = z
  .object({
    kind: BackendKind,
    /** Backend origin, when the bundle names one. */
    origin: z.string().optional(),
    projectRef: z.string().optional(),
    /** The public key, masked. The real key only lives in memory during the scan. */
    publicKeyMasked: z.string().optional(),
    /** Whether the scope guard admitted this backend (DESIGN §2.1, backend discovery rule). */
    inScope: z.boolean(),
    /** Where in the bundle it was found, e.g. `/assets/index-abc.js`. */
    foundIn: z.string(),
  })
  .strict();
export type DetectedBackend = z.infer<typeof DetectedBackend>;

export const AssetSummary = z
  .object({
    path: z.string().startsWith("/"),
    bytes: z.int().nonnegative(),
    sha256: z.string().regex(/^[0-9a-f]{64}$/),
  })
  .strict();
export type AssetSummary = z.infer<typeof AssetSummary>;

/** Serializable fingerprint of the target's stack. Contains no secrets. */
export const StackFingerprint = z
  .object({
    backends: z.array(DetectedBackend),
    technologies: z.array(z.string()),
    assets: z.array(AssetSummary),
    hints: z
      .object({
        tables: z.array(z.string()),
        buckets: z.array(z.string()),
        rpcs: z.array(z.string()),
      })
      .strict(),
  })
  .strict();
export type StackFingerprint = z.infer<typeof StackFingerprint>;

export function emptyStack(): StackFingerprint {
  return {
    backends: [],
    technologies: [],
    assets: [],
    hints: { tables: [], buckets: [], rpcs: [] },
  };
}
