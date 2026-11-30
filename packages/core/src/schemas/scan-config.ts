import { z } from "zod";
import { CheckId } from "./evidence.js";

export const MODES = ["passive", "full"] as const;
export const Mode = z.enum(MODES);
export type Mode = z.infer<typeof Mode>;

const MarkerText = z.string().trim().min(4).max(200);

/**
 * Data Dummy A shares on purpose (DESIGN §3.1.2), named by text it contains, e.g. the title of a
 * task shared with Dummy B. Related rows and files are found from the records with that text.
 */
export const Shared = z
  .object({
    /** Shared with Dummy B (e.g. a task shared by email). */
    dummyB: z.array(MarkerText).max(10).optional(),
    /** Public on purpose: anyone may see it, signed in or not (e.g. a public link). */
    anyone: z.array(MarkerText).max(10).optional(),
  })
  .strict();
export type Shared = z.infer<typeof Shared>;

export const Credentials = z
  .object({
    email: z.email(),
    password: z.string().min(1),
    /**
     * Strings that only this dummy's data contains, e.g. the title of a task created as Dummy A.
     * The authz check needs them to prove a leak when a response doesn't include the owner's ID
     * or email (DESIGN §3.1.1). Used in memory only; never written to a report.
     */
    markers: z.array(MarkerText).max(10).optional(),
    /** Dummy A only: what it shares on purpose, so the authz check doesn't call it a leak. */
    shared: Shared.optional(),
  })
  .strict();
export type Credentials = z.infer<typeof Credentials>;

/** The two test accounts for `full` mode. Dummy B tries to reach Dummy A's data. */
export const Accounts = z
  .object({
    dummyA: Credentials,
    dummyB: Credentials,
  })
  .strict()
  .refine((a) => a.dummyB.shared === undefined, {
    message: "only Dummy A shares data; remove shared from Dummy B",
    path: ["dummyB", "shared"],
  })
  .refine(
    (a) => {
      // A text can't be both private (a marker) and shared: the verdict would contradict itself.
      const shared = [...(a.dummyA.shared?.dummyB ?? []), ...(a.dummyA.shared?.anyone ?? [])];
      return !(a.dummyA.markers ?? []).some((m) =>
        shared.some(
          (s) =>
            s.toLowerCase().includes(m.toLowerCase()) || m.toLowerCase().includes(s.toLowerCase()),
        ),
      );
    },
    { message: "a marker can't also be shared: markers name private data", path: ["dummyA"] },
  )
  .refine((a) => a.dummyA.email.toLowerCase() !== a.dummyB.email.toLowerCase(), {
    message: "Dummy A and Dummy B must be different accounts",
    path: ["dummyB", "email"],
  });
export type Accounts = z.infer<typeof Accounts>;

/** The owner's signed authorization for `full` mode (writes on test-account rows). */
export const Authorization = z
  .object({
    origin: z.url({ protocol: /^https?$/ }),
    signedBy: z.string().min(1),
    signedAt: z.iso.datetime(),
    statement: z.string().min(1),
  })
  .strict();
export type Authorization = z.infer<typeof Authorization>;

/** Hard ceilings. A config can lower the defaults, never exceed these. */
export const BUDGET_LIMITS = {
  requestsPerSecond: 20,
  maxRequests: 5_000,
  checkTimeoutMs: 5 * 60_000,
  scanTimeoutMs: 30 * 60_000,
} as const;

/** Bounds for the sign-in form wait: never off, never past the per-dummy sign-in limit (60 s). */
export const FORM_WAIT_LIMITS = { minMs: 1_000, maxMs: 60_000 } as const;

/**
 * The one rule for `formWaitMs`, used by the config, the CLI, MCP and the browser provider
 * (PR #41 review): 0, a negative number or NaN is rejected (Playwright reads 0 as "no timeout");
 * anything else is clamped to 1–60 s.
 */
export function normalizeFormWaitMs(value: number): number {
  if (!Number.isFinite(value) || value <= 0) {
    throw new RangeError(
      `formWaitMs must be a positive number of milliseconds, got ${String(value)}`,
    );
  }
  return Math.min(FORM_WAIT_LIMITS.maxMs, Math.max(FORM_WAIT_LIMITS.minMs, Math.round(value)));
}

/** `formWaitMs` as a schema: `normalizeFormWaitMs`, so every surface takes the same values. */
export const FormWaitMs = z
  .number()
  .refine((v) => Number.isFinite(v) && v > 0, "must be a positive number of milliseconds")
  .transform(normalizeFormWaitMs);

export const BudgetConfig = z
  .object({
    requestsPerSecond: z.number().positive().max(BUDGET_LIMITS.requestsPerSecond).default(5),
    maxRequests: z.int().positive().max(BUDGET_LIMITS.maxRequests).default(500),
    checkTimeoutMs: z.int().positive().max(BUDGET_LIMITS.checkTimeoutMs).default(30_000),
    /**
     * How long sign-in waits for the app's form to appear. Unset: the provider's default (30 s).
     * Client-rendered apps paced at a human rate can take well over 10 s (Lab #2, Base44).
     */
    formWaitMs: FormWaitMs.optional(),
    scanTimeoutMs: z
      .int()
      .positive()
      .max(BUDGET_LIMITS.scanTimeoutMs)
      .default(10 * 60_000),
  })
  .strict();
export type BudgetConfig = z.infer<typeof BudgetConfig>;

export const ScanConfig = z
  .object({
    target: z.url({ protocol: /^https?$/ }),
    mode: Mode,
    accounts: Accounts.optional(),
    authorization: Authorization.optional(),
    budget: BudgetConfig.prefault({}),
    checks: z
      .object({
        include: z.array(CheckId).optional(),
        exclude: z.array(CheckId).optional(),
      })
      .strict()
      .prefault({}),
  })
  .strict();
export type ScanConfig = z.infer<typeof ScanConfig>;
export type ScanConfigInput = z.input<typeof ScanConfig>;
