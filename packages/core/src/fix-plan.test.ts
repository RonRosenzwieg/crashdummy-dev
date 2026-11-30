import { CLI_COMMAND } from "./version.js";
import { describe, expect, it } from "vitest";
import { buildFixPlan } from "./fix-plan.js";
import { findingId } from "./hashing.js";
import { computeSafetyRating } from "./rating.js";
import { FixPlan } from "./schemas/fix-plan.js";
import type { Finding } from "./schemas/finding.js";
import type { Report } from "./schemas/report.js";
import { emptyStack } from "./schemas/stack.js";
import { makeFinding } from "./testing/index.js";

const SCAN_ID = "7f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b";

function report(findings: Finding[]): Report {
  return {
    schemaVersion: 1,
    engine: { name: "crashdummy", version: "0.0.0" },
    scanId: SCAN_ID,
    target: { url: "http://127.0.0.1:4101/", origin: "http://127.0.0.1:4101" },
    mode: "passive",
    ownership: { method: "well-known", verifiedAt: "2026-11-15T09:00:00.000Z" },
    startedAt: "2026-11-15T09:00:00.000Z",
    finishedAt: "2026-11-15T09:00:05.000Z",
    durationMs: 5000,
    stack: emptyStack(),
    checks: [],
    findings,
    timeline: [],
    rating: computeSafetyRating(findings),
    stats: { requests: 0, blocked: 0, budgetExhausted: false },
  };
}

const finding = (checkId: string, location: string, overrides: Partial<Finding> = {}) =>
  makeFinding({ checkId, location, id: findingId(checkId, location), ...overrides });

describe("buildFixPlan", () => {
  it("returns a valid empty plan for a clean report", () => {
    const plan = buildFixPlan(report([]));
    expect(FixPlan.safeParse(plan).success).toBe(true);
    expect(plan).toMatchObject({
      kind: "crashdummy.fix-plan",
      scanId: SCAN_ID,
      items: [],
      summary: {
        total: 0,
        confirmed: 0,
        bySeverity: { scratch: 0, dent: 0, crash: 0, totaled: 0 },
      },
      recrash: {
        command: `${CLI_COMMAND} recrash ${SCAN_ID}`,
        mcp: { tool: "recrash", arguments: { scanId: SCAN_ID } },
      },
      generatedAt: "2026-11-15T09:00:05.000Z",
    });
    expect(plan.instructions.length).toBeGreaterThan(0);
  });

  it("orders confirmed before likely, then most severe first, then by id", () => {
    const plan = buildFixPlan(
      report([
        finding("hygiene.headers", "/", { severity: "scratch" }),
        finding("supabase.rpc", "set_pro", { severity: "crash", confidence: "likely" }),
        finding("secrets.leaked-keys", "a.js", { severity: "totaled" }),
        finding("supabase.tables", "tasks", { severity: "totaled" }),
      ]),
    );
    expect(plan.items.map((i) => [i.order, i.checkId, i.severity, i.confidence])).toEqual([
      [1, "secrets.leaked-keys", "totaled", "confirmed"],
      [2, "supabase.tables", "totaled", "confirmed"],
      [3, "hygiene.headers", "scratch", "confirmed"],
      [4, "supabase.rpc", "crash", "likely"],
    ]);
    expect(plan.summary).toEqual({
      total: 4,
      confirmed: 3,
      bySeverity: { scratch: 1, dent: 0, crash: 1, totaled: 2 },
    });
  });

  it("carries what to change, why, the evidence and a per-check re-crash", () => {
    const f = finding("supabase.tables", "public.tasks", {
      severity: "totaled",
      plainEnglish: "Anyone can read every task.",
      fix: {
        generic: "Enable row-level security on public.tasks with an owner policy.",
        prompts: { lovable: "Enable RLS on the tasks table so users only see their own tasks." },
        changes: [{ kind: "table", name: "public.tasks", hint: "enable RLS" }],
        verify: ["As an anonymous visitor, GET /rest/v1/tasks returns 0 rows."],
      },
    });
    const [item] = buildFixPlan(report([f])).items;
    expect(item).toMatchObject({
      findingId: f.id,
      why: "Anyone can read every task.",
      change: {
        summary: f.fix.generic,
        targets: [{ kind: "table", name: "public.tasks", hint: "enable RLS" }],
      },
      repairPrompt: f.fix.generic,
      evidence: f.evidence,
      verification: {
        steps: [
          "As an anonymous visitor, GET /rest/v1/tasks returns 0 rows.",
          `Run \`${CLI_COMMAND} recrash ${SCAN_ID} --only supabase.tables\` and confirm finding ${f.id} is gone.`,
        ],
        recrash: {
          mcp: { tool: "recrash", arguments: { scanId: SCAN_ID, only: ["supabase.tables"] } },
        },
      },
    });
  });

  it("uses the builder's prompt when one exists, and the generic fix otherwise", () => {
    const withLovable = finding("x.a", "a", {
      fix: { generic: "generic", prompts: { lovable: "for lovable" }, changes: [], verify: [] },
    });
    const genericOnly = finding("x.b", "b", {
      fix: { generic: "generic only", prompts: {}, changes: [], verify: [] },
    });
    const plan = buildFixPlan(report([withLovable, genericOnly]), { builder: "lovable" });
    expect(plan.builder).toBe("lovable");
    expect(plan.items.map((i) => i.repairPrompt)).toEqual(["for lovable", "generic only"]);
  });

  it("is deterministic and honours a custom CLI prefix", () => {
    const r = report([finding("x.a", "a")]);
    expect(buildFixPlan(r)).toEqual(buildFixPlan(r));
    expect(buildFixPlan(r, { cli: "pnpm crashdummy" }).recrash.command).toBe(
      `pnpm crashdummy recrash ${SCAN_ID}`,
    );
  });

  it("schema rejects a plan whose items are out of order", () => {
    const plan = buildFixPlan(report([finding("x.a", "a"), finding("x.b", "b")]));
    const swapped = { ...plan, items: [plan.items[1], plan.items[0]] };
    expect(FixPlan.safeParse(swapped).success).toBe(false);
  });
});
