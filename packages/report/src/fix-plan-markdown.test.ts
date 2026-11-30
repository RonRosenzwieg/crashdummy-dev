import {
  CLI_COMMAND,
  buildFixPlan,
  computeSafetyRating,
  emptyStack,
  findingId,
  type Finding,
  type Report,
} from "@crashdummy/core";
import { makeEvent } from "@crashdummy/core/testing";
import { describe, expect, it } from "vitest";
import { renderFixPlanJson, renderFixPlanMarkdown } from "./fix-plan-markdown.js";

const SCAN_ID = "7f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b";
const SUPABASE = "http://127.0.0.1:54321";

/** A report shaped like the Crash Track "broken" fixture, for a realistic plan. */
function sampleReport(findings: Finding[]): Report {
  return {
    schemaVersion: 1,
    engine: { name: "crashdummy", version: "0.0.0" },
    scanId: SCAN_ID,
    target: { url: "http://127.0.0.1:4101/", origin: "http://127.0.0.1:4101" },
    mode: "passive",
    ownership: { method: "well-known", verifiedAt: "2026-11-16T09:00:00.000Z" },
    startedAt: "2026-11-16T09:00:00.000Z",
    finishedAt: "2026-11-16T09:00:04.000Z",
    durationMs: 4000,
    stack: emptyStack(),
    checks: [],
    findings,
    timeline: findings.flatMap((f) => f.evidence.events),
    rating: computeSafetyRating(findings),
    stats: { requests: 12, blocked: 0, budgetExhausted: false },
  };
}

const tasksReadable: Finding = {
  id: findingId("supabase.anon-readable-tables", "public.tasks"),
  checkId: "supabase.anon-readable-tables",
  severity: "totaled",
  confidence: "confirmed",
  title: "Anyone on the internet can read every task",
  plainEnglish:
    "The tasks table has no row-level security, so a stranger with your public key can read all 3 tasks, including who owns them.",
  location: "public.tasks",
  evidence: {
    events: [
      makeEvent({
        seq: 0,
        t: 0,
        checkId: "recon",
        action: { kind: "step", verb: "loads the app" },
        result: { ok: true },
        label: "loads the app",
      }),
      makeEvent({
        seq: 4,
        t: 212,
        checkId: "supabase.anon-readable-tables",
        action: {
          kind: "request",
          method: "HEAD",
          origin: SUPABASE,
          pathTemplate: "/rest/v1/tasks",
          params: { select: "*" },
        },
        result: { ok: true, status: 200, rowCount: 3 },
        label: "can read every task",
        impact: true,
      }),
    ],
  },
  fix: {
    generic:
      "Enable row-level security on public.tasks and add a policy so each user can only read their own rows (auth.uid() = user_id).",
    prompts: {
      lovable:
        "Enable Row Level Security on the tasks table. Add a SELECT policy so signed-in users only see tasks where user_id equals their own id. Don't change any other table.",
      cursor:
        "Write a Supabase migration: `alter table public.tasks enable row level security;` plus an owner-only select policy using auth.uid() = user_id.",
    },
    changes: [
      { kind: "table", name: "public.tasks", hint: "enable row level security" },
      { kind: "policy", name: "tasks: owner can read", hint: "using (auth.uid() = user_id)" },
    ],
    verify: [
      "As an anonymous visitor, HEAD /rest/v1/tasks with Prefer: count=exact reports 0 rows.",
    ],
  },
};

const headers: Finding = {
  id: findingId("hygiene.security-headers", "/"),
  checkId: "hygiene.security-headers",
  severity: "scratch",
  confidence: "confirmed",
  title: "Missing security headers",
  plainEnglish: "The app doesn't send Content-Security-Policy or X-Content-Type-Options.",
  location: "/",
  evidence: {
    events: [
      makeEvent({
        seq: 9,
        t: 1030,
        checkId: "hygiene.security-headers",
        result: {
          ok: true,
          status: 200,
          note: "missing: content-security-policy, x-content-type-options",
        },
        label: "gets the home page without security headers",
        impact: true,
      }),
    ],
  },
  fix: {
    generic: "Send Content-Security-Policy and X-Content-Type-Options: nosniff from your host.",
    prompts: {},
    changes: [
      { kind: "header", name: "Content-Security-Policy" },
      { kind: "header", name: "X-Content-Type-Options", hint: "nosniff" },
    ],
    verify: [],
  },
};

describe("renderFixPlanMarkdown", () => {
  it("renders the agent hand-off file (snapshot: review this file in the PR)", async () => {
    const plan = buildFixPlan(sampleReport([headers, tasksReadable]), { builder: "lovable" });
    await expect(renderFixPlanMarkdown(plan)).toMatchFileSnapshot(
      "__snapshots__/crashdummy-fix-plan.md",
    );
  });

  it("puts the agent rules and the re-crash command before the items", () => {
    const md = renderFixPlanMarkdown(buildFixPlan(sampleReport([tasksReadable])));
    const agent = md.indexOf("## For the coding agent");
    const recrash = md.indexOf(`${CLI_COMMAND} recrash ${SCAN_ID}\n`);
    const firstItem = md.indexOf("## 1. [TOTALED]");
    expect(agent).toBeGreaterThan(0);
    expect(agent).toBeLessThan(recrash);
    expect(recrash).toBeLessThan(firstItem);
  });

  it("renders a clean plan without items", async () => {
    const md = renderFixPlanMarkdown(buildFixPlan(sampleReport([])));
    await expect(md).toMatchFileSnapshot("__snapshots__/crashdummy-fix-plan.clean.md");
    expect(md).not.toContain("## Plan");
  });

  it("keeps a repair prompt containing backticks inside its code fence", () => {
    const sneaky: Finding = {
      ...tasksReadable,
      fix: {
        ...tasksReadable.fix,
        generic: "Run this:\n```sql\nalter table x enable row level security;\n```\nthen stop.",
      },
    };
    const md = renderFixPlanMarkdown(buildFixPlan(sampleReport([sneaky])));
    expect(md).toContain("````text\nRun this:\n```sql");
    expect(md).toContain("then stop.\n````");
  });

  it("escapes Markdown in titles so a finding can't inject structure", () => {
    const md = renderFixPlanMarkdown(
      buildFixPlan(sampleReport([{ ...headers, title: "Bad | title\n## injected <img src=x>" }])),
    );
    expect(md).toContain("Bad \\| title ## injected \\<img src=x\\>");
    expect(md).not.toMatch(/^## injected/m);
  });

  it("never contains more than what the plan holds: no bodies, no raw keys", () => {
    const md = renderFixPlanMarkdown(buildFixPlan(sampleReport([tasksReadable, headers])));
    expect(md).not.toMatch(/eyJ[\w-]+\.[\w-]+\.[\w-]+/);
    expect(md).not.toMatch(/@[\w-]+\.\w+/);
  });
});

describe("renderFixPlanJson", () => {
  it("round-trips through JSON", () => {
    const plan = buildFixPlan(sampleReport([tasksReadable]));
    expect(JSON.parse(renderFixPlanJson(plan))).toEqual(plan);
  });
});
