import { describe, expect, it } from "vitest";
import type { Check, CheckContext, Recon, SessionProvider } from "./check.js";
import { inputKey, ledgerEntry, MAX_LEDGER_INPUTS } from "./evidence-merge.js";
import { findingId } from "./hashing.js";
import { MemoryAuditSink } from "./safety/audit.js";
import { BudgetExceededError } from "./safety/budget.js";
import { ConsentRequiredError } from "./safety/consent.js";
import {
  OwnershipNotVerifiedError,
  VERIFICATION_TTL_MS,
  type VerifiedTarget,
} from "./safety/ownership.js";
import { Report } from "./schemas/report.js";
import { parseTarget } from "./schemas/target.js";
import type { Finding } from "./schemas/finding.js";
import { FakeClock, fakeTransport, makeEvent, makeFinding, verifiedFor } from "./testing/index.js";
import { runScan, type ScanProgress } from "./runner.js";

const APP = "http://127.0.0.1:4101";
const BACKEND = "http://127.0.0.1:54321";

function check(
  id: string,
  run: (ctx: CheckContext) => Promise<Finding[]>,
  extra: Partial<Check> = {},
): Check {
  return {
    id,
    title: `Check ${id}`,
    modes: ["passive", "full"],
    appliesTo: () => true,
    run,
    ...extra,
  };
}

/** A finding whose evidence is a real timeline event recorded through ctx. */
async function findingFrom(
  ctx: CheckContext,
  location: string,
  severity: Finding["severity"] = "dent",
): Promise<Finding> {
  const res = await ctx.http.request({ url: `${APP}/${location}` });
  const event = ctx.timeline.request("anonymous", res, {
    label: `reads ${location}`,
    impact: true,
  });
  return makeFinding({
    checkId: ctx.timeline.checkId,
    id: findingId(ctx.timeline.checkId, location),
    location,
    severity,
    evidence: { events: [event] },
  });
}

const okTransport = () =>
  fakeTransport({
    [`GET ${APP}/`]: { status: 200, body: "<html></html>" },
    [`GET ${APP}/a`]: { status: 200, body: "a" },
    [`GET ${APP}/b`]: { status: 200, body: "b" },
    [`GET ${BACKEND}/rest/v1/`]: { status: 200, body: "{}" },
  });

async function scan(
  options: Partial<Parameters<typeof runScan>[2]> & {
    verified?: VerifiedTarget;
    config?: object;
  } = {},
) {
  const clock = options.clock ?? new FakeClock();
  const verified = options.verified ?? (await verifiedFor(APP, clock));
  return runScan(
    verified,
    { target: APP, mode: "passive", ...options.config },
    { checks: [], clock, transport: okTransport(), ...options },
  );
}

describe("runScan: gates", () => {
  it("refuses a forged verification before sending any request", async () => {
    const transport = okTransport();
    const forged = {
      target: parseTarget(APP),
      method: "well-known",
      verifiedAt: new Date().toISOString(),
    } as const;
    await expect(
      scan({ verified: forged, transport, checks: [check("x.probe", () => Promise.resolve([]))] }),
    ).rejects.toThrow(OwnershipNotVerifiedError);
    expect(transport.calls).toEqual([]);
  });

  it("refuses a target other than the verified one", async () => {
    await expect(scan({ config: { target: "http://127.0.0.1:4102" } })).rejects.toThrow(
      /verified for http:\/\/127.0.0.1:4101/,
    );
  });

  it("refuses an expired verification", async () => {
    const clock = new FakeClock();
    const verified = await verifiedFor(APP, clock);
    clock.advance(VERIFICATION_TTL_MS + 1);
    await expect(scan({ clock, verified })).rejects.toThrow(/expired/);
  });

  it("refuses full mode without Dummy A, Dummy B and an authorization, before sending any request", async () => {
    const transport = okTransport();
    await expect(scan({ transport, config: { mode: "full" } })).rejects.toThrow(
      ConsentRequiredError,
    );
    expect(transport.calls).toEqual([]);
  });

  it("refuses duplicate or reserved check ids", async () => {
    const noop = () => Promise.resolve([]);
    await expect(scan({ checks: [check("x.a", noop), check("x.a", noop)] })).rejects.toThrow(
      /duplicate/,
    );
    await expect(scan({ checks: [check("recon", noop)] })).rejects.toThrow(/reserved/);
  });
});

describe("runScan: report", () => {
  it("produces a valid, empty report when there is nothing to run", async () => {
    const report = await scan();
    expect(Report.safeParse(report).success).toBe(true);
    expect(report).toMatchObject({
      mode: "passive",
      target: { origin: APP },
      ownership: { method: "well-known" },
      findings: [],
      checks: [],
      timeline: [],
      rating: { stars: 5, cappedBy: null, confirmedFindings: 0 },
      stats: { requests: 0, blocked: 0, budgetExhausted: false },
    });
    expect(report.aborted).toBeUndefined();
  });

  it("stamps the engine build into the report, commit and dirty flag included", async () => {
    const build = {
      name: "crashdummy",
      version: "0.0.0",
      commit: "3f2a9c1b7d4e",
      dirty: true as const,
    };
    const report = await scan({ build });
    expect(report.engine).toEqual(build);
    expect(Report.safeParse(report).success).toBe(true);
    // Without one injected, the engine resolves its own (this checkout has a commit).
    expect((await scan()).engine.commit).toMatch(/^[0-9a-f]{12}$/);
  });

  it("collects findings, their timeline events and the rating", async () => {
    const report = await scan({
      checks: [
        check("x.leaky", async (ctx) => [await findingFrom(ctx, "a", "crash")]),
        check("x.clean", () => Promise.resolve([])),
      ],
    });

    expect(report.checks.map((c) => [c.checkId, c.status, c.findings, c.requests])).toEqual([
      ["x.leaky", "failed", 1, 1],
      ["x.clean", "passed", 0, 0],
    ]);
    expect(report.findings).toHaveLength(1);
    expect(report.timeline).toEqual(report.findings[0]?.evidence.events);
    expect(report.rating).toMatchObject({ stars: 2, cappedBy: "crash" });
  });

  it("sorts findings most severe first and dedupes by id", async () => {
    const report = await scan({
      checks: [
        check("x.multi", async (ctx) => [
          await findingFrom(ctx, "a", "dent"),
          await findingFrom(ctx, "b", "totaled"),
          await findingFrom(ctx, "a", "dent"),
        ]),
      ],
    });
    expect(report.findings.map((f) => [f.location, f.severity])).toEqual([
      ["b", "totaled"],
      ["a", "dent"],
    ]);
  });

  it("writes every request to the audit sinks with its check id", async () => {
    const sink = new MemoryAuditSink();
    const report = await scan({
      auditSinks: [sink],
      checks: [check("x.leaky", async (ctx) => [await findingFrom(ctx, "a")])],
    });
    expect(sink.entries).toMatchObject([
      { scanId: report.scanId, checkId: "x.leaky", url: `${APP}/a`, outcome: "sent", status: 200 },
    ]);
  });

  it("emits progress for status surfaces", async () => {
    const progress: ScanProgress["type"][] = [];
    await scan({
      onProgress: (p) => progress.push(p.type),
      checks: [check("x.leaky", async (ctx) => [await findingFrom(ctx, "a")])],
    });
    expect(progress).toEqual(["started", "check-started", "event", "check-finished", "finished"]);
  });
});

describe("runScan: isolation", () => {
  it("records a throwing check as an error and keeps going", async () => {
    const report = await scan({
      checks: [
        check("x.boom", () => Promise.reject(new Error("kaboom"))),
        check("x.next", () => Promise.resolve([])),
      ],
    });
    expect(report.checks.map((c) => [c.checkId, c.status, c.message])).toEqual([
      ["x.boom", "error", "kaboom"],
      ["x.next", "passed", undefined],
    ]);
    expect(report.rating.incomplete).toEqual([{ checkId: "x.boom", reason: "kaboom" }]);
  });

  it("marks a check that couldn't judge some requests inconclusive, and the rating incomplete", async () => {
    // FALSE-PASS regression (20.11): a 5xx or 429 must never pass as a clean verdict.
    const shaky = check("x.shaky", (ctx) => {
      ctx.inconclusive("503");
      ctx.inconclusive("503");
      ctx.inconclusive("transport.timeout");
      return Promise.resolve([]);
    });
    const report = await scan({ checks: [shaky, check("x.fine", () => Promise.resolve([]))] });
    expect(report.checks).toMatchObject([
      {
        checkId: "x.shaky",
        status: "passed",
        inconclusive: "3 requests couldn't be judged: 503 (×2), transport.timeout (×1)",
      },
      { checkId: "x.fine", status: "passed" },
    ]);
    expect(report.checks[1]).not.toHaveProperty("inconclusive");
    expect(report.rating.incomplete).toEqual([
      {
        checkId: "x.shaky",
        reason: "inconclusive: 3 requests couldn't be judged: 503 (×2), transport.timeout (×1)",
      },
    ]);
  });

  it("keeps a finding recorded with found() when the check then stops on its budget (PR #35)", async () => {
    const stops = check("x.stops", async (ctx) => {
      const finding = await findingFrom(ctx, "leak", "crash");
      ctx.found(finding);
      throw new BudgetExceededError("check", 1);
    });
    const report = await scan({ checks: [stops] });
    expect(report.findings.map((f) => f.location)).toEqual(["leak"]);
    expect(report.checks[0]).toMatchObject({ checkId: "x.stops", status: "error", findings: 1 });
    expect(report.rating).toMatchObject({ stars: 2, cappedBy: "crash" });
    expect(report.rating.incomplete?.[0]?.checkId).toBe("x.stops");
  });

  it("mixed: a confirmed finding still caps the rating while an unjudged request makes it incomplete", async () => {
    const mixed = check("x.mixed", async (ctx) => {
      const finding = await findingFrom(ctx, "leak", "crash");
      ctx.found(finding);
      ctx.inconclusive("503");
      return [finding];
    });
    const report = await scan({ checks: [mixed] });
    expect(report.rating).toMatchObject({
      stars: 2,
      cappedBy: "crash",
      incomplete: [
        { checkId: "x.mixed", reason: "inconclusive: 1 request couldn't be judged: 503 (×1)" },
      ],
    });
  });

  it("recon that couldn't fetch a script makes the rating incomplete", async () => {
    const recon = {
      run: () =>
        Promise.resolve({
          stack: {
            backends: [],
            technologies: [],
            assets: [],
            hints: { tables: [], buckets: [], rpcs: [] },
          },
          assets: [],
          backends: [],
          inconclusive: ["503"],
        }),
    };
    const report = await scan({ recon });
    expect(report.checks[0]).toMatchObject({
      checkId: "recon",
      status: "passed",
      inconclusive: "1 request couldn't be judged: 503 (×1)",
    });
    expect(report.rating.incomplete).toEqual([
      { checkId: "recon", reason: "inconclusive: 1 request couldn't be judged: 503 (×1)" },
    ]);
  });

  it("abandons a check that exceeds its timeout", async () => {
    const hang = check("x.hang", () => new Promise<Finding[]>(() => undefined), { timeoutMs: 20 });
    const report = await scan({ checks: [hang, check("x.next", () => Promise.resolve([]))] });
    expect(report.checks.map((c) => c.status)).toEqual(["timeout", "passed"]);
    expect(report.rating.incomplete).toEqual([
      { checkId: "x.hang", reason: "timed out after 20 ms" },
    ]);
  });

  it("stops a check at its own request cap", async () => {
    const greedy = check(
      "x.greedy",
      async (ctx) => {
        for (;;) await ctx.http.request({ url: `${APP}/a` });
      },
      { maxRequests: 3 },
    );
    const report = await scan({ checks: [greedy] });
    expect(report.checks[0]).toMatchObject({
      status: "error",
      requests: 3,
      message: expect.stringContaining("check limit: 3") as string,
    });
  });

  it("stops at the scan-wide cap and reports it", async () => {
    const greedy = check("x.greedy", async (ctx) => {
      for (;;) await ctx.http.request({ url: `${APP}/a` });
    });
    const report = await scan({ checks: [greedy], config: { budget: { maxRequests: 4 } } });
    expect(report.stats).toEqual({ requests: 4, blocked: 0, budgetExhausted: true });
  });

  it("blocks and counts out-of-scope requests", async () => {
    const transport = okTransport();
    const sneaky = check("x.sneaky", async (ctx) => {
      await ctx.http.request({ url: "https://third-party.example.test/" });
      return [];
    });
    const report = await scan({ transport, checks: [sneaky] });
    expect(report.checks[0]?.status).toBe("error");
    expect(report.stats.blocked).toBe(1);
    expect(transport.calls).toEqual([]);
  });

  it.each([
    ["an invalid finding", { title: "" }, /invalid finding/],
    [
      "a finding for another check",
      { checkId: "x.other", id: findingId("x.other", "a") },
      /returned a finding for x.other/,
    ],
  ])("rejects %s", async (_name, overrides, message) => {
    const bad = check("x.bad", async (ctx) => [{ ...(await findingFrom(ctx, "a")), ...overrides }]);
    const report = await scan({ checks: [bad] });
    expect(report.checks[0]).toMatchObject({
      status: "error",
      message: expect.stringMatching(message) as string,
    });
    expect(report.findings).toEqual([]);
  });
});

describe("runScan: selection", () => {
  const noop = () => Promise.resolve([]);

  it("skips checks for other modes, checks that don't apply, and excluded checks", async () => {
    const report = await scan({
      config: { checks: { exclude: ["x.excluded"] } },
      checks: [
        check("authz.cross-account", noop, { modes: ["full"] }),
        check("firebase.rules", noop, { appliesTo: () => false }),
        check("x.excluded", noop),
        check("x.runs", noop),
      ],
    });
    expect(report.checks.map((c) => [c.checkId, c.status, c.message])).toEqual([
      ["authz.cross-account", "skipped", "requires full mode"],
      ["firebase.rules", "skipped", "does not apply to this stack"],
      ["x.runs", "passed", undefined],
    ]);
    // Off for this mode, this stack or by choice: by design, so the rating is complete.
    expect(report.rating.incomplete).toBeUndefined();
  });

  it("runs only included checks when an include list is given", async () => {
    const report = await scan({
      config: { checks: { include: ["x.b"] } },
      checks: [check("x.a", noop), check("x.b", noop)],
    });
    expect(report.checks.map((c) => c.checkId)).toEqual(["x.b"]);
  });
});

describe("runScan: recon", () => {
  it("lets recon admit a discovered backend, which checks can then reach", async () => {
    const recon: Recon = {
      run: (ctx) => {
        expect(ctx.admitBackend("supabase", BACKEND)).toEqual({ admitted: true, origin: BACKEND });
        ctx.timeline.step("anonymous", "loads the app", { label: "loads the app" });
        return Promise.resolve({
          stack: {
            backends: [],
            technologies: ["vite"],
            assets: [],
            hints: { tables: [], buckets: [], rpcs: [] },
          },
          assets: [],
          backends: [{ kind: "supabase", origin: BACKEND }],
        });
      },
    };
    const probe = check("supabase.probe", async (ctx) => {
      expect(ctx.recon.backends).toEqual([{ kind: "supabase", origin: BACKEND }]);
      expect((await ctx.http.request({ url: `${BACKEND}/rest/v1/` })).status).toBe(200);
      return [];
    });
    const report = await scan({ recon, checks: [probe] });
    expect(report.checks.map((c) => [c.checkId, c.status])).toEqual([
      ["recon", "passed"],
      ["supabase.probe", "passed"],
    ]);
    expect(report.stack.technologies).toEqual(["vite"]);
    expect(report.timeline[0]).toMatchObject({ checkId: "recon", label: "loads the app" });
  });

  it("continues with an empty stack if recon fails", async () => {
    const recon: Recon = { run: () => Promise.reject(new Error("bundle unreachable")) };
    const report = await scan({ recon, checks: [check("x.a", () => Promise.resolve([]))] });
    expect(report.checks.map((c) => [c.checkId, c.status])).toEqual([
      ["recon", "error"],
      ["x.a", "passed"],
    ]);
    expect(report.stack.backends).toEqual([]);
    expect(report.rating.incomplete).toEqual([{ checkId: "recon", reason: "bundle unreachable" }]);
  });
});

describe("runScan: kill switch", () => {
  it("stops a check that ignores its signal right away, not at the check timeout", async () => {
    const controller = new AbortController();
    const stubborn = check("x.stubborn", () => {
      setTimeout(() => {
        controller.abort(new Error("Ctrl-C"));
      }, 5);
      return new Promise<Finding[]>(() => undefined);
    });
    const started = Date.now();
    const report = await scan({
      signal: controller.signal,
      checks: [stubborn],
      config: { budget: { checkTimeoutMs: 60_000 } },
    });
    expect(Date.now() - started).toBeLessThan(2_000);
    expect(report.checks[0]).toMatchObject({ status: "error", message: "scan stopped: Ctrl-C" });
    expect(report.aborted).toEqual({ reason: "Ctrl-C" });
  });

  it("stops the scan, skips the remaining checks and marks the report aborted", async () => {
    const controller = new AbortController();
    const killer = check("x.killer", async (ctx) => {
      await ctx.http.request({ url: `${APP}/a` });
      controller.abort(new Error("operator stopped the scan"));
      await ctx.http.request({ url: `${APP}/b` });
      return [];
    });
    const sink = new MemoryAuditSink();
    const report = await scan({
      signal: controller.signal,
      auditSinks: [sink],
      checks: [killer, check("x.after", () => Promise.resolve([]))],
    });

    expect(report.aborted).toEqual({ reason: "operator stopped the scan" });
    expect(report.checks.map((c) => [c.checkId, c.status])).toEqual([
      ["x.killer", "error"],
      ["x.after", "skipped"],
    ]);
    expect(report.rating.incomplete?.map((n) => n.checkId)).toEqual(["x.killer", "x.after"]);
    expect(sink.entries.map((e) => e.outcome)).toEqual(["sent", "killed"]);
  });
});

describe("runScan: sign-in (full mode)", () => {
  const FULL = {
    mode: "full",
    accounts: {
      dummyA: { email: "dummy-a@crashtrack.test", password: "pa", markers: ["Dummy A: marker"] },
      dummyB: { email: "dummy-b@crashtrack.test", password: "pb" },
    },
    authorization: {
      origin: APP,
      signedBy: "Owner",
      signedAt: "2026-11-15T09:00:00.000Z",
      statement: "I authorize Crash Dummy to test this app with these two test accounts.",
    },
  };

  /** A provider that signs in by loading one page through ctx.http, like a real one must. */
  function provider(overrides: Partial<SessionProvider> = {}) {
    const calls: string[] = [];
    let closed = 0;
    const p: SessionProvider = {
      async signIn(ctx, actor, credentials) {
        calls.push(`${actor}:${credentials.email}`);
        const res = await ctx.http.request({ url: `${APP}/` });
        ctx.timeline.request(actor, res, { label: "signs in", hashBody: false });
        return {
          actor,
          identity: { email: credentials.email, markers: credentials.markers ?? [] },
          authHeaders: { authorization: `Bearer ${actor}` },
          requests: [],
        };
      },
      close: () => {
        closed++;
        return Promise.resolve();
      },
      ...overrides,
    };
    return { p, calls, closed: () => closed };
  }

  const sessionCheck = (seen: (ctx: CheckContext) => void) =>
    check(
      "test.authz",
      (ctx) => {
        seen(ctx);
        return Promise.resolve([]);
      },
      { modes: ["full"], requiresSessions: true },
    );

  it("PR #41 blocker 1: a sign-in that times out makes a full scan incomplete, even with only public checks", async () => {
    const { p } = provider({
      signIn: () => Promise.reject(new Error("found no sign-in form within 1 s")),
    });
    const publicCheck = check("test.public", () => Promise.resolve([]));
    const report = await scan({ config: FULL, signIn: p, checks: [publicCheck] });
    expect(report.rating.stars).toBe(5);
    expect(report.rating.incomplete).toEqual([
      { checkId: "sign-in", reason: "Dummy A: found no sign-in form within 1 s" },
    ]);
  });

  it("signs in Dummy A, then Dummy B, and hands both sessions to checks", async () => {
    const { p, calls, closed } = provider();
    let sessions: CheckContext["sessions"];
    const report = await scan({
      config: FULL,
      signIn: p,
      checks: [sessionCheck((ctx) => (sessions = ctx.sessions))],
    });
    expect(calls).toEqual(["dummyA:dummy-a@crashtrack.test", "dummyB:dummy-b@crashtrack.test"]);
    expect(sessions?.dummyA.identity.markers).toEqual(["Dummy A: marker"]);
    expect(sessions?.dummyB.actor).toBe("dummyB");
    expect(report.checks.map((c) => [c.checkId, c.status])).toEqual([
      ["sign-in", "passed"],
      ["test.authz", "passed"],
    ]);
    expect(report.timeline.map((e) => [e.checkId, e.actor])).toEqual([
      ["sign-in", "dummyA"],
      ["sign-in", "dummyB"],
    ]);
    expect(closed()).toBe(1);
  });

  it("sign-in requests go through the scoped client and the audit log", async () => {
    const sink = new MemoryAuditSink();
    await scan({ config: FULL, signIn: provider().p, auditSinks: [sink] });
    expect(sink.entries.filter((e) => e.checkId === "sign-in")).toHaveLength(2);
  });

  it("skips session checks, with the reason, when Dummy B can't sign in, and stops there", async () => {
    const { p, calls } = provider();
    const failing: SessionProvider = {
      ...p,
      signIn: (ctx, actor, credentials) =>
        actor === "dummyB"
          ? Promise.reject(new Error("no sign-in form found"))
          : p.signIn(ctx, actor, credentials),
    };
    let ran = false;
    const report = await scan({
      config: FULL,
      signIn: failing,
      checks: [sessionCheck(() => (ran = true))],
    });
    expect(ran).toBe(false);
    expect(calls).toEqual(["dummyA:dummy-a@crashtrack.test"]);
    expect(report.checks).toMatchObject([
      { checkId: "sign-in", status: "error", message: "Dummy B: no sign-in form found" },
      {
        checkId: "test.authz",
        status: "skipped",
        message: "needs Dummy A and Dummy B signed in (Dummy B: no sign-in form found)",
      },
    ]);
    // Lab #1: the first run showed 4.5 stars while authz never ran. Now the rating says so.
    expect(report.rating.incomplete).toEqual([
      { checkId: "sign-in", reason: "Dummy B: no sign-in form found" },
      {
        checkId: "test.authz",
        reason: "needs Dummy A and Dummy B signed in (Dummy B: no sign-in form found)",
      },
    ]);
  });

  it("never signs in during a passive scan, and skips session checks there by mode", async () => {
    const { p, calls, closed } = provider();
    const report = await scan({ signIn: p, checks: [sessionCheck(() => undefined)] });
    expect(calls).toEqual([]);
    expect(report.checks.map((c) => c.checkId)).toEqual(["test.authz"]);
    expect(report.checks[0]?.message).toBe("requires full mode");
    expect(report.rating.incomplete).toBeUndefined();
    expect(closed()).toBe(1);
  });

  it("gives up on a hanging sign-in at the provider's own timeout", async () => {
    const hanging: SessionProvider = {
      signIn: () => new Promise(() => undefined),
      timeoutMs: 20,
    };
    const report = await scan({ config: FULL, signIn: hanging });
    expect(report.checks[0]).toMatchObject({ checkId: "sign-in", status: "timeout" });
  });

  it("reserves the sign-in check id", async () => {
    await expect(scan({ checks: [check("sign-in", () => Promise.resolve([]))] })).rejects.toThrow(
      /reserved/,
    );
  });
});

describe("PR #35 / #34 final round: fail closed, evidence kept", () => {
  const stack = () => ({
    backends: [],
    technologies: [],
    assets: [],
    hints: { tables: [], buckets: [], rpcs: [] },
  });
  const secret = (body: string) => ({
    path: "/a.js",
    url: `${APP}/a.js`,
    contentType: "text/javascript",
    body,
  });
  /** Reports a finding for every collected script holding "SECRET". */
  const bundleCheck = check(
    "test.bundle",
    async (ctx) =>
      ctx.recon.assets.some((a) => a.body.includes("SECRET"))
        ? [await findingFrom(ctx, "a", "totaled")]
        : [],
    { readsRecon: true },
  );

  it("#35 blocker 1: recon that times out keeps what it collected, and the rating is incomplete", async () => {
    // Recon hands over one script, then hangs until its timeout.
    const recon: Recon = {
      run: (ctx) => {
        ctx.collected?.({ stack: stack(), assets: [secret("SECRET")], backends: [] });
        return new Promise(() => undefined);
      },
    };
    const report = await scan({
      recon,
      checks: [bundleCheck],
      config: { budget: { checkTimeoutMs: 30 } },
    });
    expect(report.checks.map((c) => [c.checkId, c.status])).toEqual([
      ["recon", "timeout"],
      ["test.bundle", "failed"],
    ]);
    // The collected secret is still judged; nothing reads as complete.
    expect(report.findings.map((f) => f.checkId)).toEqual(["test.bundle"]);
    expect(report.checks[1]?.inconclusive).toContain("recon input");
    expect(report.rating.incomplete?.map((n) => n.checkId)).toEqual(
      expect.arrayContaining(["recon", "test.bundle"]),
    );
  });

  it("#35 blocker 4: a weaker result for the same finding never overwrites a confirmed one", async () => {
    // Like rpc-read with two argument shapes of one function: the first call proves it
    // (confirmed), the second only shows a user ID (likely). Same finding id.
    const twice = check("test.twice", async (ctx) => {
      const confirmed = await findingFrom(ctx, "a", "totaled");
      ctx.found(confirmed);
      const weaker = { ...confirmed, confidence: "likely" as const, title: "weaker" };
      ctx.found(weaker);
      return [confirmed, weaker];
    });
    const report = await scan({ checks: [twice] });
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]).toMatchObject({ confidence: "confirmed", severity: "totaled" });
    expect(report.rating).toMatchObject({ stars: 1, confirmedFindings: 1 });
  });

  it("#34 blocker 1: a redirect the browser refused makes every session check incomplete, findings kept", async () => {
    const FULL = {
      mode: "full",
      accounts: {
        dummyA: { email: "dummy-a@crashtrack.test", password: "pa", markers: ["Dummy A: m"] },
        dummyB: { email: "dummy-b@crashtrack.test", password: "pb" },
      },
      authorization: {
        origin: APP,
        signedBy: "Owner",
        signedAt: "2026-11-15T09:00:00.000Z",
        statement: "I authorize Crash Dummy to test this app with these two test accounts.",
      },
    };
    const signIn: SessionProvider = {
      async signIn(ctx, actor, credentials) {
        await ctx.http.request({ url: `${APP}/` });
        return {
          actor,
          identity: { email: credentials.email, markers: [] },
          authHeaders: {},
          requests: [],
          ...(actor === "dummyA" ? { captureGaps: ["redirect.popup-first-hop"] } : {}),
        };
      },
    };
    const clean = check("test.clean", () => Promise.resolve([]), {
      modes: ["full"],
      requiresSessions: true,
    });
    const leaky = check("test.leaky", async (ctx) => [await findingFrom(ctx, "a", "totaled")], {
      modes: ["full"],
      requiresSessions: true,
    });
    const report = await scan({ config: FULL, signIn, checks: [clean, leaky] });
    expect(report.checks.find((c) => c.checkId === "test.clean")?.inconclusive).toContain(
      "capture redirect.popup-first-hop",
    );
    expect(report.rating.incomplete?.map((n) => n.checkId)).toEqual(["test.clean", "test.leaky"]);
    expect(report.findings.map((f) => f.checkId)).toEqual(["test.leaky"]);
  });
});

describe("#36: the evidence ledger", () => {
  const safeCheck = (
    id: string,
    after: (ctx: CheckContext) => Promise<Finding[]> = () => Promise.resolve([]),
    extra: Partial<Check> = {},
  ) =>
    check(
      id,
      async (ctx) => {
        const res = await ctx.http.request({ url: `${APP}/a` });
        const event = ctx.timeline.request("anonymous", res, { label: "is refused" });
        ctx.verified(findingId(id, "a"), {
          observed: "signed out: 403",
          events: [event],
          inputs: [inputKey(id, "a")],
        });
        return after(ctx);
      },
      extra,
    );

  it("records a safe observation with its frames; a finding of the same id in the run beats it", async () => {
    const report = await scan({
      checks: [
        safeCheck("x.safe"),
        safeCheck("x.both", async (ctx) => [await findingFrom(ctx, "a", "totaled")]),
      ],
    });
    const byCheck = Object.fromEntries((report.ledger ?? []).map((e) => [e.checkId, e]));
    expect(byCheck["x.safe"]).toMatchObject({
      findingId: findingId("x.safe", "a"),
      outcome: "safe",
      observed: "signed out: 403",
    });
    const seqs = new Set(report.timeline.map((e) => e.seq));
    expect(byCheck["x.safe"]?.events.every((s) => seqs.has(s))).toBe(true);
    expect(byCheck["x.both"]).toMatchObject({ outcome: "found" });
  });

  it("drops a safe observation when the check then stops (the rest of it didn't run)", async () => {
    const report = await scan({
      checks: [safeCheck("x.stops", () => Promise.reject(new Error("boom")))],
    });
    expect(report.ledger).toBeUndefined();
  });

  it("drops a recon-based safe observation when recon didn't collect everything (target unreachable)", async () => {
    const recon: Recon = {
      run: () =>
        Promise.resolve({
          stack: {
            backends: [],
            technologies: [],
            assets: [],
            hints: { tables: [], buckets: [], rpcs: [] },
          },
          assets: [],
          backends: [],
          inconclusive: ["entry page 503"],
        }),
    };
    const report = await scan({
      recon,
      checks: [safeCheck("x.recon", undefined, { readsRecon: true })],
    });
    expect(report.ledger).toBeUndefined();
  });

  it("drops a whole-input claim when anything in the run went unjudged", async () => {
    const all = check("x.all", (ctx) => {
      const event = ctx.timeline.step("anonymous", "inspects", { label: "searches everything" });
      ctx.verifiedAll({
        observed: "searched all",
        events: [event],
        inputs: [inputKey("x", "all")],
      });
      ctx.inconclusive("503");
      return Promise.resolve([]);
    });
    const report = await scan({ checks: [all] });
    expect(report.ledger).toBeUndefined();
  });
});

describe("PR #42 review: the ledger fails closed", () => {
  it("blocker 1: a capture gap in the session voids the check's safe entries", async () => {
    const FULL = {
      mode: "full",
      accounts: {
        dummyA: { email: "dummy-a@crashtrack.test", password: "pa", markers: ["Dummy A: m"] },
        dummyB: { email: "dummy-b@crashtrack.test", password: "pb" },
      },
      authorization: {
        origin: APP,
        signedBy: "Owner",
        signedAt: "2026-11-15T09:00:00.000Z",
        statement: "I authorize Crash Dummy to test this app with these two test accounts.",
      },
    };
    const signIn: SessionProvider = {
      async signIn(ctx, actor, credentials) {
        await ctx.http.request({ url: `${APP}/` });
        return {
          actor,
          identity: { email: credentials.email, markers: [] },
          authHeaders: {},
          requests: [],
          ...(actor === "dummyA" ? { captureGaps: ["redirect.popup-first-hop"] } : {}),
        };
      },
    };
    const replay = check(
      "test.replay",
      async (ctx) => {
        const res = await ctx.http.request({ url: `${APP}/a` });
        const event = ctx.timeline.request("dummyB", res, { label: "is refused" });
        ctx.verified(findingId("test.replay", "a"), {
          observed: "as Dummy B: 403",
          events: [event],
          inputs: [inputKey("a")],
        });
        return [];
      },
      { modes: ["full"], requiresSessions: true },
    );
    const report = await scan({ config: FULL, signIn, checks: [replay] });
    expect(report.checks.find((c) => c.checkId === "test.replay")?.inconclusive).toContain(
      "capture redirect.popup-first-hop",
    );
    expect(report.ledger).toBeUndefined();
  });

  it("round 2 item 4: only fixed templates are stored; a found entry never copies its title", async () => {
    const event = makeEvent({ seq: 1 });
    for (const observed of [
      "every header is set on /profile/jane.doe@example.test",
      "as Dummy B: 2 of Dummy A's file(s) in case-jane-doe-0512 refused (403)",
      "Users can read each other's files in case-jane-doe-0512",
    ]) {
      const entry = ledgerEntry("x.y", "x.y:1", "safe", { observed, events: [event], inputs: [] });
      expect(entry.observed).toBe("observation withheld (not a known template)");
    }
    expect(
      ledgerEntry("x.y", "x.y:1", "safe", {
        observed: "as Dummy B: 2 of Dummy A's file(s) in the bucket refused (403)",
        events: [event],
        inputs: [],
      }).observed,
    ).toBe("as Dummy B: 2 of Dummy A's file(s) in the bucket refused (403)");
    const titled = check("x.titled", async (ctx) => [
      { ...(await findingFrom(ctx, "a", "totaled")), title: "Files in case-jane-doe-0512 leak" },
    ]);
    const report = await scan({ checks: [titled] });
    expect(report.ledger?.map((e) => e.observed)).toEqual(["proven in this run"]);
  });

  it("round 2 item 2: an entry with more inputs than it can list lists none, so it proves nothing", () => {
    const event = makeEvent({ seq: 1 });
    const inputs = Array.from({ length: MAX_LEDGER_INPUTS + 1 }, (_, i) => inputKey(String(i)));
    const entry = ledgerEntry("x.y", "x.y:1", "found", {
      observed: "proven in this run",
      events: [event],
      inputs,
    });
    expect(entry.inputs).toBeUndefined();
  });

  it("blocker 5: a ledger past 5,000 entries never throws away the report or its findings", async () => {
    const many = check("x.many", (ctx) => {
      const event = ctx.timeline.step("anonymous", "inspects", {
        label: "finds many",
        impact: true,
      });
      return Promise.resolve(
        Array.from({ length: 5_001 }, (_, i) =>
          makeFinding({
            checkId: "x.many",
            id: findingId("x.many", String(i)),
            location: String(i),
            evidence: { events: [event] },
          }),
        ),
      );
    });
    const report = await scan({ checks: [many] });
    expect(report.checks[0]?.message).toBeUndefined();
    expect(report.findings).toHaveLength(5_001);
    expect(report.ledger).toHaveLength(5_001);
  });
});
