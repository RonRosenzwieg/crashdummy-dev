import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  AuditEntry,
  emptyStack,
  findingId,
  FixPlan,
  Report,
  type Check,
  type Recon,
} from "@crashdummy/core";
import { makeFinding } from "@crashdummy/core/testing";
import { describe, expect, it } from "vitest";
import { EngineError } from "./errors.js";
import { APP, leakCheck, makeEngine } from "./test-helpers.js";

const authorization = {
  origin: APP,
  signedBy: "Owner",
  signedAt: "2026-11-15T09:00:00Z",
  statement: "I own this app and authorize a full crash test.",
};

async function expectEngineError(
  promise: Promise<unknown> | (() => unknown),
  code: string,
): Promise<EngineError> {
  let error: unknown;
  try {
    await (typeof promise === "function" ? promise() : promise);
  } catch (err) {
    error = err;
  }
  expect(error).toBeInstanceOf(EngineError);
  expect((error as EngineError).code).toBe(code);
  return error as EngineError;
}

describe("Engine.verifyInit", () => {
  it("issues a stable challenge and keeps the data dir out of git", async () => {
    const { engine } = makeEngine();
    const first = await engine.verifyInit({ url: `${APP}/dashboard` });
    expect(first).toMatchObject({
      origin: APP,
      token: expect.stringMatching(/^cd-verify-/) as string,
    });
    expect((await engine.verifyInit({ url: APP })).token).toBe(first.token);
    expect(readFileSync(join(engine.store.dataDir, ".gitignore"), "utf8")).toContain("*");
  });

  it("rejects non-http URLs as invalid input", async () => {
    const { engine } = makeEngine();
    await expectEngineError(engine.verifyInit({ url: "ftp://x.test" }), "invalid-input");
  });
});

describe("Engine.crashTest", () => {
  it("refuses an unverified app, hands back the token to publish, and creates no scan", async () => {
    const { engine, site } = makeEngine();
    const error = await expectEngineError(engine.crashTest({ url: APP }), "not-verified");

    const token = (await engine.verifyInit({ url: APP })).token;
    expect(error.hint).toContain(`<meta name="crashdummy-verify" content="${token}">`);
    expect(readdirSync(join(engine.store.dataDir, "scans"))).toEqual([]);
    expect(site.state.calls.some((c) => c.includes("/data"))).toBe(false);
  });

  it("runs a verified crash test and stores the report, audit log and fix plan", async () => {
    const { engine, verify } = makeEngine();
    await verify();

    const out = await engine.crashTest({ url: APP, builder: "lovable" });

    expect(out.state).toBe("finished");
    expect(out.summary).toMatchObject({
      rating: { stars: 1, cappedBy: "totaled" },
      findings: { total: 1, confirmed: 1, bySeverity: { totaled: 1 } },
      checks: { failed: 1 },
    });
    expect(out.next).toContain("get_fix_plan");
    expect(Report.parse(JSON.parse(readFileSync(out.paths.report, "utf8"))).scanId).toBe(
      out.scanId,
    );
    const plan = FixPlan.parse(JSON.parse(readFileSync(out.paths.fixPlanJson, "utf8")));
    expect(plan.items[0]?.repairPrompt).toBe("Make /data require login.");
    expect(readFileSync(out.paths.fixPlanMarkdown, "utf8")).toContain("# Crash Dummy fix plan");

    const audit = readFileSync(out.paths.audit, "utf8")
      .trim()
      .split("\n")
      .map((l) => AuditEntry.parse(JSON.parse(l)));
    expect(audit.map((e) => [e.checkId, e.url, e.status])).toEqual([
      ["test.leak", `${APP}/data`, 200],
    ]);
  });

  it("never writes response bodies anywhere in the scan folder", async () => {
    const { engine, verify } = makeEngine();
    await verify();
    const out = await engine.crashTest({ url: APP });
    for (const file of readdirSync(out.paths.dir)) {
      expect(readFileSync(join(out.paths.dir, file), "utf8"), file).not.toContain(
        "victim@example.test",
      );
    }
  });

  it("says so when nothing is found", async () => {
    const { engine, site, verify } = makeEngine();
    await verify();
    site.state.leaky = false;
    const out = await engine.crashTest({ url: APP });
    expect(out.summary?.rating.stars).toBe(5);
    expect(out.next).toMatch(/^No issues found/);
  });

  it("never calls a run clean when a check didn't run: the rating is marked incomplete", async () => {
    const broken = {
      ...leakCheck,
      id: "test.broken",
      title: "Broken",
      run: () => Promise.reject(new Error("backend unreachable")),
    };
    const { engine, site, verify } = makeEngine({ checks: [leakCheck, broken] });
    await verify();
    site.state.leaky = false;
    const out = await engine.crashTest({ url: APP });
    expect(out.summary?.rating).toMatchObject({
      stars: 5,
      incomplete: [{ checkId: "test.broken", reason: "backend unreachable" }],
    });
    expect(out.next).toBe(
      "The Safety Rating is incomplete: test.broken didn't run (backend unreachable). It only covers what ran, so fix that and run the crash test again before trusting it. Nothing found in the checks that ran.",
    );
    const plan = readFileSync(out.paths.fixPlanMarkdown, "utf8");
    expect(plan).toContain(
      "> **Incomplete rating.** test.broken didn't run (backend unreachable).",
    );
  });

  it("refuses full mode without consent, before creating a scan", async () => {
    const { engine, verify } = makeEngine();
    await verify();
    const error = await expectEngineError(
      engine.crashTest({ url: APP, mode: "full" }),
      "consent-required",
    );
    expect(error.hint).toContain("accountsFile");
    expect(readdirSync(join(engine.store.dataDir, "scans"))).toEqual([]);
  });

  it("stores the accounts file path for re-crash, but never the passwords", async () => {
    const { engine, cwd, verify } = makeEngine();
    await verify();
    writeFileSync(
      join(cwd, "accounts.json"),
      JSON.stringify({
        dummyA: { email: "dummy-a@crashtrack.test", password: "pw-dummy-a-SECRET" },
        dummyB: { email: "dummy-b@crashtrack.test", password: "pw-dummy-b-SECRET" },
      }),
    );
    const out = await engine.crashTest({
      url: APP,
      mode: "full",
      accountsFile: "accounts.json",
      authorization,
    });
    expect(out.state).toBe("finished");
    const record = readFileSync(join(out.paths.dir, "scan.json"), "utf8");
    expect(record).toContain(join(cwd, "accounts.json"));
    for (const file of readdirSync(out.paths.dir)) {
      expect(readFileSync(join(out.paths.dir, file), "utf8"), file).not.toContain("SECRET");
    }
  });

  it("explains an invalid accounts file without echoing its content", async () => {
    const { engine, cwd, verify } = makeEngine();
    await verify();
    const same = { email: "same@crashtrack.test", password: "pw-SECRET" };
    writeFileSync(join(cwd, "accounts.json"), JSON.stringify({ dummyA: same, dummyB: same }));
    const error = await expectEngineError(
      engine.crashTest({ url: APP, mode: "full", accountsFile: "accounts.json", authorization }),
      "invalid-input",
    );
    expect(error.message).toContain("doesn't match the expected format");
    expect(error.hint).toContain("two different accounts");
    expect(`${error.message}${error.hint ?? ""}`).not.toContain("pw-SECRET");
  });

  it("PR #50 round 2: an unknown key holding a password never reaches the error", async () => {
    const { engine, cwd, verify } = makeEngine();
    await verify();
    writeFileSync(
      join(cwd, "accounts.json"),
      JSON.stringify({
        dummyA: { email: "a@crashtrack.test", password: "pa", "hunter2-SECRET": true },
        dummyB: { email: "b@crashtrack.test", password: "pb" },
      }),
    );
    const error = await expectEngineError(
      engine.crashTest({ url: APP, mode: "full", accountsFile: "accounts.json", authorization }),
      "invalid-input",
    );
    expect(error.message).toContain("(at dummyA)");
    expect(`${error.message}${error.hint ?? ""}`).not.toContain("hunter2");
  });

  it("can return at once and be followed with getStatus and waitFor", async () => {
    const { engine, verify } = makeEngine();
    await verify();
    const out = await engine.crashTest({ url: APP, wait: false });
    expect(out.state).toBe("running");
    expect(engine.getStatus({ scanId: out.scanId })).toMatchObject({
      state: "running",
      target: APP,
      mode: "passive",
    });
    expect(engine.getStatus({ scanId: out.scanId }).next).toContain("get_status");
    expect(() => engine.getFixPlan({ scanId: out.scanId })).toThrow(EngineError);

    const done = await engine.waitFor(out.scanId);
    expect(done).toMatchObject({ state: "finished", progress: { completed: 1, total: 1 } });
  });

  it("refuses a second concurrent crash test of the same app", async () => {
    const { engine, site, verify } = makeEngine();
    await verify();
    site.state.hang = true;
    const first = await engine.crashTest({ url: APP, wait: false });
    const error = await expectEngineError(engine.crashTest({ url: APP }), "scan-running");
    expect(error.hint).toContain(first.scanId);
    engine.cancel(first.scanId);
    expect((await engine.waitFor(first.scanId)).state).toBe("cancelled");
  });

  it("deletes scans older than 30 days", async () => {
    const { engine, verify } = makeEngine();
    await verify();
    const old = await engine.crashTest({ url: APP });
    const recordPath = join(old.paths.dir, "scan.json");
    const record = JSON.parse(readFileSync(recordPath, "utf8")) as { createdAt: string };
    record.createdAt = "2026-10-01T00:00:00.000Z";
    writeFileSync(recordPath, JSON.stringify(record));

    const fresh = await engine.crashTest({ url: APP });

    expect(existsSync(old.paths.dir)).toBe(false);
    expect(existsSync(fresh.paths.dir)).toBe(true);
  });
});

describe("Engine.getStatus / getFixPlan", () => {
  it("reports unknown and malformed scan ids", async () => {
    const { engine } = makeEngine();
    await expectEngineError(
      () => engine.getStatus({ scanId: "4b7c0e0a-1111-4222-8333-944455556666" }),
      "not-found",
    );
    await expectEngineError(() => engine.getStatus({ scanId: "../../etc" }), "invalid-input");
  });

  it("reads a finished scan from disk in a fresh engine (e.g. after an MCP server restart)", async () => {
    const { engine, cwd, verify } = makeEngine();
    await verify();
    const out = await engine.crashTest({ url: APP });

    const { engine: restarted } = makeEngine({ cwd });
    expect(restarted.getStatus({ scanId: out.scanId })).toMatchObject({
      state: "finished",
      summary: out.summary,
    });
    expect(restarted.getFixPlan({ scanId: out.scanId }).plan.items).toHaveLength(1);
  });

  it("re-renders the plan for another builder", async () => {
    const { engine, verify } = makeEngine();
    await verify();
    const out = await engine.crashTest({ url: APP });
    const plan = engine.getFixPlan({ scanId: out.scanId, builder: "lovable" });
    expect(plan.plan.builder).toBe("lovable");
    expect(plan.markdown).toContain("Make /data require login.");
    expect(readFileSync(plan.paths.markdown, "utf8")).toBe(plan.markdown);
  });
});

describe("Engine.recrash", () => {
  it("after the app is fixed: the finding is fixed, with the proof (#36)", async () => {
    const { engine, site, verify } = makeEngine();
    await verify();
    const first = await engine.crashTest({ url: APP });
    site.state.leaky = false;

    const second = await engine.recrash({ scanId: first.scanId });

    expect(second.previousScanId).toBe(first.scanId);
    expect(second.diff).toMatchObject({
      fixed: [
        {
          checkId: "test.leak",
          severity: "totaled",
          proof: {
            scanId: second.scanId,
            observed: "signed out: 401",
            steps: [{ actor: "anonymous", what: `GET /data on ${APP}`, status: 401 }],
          },
        },
      ],
      remaining: [],
      introduced: [],
      unverified: [],
      ratingBefore: { stars: 1 },
      ratingAfter: { stars: 5 },
    });
    expect(engine.getStatus({ scanId: second.scanId }).previousScanId).toBe(first.scanId);
    // The ledger is append-only, one line per entry per run: found, then safe.
    const ledger = readFileSync(engine.store.ledgerFile, "utf8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l) as { scanId: string; outcome: string; findingId: string });
    expect(ledger.map((e) => [e.scanId, e.outcome])).toEqual([
      [first.scanId, "found"],
      [second.scanId, "safe"],
    ]);
  });

  it("#36: the route unreachable on the re-crash (503) is never fixed: not re-verified", async () => {
    const { engine, site, verify } = makeEngine();
    await verify();
    const first = await engine.crashTest({ url: APP });
    site.state.leaky = false;
    site.state.dataStatus = 503;
    const second = await engine.recrash({ scanId: first.scanId });
    expect(second.diff).toMatchObject({ fixed: [], unverified: [{ checkId: "test.leak" }] });
  });

  it("reports a still-broken finding as remaining", async () => {
    const { engine, verify } = makeEngine();
    await verify();
    const first = await engine.crashTest({ url: APP });
    const second = await engine.recrash({ scanId: first.scanId });
    expect(second.diff?.remaining.map((f) => f.checkId)).toEqual(["test.leak"]);
  });

  it("never calls a finding fixed when its check didn't run", async () => {
    const { engine, verify } = makeEngine({
      checks: [leakCheck, { ...leakCheck, id: "test.other", title: "Other" }],
    });
    await verify();
    const first = await engine.crashTest({ url: APP, only: ["test.leak"] });
    const second = await engine.recrash({ scanId: first.scanId, only: ["test.other"] });
    expect(second.diff).toMatchObject({ fixed: [], unverified: [{ checkId: "test.leak" }] });
  });

  it("a re-crash where recon missed an input never calls a recon-based finding fixed (PR #35)", async () => {
    // A check that judges recon's bundle: it finds the leak when the script is there. On the
    // re-crash, recon can't fetch that script (a 503), so the check sees nothing; the old diff
    // called the finding fixed. Now the check is inconclusive and the finding stays unverified.
    let reconRuns = 0;
    const recon: Recon = {
      run: () => {
        reconRuns++;
        const missed = reconRuns > 1;
        return Promise.resolve({
          stack: emptyStack(),
          assets: missed
            ? []
            : [
                {
                  path: "/assets/app.js",
                  url: `${APP}/assets/app.js`,
                  contentType: "text/javascript",
                  body: "LEAK",
                },
              ],
          backends: [],
          ...(missed ? { inconclusive: ["503"] } : {}),
        });
      },
    };
    const bundleCheck: Check = {
      ...leakCheck,
      id: "test.bundle",
      readsRecon: true,
      run: (ctx) =>
        Promise.resolve(
          ctx.recon.assets.some((a) => a.body.includes("LEAK"))
            ? [
                makeFinding({
                  checkId: "test.bundle",
                  id: findingId("test.bundle", "bundle"),
                  location: "bundle",
                  evidence: {
                    events: [
                      ctx.timeline.step("anonymous", "reads the bundle", {
                        label: "finds the leak",
                        impact: true,
                      }),
                    ],
                  },
                }),
              ]
            : [],
        ),
    };
    const { engine, verify } = makeEngine({ checks: [bundleCheck], recon });
    await verify();
    const first = await engine.crashTest({ url: APP });
    expect(first.summary?.findings.total).toBe(1);
    const second = await engine.recrash({ scanId: first.scanId });
    expect(second.diff).toMatchObject({ fixed: [], unverified: [{ checkId: "test.bundle" }] });
    expect(second.summary?.rating.incomplete?.map((n) => n.checkId)).toEqual(
      expect.arrayContaining(["recon", "test.bundle"]),
    );
  });

  it("re-verifies ownership: a removed token stops the re-crash", async () => {
    const { engine, site, verify } = makeEngine();
    await verify();
    const first = await engine.crashTest({ url: APP });
    site.state.token = undefined;
    await expectEngineError(engine.recrash({ scanId: first.scanId }), "not-verified");
  });
});
