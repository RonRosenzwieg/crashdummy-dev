import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  AUTHORIZED_USE,
  deriveChallengeToken,
  SCOPE_DISCLAIMER,
  ENGINE_VERSION,
  findingId,
  WELL_KNOWN_PATH,
  type Check,
  type SessionProvider,
  type Transport,
} from "@crashdummy/core";
import { FakeClock } from "@crashdummy/core/testing";
import { CrashTestOutput, Engine } from "@crashdummy/engine";
import { beforeEach, describe, expect, it } from "vitest";
import { EXIT, run, type CliIO } from "./cli.js";
import { formatDiff } from "./format.js";

const APP = "http://127.0.0.1:4101";

let cwd: string;
let site: { token?: string; leaky: boolean; hang: boolean };
let checks: Check[];

const transport: Transport = (req) => {
  const respond = (status: number, body = "") =>
    Promise.resolve({ status, headers: new Headers(), body, truncated: false });
  if (req.url.pathname === WELL_KNOWN_PATH)
    return site.token ? respond(200, site.token) : respond(404);
  if (req.url.pathname === "/data") {
    if (site.hang) {
      return new Promise((_resolve, reject) => {
        req.signal.addEventListener("abort", () => {
          reject(new Error("aborted"));
        });
      });
    }
    return respond(site.leaky ? 200 : 401, "[]");
  }
  return respond(200, "<html></html>");
};

const leak: Check = {
  id: "test.leak",
  title: "Test leak",
  modes: ["passive"],
  appliesTo: () => true,
  async run(ctx) {
    const res = await ctx.http.request({ url: `${APP}/data` });
    if (res.status !== 200) return [];
    const event = ctx.timeline.request("anonymous", res, { label: "reads /data", impact: true });
    return [
      {
        id: findingId("test.leak", "/data"),
        checkId: "test.leak",
        severity: "dent",
        confidence: "confirmed",
        title: "Data readable",
        plainEnglish: "Anyone can read /data.",
        evidence: { events: [event] },
        fix: { generic: "Lock /data.", prompts: {}, changes: [], verify: [] },
      },
    ];
  },
};

/** Every replay wait the CLI asked for, in order. Replays never really sleep in tests. */
let sleeps: number[];

async function cli(args: string[], signal?: AbortSignal, extra: Partial<CliIO> = {}) {
  let stdout = "";
  let stderr = "";
  const io: CliIO = {
    stdout: (t) => (stdout += t),
    stderr: (t) => (stderr += t),
    createEngine: (options) =>
      new Engine({ ...options, cwd, checks, transport, clock: new FakeClock(), cli: "crashdummy" }),
    sleep: (ms) => {
      sleeps.push(ms);
      return Promise.resolve();
    },
    ...(signal ? { signal } : {}),
    ...extra,
  };
  const code = await run(args, io);
  return { code, stdout, stderr };
}

async function verify() {
  const out = await cli(["verify", "init", APP]);
  site.token = /cd-verify-[0-9a-f]{32}/.exec(out.stdout)?.[0];
}

beforeEach(() => {
  cwd = mkdtempSync(join(tmpdir(), "cd-cli-"));
  site = { leaky: true, hang: false };
  checks = [];
  sleeps = [];
});

describe("crashdummy CLI", () => {
  it("lists its commands in --help", async () => {
    const { code, stdout } = await cli(["--help"]);
    expect(code).toBe(EXIT.ok);
    expect(stdout).toContain("Usage: crashdummy-dev");
    const scan = await cli(["scan", "--help"]);
    expect(scan.stdout.replace(/\s+/g, " ")).toContain(AUTHORIZED_USE); // M1b
    for (const command of ["verify", "scan", "recrash", "status", "fix-plan", "replay"])
      expect(stdout).toContain(command);
  });

  it("verify init prints the token and how to publish it", async () => {
    const { code, stdout } = await cli(["verify", "init", APP]);
    expect(code).toBe(EXIT.ok);
    expect(stdout).toMatch(/cd-verify-[0-9a-f]{32}/);
    expect(stdout).toContain('<meta name="crashdummy-verify"');
  });

  it("refuses to scan an unverified app with exit 2 and tells you what to publish", async () => {
    const { code, stderr } = await cli(["scan", APP]);
    expect(code).toBe(EXIT.refused);
    expect(stderr).toContain("not verified");
    expect(stderr).toContain("/.well-known/crashdummy.txt");
  });

  it("names the exact engine build in --version and in the scan summary", async () => {
    const version = await cli(["--version"]);
    expect(version.stdout).toMatch(
      /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)? \([0-9a-f]{12}(, dirty)?\)\n$/,
    );
    await verify();
    const scan = await cli(["scan", APP]);
    expect(scan.stdout).toMatch(
      /^Crash Dummy · http:\/\/127\.0\.0\.1:4101 · passive · engine \d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)? \([0-9a-f]{12}(, dirty)?\)$/m,
    );
  });

  it("M1 done-when: scans a verified app end to end and produces an empty report", async () => {
    await verify();
    const { code, stdout } = await cli(["scan", APP]);
    expect(code).toBe(EXIT.ok);
    expect(stdout).toContain("Safety Rating ★★★★★ 5/5 · 0 findings");
    const reportPath = /Report: {3}(.+)/.exec(stdout)?.[1];
    expect(reportPath && existsSync(reportPath)).toBe(true);
  });

  it("prints machine-readable output with --json", async () => {
    await verify();
    const { stdout } = await cli(["scan", APP, "--json"]);
    expect(CrashTestOutput.parse(JSON.parse(stdout)).state).toBe("finished");
  });

  it("lists findings and honours --fail-on", async () => {
    checks = [leak];
    await verify();
    const plain = await cli(["scan", APP]);
    expect(plain.stdout).toContain("DENT  Data readable  [test.leak]");
    expect(plain.code).toBe(EXIT.ok);

    expect((await cli(["scan", APP, "--fail-on", "dent"])).code).toBe(EXIT.findings);
    expect((await cli(["scan", APP, "--fail-on", "crash"])).code).toBe(EXIT.ok);
  });

  it("says when the rating is incomplete, in the summary and in the re-crash diff", async () => {
    const broken: Check = {
      ...leak,
      id: "test.broken",
      title: "Broken",
      run: () => Promise.reject(new Error("backend unreachable")),
    };
    checks = [leak, broken];
    await verify();
    const scan = await cli(["scan", APP, "--json"]);
    const { scanId } = CrashTestOutput.parse(JSON.parse(scan.stdout));

    const recrash = await cli(["recrash", scanId]);
    expect(recrash.stdout).toContain(
      "Incomplete: test.broken didn't run (backend unreachable). The rating only covers what ran.",
    );
    expect(recrash.stdout).toContain("Safety Rating 4/5 (incomplete) → 4/5 (incomplete)");
  });

  it("prints the fix plan and shows the re-crash diff", async () => {
    checks = [leak];
    await verify();
    const scan = await cli(["scan", APP, "--json"]);
    const { scanId } = CrashTestOutput.parse(JSON.parse(scan.stdout));

    const plan = await cli(["fix-plan", scanId]);
    expect(plan.stdout).toContain("## For the coding agent");
    expect(plan.stdout).toContain(`crashdummy recrash ${scanId}`);

    site.leaky = false;
    const recrash = await cli(["recrash", scanId]);
    expect(recrash.code).toBe(EXIT.ok);
    expect(recrash.stdout).toContain("Safety Rating 4/5 → 5/5");
    expect(recrash.stdout).toMatch(
      /Not seen in this run \(not re-verified\):\n {2}DENT {2}Data readable/,
    );
    expect(recrash.stdout).not.toContain("Fixed:");
  });

  it("refuses full mode without accounts with exit 2", async () => {
    await verify();
    const { code, stderr } = await cli(["scan", APP, "--mode", "full"]);
    expect(code).toBe(EXIT.refused);
    expect(stderr).toContain("Dummy A and Dummy B");
  });

  it("rejects a bad authorization file with a clear message", async () => {
    await verify();
    const file = join(cwd, "auth.json");
    writeFileSync(file, "{}");
    const { code, stderr } = await cli(["scan", APP, "--mode", "full", "--authorization", file]);
    expect(code).toBe(EXIT.error);
    expect(stderr).toContain("--authorization");
  });

  it.each([[["scan", APP, "--mode", "aggressive"]], [["scan"]], [["teleport"]]])(
    "exits 1 on bad usage: %j",
    async (args) => {
      expect((await cli(args)).code).toBe(EXIT.error);
    },
  );

  it("stops the scan on Ctrl-C (kill switch) and exits 130", async () => {
    checks = [leak];
    site.hang = true;
    await verify();
    const controller = new AbortController();
    setTimeout(() => {
      controller.abort(new Error("Ctrl-C"));
    }, 20);
    const { code, stdout } = await cli(["scan", APP], controller.signal);
    expect(code).toBe(EXIT.cancelled);
    expect(stdout).toContain("Stopped early");
  });
});

describe("crash replay (--slowmo, replay)", () => {
  const IMPACT = /T\+\d{2}\.\d{3}s {2}███ IMPACT ███ {2}Anonymous reads \/data {2}DENT/;

  it("scan --slowmo plays the replay first, then prints the summary", async () => {
    checks = [leak];
    await verify();
    const { code, stdout } = await cli(["scan", APP, "--slowmo"]);
    expect(code).toBe(EXIT.ok);
    expect(stdout).toMatch(IMPACT);
    const replayAt = stdout.indexOf("CRASH REPLAY · http://127.0.0.1:4101 · passive");
    const summaryAt = stdout.indexOf("Crash Dummy · http://127.0.0.1:4101");
    expect(replayAt).toBeGreaterThanOrEqual(0);
    expect(summaryAt).toBeGreaterThan(replayAt);
    // Title frame, recon frames, the request, its impact beat, the closing rating.
    expect(sleeps[0]).toBe(0);
    expect(sleeps).toContain(900);
    expect(Math.min(...sleeps.slice(1))).toBeGreaterThanOrEqual(150);
  });

  it("scan without --slowmo plays no replay and never waits", async () => {
    checks = [leak];
    await verify();
    const { stdout } = await cli(["scan", APP]);
    expect(stdout).not.toContain("CRASH REPLAY");
    expect(sleeps).toEqual([]);
  });

  it("colours the impact line only when the terminal allows it", async () => {
    checks = [leak];
    await verify();
    const plain = await cli(["scan", APP, "--slowmo"]);
    expect(plain.stdout).not.toContain("\x1b[");
    const colored = await cli(["scan", APP, "--slowmo"], undefined, { color: true });
    expect(colored.stdout).toContain("\x1b[1;97;41m");
  });

  it.each([["0"], ["-2"], ["fast"], ["101"]])("rejects --slowmo %s with exit 1", async (factor) => {
    await verify();
    const { code, stderr } = await cli(["scan", APP, "--slowmo", factor]);
    expect(code).toBe(EXIT.error);
    expect(stderr).toContain("--slowmo");
  });

  it("refuses --slowmo together with --json (machine output stays parseable)", async () => {
    await verify();
    const { code, stderr } = await cli(["scan", APP, "--slowmo", "--json"]);
    expect(code).toBe(EXIT.error);
    expect(stderr).toContain("cannot be used with option '--json'");
  });

  it("replay <scanId> prints a saved replay at once, and in slow motion with --slowmo", async () => {
    checks = [leak];
    await verify();
    const scan = await cli(["scan", APP, "--json"]);
    const { scanId } = CrashTestOutput.parse(JSON.parse(scan.stdout));
    sleeps = [];

    const instant = await cli(["replay", scanId]);
    expect(instant.code).toBe(EXIT.ok);
    expect(instant.stdout).toMatch(IMPACT);
    expect(instant.stdout).toContain("Safety Rating ★★★★☆ 4/5 · 1 finding · 1 impact");
    expect(sleeps.every((ms) => ms === 0)).toBe(true);

    const slow = await cli(["replay", scanId, "--slowmo"]);
    expect(slow.stdout).toBe(instant.stdout);
    expect(sleeps.some((ms) => ms > 0)).toBe(true);
  });

  it("replay of an unknown scan exits 1 with a clear message", async () => {
    const { code, stderr } = await cli(["replay", "00000000-0000-4000-8000-000000000000"]);
    expect(code).toBe(EXIT.error);
    expect(stderr).toContain("00000000-0000-4000-8000-000000000000");
  });

  it("Ctrl-C during the replay stops the replay, not the result: the summary still prints", async () => {
    checks = [leak];
    await verify();
    const controller = new AbortController();
    const { code, stdout } = await cli(["scan", APP, "--slowmo"], controller.signal, {
      sleep: (ms) => {
        sleeps.push(ms);
        // Ctrl-C on the third frame.
        if (sleeps.length === 3) controller.abort(new Error("Ctrl-C"));
        return controller.signal.aborted ? Promise.reject(new Error("Ctrl-C")) : Promise.resolve();
      },
    });
    expect(stdout).toContain("(replay stopped)");
    expect(stdout).not.toMatch(IMPACT);
    expect(stdout).toContain("Safety Rating ★★★★☆ 4/5 · 1 finding");
    expect(code).toBe(EXIT.ok);
  });
});

describe("bin", () => {
  // Spawns node, which spawns git: give it room on a loaded CI runner.
  it("runs as a node executable", { timeout: 30_000 }, () => {
    const bin = join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "bin.js");
    expect(execFileSync("node", [bin, "--version"], { encoding: "utf8" }).trim()).toMatch(
      /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)? \([0-9a-f]{12}(, dirty)?\)$/,
    );
  });
});

describe("formatDiff: fixed shows its proof (#36)", () => {
  it("lists the observation, the scan and each redacted request", () => {
    const rating = { stars: 5, cappedBy: null, confirmedFindings: 0 };
    const out = formatDiff({
      fixed: [
        {
          id: "x:1",
          checkId: "authz.cross-account",
          severity: "totaled",
          title: "Users can read each other's tasks",
          proof: {
            scanId: "7f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b",
            observed: "signed out: 401; as Dummy B: 406",
            evidenceHash: `sha256:${"0".repeat(64)}`,
            steps: [
              {
                actor: "anonymous",
                what: "GET /rest/v1/tasks on http://x",
                status: 401,
                label: "l",
              },
            ],
          },
        },
      ],
      remaining: [],
      introduced: [],
      unverified: [],
      ratingBefore: { ...rating, stars: 1, cappedBy: "totaled", confirmedFindings: 1 },
      ratingAfter: rating,
    });
    expect(out).toContain("Fixed (re-verified):");
    expect(out).toContain("proof: signed out: 401; as Dummy B: 406 (scan 7f1c2b3a)");
    expect(out).toContain("anonymous: GET /rest/v1/tasks on http://x → 401");
  });
});

describe("M1a: CI gates and the packaged CLI", () => {
  const gap: Check = {
    id: "test.gap",
    title: "Test gap",
    modes: ["passive"],
    appliesTo: () => true,
    run(ctx) {
      ctx.inconclusive("503");
      return Promise.resolve([]);
    },
  };

  it("--fail-on-incomplete exits 4 when the rating is incomplete, and the summary says it isn't a pass", async () => {
    await verify();
    checks = [gap];
    const md = join(cwd, "summary.md");
    const plain = await cli(["scan", APP]);
    expect(plain.code).toBe(EXIT.ok); // without the gate, as before
    const gated = await cli(["scan", APP, "--fail-on-incomplete", "--markdown", md]);
    expect(gated.code).toBe(EXIT.incomplete);
    const summary = readFileSync(md, "utf8");
    expect(summary).toContain("⚠️ **Not a pass: the crash test is incomplete.**");
    expect(summary).toContain("Didn't run, or couldn't judge every request: `test.gap`");
    expect(summary).not.toContain("✅");
  });

  it("--markdown lists the findings and passes only below the threshold", async () => {
    await verify();
    checks = [leak];
    const md = join(cwd, "summary.md");
    const pass = await cli([
      "scan",
      APP,
      "--fail-on",
      "crash",
      "--fail-on-incomplete",
      "--markdown",
      md,
    ]);
    expect(pass.code).toBe(EXIT.ok);
    expect(readFileSync(md, "utf8")).toContain("✅ **Passed**");
    expect(readFileSync(md, "utf8")).toContain("| `test.leak` | Dent | confirmed | 1 |");
    const fail = await cli(["scan", APP, "--fail-on", "dent", "--markdown", md]);
    expect(fail.code).toBe(EXIT.findings);
    expect(readFileSync(md, "utf8")).toContain("❌ **Failed**");
  });

  it("the engine version is the npm package's version", () => {
    const pkg = JSON.parse(
      readFileSync(join(dirname(fileURLToPath(import.meta.url)), "../package.json"), "utf8"),
    ) as { version: string; license: string; dependencies: Record<string, string> };
    expect(pkg.version).toBe(ENGINE_VERSION);
    // MIT wrapper + the bundled FSL engine (LICENSING.md).
    expect(pkg.license).toBe("MIT AND FSL-1.1-ALv2");
    // The workspace packages are bundled in: never a runtime dependency of the package.
    expect(Object.keys(pkg.dependencies)).toEqual(["playwright-core"]);
  });
});

describe("PR #50 review: CI never trusts a public token, never leaks secrets", () => {
  const SECRET_ENV = "CD_TEST_ENROLLMENT_SECRET";

  it("blocker 1: CI proves ownership with the enrollment secret; the public token alone is refused", async () => {
    const enrolled = await cli(["verify", "init", APP, "--ci"]);
    const secret = /cd-enroll-[0-9a-f]{64}/.exec(enrolled.stdout)?.[0] ?? "";
    const token = /cd-verify-[0-9a-f]{32}/.exec(enrolled.stdout)?.[0] ?? "";
    expect(token).toBe(deriveChallengeToken(secret, APP)); // published: derived, not random
    site.token = token;
    const fresh = () => join(mkdtempSync(join(tmpdir(), "cd-ci-")), "data");
    process.env[SECRET_ENV] = secret;
    try {
      const ok = await cli([
        "scan",
        APP,
        "--data-dir",
        fresh(),
        "--enrollment-secret-env",
        SECRET_ENV,
      ]);
      expect(ok.code).toBe(EXIT.ok);
      // Someone who read the public token but doesn't hold the secret: refused.
      process.env[SECRET_ENV] = `cd-enroll-${"f".repeat(64)}`;
      const replay = await cli([
        "scan",
        APP,
        "--data-dir",
        fresh(),
        "--enrollment-secret-env",
        SECRET_ENV,
      ]);
      expect(replay.code).toBe(EXIT.refused);
      // No secret at all: refused before anything is sent.
      Reflect.deleteProperty(process.env, SECRET_ENV);
      const none = await cli([
        "scan",
        APP,
        "--data-dir",
        fresh(),
        "--enrollment-secret-env",
        SECRET_ENV,
      ]);
      expect(none.code).toBe(EXIT.refused);
      expect(none.stderr).toContain("enrollment secret is missing or malformed");
    } finally {
      Reflect.deleteProperty(process.env, SECRET_ENV);
    }
  });

  it("blocker 2: a malformed accounts or authorization file never echoes its content", async () => {
    await verify();
    const accounts = join(cwd, "accounts.json");
    writeFileSync(accounts, '{"dummyA":{"email":"a@x.test","password":"hunter2-PASSWORD",}');
    const bad = await cli(["scan", APP, "--mode", "full", "--accounts", accounts]);
    expect(bad.code).not.toBe(EXIT.ok);
    expect(bad.stderr).toContain("isn't valid JSON");
    expect(bad.stderr).not.toContain("hunter2");
    const auth = join(cwd, "authorization.json");
    writeFileSync(auth, '{"origin":"x","statement":"hunter2-PASSWORD"');
    const badAuth = await cli(["scan", APP, "--mode", "full", "--authorization", auth]);
    expect(badAuth.stderr).not.toContain("hunter2");
  });

  it("blocker 3: a sign-in error quoting a password, and finding titles, never reach the CI summary", async () => {
    await verify();
    const accounts = join(cwd, "accounts.json");
    writeFileSync(
      accounts,
      JSON.stringify({
        dummyA: { email: "dummy-a@x.test", password: "hunter2-PASSWORD", markers: ["Dummy A: m"] },
        dummyB: { email: "dummy-b@x.test", password: "other-PASSWORD" },
      }),
    );
    const auth = join(cwd, "authorization.json");
    writeFileSync(
      auth,
      JSON.stringify({
        origin: APP,
        signedBy: "Owner",
        signedAt: "2026-11-15T09:00:00.000Z",
        statement: "I authorize Crash Dummy to test this app with these two test accounts.",
      }),
    );
    // Playwright puts what it typed into a field in its error's call log.
    const signIn: SessionProvider = {
      signIn: () =>
        Promise.reject(
          new Error(
            'locator.fill: Timeout 10000ms exceeded.\nCall log:\n  - fill("hunter2-PASSWORD")',
          ),
        ),
    };
    checks = [{ ...leak, modes: ["passive", "full"] }];
    const md = join(cwd, "summary.md");
    await cli(
      [
        "scan",
        APP,
        "--mode",
        "full",
        "--accounts",
        accounts,
        "--authorization",
        auth,
        "--markdown",
        md,
      ],
      undefined,
      {
        createEngine: (options) =>
          new Engine({
            ...options,
            cwd,
            checks,
            transport,
            signIn,
            clock: new FakeClock(),
            cli: "crashdummy",
          }),
      },
    );
    const summary = readFileSync(md, "utf8");
    expect(summary).toContain("`sign-in`");
    expect(summary).toContain("| `test.leak` | Dent | confirmed | 1 |");
    expect(summary).not.toContain("hunter2");
    expect(summary).not.toContain("Data readable"); // a title is dynamic text
    expect(summary).not.toContain(APP);
    expect(summary).toContain(`_${SCOPE_DISCLAIMER}_`); // M1b: the fixed disclaimer line
  });
});
