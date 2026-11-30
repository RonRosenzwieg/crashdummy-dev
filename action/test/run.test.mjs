// The Action's scan step, end to end against local apps (PR #50 review, blockers 2 and 4).
// Needs the bundle: `pnpm turbo run build --filter=@crashdummy-dev/cli...`, then `node --test action/test/`.
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import assert from "node:assert/strict";

const here = new URL(".", import.meta.url).pathname;
const runner = join(here, "..", "run.mjs");
const cli = join(here, "..", "..", "apps", "cli", "bundle", "crashdummy-dev.js");
const SECRET = `cd-enroll-${"0123456789abcdef".repeat(4)}`;
const OTHER = `cd-enroll-${"f".repeat(64)}`;
const servers = [];

before(async () => {
  servers.push(spawn(process.execPath, [join(here, "serve.mjs"), "8795", SECRET, "ok"]));
  servers.push(spawn(process.execPath, [join(here, "serve.mjs"), "8796", OTHER, "ok"]));
  await new Promise((r) => setTimeout(r, 500));
});
after(() => {
  for (const s of servers) s.kill();
});

/** One invocation of the scan step, as GitHub runs it: its own output and summary files. */
function step(runnerTemp, env) {
  const dir = mkdtempSync(join(tmpdir(), "cd-step-"));
  const outputs = join(dir, "outputs");
  const summary = join(dir, "summary");
  writeFileSync(outputs, "");
  writeFileSync(summary, "");
  const run = spawnSync(process.execPath, [runner], {
    encoding: "utf8",
    env: {
      PATH: process.env.PATH,
      RUNNER_TEMP: runnerTemp,
      GITHUB_OUTPUT: outputs,
      GITHUB_STEP_SUMMARY: summary,
      CD_CLI: cli,
      CD_FAIL_ON: "crash",
      ...env,
    },
  });
  const out = Object.fromEntries(
    readFileSync(outputs, "utf8")
      .trim()
      .split("\n")
      .filter(Boolean)
      .map((l) => l.split(/=(.*)/s).slice(0, 2)),
  );
  return { log: run.stdout + run.stderr, out, summary: readFileSync(summary, "utf8") };
}

test("blocker 4: a refused invocation never posts an earlier invocation's summary", () => {
  const runnerTemp = mkdtempSync(join(tmpdir(), "cd-runner-"));
  const first = step(runnerTemp, {
    CD_URL: "http://127.0.0.1:8795",
    CRASHDUMMY_ENROLLMENT_SECRET: SECRET,
  });
  assert.equal(first.out["exit-code"], "0");
  assert.ok(first.out.summary, "the first invocation wrote its summary");
  assert.match(first.summary, /✅ \*\*Passed\*\*/);

  // Same job, same runner temp; this app publishes another secret's challenge: refused.
  const second = step(runnerTemp, {
    CD_URL: "http://127.0.0.1:8796",
    CRASHDUMMY_ENROLLMENT_SECRET: SECRET,
  });
  assert.equal(second.out["exit-code"], "2");
  assert.equal(second.out.summary, undefined, "nothing to post: this invocation wrote no summary");
  assert.match(second.summary, /No crash test ran/);
  assert.doesNotMatch(second.summary, /Passed|Safety Rating/);
});

test("blocker 2: the job log gets fixed lines only, never the CLI's stderr (token-bearing hints)", () => {
  const runnerTemp = mkdtempSync(join(tmpdir(), "cd-runner-"));
  const refused = step(runnerTemp, {
    CD_URL: "http://127.0.0.1:8796",
    CRASHDUMMY_ENROLLMENT_SECRET: SECRET,
  });
  assert.equal(
    refused.log.trim(),
    "Crash Dummy refused to scan: ownership isn't proven (the app must publish the token derived from your enrollment secret), or full mode has no consent.",
  );
  assert.doesNotMatch(refused.log, /cd-verify-|cd-enroll-|well-known/);

  const missing = step(runnerTemp, { CD_URL: "http://127.0.0.1:8795" });
  assert.equal(missing.out["exit-code"], "2");
  assert.match(missing.log, /enrollment-secret input is missing/);
});

test("round 2: an option-shaped target never reaches the CLI, and fails the gate", () => {
  const runnerTemp = mkdtempSync(join(tmpdir(), "cd-runner-"));
  for (const url of ["--help", "-h", "file:///etc/passwd", "not a url"]) {
    const run = step(runnerTemp, { CD_URL: url, CRASHDUMMY_ENROLLMENT_SECRET: SECRET });
    assert.equal(run.out["exit-code"], "1", url);
    assert.match(run.summary, /No crash test ran/);
  }
});

test("round 2: an exit 0 without a finished, complete result from this invocation fails the gate", () => {
  const runnerTemp = mkdtempSync(join(tmpdir(), "cd-runner-"));
  const dir = mkdtempSync(join(tmpdir(), "cd-fake-cli-"));
  for (const [name, body] of [
    ["silent.mjs", ""],
    ["help.mjs", 'process.stdout.write("Usage: crashdummy scan [options] <url>\\n");'],
    [
      "incomplete.mjs",
      'process.stdout.write(JSON.stringify({ state: "finished", summary: { rating: { stars: 5, incomplete: [{ checkId: "x", reason: "y" }] } } }));',
    ],
  ]) {
    const fake = join(dir, name);
    writeFileSync(fake, body);
    const run = step(runnerTemp, {
      CD_URL: "http://127.0.0.1:8795",
      CRASHDUMMY_ENROLLMENT_SECRET: SECRET,
      CD_CLI: fake,
    });
    assert.equal(run.out["exit-code"], "1", name);
  }
});
