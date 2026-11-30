// The Action's scan step. Inputs arrive as environment variables (never interpolated into a
// shell). Ownership is proven with the private enrollment secret (PR #50 review): the CLI
// derives the challenge from it and the scan checks the live app publishes that challenge, so a
// public token alone never works. Without the secret, nothing is scanned.
//
// Nothing the CLI prints reaches the job log: its stdout (JSON) is parsed, its stderr is
// captured and dropped, and the log gets one fixed line per outcome. Error text can carry a hint
// with a token, or a value a browser quoted (PR #50 review).
import { spawnSync } from "node:child_process";
import { appendFileSync, existsSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const env = process.env;
const output = (name, value) => {
  if (env.GITHUB_OUTPUT) appendFileSync(env.GITHUB_OUTPUT, `${name}=${value}\n`);
};
const jobSummary = (text) => {
  if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, text);
};

/** One fixed line per exit code: the only thing this step writes to the job log. */
export const MESSAGES = {
  0: "Crash Dummy: the crash test finished.",
  1: "Crash Dummy: the crash test failed to run. Run it locally with the CLI to see why.",
  2: "Crash Dummy refused to scan: ownership isn't proven (the app must publish the token derived from your enrollment secret), or full mode has no consent.",
  3: "Crash Dummy: a confirmed finding is at or above the threshold.",
  4: "Crash Dummy: the crash test is incomplete, so it can't pass.",
  130: "Crash Dummy: the crash test was cancelled.",
};
const finish = (code) => {
  console.log(MESSAGES[code] ?? `Crash Dummy: the CLI exited ${String(code)}.`);
  output("exit-code", String(code));
};

if (!/^cd-enroll-[0-9a-f]{64}$/.test(env.CRASHDUMMY_ENROLLMENT_SECRET ?? "")) {
  console.log(
    "Crash Dummy refused to scan: the enrollment-secret input is missing or malformed. Run `npx --package @crashdummy-dev/cli@alpha crashdummy-dev verify init <url> --ci` once and store the secret it prints.",
  );
  jobSummary(
    "## Crash Dummy\n\n❌ **Refused**: no enrollment secret, so ownership can't be proven.\n",
  );
  output("exit-code", "2");
  process.exit(0);
}

// The target must be an http(s) URL before anything runs: an option-shaped value ("--help")
// must never reach the CLI as a flag (PR #50 review).
let target;
try {
  const url = new URL(env.CD_URL ?? "");
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error("not http(s)");
  target = url.href;
} catch {
  console.log("Crash Dummy: the url input isn't an http(s) URL, so nothing was scanned.");
  jobSummary("## Crash Dummy\n\n❌ **No crash test ran**: the url input isn't an http(s) URL.\n");
  output("exit-code", "1");
  process.exit(0);
}

// A fresh private directory per invocation: nothing from an earlier invocation in the same job
// (another target's summary or scan) can be read or posted by this one (PR #50 review).
const data = mkdtempSync(join(env.RUNNER_TEMP || tmpdir(), "crashdummy-"));
const summary = join(data, "summary.md");
const args = [
  env.CD_CLI,
  "scan",
  "--mode",
  env.CD_MODE || "passive",
  "--data-dir",
  data,
  "--enrollment-secret-env",
  "CRASHDUMMY_ENROLLMENT_SECRET",
  "--fail-on",
  env.CD_FAIL_ON || "dent",
  "--fail-on-incomplete",
  "--markdown",
  summary,
  "--json",
  ...(env.CD_ACCOUNTS ? ["--accounts", env.CD_ACCOUNTS] : []),
  ...(env.CD_AUTHORIZATION ? ["--authorization", env.CD_AUTHORIZATION] : []),
  ...(env.CD_BUILDER ? ["--builder", env.CD_BUILDER] : []),
  "--", // the target is a positional argument, never an option
  target,
];
const run = spawnSync(process.execPath, args, {
  encoding: "utf8",
  stdio: ["ignore", "pipe", "pipe"], // stderr captured, never printed
  maxBuffer: 64 * 1024 * 1024,
});
let result;
try {
  result = JSON.parse(run.stdout);
} catch {
  // Refused before a scan existed, or no scan output at all.
}
const rating = result?.summary?.rating;
// A pass needs proof from this invocation: exit 0 *and* a finished scan result with a complete
// rating. Exit 0 with anything else (help text, no output, an unparseable result) is an error,
// never a pass (PR #50 review).
const proven =
  result?.state === "finished" && rating !== undefined && rating.incomplete === undefined;
const code = run.status === 0 && !proven ? 1 : (run.status ?? 1);
finish(code);
if (rating !== undefined) {
  output("rating", String(rating.stars));
  output("incomplete", rating.incomplete === undefined ? "false" : "true");
}
// Only a summary this invocation wrote, in its own fresh directory.
if (existsSync(summary)) {
  const { readFileSync } = await import("node:fs");
  jobSummary(readFileSync(summary, "utf8"));
  output("summary", summary);
} else {
  jobSummary(`## Crash Dummy\n\n❌ **No crash test ran.** ${MESSAGES[code] ?? ""}\n`);
}
