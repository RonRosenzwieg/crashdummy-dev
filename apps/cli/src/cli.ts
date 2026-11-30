import { readFileSync, writeFileSync } from "node:fs";
import {
  AUTHORIZED_USE,
  CLI_COMMAND,
  normalizeFormWaitMs,
  Authorization,
  ENGINE_VERSION,
  engineBuild,
  formatEngineBuild,
  Report,
  severityRank,
  Severity,
  systemClock,
  type Severity as SeverityType,
} from "@crashdummy/core";
import { Engine, EngineError, type CrashTestOutput, type EngineOptions } from "@crashdummy/engine";
import { DEFAULT_SLOWMO_FACTOR, planSlowmo, type ReplayFrame } from "@crashdummy/report";
import { Command, CommanderError, InvalidArgumentError, Option } from "commander";
import { formatDiff, formatMarkdownSummary, formatScanResult, type Verdict } from "./format.js";
import { defaultRegistry } from "./registry.js";
import { parseSlowmoFactor, playReplay } from "./replay.js";

/** Exit codes, stable for agents and CI. */
export const EXIT = {
  ok: 0,
  error: 1,
  /** Refused by a safety gate: ownership not verified, or no consent for full mode. */
  refused: 2,
  /** `--fail-on` threshold reached. */
  findings: 3,
  /** `--fail-on-incomplete`: the rating is incomplete, so the run can't pass. */
  incomplete: 4,
  cancelled: 130,
} as const;

export interface CliIO {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  /** Builds the engine. Tests inject transports and data dirs here. */
  createEngine?: (options: Pick<EngineOptions, "dataDir" | "onProgress">) => Engine;
  /** Ctrl-C. */
  signal?: AbortSignal;
  /** Waits between replay frames. Tests pass a fake; defaults to real time. */
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  /** ANSI colour for impact lines (a TTY without NO_COLOR). */
  color?: boolean;
}

interface ScanFlags {
  mode: "passive" | "full";
  accounts?: string;
  authorization?: string;
  builder?: "lovable" | "bolt" | "replit" | "cursor" | "v0" | "base44";
  only?: string[];
  formWaitMs?: number;
  json?: boolean;
  failOn?: SeverityType;
  failOnIncomplete?: boolean;
  markdown?: string;
  enrollmentSecretEnv?: string;
  dataDir?: string;
  slowmo?: number;
}

/** Runs the CLI and returns the exit code. Never calls process.exit itself. */
export async function run(argv: readonly string[], io: CliIO): Promise<number> {
  let exitCode: number = EXIT.ok;
  const engineFor = (dataDir: string | undefined, onScan?: (scanId: string) => void): Engine => {
    const options = {
      ...(dataDir === undefined ? {} : { dataDir }),
      onProgress: (scanId: string) => onScan?.(scanId),
    };
    return io.createEngine
      ? io.createEngine(options)
      : new Engine({ ...defaultRegistry(), cli: CLI_COMMAND, ...options });
  };

  const program = new Command()
    .name("crashdummy-dev")
    .description(
      "Crash-test apps you built with AI tools. Only scans apps whose ownership you have verified.",
    )
    // Resolving the commit spawns git, so only `--version` pays for it.
    .version(
      argv.includes("--version") || argv.includes("-V")
        ? formatEngineBuild(engineBuild())
        : ENGINE_VERSION,
    )
    .exitOverride()
    .configureOutput({ writeOut: io.stdout, writeErr: io.stderr })
    .showHelpAfterError();

  const dataDirOption = () =>
    new Option("--data-dir <dir>", "where challenges and scans are stored").default(".crashdummy");
  const slowmoOption = () =>
    new Option(
      "--slowmo [factor]",
      `play the Crash Replay in slow motion, factor times slower than the scan (default ${String(DEFAULT_SLOWMO_FACTOR)})`,
    )
      .preset(String(DEFAULT_SLOWMO_FACTOR))
      .argParser(parseSlowmoFactor);

  const verify = program
    .command("verify")
    .description("Prove you own an app before crash-testing it");
  verify
    .command("init")
    .argument("<url>", "your app's URL")
    .description("Issue a verification token and print how to publish it")
    .option(
      "--ci",
      "for CI (the GitHub Action): also issue a private enrollment secret; the token is derived from it",
    )
    .addOption(dataDirOption())
    .action(async (url: string, flags: { dataDir: string; ci?: boolean }) => {
      if (flags.ci === true) {
        const out = await engineFor(flags.dataDir).verifyEnroll({ url });
        io.stdout(
          [
            `Verification token for ${out.origin} (publish it on the app):`,
            "",
            `  ${out.token}`,
            "",
            out.instructions,
            "",
            "Enrollment secret (store it as the CI secret CRASHDUMMY_ENROLLMENT_SECRET; never publish it):",
            "",
            `  ${out.secret}`,
            "",
            "The token is derived from the secret, so CI proves ownership with the secret; the public token alone proves nothing.",
            "",
          ].join("\n"),
        );
        return;
      }
      const out = await engineFor(flags.dataDir).verifyInit({ url });
      io.stdout(`Verification token for ${out.origin}:\n\n  ${out.token}\n\n${out.instructions}\n`);
    });
  verify
    .command("check")
    .argument("<url>", "your app's URL")
    .description("Check that the token is published")
    .addOption(dataDirOption())
    .action(async (url: string, flags: { dataDir: string }) => {
      const out = await engineFor(flags.dataDir).verifyCheck({ url });
      io.stdout(`✓ Ownership of ${out.origin} verified (${out.method}).\n`);
    });

  program
    .command("scan")
    .argument("<url>", "your app's URL")
    .description(`Run a crash test. ${AUTHORIZED_USE}`)
    .addOption(
      new Option(
        "--mode <mode>",
        "passive: what a stranger sees · full: sends Dummy A and Dummy B in",
      )
        .choices(["passive", "full"])
        .default("passive"),
    )
    .option(
      "--accounts <file>",
      'full mode: {"dummyA":{"email","password","markers":["text only Dummy A\'s private data has"],"shared":{"dummyB":["text of data A shares with B"],"anyone":["text of data A made public"]}},"dummyB":{"email","password"}}',
    )
    .option("--authorization <file>", "JSON file with your signed authorization (full mode)")
    .addOption(
      new Option(
        "--builder <tool>",
        "the tool that built the app, for fitting repair prompts",
      ).choices(["lovable", "bolt", "replit", "cursor", "v0", "base44"]),
    )
    .option("--only <checkIds...>", "run only these checks")
    .option(
      "--form-wait-ms <ms>",
      "full mode: how long sign-in waits for the app's form to appear (default 30000)",
      (value: string) => {
        try {
          return normalizeFormWaitMs(Number(value));
        } catch {
          throw new InvalidArgumentError("a positive number of milliseconds (1000–60000)");
        }
      },
    )
    .addOption(
      new Option(
        "--fail-on <severity>",
        "exit 3 if a confirmed finding is at least this severe",
      ).choices([...Severity.options]),
    )
    .option(
      "--enrollment-secret-env <name>",
      "CI: prove ownership with the enrollment secret in this environment variable (see verify init --ci)",
    )
    .option("--fail-on-incomplete", "exit 4 if the rating is incomplete (some checks didn't run)")
    .option(
      "--markdown <file>",
      "also write a Markdown summary (for a CI job summary or a PR comment)",
    )
    .option("--json", "print the result as JSON")
    .addOption(slowmoOption().conflicts("json"))
    .addOption(dataDirOption())
    .action(async (url: string, flags: ScanFlags) => {
      let scanId: string | undefined;
      const engine = engineFor(flags.dataDir, (id) => (scanId = id));
      if (flags.enrollmentSecretEnv !== undefined) {
        // The secret never appears in argv or output: read from the environment only.
        await engine.enroll({ url, secret: process.env[flags.enrollmentSecretEnv] ?? "" });
      }
      const onAbort = () => {
        if (scanId) engine.cancel(scanId);
      };
      io.signal?.addEventListener("abort", onAbort, { once: true });
      try {
        const out = await engine.crashTest({
          url,
          mode: flags.mode,
          ...(flags.accounts === undefined ? {} : { accountsFile: flags.accounts }),
          ...(flags.authorization === undefined
            ? {}
            : { authorization: readAuthorization(flags.authorization) }),
          ...(flags.builder === undefined ? {} : { builder: flags.builder }),
          ...(flags.only === undefined ? {} : { only: flags.only }),
          ...(flags.formWaitMs === undefined ? {} : { formWaitMs: flags.formWaitMs }),
        });
        io.signal?.removeEventListener("abort", onAbort);
        // The scan is over: from here Ctrl-C only stops the replay.
        if (flags.slowmo !== undefined && out.state !== "running") {
          const saved = readReport(out.paths.report);
          if (saved) await play(planSlowmo(saved, slowmoOptions(flags.slowmo)));
          io.stdout("\n");
        }
        exitCode = report(out, flags);
      } finally {
        io.signal?.removeEventListener("abort", onAbort);
      }
    });

  program
    .command("replay")
    .argument("<scanId>", "a finished crash test")
    .description("Play the Crash Replay of a finished crash test")
    .addOption(slowmoOption())
    .addOption(dataDirOption())
    .action(async (scanId: string, flags: { slowmo?: number; dataDir: string }) => {
      const saved = engineFor(flags.dataDir).getReport({ scanId });
      // Without --slowmo the replay prints at once, like a log.
      const frames = planSlowmo(saved, slowmoOptions(flags.slowmo ?? DEFAULT_SLOWMO_FACTOR));
      await play(flags.slowmo === undefined ? frames.map((f) => ({ ...f, delayMs: 0 })) : frames);
    });

  program
    .command("recrash")
    .argument("<scanId>", "the scan to repeat")
    .description(
      "Repeat a crash test after fixing, and show what is fixed (with proof) and what is still there",
    )
    .option("--only <checkIds...>", "re-run only these checks")
    .addOption(
      new Option(
        "--fail-on <severity>",
        "exit 3 if a confirmed finding is at least this severe",
      ).choices([...Severity.options]),
    )
    .option("--json", "print the result as JSON")
    .addOption(dataDirOption())
    .action(async (scanId: string, flags: Omit<ScanFlags, "mode">) => {
      const out = await engineFor(flags.dataDir).recrash({
        scanId,
        ...(flags.only === undefined ? {} : { only: flags.only }),
      });
      exitCode = report(out, flags);
      if (!flags.json && out.diff) io.stdout(`\n${formatDiff(out.diff)}`);
    });

  program
    .command("status")
    .argument("<scanId>")
    .description("Show the state of a crash test")
    .addOption(dataDirOption())
    .action((scanId: string, flags: { dataDir: string }) => {
      io.stdout(`${JSON.stringify(engineFor(flags.dataDir).getStatus({ scanId }), null, 2)}\n`);
    });

  program
    .command("fix-plan")
    .argument("<scanId>")
    .description(
      "Print crashdummy-fix-plan.md for a finished crash test (hand it to your coding agent)",
    )
    .addOption(
      new Option("--builder <tool>", "pick repair prompts for this tool").choices([
        "lovable",
        "bolt",
        "replit",
        "cursor",
        "v0",
        "base44",
      ]),
    )
    .option("--json", "print the plan as JSON")
    .addOption(dataDirOption())
    .action(
      (
        scanId: string,
        flags: { builder?: ScanFlags["builder"]; json?: boolean; dataDir: string },
      ) => {
        const out = engineFor(flags.dataDir).getFixPlan({
          scanId,
          ...(flags.builder ? { builder: flags.builder } : {}),
        });
        io.stdout(flags.json ? `${JSON.stringify(out.plan, null, 2)}\n` : out.markdown);
      },
    );

  function slowmoOptions(factor: number) {
    return { factor, color: io.color ?? false };
  }

  async function play(frames: ReplayFrame[]): Promise<void> {
    await playReplay(frames, {
      stdout: io.stdout,
      sleep: io.sleep ?? ((ms, signal) => systemClock.sleep(ms, signal)),
      ...(io.signal === undefined ? {} : { signal: io.signal }),
    });
  }

  function report(
    out: CrashTestOutput,
    flags: Pick<ScanFlags, "json" | "failOn" | "failOnIncomplete" | "markdown">,
  ): number {
    const saved = out.state === "running" ? undefined : readReport(out.paths.report);
    io.stdout(flags.json ? `${JSON.stringify(out, null, 2)}\n` : formatScanResult(out, saved));
    const code = exitFor(out, saved, flags);
    if (flags.markdown !== undefined) {
      const verdict: Verdict =
        code === EXIT.ok
          ? "pass"
          : code === EXIT.findings
            ? "findings"
            : code === EXIT.incomplete
              ? "incomplete"
              : "failed";
      writeFileSync(flags.markdown, formatMarkdownSummary(out, saved, verdict));
    }
    return code;
  }

  function exitFor(
    out: CrashTestOutput,
    saved: Report | undefined,
    flags: Pick<ScanFlags, "failOn" | "failOnIncomplete">,
  ): number {
    if (out.state === "cancelled") return EXIT.cancelled;
    if (out.state === "failed") return EXIT.error;
    if (flags.failOn !== undefined && saved) {
      const threshold = severityRank(flags.failOn);
      const hit = saved.findings.some(
        (f) => f.confidence === "confirmed" && severityRank(f.severity) >= threshold,
      );
      if (hit) return EXIT.findings;
    }
    // A run that didn't finish, or whose rating is incomplete, never passes this gate.
    if (flags.failOnIncomplete === true && (saved === undefined || saved.rating.incomplete)) {
      return EXIT.incomplete;
    }
    return EXIT.ok;
  }

  try {
    await program.parseAsync(argv, { from: "user" });
    return exitCode;
  } catch (err) {
    if (err instanceof CommanderError) return err.exitCode === 0 ? EXIT.ok : EXIT.error;
    if (err instanceof EngineError) {
      io.stderr(`✗ ${err.message}\n${err.hint === undefined ? "" : `\n${err.hint}\n`}`);
      return err.code === "not-verified" || err.code === "consent-required"
        ? EXIT.refused
        : EXIT.error;
    }
    io.stderr(`✗ ${err instanceof Error ? err.message : String(err)}\n`);
    return EXIT.error;
  }
}

function readAuthorization(path: string): Authorization {
  try {
    return Authorization.parse(JSON.parse(readFileSync(path, "utf8")));
  } catch {
    // A fixed message: never a parse error's excerpt of the file (PR #50 review).
    throw new EngineError(
      "invalid-input",
      `--authorization ${path}: the file is missing, isn't valid JSON, or doesn't match the format.`,
      'Expected {"origin":"https://…","signedBy":"…","signedAt":"<ISO date>","statement":"…"}.',
    );
  }
}

function readReport(path: string): Report | undefined {
  try {
    return Report.parse(JSON.parse(readFileSync(path, "utf8")));
  } catch {
    return undefined;
  }
}
