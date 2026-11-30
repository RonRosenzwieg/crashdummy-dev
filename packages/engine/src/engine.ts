import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  CLI_COMMAND,
  Accounts,
  assertConsent,
  buildFixPlan,
  ConsentRequiredError,
  describeNotRun,
  emptySeverityCounts,
  FileChallengeStore,
  InvalidTargetError,
  deriveChallengeToken,
  generateEnrollmentSecret,
  isEnrollmentSecret,
  issueChallenge,
  JsonlFileAuditSink,
  OwnershipNotVerifiedError,
  ownershipInstructions,
  parseTarget,
  runScan,
  ScanConfig,
  systemClock,
  verifyOwnership,
  type Check,
  type Clock,
  type Recon,
  type Report,
  type SessionProvider,
  type ScanProgress,
  type Target,
  type Transport,
  type VerifiedTarget,
} from "@crashdummy/core";
import { renderFixPlanJson, renderFixPlanMarkdown } from "@crashdummy/report";
import type { z } from "zod";
import {
  CrashTestInput,
  GetFixPlanInput,
  GetStatusInput,
  RecrashInput,
  VerifyCheckInput,
  VerifyInitInput,
  type CrashTestOutput,
  type GetFixPlanOutput,
  type GetStatusOutput,
  type RecrashOutput,
  type ScanSummary,
  type VerifyCheckOutput,
  type VerifyInitOutput,
  type VerifyOwnershipInput,
  type VerifyOwnershipOutput,
} from "./contracts.js";
import { diffFindings } from "./diff.js";
import { EngineError } from "./errors.js";
import { ScanStore, type ScanRecord } from "./store.js";

export interface EngineOptions {
  /** Where challenges and scans live, relative to `cwd`. Default: `.crashdummy`. */
  dataDir?: string;
  checks: readonly Check[];
  recon?: Recon;
  /** Signs Dummy A and Dummy B in for `full` mode. */
  signIn?: SessionProvider;
  transport?: Transport;
  clock?: Clock;
  resolveTxt?: (hostname: string) => Promise<string[][]>;
  /** Shell prefix used in re-crash commands. Default: `CLI_COMMAND`. */
  cli?: string;
  /** Base for relative paths (data dir, accounts files). Default: `process.cwd()`. */
  cwd?: string;
  /** Live progress for interactive surfaces (CLI spinner, `--slowmo`). */
  onProgress?: (scanId: string, progress: ScanProgress) => void;
}

interface Running {
  record: ScanRecord;
  controller: AbortController;
  progress: { completed: number; total: number; current?: string };
  done: Promise<void>;
}

/**
 * The application layer (DESIGN §3.7). Every surface (CLI, MCP, worker, GitHub Action) calls
 * these methods and only translates its transport. Inputs are validated here, errors are typed
 * `EngineError`s with an agent-readable hint, and every result is plain JSON.
 */
export class Engine {
  readonly store: ScanStore;
  readonly #options: EngineOptions;
  readonly #clock: Clock;
  readonly #cwd: string;
  readonly #running = new Map<string, Running>();

  constructor(options: EngineOptions) {
    this.#options = options;
    this.#clock = options.clock ?? systemClock;
    this.#cwd = options.cwd ?? process.cwd();
    this.store = new ScanStore(resolve(this.#cwd, options.dataDir ?? ".crashdummy"));
  }

  // --- verify -------------------------------------------------------------------------------

  /** Issues (or returns the existing) ownership challenge for a URL. */
  async verifyInit(input: VerifyInitInput): Promise<VerifyInitOutput> {
    const target = toTarget(parse(VerifyInitInput, input).url);
    this.store.ensure();
    const challenge = await issueChallenge(target, this.#challenges(), this.#clock);
    return {
      origin: target.origin,
      token: challenge.token,
      instructions: ownershipInstructions(challenge),
    };
  }

  /**
   * CI enrollment: a new private secret for an app, and the challenge derived from it, which
   * the app publishes. The challenge is stored too, so local scans work as well.
   */
  async verifyEnroll(input: VerifyInitInput): Promise<VerifyInitOutput & { secret: string }> {
    const target = toTarget(parse(VerifyInitInput, input).url);
    this.store.ensure();
    const secret = generateEnrollmentSecret();
    const challenge = {
      origin: target.origin,
      token: deriveChallengeToken(secret, target.origin),
      createdAt: this.#clock.wallTime().toISOString(),
    };
    await this.#challenges().put(challenge);
    return {
      origin: target.origin,
      token: challenge.token,
      instructions: ownershipInstructions(challenge),
      secret,
    };
  }

  /**
   * Uses an enrollment secret (from CI) as this data dir's challenge for the URL: the token it
   * derives is what the live app must publish. A malformed secret is refused, never guessed.
   */
  async enroll(input: { url: string; secret: string }): Promise<void> {
    const target = toTarget(parse(VerifyInitInput, { url: input.url }).url);
    if (!isEnrollmentSecret(input.secret)) {
      throw new EngineError(
        "not-verified",
        "The enrollment secret is missing or malformed, so the scan can't prove ownership.",
        `Run \`${CLI_COMMAND} verify init <url> --ci\` once, publish the token it prints, and store the secret it prints as a CI secret.`,
      );
    }
    this.store.ensure();
    await this.#challenges().put({
      origin: target.origin,
      token: deriveChallengeToken(input.secret, target.origin),
      createdAt: this.#clock.wallTime().toISOString(),
    });
  }

  async verifyCheck(input: VerifyCheckInput): Promise<VerifyCheckOutput> {
    const verified = await this.#verify(toTarget(parse(VerifyCheckInput, input).url));
    return { origin: verified.target.origin, verified: true, method: verified.method };
  }

  /**
   * One call for agents: verified already, or the token to publish and how. Never scans and never
   * throws for an unverified app: that's an expected state, answered with the next step.
   */
  async verifyOwnership(input: VerifyOwnershipInput): Promise<VerifyOwnershipOutput> {
    try {
      const done = await this.verifyCheck(input);
      return {
        origin: done.origin,
        verified: true,
        method: done.method,
        next: `Ownership of ${done.origin} is verified. Call crash_test with this url.`,
      };
    } catch (err) {
      if (!(err instanceof EngineError) || err.code !== "not-verified") throw err;
      const challenge = await this.verifyInit(input);
      return {
        origin: challenge.origin,
        verified: false,
        token: challenge.token,
        instructions: challenge.instructions,
        next: "Publish the token one of these ways, deploy, then call verify_ownership again.",
      };
    }
  }

  // --- crash_test ---------------------------------------------------------------------------

  async crashTest(
    input: CrashTestInput,
    internal: { previousScanId?: string } = {},
  ): Promise<CrashTestOutput> {
    const args = parse(CrashTestInput, input);
    const target = toTarget(args.url);
    this.store.ensure();
    this.store.prune(this.#clock.wallTime());
    this.#assertNotRunning(target);

    // Gates come first: no scan record exists for an unverified or unconsented target.
    const verified = await this.#verify(target);
    const accountsFile =
      args.accountsFile === undefined ? undefined : resolve(this.#cwd, args.accountsFile);
    const config = ScanConfig.parse({
      target: target.url,
      mode: args.mode,
      ...(accountsFile === undefined ? {} : { accounts: loadAccounts(accountsFile) }),
      ...(args.authorization === undefined ? {} : { authorization: args.authorization }),
      ...(args.only === undefined ? {} : { checks: { include: args.only } }),
      ...(args.formWaitMs === undefined ? {} : { budget: { formWaitMs: args.formWaitMs } }),
    });
    try {
      assertConsent(config, verified);
    } catch (err) {
      if (err instanceof ConsentRequiredError) {
        throw new EngineError(
          "consent-required",
          err.message,
          "Full mode needs accountsFile (Dummy A and Dummy B) and the owner's signed authorization. Use mode passive otherwise.",
        );
      }
      throw err;
    }

    const record: ScanRecord = {
      scanId: randomUUID(),
      createdAt: this.#clock.wallTime().toISOString(),
      state: "running",
      target: { url: target.url, origin: target.origin },
      mode: args.mode,
      ...(args.builder === undefined ? {} : { builder: args.builder }),
      ...(args.only === undefined ? {} : { only: args.only }),
      ...(args.formWaitMs === undefined ? {} : { formWaitMs: args.formWaitMs }),
      ...(accountsFile === undefined ? {} : { accountsFile }),
      ...(args.authorization === undefined ? {} : { authorization: args.authorization }),
      ...(internal.previousScanId === undefined ? {} : { previousScanId: internal.previousScanId }),
    };
    this.store.writeRecord(record);

    const running = this.#start(record, verified, config);
    if (args.wait) await running.done;
    return this.#crashTestOutput(record.scanId);
  }

  // --- get_status ---------------------------------------------------------------------------

  getStatus(input: GetStatusInput): GetStatusOutput {
    const { scanId } = parse(GetStatusInput, input);
    const running = this.#running.get(scanId);
    const record = running?.record ?? this.#record(scanId);
    const report = record.state === "running" ? undefined : this.store.readReport(scanId);
    const previous =
      record.previousScanId === undefined
        ? undefined
        : this.store.readReport(record.previousScanId);

    return {
      scanId,
      state: record.state,
      target: record.target.origin,
      mode: record.mode,
      startedAt: record.createdAt,
      ...(record.finishedAt === undefined ? {} : { finishedAt: record.finishedAt }),
      progress: running
        ? { ...running.progress }
        : { completed: report?.checks.length ?? 0, total: report?.checks.length ?? 0 },
      ...(report === undefined ? {} : { summary: summarize(report) }),
      ...(record.error === undefined ? {} : { error: record.error }),
      ...(record.previousScanId === undefined ? {} : { previousScanId: record.previousScanId }),
      ...(report && previous ? { diff: diffFindings(previous, report) } : {}),
      next: this.#next(record, report),
    };
  }

  /** Resolves when a scan started with `wait: false` has finished. */
  async waitFor(scanId: string): Promise<GetStatusOutput> {
    await this.#running.get(scanId)?.done;
    return this.getStatus({ scanId });
  }

  /** The kill switch for one scan (DESIGN §2). */
  cancel(scanId: string): GetStatusOutput {
    this.#running.get(scanId)?.controller.abort(new Error("cancelled by the user"));
    return this.getStatus({ scanId });
  }

  // --- get_fix_plan -------------------------------------------------------------------------

  getFixPlan(input: GetFixPlanInput): GetFixPlanOutput {
    const args = parse(GetFixPlanInput, input);
    const { report, record } = this.#finished(args.scanId);
    return this.#writeFixPlan(report, args.builder ?? record.builder);
  }

  /** The saved report of a scan that is no longer running (for replays and renderers). */
  getReport(input: GetStatusInput): Report {
    return this.#finished(parse(GetStatusInput, input).scanId).report;
  }

  #finished(scanId: string): { report: Report; record: ScanRecord } {
    const record = this.#running.get(scanId)?.record ?? this.#record(scanId);
    if (record.state === "running") {
      throw new EngineError(
        "scan-running",
        `Scan ${scanId} is still running.`,
        `Call get_status with scanId ${scanId} until its state is finished.`,
      );
    }
    const report = this.store.readReport(scanId);
    if (report === undefined) {
      throw new EngineError(
        "not-found",
        `Scan ${scanId} has no report (state: ${record.state}).`,
        record.error?.hint,
      );
    }
    return { report, record };
  }

  // --- recrash ------------------------------------------------------------------------------

  /** Repeats a scan with the same inputs and compares: fixed (with proof), still there, new, or not re-verified. */
  async recrash(input: RecrashInput): Promise<RecrashOutput> {
    const args = parse(RecrashInput, input);
    const previous = this.#record(args.scanId);
    const only = args.only ?? previous.only;
    const output = await this.crashTest(
      {
        url: previous.target.url,
        mode: previous.mode,
        wait: args.wait,
        ...(previous.accountsFile === undefined ? {} : { accountsFile: previous.accountsFile }),
        ...(previous.authorization === undefined ? {} : { authorization: previous.authorization }),
        ...(previous.builder === undefined ? {} : { builder: previous.builder }),
        ...(only === undefined ? {} : { only }),
        ...(previous.formWaitMs === undefined ? {} : { formWaitMs: previous.formWaitMs }),
      },
      { previousScanId: previous.scanId },
    );
    const status = this.getStatus({ scanId: output.scanId });
    return {
      ...output,
      previousScanId: previous.scanId,
      ...(status.diff === undefined ? {} : { diff: status.diff }),
    };
  }

  // --- internals ----------------------------------------------------------------------------

  #challenges(): FileChallengeStore {
    return new FileChallengeStore(this.store.challengesFile);
  }

  #record(scanId: string): ScanRecord {
    let record: ScanRecord | undefined;
    try {
      record = this.store.readRecord(scanId);
    } catch {
      record = undefined;
    }
    if (record === undefined) {
      throw new EngineError(
        "not-found",
        `No scan with id ${scanId}.`,
        "Use the scanId returned by crash_test or recrash.",
      );
    }
    return record;
  }

  #assertNotRunning(target: Target): void {
    for (const running of this.#running.values()) {
      if (running.record.target.origin === target.origin) {
        throw new EngineError(
          "scan-running",
          `A crash test of ${target.origin} is already running (${running.record.scanId}).`,
          `Call get_status with scanId ${running.record.scanId}, and start a new one when it has finished.`,
        );
      }
    }
  }

  async #verify(target: Target): Promise<VerifiedTarget> {
    const store = this.#challenges();
    try {
      return await verifyOwnership(target, {
        store,
        clock: this.#clock,
        ...(this.#options.transport === undefined ? {} : { transport: this.#options.transport }),
        ...(this.#options.resolveTxt === undefined ? {} : { resolveTxt: this.#options.resolveTxt }),
      });
    } catch (err) {
      if (!(err instanceof OwnershipNotVerifiedError)) throw err;
      // Agent-first: an unverified target gets a token and exact instructions in one call.
      const challenge = await issueChallenge(target, store, this.#clock);
      throw new EngineError(
        "not-verified",
        `Ownership of ${target.origin} is not verified yet.`,
        ownershipInstructions(challenge),
      );
    }
  }

  #start(record: ScanRecord, verified: VerifiedTarget, config: ScanConfig): Running {
    const controller = new AbortController();
    const progress: Running["progress"] = { completed: 0, total: 0 };
    const paths = this.store.paths(record.scanId);
    const onProgress = (p: ScanProgress) => {
      if (p.type === "started") progress.total = p.checks.length;
      else if (p.type === "check-started") progress.current = p.checkId;
      else if (p.type === "check-finished") {
        progress.completed++;
        delete progress.current;
      }
      this.#options.onProgress?.(record.scanId, p);
    };

    const done = (async () => {
      try {
        const report = await runScan(verified, config, {
          checks: this.#options.checks,
          ...(this.#options.recon === undefined ? {} : { recon: this.#options.recon }),
          ...(this.#options.signIn === undefined ? {} : { signIn: this.#options.signIn }),
          ...(this.#options.transport === undefined ? {} : { transport: this.#options.transport }),
          clock: this.#clock,
          auditSinks: [new JsonlFileAuditSink(paths.audit)],
          signal: controller.signal,
          scanId: record.scanId,
          onProgress,
        });
        this.store.writeReport(report);
        this.store.appendLedger(report);
        this.#writeFixPlan(report, record.builder);
        record.state = report.aborted ? "cancelled" : "finished";
      } catch (err) {
        record.state = "failed";
        record.error =
          err instanceof EngineError
            ? err.toJSON()
            : { code: "internal", message: err instanceof Error ? err.message : String(err) };
      } finally {
        record.finishedAt = this.#clock.wallTime().toISOString();
        this.store.writeRecord(record);
        this.#running.delete(record.scanId);
      }
    })();

    const running: Running = { record, controller, progress, done };
    this.#running.set(record.scanId, running);
    return running;
  }

  #writeFixPlan(report: Report, builder: ScanRecord["builder"]): GetFixPlanOutput {
    const plan = buildFixPlan(report, {
      cli: this.#options.cli ?? CLI_COMMAND,
      ...(builder ? { builder } : {}),
    });
    const markdown = renderFixPlanMarkdown(plan);
    const paths = this.store.paths(report.scanId);
    this.store.writeText(paths.fixPlanMarkdown, markdown);
    this.store.writeText(paths.fixPlanJson, renderFixPlanJson(plan));
    return {
      scanId: report.scanId,
      plan,
      markdown,
      paths: { markdown: paths.fixPlanMarkdown, json: paths.fixPlanJson },
    };
  }

  #crashTestOutput(scanId: string): CrashTestOutput {
    const status = this.getStatus({ scanId });
    return {
      scanId,
      state: status.state,
      ...(status.summary === undefined ? {} : { summary: status.summary }),
      paths: this.store.paths(scanId),
      ...(status.error === undefined ? {} : { error: status.error }),
      next: status.next,
    };
  }

  /** Agent-readable next step. */
  #next(record: ScanRecord, report: Report | undefined): string {
    const id = JSON.stringify({ scanId: record.scanId });
    switch (record.state) {
      case "running":
        return `The crash test is running. Call get_status with ${id} until state is "finished".`;
      case "failed":
        return (
          record.error?.hint ??
          `The crash test failed: ${record.error?.message ?? "unknown error"}.`
        );
      case "cancelled":
      case "finished": {
        const notRun = report?.rating.incomplete ?? [];
        const prefix =
          record.state === "cancelled"
            ? "The scan was stopped early, so results are partial. "
            : notRun.length > 0
              ? `The Safety Rating is incomplete: ${describeNotRun(notRun)}. It only covers what ran, so fix that and run the crash test again before trusting it. `
              : "";
        if (report === undefined || report.findings.length === 0) {
          return notRun.length > 0
            ? `${prefix}Nothing found in the checks that ran.`
            : `${prefix}No issues found. Re-crash after your next change: call recrash with ${id}.`;
        }
        const n = report.findings.length;
        return `${prefix}${n === 1 ? "1 issue" : `${n} issues`} found. Call get_fix_plan with ${id} (or open ${this.store.paths(record.scanId).fixPlanMarkdown}), apply the items in order, then call recrash with ${id}.`;
      }
    }
  }
}

function parse<T extends z.ZodType>(schema: T, input: unknown): z.output<T> {
  const result = schema.safeParse(input);
  if (!result.success) {
    const issue = result.error.issues[0];
    const where = issue === undefined || issue.path.length === 0 ? "input" : issue.path.join(".");
    throw new EngineError("invalid-input", `${where}: ${issue?.message ?? "invalid"}`);
  }
  return result.data;
}

function toTarget(url: string): Target {
  try {
    return parseTarget(url);
  } catch (err) {
    if (err instanceof InvalidTargetError) throw new EngineError("invalid-input", err.message);
    throw err;
  }
}

function loadAccounts(file: string): Accounts {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(file, "utf8"));
  } catch {
    // A fixed message: a JSON parse error quotes the file around the fault, which can be a
    // password (PR #50 review).
    throw new EngineError(
      "invalid-input",
      `Cannot read the accounts file ${file}: it's missing or isn't valid JSON.`,
    );
  }
  const result = Accounts.safeParse(raw);
  if (!result.success) {
    // A fixed message and, at most, the failing field's path in schema terms: never a key or a
    // value from the file. A schema message can quote one ("Unrecognized key: …"), and the file
    // holds passwords (PR #50 review).
    const known = new Set(["dummyA", "dummyB", "email", "password", "markers", "shared", "anyone"]);
    const path = (result.error.issues[0]?.path ?? []).map((p) =>
      typeof p === "number" || known.has(String(p)) ? String(p) : "…",
    );
    throw new EngineError(
      "invalid-input",
      `The accounts file ${file} doesn't match the expected format${path.length === 0 ? "" : ` (at ${path.join(".")})`}.`,
      'Expected {"dummyA":{"email":"…","password":"…"},"dummyB":{"email":"…","password":"…"}} with two different accounts.',
    );
  }
  return result.data;
}

export function summarize(report: Report): ScanSummary {
  const bySeverity = emptySeverityCounts();
  for (const f of report.findings) bySeverity[f.severity]++;
  const checks = { passed: 0, failed: 0, error: 0, timeout: 0, skipped: 0 };
  for (const c of report.checks) checks[c.status]++;
  return {
    rating: report.rating,
    findings: {
      total: report.findings.length,
      confirmed: report.findings.filter((f) => f.confidence === "confirmed").length,
      bySeverity,
    },
    checks,
    ...(report.aborted === undefined ? {} : { aborted: report.aborted.reason }),
  };
}
