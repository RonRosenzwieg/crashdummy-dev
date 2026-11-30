import { randomUUID } from "node:crypto";
import type {
  Check,
  CheckContext,
  DummySession,
  Recon,
  ReconData,
  SessionProvider,
  Sessions,
} from "./check.js";
import { systemClock, type Clock } from "./clock.js";
import { ScopedHttp } from "./http/scoped-http.js";
import { nodeTransport, type Transport } from "./http/transport.js";
import { ledgerEntry, mergeInto, mergeLedger } from "./evidence-merge.js";
import { computeSafetyRating } from "./rating.js";
import { AuditLog, type AuditSink } from "./safety/audit.js";
import { BudgetExceededError, RateLimiter, RequestBudget } from "./safety/budget.js";
import { assertConsent } from "./safety/consent.js";
import { KillSwitch, ScanKilledError } from "./safety/kill-switch.js";
import { assertVerified, type VerifiedTarget } from "./safety/ownership.js";
import { ScopeGuard } from "./safety/scope.js";
import { CheckMeta } from "./schemas/check.js";
import type { TimelineEvent } from "./schemas/evidence.js";
import { Finding } from "./schemas/finding.js";
import {
  Report,
  REPORT_SCHEMA_VERSION,
  type CheckRun,
  type CheckRunStatus,
  type LedgerEntry,
  type NotRun,
} from "./schemas/report.js";
import { ScanConfig, type ScanConfigInput } from "./schemas/scan-config.js";
import { compareSeverityDesc } from "./schemas/severity.js";
import { emptyStack } from "./schemas/stack.js";
import { parseTarget } from "./schemas/target.js";
import { TimelineRecorder } from "./timeline.js";
import { engineBuild, type EngineBuild } from "./version.js";

export const RECON_CHECK_ID = "recon";
export const SIGN_IN_CHECK_ID = "sign-in";

/** Progress events, so status surfaces (CLI spinner, MCP get_status, worker) can follow a scan. */
export type ScanProgress =
  | { type: "started"; scanId: string; checks: string[] }
  | { type: "check-started"; checkId: string }
  | { type: "check-finished"; run: CheckRun }
  | { type: "event"; event: TimelineEvent }
  | { type: "finished"; report: Report };

export interface RunScanOptions {
  checks: readonly Check[];
  recon?: Recon;
  /** Signs Dummy A and Dummy B in for `full` mode (DESIGN §3.1.1). */
  signIn?: SessionProvider;
  transport?: Transport;
  clock?: Clock;
  auditSinks?: readonly AuditSink[];
  /** External kill switch (Ctrl-C, a worker's cancel flag). */
  signal?: AbortSignal;
  scanId?: string;
  onProgress?: (progress: ScanProgress) => void;
  /** Which engine is running, for the report. Default: resolved once per process. */
  build?: EngineBuild;
}

/**
 * Runs a crash test. Refuses unverified targets and `full` mode without consent before a single
 * request is sent (DESIGN §2). Never throws for a failing check: its status says what happened.
 */
export async function runScan(
  verified: VerifiedTarget,
  configInput: ScanConfigInput,
  options: RunScanOptions,
): Promise<Report> {
  const clock = options.clock ?? systemClock;
  const config = ScanConfig.parse(configInput);
  const target = parseTarget(config.target);

  // --- Gates -------------------------------------------------------------------------------
  assertVerified(verified, target.origin, clock);
  assertConsent(config, verified);
  for (const check of options.checks) CheckMeta.parse(pickMeta(check));
  assertUniqueIds(options.checks);

  // --- Wiring ------------------------------------------------------------------------------
  const scanId = options.scanId ?? randomUUID();
  const startedMs = clock.now();
  const startedAt = clock.wallTime().toISOString();
  const scanTimeout = AbortSignal.timeout(config.budget.scanTimeoutMs);
  const kill = new KillSwitch(options.signal, scanTimeout);
  const audit = new AuditLog(scanId, options.auditSinks ?? [], clock, startedMs);
  const guard = new ScopeGuard(target);
  const scanBudget = new RequestBudget(config.budget.maxRequests, "scan");
  const root = new ScopedHttp(
    {
      guard,
      audit,
      scanBudget,
      limiter: new RateLimiter(config.budget.requestsPerSecond, clock),
      kill,
      transport: options.transport ?? nodeTransport,
      clock,
    },
    "runner",
  );
  const recorder = new TimelineRecorder(clock, startedMs);
  const emit = options.onProgress ?? (() => undefined);
  let emitted = 0;
  const flushEvents = () => {
    for (; emitted < recorder.events.length; emitted++) {
      const event = recorder.events[emitted];
      if (event) emit({ type: "event", event });
    }
  };

  const runs: CheckRun[] = [];
  const findings = new Map<string, Finding>();
  /** The evidence ledger (#36): what this run found or positively re-verified, by finding id. */
  const ledger = new Map<string, LedgerEntry>();
  /** Checks that should have run but didn't: the rating is incomplete without them. */
  const notRun: NotRun[] = [];
  const selected = selectChecks(options.checks, config);
  emit({
    type: "started",
    scanId,
    checks: [
      RECON_CHECK_ID,
      ...(wantsSessions(config, options.signIn) ? [SIGN_IN_CHECK_ID] : []),
      ...selected.map(({ check }) => check.id),
    ],
  });

  const base = (checkId: string, budget: RequestBudget, signal: AbortSignal) => ({
    scanId,
    mode: config.mode,
    target,
    http: root.forCheck(checkId, { budget, signal }),
    timeline: recorder.forCheck(checkId),
    signal,
    clock,
  });

  try {
    // --- Recon ---------------------------------------------------------------------------
    let recon: ReconData = { stack: emptyStack(), assets: [], backends: [] };
    /**
     * Recon judged every input it was meant to: it finished, nothing went unfetched. Otherwise a
     * check that reads its inputs can't be complete or call anything fixed (PR #35 review 3).
     */
    let reconComplete = false;
    if (options.recon && !kill.killed) {
      const reconRecon = options.recon;
      emit({ type: "check-started", checkId: RECON_CHECK_ID });
      let partial: ReconData | undefined;
      const outcome = await runIsolated(
        clock,
        kill,
        config.budget.checkTimeoutMs,
        config.budget.maxRequests,
        (budget, signal) =>
          reconRecon.run({
            ...base(RECON_CHECK_ID, budget, signal),
            admitBackend: (kind, origin) => guard.admitBackend(kind, origin),
            collected: (data) => {
              partial = data;
            },
          }),
      );
      if (outcome.status === "passed" && outcome.value) {
        recon = outcome.value;
      } else {
        notRun.push(notRunFor(RECON_CHECK_ID, outcome.message ?? outcome.status));
        // What it collected before it stopped is still judged (a secret in it is still a secret).
        if (partial !== undefined) {
          recon = {
            ...partial,
            inconclusive: [...(partial.inconclusive ?? []), `recon ${outcome.status}`],
          };
        }
      }
      reconComplete = outcome.status === "passed" && (recon.inconclusive?.length ?? 0) === 0;
      // Inputs recon couldn't fetch: the checks that read them can't be complete (a missing script
      // can hide a secret), so the rating says so.
      const reconGaps = summarizeUnjudged(recon.inconclusive ?? []);
      if (reconGaps !== undefined)
        notRun.push(notRunFor(RECON_CHECK_ID, `inconclusive: ${reconGaps}`));
      const run: CheckRun = {
        checkId: RECON_CHECK_ID,
        title: "Recon: collect the bundle and fingerprint the stack",
        status: outcome.status,
        findings: 0,
        requests: outcome.requests,
        durationMs: outcome.durationMs,
        ...(outcome.message === undefined ? {} : { message: outcome.message }),
        ...(reconGaps === undefined ? {} : { inconclusive: reconGaps }),
      };
      runs.push(run);
      flushEvents();
      emit({ type: "check-finished", run });
    }

    // --- Sign-in (full mode) -----------------------------------------------------------------
    let sessions: Sessions | undefined;
    let signInFailure: string | undefined;
    const provider = options.signIn;
    if (wantsSessions(config, provider) && config.accounts && provider && !kill.killed) {
      emit({ type: "check-started", checkId: SIGN_IN_CHECK_ID });
      const signed: Partial<Record<"dummyA" | "dummyB", DummySession>> = {};
      const runStatus: CheckRun = {
        checkId: SIGN_IN_CHECK_ID,
        title: "Sign in as Dummy A and Dummy B",
        status: "passed",
        findings: 0,
        requests: 0,
        durationMs: 0,
      };
      for (const actor of ["dummyA", "dummyB"] as const) {
        if (kill.signal.aborted) break; // the kill switch can fire between the two dummies
        const accounts = config.accounts;
        const outcome = await runIsolated(
          clock,
          kill,
          provider.timeoutMs ?? config.budget.checkTimeoutMs,
          provider.maxRequests ?? config.budget.maxRequests,
          (budget, signal) =>
            provider.signIn(
              {
                ...base(SIGN_IN_CHECK_ID, budget, signal),
                recon,
                ...(config.budget.formWaitMs === undefined
                  ? {}
                  : { formWaitMs: config.budget.formWaitMs }),
              },
              actor,
              accounts[actor],
            ),
        );
        runStatus.requests += outcome.requests;
        runStatus.durationMs += outcome.durationMs;
        if (outcome.status === "passed" && outcome.value) {
          signed[actor] = outcome.value;
        } else {
          runStatus.status = outcome.status;
          runStatus.message = `${actor === "dummyA" ? "Dummy A" : "Dummy B"}: ${outcome.message ?? "sign-in failed"}`;
          signInFailure = runStatus.message;
          break;
        }
      }
      if (signed.dummyA && signed.dummyB)
        sessions = { dummyA: signed.dummyA, dummyB: signed.dummyB };
      // A full scan whose sign-in failed or timed out is never complete, whichever checks ran
      // (PR #41 review: `--only` a public check gave 5/5).
      if (sessions === undefined) {
        notRun.push(notRunFor(SIGN_IN_CHECK_ID, runStatus.message ?? "sign-in didn't finish"));
      }
      runs.push(runStatus);
      flushEvents();
      emit({ type: "check-finished", run: runStatus });
    }

    // --- Checks --------------------------------------------------------------------------
    for (const { check, skip } of selected) {
      let run: CheckRun;
      const sessionSkip =
        check.requiresSessions === true && sessions === undefined
          ? `needs Dummy A and Dummy B signed in${signInFailure === undefined ? "" : ` (${signInFailure})`}`
          : undefined;
      if (
        skip !== undefined ||
        sessionSkip !== undefined ||
        kill.killed ||
        !check.appliesTo(recon.stack)
      ) {
        const message =
          skip ?? sessionSkip ?? (kill.killed ? "scan stopped" : "does not apply to this stack");
        // Off for this mode or this stack is by design; blocked by a failure is a gap.
        if (skip === undefined && (sessionSkip !== undefined || kill.killed)) {
          notRun.push(notRunFor(check.id, message));
        }
        run = {
          checkId: check.id,
          title: check.title,
          status: "skipped",
          findings: 0,
          requests: 0,
          durationMs: 0,
          message,
        };
      } else {
        emit({ type: "check-started", checkId: check.id });
        const unjudged: string[] = [];
        // Findings recorded as soon as they're proven, kept even if the check stops early. Every
        // combination of evidence goes through `mergeInto`: a confirmed finding is never
        // downgraded or dropped by a later, weaker result (PR #35 review 3).
        const kept = new Map<string, Finding>();
        // Positive observations of the safe behavior, by finding id (`ctx.verified`).
        const safe: LedgerEntry[] = [];
        // What each finding was proven on (`ctx.found(finding, inputs)`), by finding id.
        const provenOn = new Map<string, Set<string>>();
        const outcome = await runIsolated(
          clock,
          kill,
          check.timeoutMs ?? config.budget.checkTimeoutMs,
          check.maxRequests ?? config.budget.maxRequests,
          async (budget, signal) => {
            const ctx: CheckContext = {
              ...base(check.id, budget, signal),
              recon,
              ...(config.accounts === undefined ? {} : { accounts: config.accounts }),
              ...(sessions === undefined ? {} : { sessions }),
              inconclusive: (reason) => {
                unjudged.push(reason);
              },
              found: (finding, inputs = []) => {
                mergeInto(kept, validateFindings(check, [finding]));
                const set = provenOn.get(finding.id) ?? new Set<string>();
                for (const key of inputs) set.add(key);
                provenOn.set(finding.id, set);
              },
              verified: (findingId, proof) => {
                if (proof.events.length > 0) {
                  safe.push(ledgerEntry(check.id, findingId, "safe", proof));
                }
              },
              verifiedAll: (proof) => {
                if (proof.events.length > 0) {
                  safe.push(ledgerEntry(check.id, `${check.id}:*`, "safe", proof, "check"));
                }
              },
            };
            return validateFindings(check, await check.run(ctx));
          },
        );
        // A check that stopped early (budget, timeout, error) still reports what it proved, and
        // what it proved along the way is never replaced by a weaker version at the end.
        const merged = new Map(kept);
        mergeInto(merged, outcome.value ?? []);
        const checkFindings = [...merged.values()];
        // A check that judges recon's inputs can't be complete when recon missed some of them,
        // stopped, or didn't run.
        if (check.readsRecon === true && !reconComplete) unjudged.push("recon input");
        // A session check can't be complete when the browser refused part of what the app asked
        // for: those reads were never recorded (PR #34 review 4).
        if (check.requiresSessions === true && sessions !== undefined) {
          for (const gap of [
            ...(sessions.dummyA.captureGaps ?? []),
            ...(sessions.dummyB.captureGaps ?? []),
          ]) {
            unjudged.push(`capture ${gap}`);
          }
        }

        const inconclusive = summarizeUnjudged(unjudged);
        if (outcome.status === "error" || outcome.status === "timeout") {
          notRun.push(notRunFor(check.id, outcome.message ?? outcome.status));
        } else if (inconclusive !== undefined) {
          notRun.push(notRunFor(check.id, `inconclusive: ${inconclusive}`));
        }
        mergeInto(findings, checkFindings);
        // The ledger. A safe observation counts only if the check ran to its end, its recon
        // inputs were complete, and nothing in the run went unjudged: a capture gap, a recorded
        // variant that wasn't replayed, a cap or a 503 could hide the very input a previous
        // finding was proven on (PR #42 review: void them all, fail closed). A finding proven in
        // this run always beats a safe observation of the same id (`mergeLedger`).
        const gated =
          outcome.status === "passed" &&
          !(check.readsRecon === true && !reconComplete) &&
          unjudged.length === 0
            ? safe
            : [];
        for (const entry of [
          ...checkFindings.map((f) =>
            ledgerEntry(check.id, f.id, "found", {
              observed: "proven in this run", // never the title: it can name user data
              events: f.evidence.events,
              inputs: [...(provenOn.get(f.id) ?? [])],
            }),
          ),
          ...gated,
        ]) {
          ledger.set(entry.findingId, mergeLedger(ledger.get(entry.findingId), entry));
        }
        run = {
          checkId: check.id,
          title: check.title,
          status:
            outcome.status === "passed" && checkFindings.length > 0 ? "failed" : outcome.status,
          findings: checkFindings.length,
          requests: outcome.requests,
          durationMs: outcome.durationMs,
          ...(outcome.message === undefined ? {} : { message: outcome.message }),
          ...(inconclusive === undefined ? {} : { inconclusive }),
        };
      }
      runs.push(run);
      flushEvents();
      emit({ type: "check-finished", run });
    }

    // --- Report --------------------------------------------------------------------------
    const sorted = [...findings.values()].sort(
      (a, b) =>
        compareSeverityDesc(a.severity, b.severity) ||
        Number(b.confidence === "confirmed") - Number(a.confidence === "confirmed") ||
        a.id.localeCompare(b.id),
    );
    const report = Report.parse({
      schemaVersion: REPORT_SCHEMA_VERSION,
      engine: options.build ?? engineBuild(),
      scanId,
      target: { url: target.url, origin: target.origin },
      mode: config.mode,
      ownership: { method: verified.method, verifiedAt: verified.verifiedAt },
      startedAt,
      finishedAt: clock.wallTime().toISOString(),
      durationMs: Math.max(0, clock.now() - startedMs),
      stack: recon.stack,
      checks: runs,
      findings: sorted,
      timeline: [...recorder.events],
      rating: computeSafetyRating(sorted, notRun),
      stats: {
        requests: scanBudget.used,
        blocked: audit.count("blocked"),
        budgetExhausted: scanBudget.exhausted,
      },
      ...(kill.killed ? { aborted: { reason: kill.reason ?? "killed" } } : {}),
      ...(ledger.size === 0 ? {} : { ledger: [...ledger.values()] }),
    });
    emit({ type: "finished", report });
    return report;
  } finally {
    await options.signIn?.close?.().catch(() => undefined);
    await audit.close();
  }
}

/** "2 requests couldn't be judged: 503 (×1), timeout (×1)" */
function summarizeUnjudged(reasons: readonly string[]): string | undefined {
  if (reasons.length === 0) return undefined;
  const counts = new Map<string, number>();
  for (const r of reasons) counts.set(r, (counts.get(r) ?? 0) + 1);
  const parts = [...counts].map(([r, n]) => `${r} (×${String(n)})`).join(", ");
  const text = `${String(reasons.length)} request${reasons.length === 1 ? "" : "s"} couldn't be judged: ${parts}`;
  return text.length > 480 ? `${text.slice(0, 479)}…` : text;
}

function notRunFor(checkId: string, reason: string): NotRun {
  return { checkId, reason: reason.length > 500 ? `${reason.slice(0, 499)}…` : reason };
}

function wantsSessions(config: ScanConfig, provider: SessionProvider | undefined): boolean {
  return config.mode === "full" && config.accounts !== undefined && provider !== undefined;
}

interface IsolatedOutcome<T> {
  status: Exclude<CheckRunStatus, "failed" | "skipped">;
  value?: T;
  message?: string;
  requests: number;
  durationMs: number;
}

/** Runs one check with its own budget and timeout. A check that ignores its signal is abandoned. */
async function runIsolated<T>(
  clock: Clock,
  kill: KillSwitch,
  timeoutMs: number,
  maxRequests: number,
  fn: (budget: RequestBudget, signal: AbortSignal) => Promise<T>,
): Promise<IsolatedOutcome<T>> {
  const budget = new RequestBudget(maxRequests, "check");
  const timeout = new AbortController();
  const signal = AbortSignal.any([kill.signal, timeout.signal]);
  const started = clock.now();
  let timer: NodeJS.Timeout | undefined;
  let onKill: (() => void) | undefined;
  const timedOut = new Promise<"timeout">((resolve) => {
    timer = setTimeout(() => {
      timeout.abort(new Error(`check timed out after ${timeoutMs} ms`));
      resolve("timeout");
    }, timeoutMs);
  });
  const done = (status: IsolatedOutcome<T>["status"], extra: Partial<IsolatedOutcome<T>> = {}) => ({
    status,
    requests: budget.used,
    durationMs: Math.max(0, clock.now() - started),
    ...extra,
  });

  try {
    // The kill switch must stop the scan even if a check (or its transport) ignores the signal.
    const killed = new Promise<never>((_resolve, reject) => {
      onKill = () => {
        reject(new ScanKilledError(kill.reason ?? "killed"));
      };
      if (kill.signal.aborted) onKill();
      else kill.signal.addEventListener("abort", onKill, { once: true });
    });
    killed.catch(() => undefined);
    const result = await Promise.race([fn(budget, signal), timedOut, killed]);
    if (result === "timeout")
      return done("timeout", { message: `timed out after ${timeoutMs} ms` });
    return done("passed", { value: result });
  } catch (err) {
    if (timeout.signal.aborted)
      return done("timeout", { message: `timed out after ${timeoutMs} ms` });
    if (err instanceof ScanKilledError || kill.killed)
      return done("error", { message: `scan stopped: ${kill.reason ?? "killed"}` });
    if (err instanceof BudgetExceededError) return done("error", { message: err.message });
    return done("error", {
      message: err instanceof Error ? err.message.slice(0, 500) : String(err).slice(0, 500),
    });
  } finally {
    clearTimeout(timer);
    if (onKill) kill.signal.removeEventListener("abort", onKill);
  }
}

function validateFindings(check: Check, findings: unknown[]): Finding[] {
  return findings.map((raw, i) => {
    const result = Finding.safeParse(raw);
    if (!result.success) {
      throw new Error(
        `check ${check.id} returned an invalid finding #${i}: ${result.error.issues[0]?.message ?? ""}`,
      );
    }
    if (result.data.checkId !== check.id) {
      throw new Error(`check ${check.id} returned a finding for ${result.data.checkId}`);
    }
    return result.data;
  });
}

function selectChecks(
  checks: readonly Check[],
  config: ScanConfig,
): { check: Check; skip?: string }[] {
  const { include, exclude } = config.checks;
  return checks
    .filter(
      (check) =>
        (include === undefined || include.includes(check.id)) &&
        !(exclude ?? []).includes(check.id),
    )
    .map((check) =>
      check.modes.includes(config.mode)
        ? { check }
        : { check, skip: `requires ${check.modes.join(" or ")} mode` },
    );
}

function assertUniqueIds(checks: readonly Check[]): void {
  const seen = new Set<string>([RECON_CHECK_ID, SIGN_IN_CHECK_ID]);
  for (const check of checks) {
    if (seen.has(check.id)) throw new Error(`duplicate or reserved check id: ${check.id}`);
    seen.add(check.id);
  }
}

function pickMeta(check: Check): CheckMeta {
  return {
    id: check.id,
    title: check.title,
    modes: check.modes,
    ...(check.maxRequests === undefined ? {} : { maxRequests: check.maxRequests }),
    ...(check.timeoutMs === undefined ? {} : { timeoutMs: check.timeoutMs }),
  };
}
