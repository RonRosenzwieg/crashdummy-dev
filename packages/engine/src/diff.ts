import type { Finding, LedgerEntry, Report, TimelineEvent } from "@crashdummy/core";
import type { FindingRef, FindingsDiff, FixedRef } from "./contracts.js";

const ref = (f: Finding): FindingRef => ({
  id: f.id,
  checkId: f.checkId,
  severity: f.severity,
  title: f.title,
});

/**
 * Compares two scans by stable finding ID. "Fixed" needs proof (issue #36): the re-crash's own
 * ledger holds a `safe` entry for that finding id (or for its check's whole input), and that
 * check ran to its end in the re-crash. The runner only keeps a `safe` entry when the check's
 * preconditions held and it positively observed the safe behavior. Anything else, including an
 * older report without a ledger, leaves the finding `unverified`: not seen, not re-verified.
 */
export function diffFindings(before: Report, after: Report): FindingsDiff {
  const afterIds = new Set(after.findings.map((f) => f.id));
  const beforeIds = new Set(before.findings.map((f) => f.id));
  const diff: FindingsDiff = {
    fixed: [],
    remaining: [],
    introduced: after.findings.filter((f) => !beforeIds.has(f.id)).map(ref),
    unverified: [],
    ratingBefore: before.rating,
    ratingAfter: after.rating,
  };
  for (const finding of before.findings) {
    if (afterIds.has(finding.id)) {
      diff.remaining.push(ref(finding));
      continue;
    }
    const proof = proofFor(before, after, finding);
    if (proof === undefined) diff.unverified.push(ref(finding));
    else diff.fixed.push({ ...ref(finding), proof });
  }
  return diff;
}

function proofFor(before: Report, after: Report, finding: Finding): FixedRef["proof"] | undefined {
  // What the finding was proven on. Without it (an older report, a check that didn't say),
  // nothing can show the same input was re-tested: unverified (PR #42 review).
  const provenOn = (before.ledger ?? []).find(
    (e) => e.findingId === finding.id && e.outcome === "found",
  )?.inputs;
  if (provenOn === undefined || provenOn.length === 0) return undefined;
  const run = after.checks.find((c) => c.checkId === finding.checkId);
  if (run === undefined || (run.status !== "passed" && run.status !== "failed")) return undefined;
  const ledger = after.ledger ?? [];
  // A finding proven anywhere in this run is never fixed, whatever else was observed.
  if (ledger.some((e) => e.findingId === finding.id && e.outcome === "found")) return undefined;
  // The safe observation must cover every input the finding was proven on: the same request
  // shape, the same RPC call, the same object, the same script.
  const covers = (e: LedgerEntry) => provenOn.every((key) => (e.inputs ?? []).includes(key));
  const entry: LedgerEntry | undefined =
    ledger.find((e) => e.findingId === finding.id && e.outcome === "safe" && covers(e)) ??
    ledger.find(
      (e) =>
        e.checkId === finding.checkId && e.scope === "check" && e.outcome === "safe" && covers(e),
    );
  if (entry === undefined) return undefined;
  const bySeq = new Map(after.timeline.map((e) => [e.seq, e]));
  const steps = entry.events
    .map((seq) => bySeq.get(seq))
    .filter((e): e is TimelineEvent => e !== undefined)
    .map(step);
  // The proof must be in the report: frames that went missing prove nothing.
  if (steps.length !== entry.events.length) return undefined;
  return {
    scanId: after.scanId,
    observed: entry.observed,
    evidenceHash: entry.evidenceHash,
    steps,
    ...(entry.partial === true ? { partial: true as const } : {}),
  };
}

function step(e: TimelineEvent): FixedRef["proof"]["steps"][number] {
  const what =
    e.action.kind === "request"
      ? `${e.action.method} ${e.action.pathTemplate} on ${e.action.origin}`
      : e.action.verb;
  return {
    actor: e.actor,
    what,
    ...(e.result.status === undefined ? {} : { status: e.result.status }),
    label: e.label,
  };
}
