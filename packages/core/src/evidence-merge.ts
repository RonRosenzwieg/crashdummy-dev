import type { Proof } from "./check.js";
import { responseHash, sha256Hex } from "./hashing.js";
import type { Finding } from "./schemas/finding.js";
import type { LedgerEntry } from "./schemas/report.js";
import { severityRank } from "./schemas/severity.js";

/**
 * The one place that decides how two versions of the same finding (same id) combine within a
 * run: evidence is monotonic (PR #35 review, round 3). A confirmed finding is never downgraded
 * by a weaker, later result; between equals, the more severe wins; otherwise the first stays.
 * Used for the live buffer (`ctx.found`), a check's returned list, and the scan's findings.
 */
export function mergeFinding(existing: Finding | undefined, incoming: Finding): Finding {
  if (existing === undefined) return incoming;
  const strength = (f: Finding) =>
    (f.confidence === "confirmed" ? 100 : 0) + severityRank(f.severity);
  return strength(incoming) > strength(existing) ? incoming : existing;
}

/** Adds findings to a map by id, through `mergeFinding`. */
export function mergeInto(map: Map<string, Finding>, findings: readonly Finding[]): void {
  for (const f of findings) map.set(f.id, mergeFinding(map.get(f.id), f));
}

/**
 * The ledger's merge rule (issue #36), the same monotonic idea as `mergeFinding`: for one finding
 * id in one run, `found` always beats `safe`, so a run that both proved a leak and saw one safe
 * answer for the same id never reads as fixed. Between equals, the first entry stays.
 */
export function mergeLedger(existing: LedgerEntry | undefined, incoming: LedgerEntry): LedgerEntry {
  if (existing === undefined) return incoming;
  return existing.outcome === "safe" && incoming.outcome === "found" ? incoming : existing;
}

/** A hashed, stable key for one input (a request shape, an RPC call, an object, a script). */
export function inputKey(...parts: readonly string[]): string {
  return sha256Hex(parts.join("\u0000")).slice(0, 16);
}

/**
 * The observation sentences the ledger may store: fixed templates with statuses and counts
 * only (PR #42 review: an allowlist, not a denylist). Anything else is withheld.
 */
const LEG = String.raw`(?:signed out|as Dummy B): \d{3}(?: with none of Dummy A's private data)?`;
const LEGS = String.raw`${LEG}; ${LEG}`;
export const OBSERVATION_TEMPLATES: readonly RegExp[] = [
  /^proven in this run$/,
  new RegExp(String.raw`^${LEG}$`),
  new RegExp(String.raw`^${LEGS}(?: \| ${LEGS})*$`),
  /^(?:signed out|as Dummy B): \d+ of Dummy A's file\(s\) in the bucket refused \(\d{3}(?:, \d{3})*\)$/,
  /^\/\.(?:env|git\/HEAD): \d{3}(?: \(not the file\))?$/,
  /^a request from an unknown origin got \d{3} without credentialed CORS for it$/,
  /^every checked security header is set on the entry page$/,
];

/** An observation as it may be persisted: one of the templates, or withheld. */
export function safeObservation(observed: string): string {
  return OBSERVATION_TEMPLATES.some((t) => t.test(observed))
    ? observed
    : "observation withheld (not a known template)";
}

/** Inputs a ledger entry can list; past it, it lists none and so proves nothing (fail closed). */
export const MAX_LEDGER_INPUTS = 1000;

/** A ledger entry from timeline frames: their `seq`s and a hash of what they show. */
export function ledgerEntry(
  checkId: string,
  findingId: string,
  outcome: LedgerEntry["outcome"],
  proof: Proof,
  scope?: "check",
): LedgerEntry {
  const shown = proof.events.map((e) => ({ actor: e.actor, action: e.action, result: e.result }));
  const all = [...new Set(proof.inputs)].sort();
  // Never truncated: an entry with more inputs than it can list covers none of them.
  const inputs = all.length > MAX_LEDGER_INPUTS ? [] : all;
  return {
    findingId,
    checkId,
    outcome,
    ...(scope === undefined ? {} : { scope }),
    evidenceHash: responseHash(JSON.stringify([findingId, outcome, proof.observed, shown, inputs])),
    observed: safeObservation(proof.observed),
    events: proof.events.slice(0, 12).map((e) => e.seq),
    ...(proof.events.length > 12 ? { partial: true as const } : {}),
    ...(inputs.length === 0 ? {} : { inputs }),
  };
}
