import {
  computeSafetyRating,
  emptyStack,
  findingId,
  inputKey,
  ledgerEntry,
  type CheckRun,
  type LedgerEntry,
  type Finding,
  type Report,
} from "@crashdummy/core";
import { makeEvent, makeFinding } from "@crashdummy/core/testing";
import { describe, expect, it } from "vitest";
import { diffFindings } from "./diff.js";

const f = (checkId: string, location: string) =>
  makeFinding({ checkId, location, id: findingId(checkId, location) });
const run = (checkId: string, status: CheckRun["status"]): CheckRun => ({
  checkId,
  title: checkId,
  status,
  findings: 0,
  requests: 0,
  durationMs: 0,
});

function report(findings: Finding[], checks: CheckRun[]): Report {
  return {
    schemaVersion: 1,
    engine: { name: "crashdummy", version: "0.0.0" },
    scanId: "7f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b",
    target: { url: "http://x/", origin: "http://x" },
    mode: "passive",
    ownership: { method: "well-known", verifiedAt: "2026-11-15T09:00:00.000Z" },
    startedAt: "2026-11-15T09:00:00.000Z",
    finishedAt: "2026-11-15T09:00:01.000Z",
    durationMs: 1000,
    stack: emptyStack(),
    checks,
    findings,
    timeline: [],
    rating: computeSafetyRating(findings),
    stats: { requests: 0, blocked: 0, budgetExhausted: false },
  };
}

describe("diffFindings", () => {
  const before = report([f("a.x", "1"), f("a.x", "2"), f("b.y", "1"), f("c.z", "1")], []);

  // PR #35 review 3 (fail closed): until re-verification proves the same input was re-tested,
  // a finding the re-crash doesn't see is "not seen in this run (not re-verified)", never fixed,
  // whatever its check's status, even a clean pass.
  it.each<[string, CheckRun["status"]]>([
    ["passed", "passed"],
    ["failed (other findings)", "failed"],
    ["errored", "error"],
    ["timed out", "timeout"],
    ["was skipped", "skipped"],
  ])("a gone finding whose check %s is unverified, never fixed", (_name, status) => {
    const after = report([], [run("a.x", status)]);
    const diff = diffFindings(report([f("a.x", "1")], []), after);
    expect(diff.fixed).toEqual([]);
    expect(diff.unverified.map((r) => r.id)).toEqual([findingId("a.x", "1")]);
  });

  it("a gone finding whose check passed but couldn't judge some requests is unverified, never fixed", () => {
    // FALSE-PASS regression (20.11): a 503 on the re-crash must not read as "fixed".
    const after = report(
      [],
      [{ ...run("a.x", "passed"), inconclusive: "1 request couldn't be judged: 503 (×1)" }],
    );
    const diff = diffFindings(report([f("a.x", "1")], []), after);
    expect(diff.fixed).toEqual([]);
    expect(diff.unverified.map((r) => r.id)).toEqual([findingId("a.x", "1")]);
  });

  it("splits findings into remaining, introduced and unverified (fixed stays empty)", () => {
    const after = report(
      [f("a.x", "2"), f("b.y", "new")],
      [run("a.x", "failed"), run("b.y", "failed"), run("c.z", "error")],
    );
    const diff = diffFindings(before, after);
    const ids = (refs: { id: string }[]) => refs.map((r) => r.id);
    expect(diff.fixed).toEqual([]);
    expect(ids(diff.remaining)).toEqual([findingId("a.x", "2")]);
    expect(ids(diff.introduced)).toEqual([findingId("b.y", "new")]);
    expect(ids(diff.unverified)).toEqual([
      findingId("a.x", "1"),
      findingId("b.y", "1"),
      findingId("c.z", "1"),
    ]);
  });
});

describe("diffFindings: fixed needs proof (#36)", () => {
  const id = findingId("a.x", "1");
  const frame = makeEvent({ checkId: "a.x", seq: 7, label: "is refused" });
  const input = inputKey("a.x", "GET /tasks");
  const found = ledgerEntry("a.x", id, "found", {
    observed: "leak",
    events: [frame],
    inputs: [input],
  });
  const before = { ...report([f("a.x", "1")], [run("a.x", "failed")]), ledger: [found] };
  const safe = ledgerEntry("a.x", id, "safe", {
    observed: "signed out: 401",
    events: [frame],
    inputs: [input],
  });
  const after = (status: CheckRun["status"], ledger: LedgerEntry[], timeline = [frame]) => ({
    ...report([], [run("a.x", status)]),
    timeline,
    ledger,
  });

  it("a safe observation of the same input, in a run that finished: fixed, with the proof", () => {
    const diff = diffFindings(before, after("passed", [safe]));
    expect(diff.unverified).toEqual([]);
    expect(diff.fixed).toMatchObject([
      {
        id,
        proof: {
          scanId: "7f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b",
          observed: "signed out: 401",
          evidenceHash: safe.evidenceHash,
          steps: [{ label: "is refused" }],
        },
      },
    ]);
  });

  it.each<[string, Report, Report?]>([
    ["the leg didn't run (the check passed, nothing re-verified)", after("passed", [])],
    ["sign-in failed (the session check was skipped)", after("skipped", [])],
    ["the check stopped before the end", after("error", [safe])],
    ["the same run also proved it", after("passed", [{ ...found }, safe])],
    ["the proof's frames aren't in the report", after("passed", [safe], [])],
    ["an older report without a ledger", report([], [run("a.x", "passed")])],
    [
      "PR #42 blocker 2: the safe proof covers another input (a different filter, call or object)",
      after("passed", [
        ledgerEntry("a.x", id, "safe", {
          observed: "signed out: 401",
          events: [frame],
          inputs: [inputKey("a.x", "GET /tasks?other")],
        }),
      ]),
    ],
    [
      "the previous finding doesn't say what it was proven on",
      after("passed", [safe]),
      { ...before, ledger: [{ ...found, inputs: undefined }] },
    ],
  ])("never fixed when %s", (_name, afterReport, beforeReport = before) => {
    const diff = diffFindings(beforeReport, afterReport);
    expect(diff.fixed).toEqual([]);
    expect(diff.unverified.map((r) => r.id)).toEqual([id]);
  });
});
