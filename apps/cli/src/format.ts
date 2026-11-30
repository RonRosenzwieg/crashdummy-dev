import {
  describeNotRun,
  formatEngineBuild,
  SCOPE_DISCLAIMER,
  SEVERITY_LABELS,
  severityRank,
  type Report,
  type SafetyRating,
  type Severity,
} from "@crashdummy/core";
import type { CrashTestOutput, FindingsDiff } from "@crashdummy/engine";
import { formatStars } from "@crashdummy/report";

export function formatScanResult(out: CrashTestOutput, report: Report | undefined): string {
  const lines: string[] = [];
  if (report) {
    lines.push(
      `Crash Dummy · ${report.target.origin} · ${report.mode} · engine ${formatEngineBuild(report.engine)}`,
    );
  }
  if (out.summary) {
    const { rating, findings, checks } = out.summary;
    lines.push(
      `Safety Rating ${formatStars(rating.stars)} ${rating.stars}/5 · ${findings.total} ${findings.total === 1 ? "finding" : "findings"}`,
      `Checks: ${checks.passed} passed · ${checks.failed} failed · ${checks.error} error · ${checks.timeout} timeout · ${checks.skipped} skipped`,
    );
    if (rating.incomplete) {
      lines.push(
        `Incomplete: ${describeNotRun(rating.incomplete)}. The rating only covers what ran.`,
      );
    }
    if (out.summary.aborted) lines.push(`Stopped early: ${out.summary.aborted}`);
  }
  if (report && report.findings.length > 0) {
    lines.push("");
    const width = Math.max(...report.findings.map((f) => SEVERITY_LABELS[f.severity].length));
    for (const f of report.findings) {
      const likely = f.confidence === "likely" ? " (likely)" : "";
      lines.push(
        `  ${SEVERITY_LABELS[f.severity].toUpperCase().padEnd(width)}  ${f.title}${likely}  [${f.checkId}]`,
      );
    }
  }
  if (out.error) lines.push(`Scan failed: ${out.error.message}`);
  lines.push(
    "",
    `Report:   ${out.paths.report}`,
    `Fix plan: ${out.paths.fixPlanMarkdown}`,
    "",
    `Next: ${out.next}`,
  );
  return `${lines.join("\n")}\n`;
}

export function formatDiff(diff: FindingsDiff): string {
  const stars = (r: SafetyRating) => `${String(r.stars)}/5${r.incomplete ? " (incomplete)" : ""}`;
  const lines = [`Safety Rating ${stars(diff.ratingBefore)} → ${stars(diff.ratingAfter)}`];
  if (diff.ratingAfter.incomplete) {
    lines.push(`Incomplete: ${describeNotRun(diff.ratingAfter.incomplete)}`);
  }
  const section = (title: string, refs: FindingsDiff["remaining"]) => {
    if (refs.length === 0) return;
    lines.push(`${title}:`);
    for (const r of refs)
      lines.push(`  ${SEVERITY_LABELS[r.severity].toUpperCase()}  ${r.title}  [${r.checkId}]`);
  };
  if (diff.fixed.length > 0) {
    lines.push("Fixed (re-verified):");
    for (const f of diff.fixed) {
      lines.push(`  ${SEVERITY_LABELS[f.severity].toUpperCase()}  ${f.title}  [${f.checkId}]`);
      lines.push(
        `    proof: ${f.proof.observed} (scan ${f.proof.scanId.slice(0, 8)})${f.proof.partial === true ? " (partial: more frames than shown)" : ""}`,
      );
      for (const s of f.proof.steps) {
        const status = s.status === undefined ? "" : ` → ${String(s.status)}`;
        lines.push(`      ${s.actor}: ${s.what}${status}`);
      }
    }
  }
  section("Still broken", diff.remaining);
  section("New", diff.introduced);
  section("Not seen in this run (not re-verified)", diff.unverified);
  return `${lines.join("\n")}\n`;
}

/** The job's outcome, as the summary states it first. */
export type Verdict = "pass" | "findings" | "incomplete" | "failed";

const VERDICTS: Record<Verdict, string> = {
  pass: "✅ **Passed**: no confirmed finding at or above the threshold, and the rating is complete.",
  findings: "❌ **Failed**: a confirmed finding is at or above the threshold.",
  incomplete:
    "⚠️ **Not a pass: the crash test is incomplete.** Some checks didn't run or couldn't judge every request, so the rating only covers what ran.",
  failed: "❌ **Failed**: the crash test didn't finish.",
};

/** A check id as the summary may show it: the engine's dotted kebab-case ids only. */
const SAFE_CHECK_ID = /^[a-z][a-z0-9-]*(?:\.[a-z0-9-]+)*$/;
const checkId = (id: string) => (SAFE_CHECK_ID.test(id) ? `\`${id}\`` : "`(unnamed check)`");

/**
 * A Markdown summary for a CI job summary or a PR comment (`--markdown`). Public, so it's built
 * only from fixed templates and engine-controlled values: the verdict, the stars, check ids,
 * severities, confidences and counts (PR #50 review). Never a finding's title, a reason text, a
 * browser error (Playwright quotes what it typed into a field), the target or a local path.
 * "Incomplete" is never shown as passing: it has its own verdict line, above everything else.
 */
export function formatMarkdownSummary(
  out: CrashTestOutput,
  report: Report | undefined,
  verdict: Verdict,
): string {
  const lines = ["## Crash Dummy", "", VERDICTS[verdict], ""];
  if (report) lines.push(`Engine ${formatEngineBuild(report.engine)} · ${report.mode} mode`, "");
  if (out.summary) {
    const { rating, findings } = out.summary;
    lines.push(
      `**Safety Rating ${formatStars(rating.stars)} ${String(rating.stars)}/5${rating.incomplete ? " (incomplete)" : ""}** · ${String(findings.total)} ${findings.total === 1 ? "finding" : "findings"} (${String(findings.confirmed)} confirmed)`,
      "",
    );
    if (rating.incomplete) {
      const ids = [...new Set(rating.incomplete.map((n) => n.checkId))];
      lines.push(`Didn't run, or couldn't judge every request: ${ids.map(checkId).join(", ")}`, "");
    }
  }
  if (report && report.findings.length > 0) {
    const counts = new Map<
      string,
      { check: string; severity: Severity; confidence: string; n: number }
    >();
    for (const f of report.findings) {
      const key = `${f.checkId} ${f.severity} ${f.confidence}`;
      const row = counts.get(key) ?? {
        check: f.checkId,
        severity: f.severity,
        confidence: f.confidence,
        n: 0,
      };
      row.n++;
      counts.set(key, row);
    }
    lines.push("| Check | Severity | Confidence | Findings |", "|---|---|---|---|");
    for (const r of [...counts.values()].sort(
      (a, b) => severityRank(b.severity) - severityRank(a.severity),
    )) {
      lines.push(
        `| ${checkId(r.check)} | ${SEVERITY_LABELS[r.severity]} | ${r.confidence === "confirmed" ? "confirmed" : "likely"} | ${String(r.n)} |`,
      );
    }
    lines.push("");
  }
  lines.push(
    "Details (what was found, the Crash Replay and the Fix Plan) stay out of this public summary: run the same crash test with the CLI to see them.",
    "",
    `_${SCOPE_DISCLAIMER}_`,
    "",
  );
  return lines.join("\n");
}
