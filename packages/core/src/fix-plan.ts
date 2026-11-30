import { CLI_COMMAND } from "./version.js";
import type { Builder, Finding } from "./schemas/finding.js";
import {
  emptySeverityCounts,
  FIX_PLAN_KIND,
  FIX_PLAN_SCHEMA_VERSION,
  FixPlan,
  type FixPlanItem,
  type RecrashInstruction,
} from "./schemas/fix-plan.js";
import type { Report } from "./schemas/report.js";
import { compareSeverityDesc } from "./schemas/severity.js";

export interface BuildFixPlanOptions {
  /** Prefer this builder's repair prompts. */
  builder?: Builder;
  /** Shell command prefix for re-crash. Default: `CLI_COMMAND`. */
  cli?: string;
  generatedAt?: Date;
}

/** Guardrails stated at the top of every plan. Written for a coding agent, not a human. */
export const AGENT_INSTRUCTIONS: readonly string[] = [
  "Work through the items in order. Each item is independent; finish and verify one before starting the next.",
  "Change only what an item asks for. Do not disable security features, delete data, or weaken access rules elsewhere to make a finding go away.",
  "If a secret leaked, rotate it in the provider's dashboard first, then remove it from the code. Never paste secret values into chat, commits or logs.",
  "Do not remove the crashdummy-verify meta tag or /.well-known/crashdummy.txt; the re-crash needs them.",
  'An item is fixed only when a re-crash lists it under fixed, with its proof. "Not re-verified" means the re-crash couldn\'t test it again: that is not proof it is fixed. If a re-crash still reports it, read the evidence again before trying another change.',
  "Findings marked 'likely' need a human decision: confirm the data is not meant to be public before changing it.",
];

export function recrashInstruction(scanId: string, cli: string, only?: string): RecrashInstruction {
  return {
    command:
      only === undefined ? `${cli} recrash ${scanId}` : `${cli} recrash ${scanId} --only ${only}`,
    mcp: { tool: "recrash", arguments: only === undefined ? { scanId } : { scanId, only: [only] } },
  };
}

/**
 * Turns a report into an ordered, agent-actionable plan. Deterministic: the same report and
 * options always produce the same plan, so plans can be diffed between crashes.
 * Order: confirmed before likely, then most severe first, then by finding id.
 */
export function buildFixPlan(report: Report, options: BuildFixPlanOptions = {}): FixPlan {
  const cli = options.cli ?? CLI_COMMAND;
  const findings = [...report.findings].sort(
    (a, b) =>
      Number(b.confidence === "confirmed") - Number(a.confidence === "confirmed") ||
      compareSeverityDesc(a.severity, b.severity) ||
      a.id.localeCompare(b.id),
  );
  const bySeverity = emptySeverityCounts();
  for (const f of findings) bySeverity[f.severity]++;

  const items = findings.map((finding, i): FixPlanItem =>
    toItem(finding, i + 1, report.scanId, cli, options.builder),
  );

  return FixPlan.parse({
    schemaVersion: FIX_PLAN_SCHEMA_VERSION,
    kind: FIX_PLAN_KIND,
    scanId: report.scanId,
    target: { origin: report.target.origin },
    generatedAt: (options.generatedAt ?? new Date(report.finishedAt)).toISOString(),
    ...(options.builder === undefined ? {} : { builder: options.builder }),
    rating: report.rating,
    summary: {
      total: findings.length,
      confirmed: findings.filter((f) => f.confidence === "confirmed").length,
      bySeverity,
    },
    instructions: [...AGENT_INSTRUCTIONS],
    items,
    recrash: recrashInstruction(report.scanId, cli),
  });
}

function toItem(
  finding: Finding,
  order: number,
  scanId: string,
  cli: string,
  builder: Builder | undefined,
): FixPlanItem {
  const builderPrompt = builder === undefined ? undefined : finding.fix.prompts[builder];
  const recrash = recrashInstruction(scanId, cli, finding.checkId);
  return {
    order,
    findingId: finding.id,
    checkId: finding.checkId,
    severity: finding.severity,
    confidence: finding.confidence,
    title: finding.title,
    why: finding.plainEnglish,
    change: { summary: finding.fix.generic, targets: finding.fix.changes },
    repairPrompt: builderPrompt ?? finding.fix.generic,
    prompts: finding.fix.prompts,
    verification: {
      steps: [
        ...finding.fix.verify,
        `Run \`${recrash.command}\` and confirm finding ${finding.id} is gone.`,
      ],
      recrash,
    },
    evidence: finding.evidence,
  };
}
