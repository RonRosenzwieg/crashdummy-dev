import {
  SCOPE_DISCLAIMER,
  describeNotRun,
  SEVERITY_LABELS,
  type Builder,
  type FixPlan,
  type FixPlanItem,
} from "@crashdummy/core";
import { formatReplay, formatStars } from "./replay.js";

export const FIX_PLAN_FILENAME = "crashdummy-fix-plan.md";
export const FIX_PLAN_JSON_FILENAME = "crashdummy-fix-plan.json";

const BUILDER_NAMES: Record<Builder, string> = {
  lovable: "Lovable",
  bolt: "Bolt",
  replit: "Replit",
  cursor: "Cursor",
  v0: "v0",
  base44: "Base44",
};

/** A fence longer than any backtick run inside the content, so prompts can't break out of it. */
function fence(content: string, info = "text"): string {
  const longest = Math.max(2, ...[...content.matchAll(/`+/g)].map((m) => m[0].length));
  const ticks = "`".repeat(longest + 1);
  return `${ticks}${info}\n${content}\n${ticks}`;
}

function inlineCode(value: string): string {
  return value.includes("`") ? `\`\` ${value} \`\`` : `\`${value}\``;
}

/**
 * Escapes text that ends up in Markdown prose (titles, reasons) so it can't inject structure:
 * newlines collapse to spaces (no injected headings or lists), and table pipes, HTML, links,
 * emphasis and code spans are escaped. `_` is left alone: it is harmless inside words and
 * escaping it would turn `user_id` into noise for the agent.
 */
function prose(value: string): string {
  return value.replace(/([\\`*[\]<>|])/g, "\\$1").replace(/\r?\n/g, " ");
}

function summaryLine(plan: FixPlan): string {
  const counts = Object.entries(plan.summary.bySeverity)
    .filter(([, n]) => n > 0)
    .reverse()
    .map(([severity, n]) => `${n} ${SEVERITY_LABELS[severity as keyof typeof SEVERITY_LABELS]}`);
  const findings = plan.summary.total === 1 ? "1 finding" : `${plan.summary.total} findings`;
  return `${findings}${counts.length > 0 ? ` (${counts.join(", ")})` : ""}`;
}

function renderItem(item: FixPlanItem, plan: FixPlan): string {
  const lines: string[] = [];
  const label = SEVERITY_LABELS[item.severity].toUpperCase();
  lines.push(`## ${item.order}. [${label}] ${prose(item.title)}`, "");
  lines.push(`- **Finding:** ${inlineCode(item.findingId)} · ${item.confidence}`);
  lines.push(`- **Why it matters:** ${prose(item.why)}`);
  lines.push(`- **What to change:** ${prose(item.change.summary)}`);
  for (const target of item.change.targets) {
    const hint = target.hint === undefined ? "" : ` — ${prose(target.hint)}`;
    lines.push(`  - ${target.kind} ${inlineCode(target.name)}${hint}`);
  }
  lines.push("");
  const promptFor =
    plan.builder === undefined
      ? "your coding agent"
      : `${BUILDER_NAMES[plan.builder]} or your coding agent`;
  lines.push(`**Repair prompt** (paste into ${promptFor}):`, "", fence(item.repairPrompt), "");
  const others = Object.entries(item.prompts).filter(
    ([builder, prompt]) => builder !== plan.builder && prompt !== item.repairPrompt,
  );
  for (const [builder, prompt] of others) {
    lines.push(
      `<details><summary>Prompt for ${BUILDER_NAMES[builder as keyof typeof BUILDER_NAMES]}</summary>`,
      "",
      fence(prompt),
      "",
      "</details>",
      "",
    );
  }
  lines.push("**Verify:**", "");
  item.verification.steps.forEach((step, i) => lines.push(`${i + 1}. ${step}`));
  lines.push(
    "",
    "**Crash Replay:**",
    "",
    fence(formatReplay(item.evidence.events, item.severity).join("\n")),
    "",
  );
  return lines.join("\n");
}

/**
 * Renders `crashdummy-fix-plan.md`: the file a builder hands to their coding agent. The agent
 * section comes first, so an agent that reads only the top still gets the rules.
 */
export function renderFixPlanMarkdown(plan: FixPlan): string {
  const out: string[] = [];
  out.push(`# Crash Dummy fix plan: ${plan.target.origin}`, "");
  out.push(
    `> Scan ${inlineCode(plan.scanId)} · ${plan.generatedAt.slice(0, 10)} · Safety Rating ${formatStars(plan.rating.stars)} ${plan.rating.stars}/5 · ${summaryLine(plan)}`,
    "",
  );
  out.push(`> ${SCOPE_DISCLAIMER}`, "");
  if (plan.rating.incomplete !== undefined) {
    out.push(
      `> **Incomplete rating.** ${describeNotRun(plan.rating.incomplete)}. The rating only covers the checks that ran; fix that and run the crash test again before trusting it.`,
      "",
    );
  }

  out.push("## For the coding agent", "");
  if (plan.items.length === 0) {
    out.push("The crash test found nothing to fix. Re-crash after your next change:", "");
  } else {
    out.push(
      `You are fixing ${plan.items.length === 1 ? "one issue" : `${plan.items.length} issues`} that a Crash Dummy crash test found in this app. Rules:`,
      "",
    );
    plan.instructions.forEach((rule, i) => out.push(`${i + 1}. ${rule}`));
    out.push("", "When every item is done, re-run the whole crash test:", "");
  }
  out.push(fence(plan.recrash.command, "sh"), "");
  out.push(
    `MCP: call ${inlineCode(plan.recrash.mcp.tool)} with ${inlineCode(JSON.stringify(plan.recrash.mcp.arguments))}.`,
    "",
  );

  if (plan.items.length > 0) {
    out.push("## Plan", "");
    out.push("| # | Severity | Finding | Change |", "|---|---|---|---|");
    for (const item of plan.items) {
      const targets = item.change.targets.map((t) => inlineCode(t.name)).join(", ") || "—";
      out.push(
        `| ${item.order} | ${SEVERITY_LABELS[item.severity]}${item.confidence === "likely" ? " (likely)" : ""} | ${prose(item.title)} | ${targets} |`,
      );
    }
    out.push("");
    for (const item of plan.items) out.push(renderItem(item, plan));
  }

  return `${out.join("\n").trimEnd()}\n`;
}

/** The JSON twin of the Markdown plan, for agents and MCP clients that prefer structure. */
export function renderFixPlanJson(plan: FixPlan): string {
  return `${JSON.stringify(plan, null, 2)}\n`;
}
