import { CLI_COMMAND } from "@crashdummy/core";
import {
  CrashTestInput,
  EngineError,
  TOOLS,
  type Engine,
  type ToolDefinition,
} from "@crashdummy/engine";
import { z } from "zod";

/**
 * Early access over MCP runs passive crash tests only: what any stranger can see, with read-only
 * requests. Full mode stays CLI-only. It signs two test accounts in through a browser, and the
 * owner attests that consent in a local authorization file, which an agent shouldn't fill in on
 * the owner's behalf. In full mode the browser bridge forwards reads, the sign-in itself, and
 * storage sign/list calls, plus database functions sent as GET; every other app write is held
 * back (DESIGN §2.2.2).
 * The tools an agent sees say so, and the limits are enforced here, not only described.
 */
export const EARLY_ACCESS =
  "Early access: passive crash tests only (what any stranger can see, read-only requests). Full mode with test accounts isn't available over MCP yet.";

const PassiveCrashTestInput = CrashTestInput.omit({ accountsFile: true, authorization: true })
  .extend({
    mode: z
      .literal("passive")
      .default("passive")
      .describe(
        "passive: what any stranger can see, with read-only requests. The only mode in early access.",
      ),
  })
  .strict();

/** Untrusted arguments → typed input, or an `invalid-input` error the agent can act on. */
function parseInput<T extends z.ZodType>(schema: T, input: unknown): z.output<T> {
  const result = schema.safeParse(input);
  if (result.success) return result.data;
  const issue = result.error.issues[0];
  const where = issue === undefined || issue.path.length === 0 ? "input" : issue.path.join(".");
  throw new EngineError(
    "invalid-input",
    `${where}: ${issue?.message ?? "invalid"}`,
    where === "mode" ? EARLY_ACCESS : undefined,
  );
}

function refuseFullScan(engine: Engine, scanId: string): void {
  if (engine.getStatus({ scanId }).mode === "full") {
    throw new EngineError(
      "invalid-input",
      "This scan used full mode, which isn't available over MCP in early access.",
      `Re-crash it with the CLI instead: ${CLI_COMMAND} recrash <scanId>.`,
    );
  }
}

/** The engine's tools, narrowed for early access. Same names, same outputs. */
export function earlyAccessTools(): ToolDefinition[] {
  return TOOLS.map((tool): ToolDefinition => {
    const base = tool as unknown as ToolDefinition;
    switch (tool.name) {
      case "crash_test":
        return {
          ...base,
          description: `${tool.description} ${EARLY_ACCESS}`,
          input: PassiveCrashTestInput,
          call: (engine, input) => base.call(engine, parseInput(PassiveCrashTestInput, input)),
        };
      case "recrash":
        return {
          ...base,
          call: (engine, input) => {
            const scanId = z.object({ scanId: z.string() }).safeParse(input).data?.scanId;
            if (scanId !== undefined) refuseFullScan(engine, scanId);
            return base.call(engine, input);
          },
        };
      default:
        return base;
    }
  });
}
