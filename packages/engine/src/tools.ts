import type { z } from "zod";
import {
  CrashTestInput,
  CrashTestOutput,
  GetFixPlanInput,
  GetFixPlanOutput,
  GetStatusInput,
  GetStatusOutput,
  RecrashInput,
  RecrashOutput,
  VerifyOwnershipInput,
  VerifyOwnershipOutput,
} from "./contracts.js";
import type { Engine } from "./engine.js";
import { EngineError, type EngineErrorShape } from "./errors.js";

/**
 * The agent-facing tools (DESIGN §3.7). An MCP server registers each entry as a tool, with
 * `input`/`output` as its schemas, and forwards calls to `callTool`. It holds no other logic.
 */
export interface ToolDefinition<I extends z.ZodType = z.ZodType, O extends z.ZodType = z.ZodType> {
  name: string;
  title: string;
  description: string;
  input: I;
  output: O;
  call(engine: Engine, input: z.input<I>): Promise<z.output<O>>;
}

function tool<I extends z.ZodType, O extends z.ZodType>(
  definition: ToolDefinition<I, O>,
): ToolDefinition<I, O> {
  return definition;
}

export const TOOLS = [
  tool({
    name: "verify_ownership",
    title: "Verify app ownership",
    description:
      "Checks that the user owns an app, the precondition for any crash test. If it isn't verified yet, returns the token and exactly how to publish it (a meta tag, a file or a DNS record); publish it, deploy, and call verify_ownership again. Never scans.",
    input: VerifyOwnershipInput,
    output: VerifyOwnershipOutput,
    call: (engine, input) => engine.verifyOwnership(input),
  }),
  tool({
    name: "crash_test",
    title: "Crash-test an app",
    description:
      "Runs a Crash Dummy crash test on an app the user owns and returns a Safety Rating and a scanId. " +
      "Run it before deploying. If ownership isn't verified yet, the error's hint says exactly which meta tag or file to add; add it, deploy, and call crash_test again. " +
      "Then call get_fix_plan with the scanId.",
    input: CrashTestInput,
    output: CrashTestOutput,
    call: (engine, input) => engine.crashTest(input),
  }),
  tool({
    name: "get_status",
    title: "Get crash test status",
    description:
      "Returns the state, progress and (when finished) the summary of a crash test. Use it after crash_test with wait=false.",
    input: GetStatusInput,
    output: GetStatusOutput,
    call: (engine, input) => Promise.resolve(engine.getStatus(input)),
  }),
  tool({
    name: "get_fix_plan",
    title: "Get the fix plan",
    description:
      "Returns the ordered fix plan for a finished crash test: for each issue, what to change, why, the exact repair prompt and how to verify it. " +
      "Apply the items in order, following the plan's instructions, then call recrash.",
    input: GetFixPlanInput,
    output: GetFixPlanOutput,
    call: (engine, input) => Promise.resolve(engine.getFixPlan(input)),
  }),
  tool({
    name: "recrash",
    title: "Re-crash after fixing",
    description:
      "Repeats a crash test with the same settings and reports which issues are fixed, still present or new. " +
      "Pass `only` with a checkId to re-check a single fix quickly.",
    input: RecrashInput,
    output: RecrashOutput,
    call: (engine, input) => engine.recrash(input),
  }),
] as const;

export type ToolName = (typeof TOOLS)[number]["name"];

export type ToolResult = { ok: true; result: unknown } | { ok: false; error: EngineErrorShape };

/**
 * Calls a tool by name with untrusted arguments. Never throws: errors come back typed, with a hint
 * for the agent. Outputs are validated against the tool's output schema.
 */
export async function callTool(
  engine: Engine,
  name: string,
  args: unknown,
  tools: readonly ToolDefinition[] = TOOLS,
): Promise<ToolResult> {
  const definition = tools.find((t) => t.name === name);
  if (definition === undefined) {
    return {
      ok: false,
      error: {
        code: "invalid-input",
        message: `Unknown tool: ${name}`,
        hint: `Available: ${tools.map((t) => t.name).join(", ")}`,
      },
    };
  }
  try {
    const result: unknown = await definition.call(engine, args);
    return { ok: true, result: definition.output.parse(result) };
  } catch (err) {
    if (err instanceof EngineError) return { ok: false, error: err.toJSON() };
    return {
      ok: false,
      error: { code: "internal", message: err instanceof Error ? err.message : String(err) },
    };
  }
}
