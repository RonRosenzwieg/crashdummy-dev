import { ENGINE_NAME, ENGINE_VERSION } from "@crashdummy/core";
import { callTool, type Engine, type ToolDefinition } from "@crashdummy/engine";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  type CallToolResult,
  type Tool,
} from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { EARLY_ACCESS, earlyAccessTools } from "./policy.js";

/** What the agent reads when it connects: the loop, in order. */
export const INSTRUCTIONS = [
  "Crash Dummy crash-tests the app you're building, the way an attacker and a careless user would, before you deploy.",
  "1. verify_ownership with the app's URL. If it isn't verified, publish the token as instructed (a meta tag in the root layout is easiest), deploy, and call it again.",
  "2. crash_test with the URL. It returns a Safety Rating and a scanId.",
  "3. get_fix_plan with the scanId. Apply the items in order, using the repair prompt for your builder.",
  "4. recrash with the scanId. diff.fixed lists only findings it re-verified, each with its proof (what was observed, in which scan, by which requests); diff.unverified ones weren't re-verified: say so to the user, never call them fixed.",
  EARLY_ACCESS,
].join("\n");

type JsonSchemaObject = Tool["inputSchema"];

/** A tool's Zod schema as the JSON Schema an MCP client reads (input side or output side). */
function jsonSchema(schema: z.ZodType, io: "input" | "output"): JsonSchemaObject {
  return z.toJSONSchema(schema, { io, unrepresentable: "any" }) as JsonSchemaObject;
}

/**
 * The MCP surface: a thin translation of the engine's tools (DESIGN §3.7). Listing publishes each
 * tool's schemas; calling forwards to `callTool`, which validates input and output and turns every
 * failure into a typed error with a hint. The server holds no other logic.
 *
 * The handlers sit on the SDK's underlying server rather than `registerTool`, so the published
 * schemas are exactly the engine's contracts and invalid input comes back as the engine's typed
 * error (with its hint), not as a generic validation message.
 */
export function createMcpServer(
  engine: Engine,
  tools: readonly ToolDefinition[] = earlyAccessTools(),
): McpServer {
  const mcp = new McpServer(
    { name: ENGINE_NAME, title: "Crash Dummy", version: ENGINE_VERSION },
    { capabilities: { tools: {} }, instructions: INSTRUCTIONS },
  );
  const listed: Tool[] = tools.map((tool) => ({
    name: tool.name,
    title: tool.title,
    description: tool.description,
    inputSchema: jsonSchema(tool.input, "input"),
    outputSchema: jsonSchema(tool.output, "output"),
  }));

  const server = mcp.server;
  server.setRequestHandler(ListToolsRequestSchema, () => ({ tools: listed }));
  server.setRequestHandler(CallToolRequestSchema, async (request): Promise<CallToolResult> => {
    const outcome = await callTool(
      engine,
      request.params.name,
      request.params.arguments ?? {},
      tools,
    );
    if (outcome.ok) {
      const result = outcome.result as Record<string, unknown>;
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
        structuredContent: result,
      };
    }
    return {
      content: [{ type: "text", text: JSON.stringify(outcome.error, null, 2) }],
      isError: true,
    };
  });
  return mcp;
}
