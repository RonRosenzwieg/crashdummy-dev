import { z } from "zod";

export const ENGINE_ERROR_CODES = [
  "invalid-input",
  "not-verified",
  "consent-required",
  "not-found",
  "scan-running",
  "internal",
] as const;
export const EngineErrorCode = z.enum(ENGINE_ERROR_CODES);
export type EngineErrorCode = z.infer<typeof EngineErrorCode>;

/** Serializable error, as returned by MCP tools and printed by the CLI. */
export const EngineErrorShape = z
  .object({
    code: EngineErrorCode,
    message: z.string(),
    /** What to do next, written for a coding agent. */
    hint: z.string().optional(),
  })
  .strict();
export type EngineErrorShape = z.infer<typeof EngineErrorShape>;

export class EngineError extends Error {
  override readonly name = "EngineError";
  constructor(
    readonly code: EngineErrorCode,
    message: string,
    readonly hint?: string,
  ) {
    super(message);
  }

  toJSON(): EngineErrorShape {
    return {
      code: this.code,
      message: this.message,
      ...(this.hint === undefined ? {} : { hint: this.hint }),
    };
  }
}
