import { isIP } from "node:net";
import { z } from "zod";

/**
 * A scan target. Only http(s) URLs without embedded credentials are accepted.
 * `origin` is the unit of ownership verification and of the scope allowlist.
 */
export const Target = z
  .object({
    url: z.string(),
    origin: z.string(),
    hostname: z.string(),
    isLoopback: z.boolean(),
  })
  .strict();
export type Target = z.infer<typeof Target>;

export class InvalidTargetError extends Error {
  override readonly name = "InvalidTargetError";
}

export function isLoopbackHostname(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (isIP(host) === 4) return host.startsWith("127.");
  if (isIP(host) === 6) return host === "::1";
  return false;
}

export function parseTarget(input: string): Target {
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    throw new InvalidTargetError(`Not a valid URL: ${input}`);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new InvalidTargetError(`Only http(s) targets are supported, got ${url.protocol}`);
  }
  if (url.username !== "" || url.password !== "") {
    throw new InvalidTargetError("Target URLs must not contain credentials");
  }
  url.hash = "";
  return {
    url: url.toString(),
    origin: url.origin,
    hostname: url.hostname,
    isLoopback: isLoopbackHostname(url.hostname),
  };
}
