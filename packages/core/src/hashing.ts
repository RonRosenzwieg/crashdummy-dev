import { createHash } from "node:crypto";

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

/** Hash of a response body in the `sha256:<hex>` evidence format. */
export function responseHash(body: string | Uint8Array): `sha256:${string}` {
  return `sha256:${sha256Hex(body)}`;
}

/**
 * Stable finding ID: the same check on the same location yields the same ID across scans,
 * so a Re-crash can tell which findings were fixed.
 */
export function findingId(checkId: string, location: string): string {
  return `${checkId}:${sha256Hex(`${checkId}\n${location}`).slice(0, 12)}`;
}
