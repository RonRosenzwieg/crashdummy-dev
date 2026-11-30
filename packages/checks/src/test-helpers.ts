import type { CollectedAsset, ReconData } from "@crashdummy/core";

export const ORIGIN = "http://127.0.0.1:4101";

/** A JS asset collected by recon. */
export function asset(body: string, path = "/assets/index-AbC.js"): CollectedAsset {
  return { path, url: `${ORIGIN}${path}`, contentType: "text/javascript", body };
}

/** ReconData with an empty stack; override what a test needs. */
export function reconData(overrides: Partial<ReconData> = {}): ReconData {
  return {
    stack: {
      backends: [],
      technologies: [],
      assets: [],
      hints: { tables: [], buckets: [], rpcs: [] },
    },
    assets: [],
    backends: [],
    ...overrides,
  };
}

/** The entry page as recon saw it. */
export function page(
  headers: Record<string, string> = {},
  body = "<!doctype html><div id=app>",
): NonNullable<ReconData["html"]> {
  return { url: `${ORIGIN}/`, status: 200, headers: new Headers(headers), body };
}
