import type { HttpResponse } from "./scoped-http.js";

/**
 * What a response lets a check conclude (DESIGN §3.2). A clean verdict must be observed: a
 * server that is down, rate-limiting or timing out has said nothing about who may read what, so
 * it is never read as "denied".
 *
 * - `answered`: 2xx. The check judges the body.
 * - `denied`, only where the answer establishes it:
 *   - 401, 403, 404, 410;
 *   - PostgREST's 406 PGRST116 with "0 rows": a single row was requested and none is visible;
 *   - PostgREST's 405 with SQLSTATE 25006 on a database function: it tried to write in a
 *     read-only transaction (a definite answer, judged by `authz.rpc-read`);
 *   - Supabase Storage's 400 whose body says not found / unauthorized (Lab #1: the storage API
 *     answers a refused or missing object with HTTP 400).
 * - `inconclusive`: everything else, including every redirect (checks don't follow them, so
 *   where one leads is unknown: a path named "auth" proves nothing; a check with its own
 *   evidence, like exposed-files comparing with a control, may decide otherwise), any other 405/406 (PGRST106 unavailable schema, PGRST116 with several rows…), 5xx,
 *   429, 408, any other 4xx, and no response at all.
 */
export type Observation = "answered" | "denied" | "inconclusive";

const DENIAL_STATUSES = new Set([401, 403, 404, 410]);

type Observed = Pick<HttpResponse, "status" | "body" | "url"> & { headers?: Headers };

export function observe(response: Observed): Observation {
  const { status } = response;
  if (status >= 200 && status < 300) return "answered";
  if (DENIAL_STATUSES.has(status)) return "denied";
  if (status === 406 && isNoRowVisible(response)) return "denied";
  if (status === 405 && isReadOnlyRpcRefusal(response)) return "denied";
  if (status === 400 && isStorageDenial(response)) return "denied";
  return "inconclusive";
}

function pathOf(url: string): string {
  try {
    return new URL(url).pathname;
  } catch {
    return "";
  }
}

function jsonBody(body: string): Record<string, unknown> | undefined {
  try {
    const parsed: unknown = JSON.parse(body);
    return typeof parsed === "object" && parsed !== null
      ? (parsed as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
}

/** PostgREST: `{"code":"PGRST116","details":"The result contains 0 rows",…}`. */
function isNoRowVisible(response: Observed): boolean {
  if (!pathOf(response.url).startsWith("/rest/v1/")) return false;
  const body = jsonBody(response.body);
  const details = typeof body?.details === "string" ? body.details : "";
  return body?.code === "PGRST116" && /\b0 rows\b/.test(details);
}

/** PostgREST: a database function that tried to write under GET (SQLSTATE 25006). */
function isReadOnlyRpcRefusal(response: Observed): boolean {
  return (
    pathOf(response.url).startsWith("/rest/v1/rpc/") && jsonBody(response.body)?.code === "25006"
  );
}

/** Supabase Storage: `{"statusCode":"404","error":"not_found","message":"Object not found"}`. */
function isStorageDenial(response: Observed): boolean {
  let path: string;
  try {
    path = new URL(response.url).pathname;
  } catch {
    return false;
  }
  if (!path.startsWith("/storage/v1/")) return false;
  let parsed: unknown;
  try {
    parsed = JSON.parse(response.body);
  } catch {
    return false;
  }
  if (typeof parsed !== "object" || parsed === null) return false;
  const body = parsed as Record<string, unknown>;
  const raw = body.statusCode;
  const code = typeof raw === "string" || typeof raw === "number" ? String(raw) : "";
  const error = typeof body.error === "string" ? body.error : "";
  return (
    ["401", "403", "404"].includes(code) ||
    /not.?found|unauthori[sz]ed|forbidden|invalid.?jwt/i.test(error)
  );
}
