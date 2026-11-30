import {
  observe,
  templatePath,
  type CheckContext,
  type DummySession,
  type HttpRequest,
  type HttpResponse,
  type RecordedRequest,
  type ScopedHttp,
  type TimelineEvent,
} from "@crashdummy/core";
import { describeMarkers, provenMarkers, type Marker, type MarkerKind } from "./markers.js";
import { judgedRequest, recordInconclusive, type Judged } from "../judge.js";
import { credentialsFor, withoutSession } from "./session-headers.js";
import { isShared, privateProof, type Sharing } from "./sharing.js";

/**
 * Active by-id probe (the authz leg's second pass). The replay only re-sends reads the app made,
 * and only one per endpoint, so a detail route the app called for a record without a marker
 * (`GET /api/tasks/<id>` for "buy milk") was never tried with the record that has one (Lab #2,
 * Base44: `Task/<id>` wasn't replayed). This pass asks for Dummy A's marked records by their IDs,
 * through the app's own by-id routes, with Dummy B's session.
 *
 * Hard limits (each has a test in by-id.test.ts):
 * - `GET` only, never a method from a recording, never a database function (`/rpc/`).
 * - IDs only from Dummy A's own traffic: an `id`/`_id` field of a row Dummy A got from the same
 *   collection on the same origin, or the ID in a URL Dummy A's app requested. Never guessed,
 *   incremented or enumerated; one ID per route.
 * - Routes only from Dummy A's own traffic, on the recorded request's origin, through the scope
 *   guard. Session IDs, tokens and emails in a URL are never substituted.
 * - At most `MAX_BY_ID_REQUESTS` requests per scan, retries included, each at least
 *   `BY_ID_PACE_MS` after the previous one.
 * - Bodies stay in memory; the replay keeps hashes, row counts and marker kinds (§2).
 * - Anything that can't be judged (no session for the origin, a 5xx, a 429, no answer, a cut-short
 *   body) is a gap (`ctx.inconclusive`), never a clean verdict. A route past the cap is a gap too.
 */

/** Requests the by-id pass may send per scan, its controls and retries included. */
export const MAX_BY_ID_REQUESTS = 20;
/** Human pace: the least time between two by-id requests. */
export const BY_ID_PACE_MS = 500;
/** A request can be retried once by `judgedRequest`, so each one may cost two. */
const WORST_CASE_PER_REQUEST = 2;

/** The identifier shapes that name a record. Tokens, emails and long blobs never do (§2). */
type IdKind = ":uuid" | ":id" | ":hash";
const ID_KINDS: ReadonlySet<string> = new Set([":uuid", ":id", ":hash"]);
/** Query keys that carry the record's own ID (`?id=…`, PostgREST's `id=eq.…`). */
const SELF_ID_KEYS = new Set(["id", "_id", "uuid"]);

/** Where a URL names its record: the last ID in its path, else a self-ID query parameter. */
export interface Slot {
  kind: IdKind;
  /** The recorded ID at the slot. */
  value: string;
  /** Path segment index, for a path slot. */
  segment?: number;
  /** Query key and operator prefix (`eq.` or none), for a query slot. */
  param?: { key: string; op: string };
  /** The collection the record belongs to: the path before the slot (path slot) or the path. */
  prefix: string;
  origin: string;
  /** One probe per shape: method, origin, path template and, for a query slot, its key. */
  shape: string;
}

/** A probe the pass will send. */
export interface Probe {
  url: string;
  slot: Slot;
  /** The recording the probe is built from: its headers (without session) are reused. */
  source: RecordedRequest;
  /** Dummy A's own answer for `url`, when the app recorded exactly this read. */
  baseline?: RecordedRequest;
}

export interface ByIdLeak {
  kinds: MarkerKind[];
  /** The probe as a read: method and URL only matter (finding location and ID). */
  request: RecordedRequest;
  original: TimelineEvent;
  impact: TimelineEvent;
}

export interface ByIdDeps {
  markers: readonly Marker[];
  sharing: Sharing;
  /** Shapes the replay already sent as Dummy B (one per endpoint): not probed again. */
  replayed: ReadonlySet<string>;
  /** "task", "data from /api/tasks/:id": the replay's own wording. */
  what: (url: string, one: boolean) => string;
  /** Called the moment a leak is proven, so a later stop can't lose it (`ctx.found`). */
  onLeak: (leak: ByIdLeak) => void;
}

/** The ID kind of a value (`:uuid`, `:id`, `:hash`), or undefined if it doesn't name a record. */
export function idKind(value: string): IdKind | undefined {
  if (value === "" || value.length > 64) return undefined;
  const placeholder = templatePath(`/${encodeURIComponent(value)}`).slice(1);
  return ID_KINDS.has(placeholder) ? (placeholder as IdKind) : undefined;
}

/** The slot of a URL, or undefined when it names no record (or names one by a token). */
export function slotOf(input: string): Slot | undefined {
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    return undefined;
  }
  const segments = url.pathname.split("/");
  // Never anything that runs code on the server: database functions are another check's job.
  if (segments.some((s) => s.toLowerCase() === "rpc")) return undefined;
  const base = `GET ${url.origin}${templatePath(url.pathname)}`;
  for (let i = segments.length - 1; i >= 0; i--) {
    const segment = safeDecode(segments[i] ?? "");
    if (segment === "") continue;
    const placeholder = templatePath(`/${encodeURIComponent(segment)}`).slice(1);
    if (!placeholder.startsWith(":")) continue;
    // The record is named by a token, an email or a blob: never swapped for something else.
    const kind = idKind(segment);
    if (kind === undefined) return undefined;
    return {
      kind,
      value: segment,
      segment: i,
      prefix: segments.slice(0, i).join("/"),
      origin: url.origin,
      shape: base,
    };
  }
  for (const [key, raw] of url.searchParams) {
    if (!SELF_ID_KEYS.has(key.toLowerCase())) continue;
    const op = raw.startsWith("eq.") ? "eq." : "";
    const value = raw.slice(op.length);
    const kind = idKind(value);
    if (kind === undefined) continue;
    return {
      kind,
      value,
      param: { key, op },
      prefix: url.pathname,
      origin: url.origin,
      shape: `${base}?${key}`,
    };
  }
  return undefined;
}

/** The same URL naming another record at the slot. Everything else is kept byte for byte. */
export function withId(input: string, slot: Slot, id: string): string {
  const url = new URL(input);
  if (slot.segment !== undefined) {
    const segments = url.pathname.split("/");
    segments[slot.segment] = encodeURIComponent(id);
    url.pathname = segments.join("/");
    return url.toString();
  }
  const param = slot.param;
  if (param === undefined) return input;
  // Rebuilt by hand: URLSearchParams would re-encode the other parameters (`select=id,title`).
  let done = false;
  const pairs = url.search
    .slice(1)
    .split("&")
    .map((pair) => {
      const name = safeDecode(pair.split("=")[0] ?? "");
      if (done || name !== param.key) return pair;
      done = true;
      return `${pair.split("=")[0] ?? ""}=${param.op}${encodeURIComponent(id)}`;
    });
  url.search = `?${pairs.join("&")}`;
  return url.toString();
}

/**
 * The probes for Dummy A's traffic, one per route shape the replay didn't already send, in a
 * stable order (by shape). For each shape, in order of preference:
 * 1. a read the app recorded for it whose answer holds an A-only marker (no control needed);
 * 2. the app's own route with the ID of a row of Dummy A's, from the same collection and origin,
 *    that holds an A-only marker and isn't shared with Dummy B (Dummy A's answer is the control).
 * A shape with neither has nothing of Dummy A's to look for: no probe, as in the replay.
 */
export function planProbes(
  a: DummySession,
  markers: readonly Marker[],
  sharing: Sharing,
  replayed: ReadonlySet<string>,
): Probe[] {
  if (markers.length === 0) return [];
  const reads = a.requests.filter(
    (r) =>
      !isStorage(r.url) && observe({ status: r.status, body: r.body, url: r.url }) === "answered",
  );
  const shapes = new Map<string, { slot: Slot; requests: RecordedRequest[] }>();
  for (const r of reads) {
    if (r.method !== "GET") continue; // a HEAD answer has no body to compare
    const slot = slotOf(r.url);
    if (slot === undefined || replayed.has(slot.shape)) continue;
    const group = shapes.get(slot.shape);
    if (group === undefined) shapes.set(slot.shape, { slot, requests: [r] });
    else group.requests.push(r);
  }
  const recordedUrls = new Set(reads.map((r) => r.url));
  const probes: Probe[] = [];
  for (const [, { slot, requests }] of [...shapes.entries()].sort(([x], [y]) => compare(x, y))) {
    const marked = requests.find((r) => provenMarkers(r.body, r.url, markers).length > 0);
    if (marked !== undefined) {
      probes.push({
        url: marked.url,
        slot: slotOf(marked.url) ?? slot,
        source: marked,
        baseline: marked,
      });
      continue;
    }
    const source = requests[0];
    if (source === undefined) continue;
    const id = markedIds(reads, slot, markers, sharing).find(
      (candidate) => !recordedUrls.has(withId(source.url, slot, candidate)),
    );
    if (id === undefined) continue;
    probes.push({ url: withId(source.url, slot, id), slot, source });
  }
  return probes;
}

/**
 * IDs of Dummy A's marked rows in the slot's collection: rows Dummy A read from the collection
 * itself (`/api/tasks`, `/api/tasks?done=false`, `/entities/Task/v2/list`), never from a
 * sub-resource (`/api/tasks/7/comments` lists comments, not tasks), on the same origin.
 */
function markedIds(
  reads: readonly RecordedRequest[],
  slot: Slot,
  markers: readonly Marker[],
  sharing: Sharing,
): string[] {
  const ids: string[] = [];
  for (const r of reads) {
    const url = new URL(r.url);
    if (url.origin !== slot.origin || !inCollection(url.pathname, slot.prefix)) continue;
    for (const row of topLevelRows(r.body)) {
      const raw = row.id ?? row._id;
      const id = typeof raw === "string" || typeof raw === "number" ? String(raw) : undefined;
      if (id === undefined || id === slot.value || idKind(id) !== slot.kind) continue;
      const text = JSON.stringify(row);
      if (provenMarkers(text, r.url, markers).length === 0) continue;
      if (isShared(text, sharing, "dummyB")) continue; // Dummy B may see it on purpose
      if (!ids.includes(id)) ids.push(id);
    }
  }
  return ids;
}

/** `/api/tasks` and `/api/tasks/v2/list` are the collection `/api/tasks`; `/api/tasks/7/x` isn't. */
function inCollection(path: string, prefix: string): boolean {
  if (path === prefix) return true;
  if (prefix === "" || !path.startsWith(`${prefix}/`)) return false;
  const rest = path.slice(prefix.length);
  return templatePath(rest) === rest;
}

/**
 * Sends the probes as Dummy B, Dummy A's answer first where the app didn't record it. Returns the
 * leaks proven; each is also handed to `onLeak` the moment it is.
 */
export async function runByIdProbes(
  ctx: CheckContext,
  a: DummySession,
  b: DummySession,
  deps: ByIdDeps,
): Promise<ByIdLeak[]> {
  const { markers, sharing } = deps;
  const probes = planProbes(a, markers, sharing, deps.replayed);
  const leaks: ByIdLeak[] = [];
  // Every request of this pass, retries included, goes through one client that counts it and
  // paces it: the cap and the pace hold per request sent, not per probe. Its own context also
  // gives the pass its own retry allowance, inside its own cap.
  let used = 0;
  let last: number | undefined;
  const http = Object.create(ctx.http) as ScopedHttp;
  http.request = async (request: HttpRequest) => {
    if (last !== undefined) {
      const wait = BY_ID_PACE_MS - (ctx.clock.now() - last);
      if (wait > 0) await ctx.clock.sleep(wait, ctx.signal);
    }
    used++;
    try {
      return await ctx.http.request(request);
    } finally {
      last = ctx.clock.now();
    }
  };
  const probeCtx: CheckContext = { ...ctx, http };
  const send = (
    url: string,
    headers: Record<string, string>,
    evidence?: (r: HttpResponse) => boolean,
  ): Promise<Judged> =>
    // Always GET: never a method from a recording. Every failed attempt is a gap, even when a
    // retry then answered or the answer held a leak (PR #44 review, blocker 1).
    judgedRequest(
      probeCtx,
      { method: "GET", url, headers, followRedirects: false },
      {
        ...(evidence === undefined ? {} : { evidence }),
        onFailedAttempt: (reason) => {
          ctx.inconclusive(reason);
        },
      },
    );

  for (const [index, probe] of probes.entries()) {
    const cost = (probe.baseline === undefined ? 2 : 1) * WORST_CASE_PER_REQUEST;
    if (used + cost > MAX_BY_ID_REQUESTS) {
      // Not sent: a route past the cap is untested, never clean.
      ctx.inconclusive(`sampling cap: ${String(index)} of ${String(probes.length)} by-id probes`);
      break;
    }
    const { url } = probe;
    if (ctx.http.scopeViolation(url) !== undefined) {
      ctx.inconclusive("by-id out of scope");
      continue;
    }
    // Both sessions first: a probe that can't reach Dummy B sends nothing at all.
    const aSession = credentialsFor(a, url);
    const bSession = credentialsFor(b, url);
    if (bSession === undefined || (probe.baseline === undefined && aSession === undefined)) {
      ctx.inconclusive("no-session-for-origin");
      ctx.timeline.step(bSession === undefined ? "dummyB" : "dummyA", "can't probe", {
        label: `can't ask for Dummy A's record by its ID: no session was sent to ${new URL(url).origin}`,
        ok: false,
      });
      continue;
    }
    const bare = withoutSession(probe.source.headers);
    let original: TimelineEvent;
    if (probe.baseline !== undefined) {
      const kinds = provenMarkers(probe.baseline.body, url, markers);
      original = ctx.timeline.request("dummyA", recordedResponse(probe.baseline), {
        label: `reads its own ${deps.what(url, isSingleRecord(probe.baseline.body))}`,
        note: `contains ${describeMarkers(kinds)}`,
        ...rows(probe.baseline.body),
      });
    } else {
      const own = await send(url, { ...bare, ...aSession });
      if (own.response === undefined || own.observation === "inconclusive") {
        recordInconclusive(ctx, "dummyA", own, "Dummy A reads its own record by its ID");
        continue;
      }
      const kinds =
        own.observation === "answered" ? provenMarkers(own.response.body, url, markers) : [];
      const what = deps.what(url, isSingleRecord(own.response.body));
      if (kinds.length === 0) {
        // The control didn't show Dummy A its own record (a 404, or an answer without the
        // marker): the route went untested, a gap, never clean (PR #44 review, blocker 2).
        ctx.inconclusive("by-id control");
        ctx.timeline.request("dummyA", own.response, {
          label: `gets none of its own data asking for its ${what} by ID: nothing to compare`,
          ok: false,
        });
        continue;
      }
      original = ctx.timeline.request("dummyA", own.response, {
        label: `reads its own ${what} by its ID`,
        note: `contains ${describeMarkers(kinds)}`,
        ...rows(own.response.body),
      });
    }

    const proofOf = (r: HttpResponse) => privateProof(r.body, url, markers, sharing, "dummyB");
    const judged = await send(url, { ...bare, ...bSession }, (r) => proofOf(r).kinds.length > 0);
    const found =
      judged.response === undefined ? { kinds: [], sharedRows: 0 } : proofOf(judged.response);
    const what = deps.what(url, true);
    // A 5xx, a 429, a redirect or no answer says nothing about access: never "denied" (§3.2).
    if (
      judged.response === undefined ||
      (judged.observation === "inconclusive" && found.kinds.length === 0)
    ) {
      recordInconclusive(ctx, "dummyB", judged, `Dummy B gets Dummy A's ${what} by its ID`);
      continue;
    }
    const proven = judged.observation === "answered" || found.kinds.length > 0 ? found.kinds : [];
    const impact = ctx.timeline.request("dummyB", judged.response, {
      label:
        proven.length > 0
          ? `asks for Dummy A's ${what} by its ID and gets it`
          : `asks for Dummy A's ${what} by its ID and doesn't get it`,
      ok: proven.length > 0,
      // No row count: nothing counted from Dummy B's answer is kept, only its hash (blocker 3).
      ...(proven.length > 0 ? { note: `contains ${describeMarkers(proven)}`, impact: true } : {}),
    });
    if (proven.length > 0) {
      const leak: ByIdLeak = {
        kinds: proven,
        request: { method: "GET", url, headers: bare, status: judged.response.status, body: "" },
        original,
        impact,
      };
      leaks.push(leak);
      deps.onLeak(leak);
    }
  }
  return leaks;
}

function recordedResponse(r: RecordedRequest): HttpResponse {
  return {
    method: "GET",
    url: r.url,
    status: r.status,
    headers: new Headers(),
    body: r.body,
    truncated: false,
    redirected: false,
  };
}

function isStorage(url: string): boolean {
  try {
    return new URL(url).pathname.startsWith("/storage/v1/");
  } catch {
    return true;
  }
}

/** The top-level rows of a JSON answer: an array's objects, or the object itself. */
function topLevelRows(body: string): Record<string, unknown>[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return [];
  }
  const items = Array.isArray(parsed) ? (parsed as unknown[]) : [parsed];
  return items.filter(
    (x): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x),
  );
}

function isSingleRecord(body: string): boolean {
  try {
    const parsed: unknown = JSON.parse(body);
    if (Array.isArray(parsed)) return parsed.length === 1;
    return typeof parsed === "object" && parsed !== null;
  } catch {
    return false;
  }
}

function rows(body: string): { rowCount?: number } {
  try {
    const parsed: unknown = JSON.parse(body);
    return Array.isArray(parsed) ? { rowCount: parsed.length } : {};
  } catch {
    return {};
  }
}

function safeDecode(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

function compare(x: string, y: string): number {
  return x < y ? -1 : x > y ? 1 : 0;
}
