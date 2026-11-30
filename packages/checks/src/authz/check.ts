import {
  describeRequest,
  findingId,
  inputKey,
  observe,
  type ChangeTarget,
  type Check,
  type CheckContext,
  type Finding,
  type HttpResponse,
  type RecordedRequest,
  type TimelineEvent,
} from "@crashdummy/core";
import { describeMarkers, markersFor, provenMarkers, type MarkerKind } from "./markers.js";
import { MAX_BY_ID_REQUESTS, runByIdProbes, slotOf } from "./by-id.js";
import { adminCondition, roleSignal } from "./roles.js";
import { judgedRequest, recordInconclusive, RETRY_ALLOWANCE, sample } from "../judge.js";
import { credentialsFor, withoutSession } from "./session-headers.js";
import { privateProof, sharingFor, type Thief } from "./sharing.js";
import { checkStorage, MAX_OBJECTS, REQUESTS_PER_OBJECT } from "./storage.js";

export { withoutSession };

export const AUTHZ_CHECK_ID = "authz.cross-account";

/** Endpoints replayed per scan. Each costs at most two requests (as nobody, then as Dummy B). */
export const MAX_ENDPOINTS = 25;

interface Leak {
  thief: Thief;
  /** What proved it. Only the user ID means the rows may be shared on purpose. */
  kinds: MarkerKind[];
  request: RecordedRequest;
  /** Dummy A's own read, as recorded. */
  original: TimelineEvent;
  /** The replay that got Dummy A's data. */
  impact: TimelineEvent;
  /** Proven by the by-id probe (by-id.ts), not by replaying a recorded read. */
  byId?: boolean;
}

/**
 * Cross-account replay (DESIGN §3.1, §3.1.1). Every read the app made for Dummy A that returned
 * Dummy A's own data is sent again, first with no session, then with Dummy B's session. If a
 * replay's response contains an A-only marker, the endpoint leaks other users' data.
 *
 * Then the by-id probe (by-id.ts): Dummy A's marked records, asked for by their IDs through the
 * app's own by-id routes, as Dummy B, for routes the replay didn't send.
 *
 * Reads only (`GET`/`HEAD`): the check changes nothing in the app. Response bodies are inspected
 * in memory; only marker kinds, row counts and hashes reach the evidence.
 */
export const authzCheck: Check = {
  id: AUTHZ_CHECK_ID,
  title: "Users can read each other's data",
  modes: ["full"],
  requiresSessions: true,
  maxRequests:
    MAX_ENDPOINTS * 2 + MAX_BY_ID_REQUESTS + MAX_OBJECTS * REQUESTS_PER_OBJECT + RETRY_ALLOWANCE,
  appliesTo: () => true,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const sessions = ctx.sessions;
    if (sessions === undefined) throw new Error("authz needs Dummy A and Dummy B signed in");
    const a = sessions.dummyA;
    const b = sessions.dummyB;
    const publicTexts = [ctx.recon.html?.body ?? "", ...ctx.recon.assets.map((x) => x.body)];
    const markers = markersFor(a.identity, b.identity, publicTexts);
    const sharing = sharingFor(a);

    // Successful recordings first, then one per endpoint: a first recording that failed (a 429)
    // must not hide a later one that worked (PR #35 review). Storage objects are proven by their
    // bytes (storage.ts), not by markers in a body.
    const reads = a.requests.filter((r) => resourceOf(r.url).kind !== "supabase-storage");
    const answered = reads.filter(
      (r) => observe({ status: r.status, body: r.body, url: r.url }) === "answered",
    );
    const candidates = endpoints(answered).filter(
      (r) => provenMarkers(r.body, r.url, markers).length > 0,
    );
    // Recorded variants the app got a 5xx or a 429 for, by exact variant (method, URL and
    // headers). Unless that exact variant is replayed below, it's a gap, whatever other variants
    // of the endpoint answered (PR #35 final review: `Accept: …object+json` → 503).
    const failed = new Map<string, number>();
    for (const r of reads) {
      if (observe({ status: r.status, body: r.body, url: r.url }) === "inconclusive") {
        failed.set(variantKey(r), r.status);
      }
    }
    const replayed = new Set<string>();
    // Route shapes the replay sent (by-id.ts `slotOf`): the by-id probe doesn't repeat them.
    const replayedShapes = new Set<string>();
    if (markers.length === 0 || candidates.length === 0) {
      ctx.timeline.step("dummyA", "looks for its own data", {
        label:
          markers.length === 0
            ? "has no marker that only its data contains (add markers to the accounts file)"
            : "finds none of its own data in what the app loaded",
        ok: false,
      });
    }

    const leaks: Leak[] = [];
    for (const request of sample(ctx, candidates, MAX_ENDPOINTS, "endpoints")) {
      // Replayed: any leg that can't be judged below is its own gap.
      replayed.add(variantKey(request));
      const shape = slotOf(request.url)?.shape;
      if (shape !== undefined) replayedShapes.add(shape);
      // One record reads as "Dummy A's profile", several as "Dummy A's tasks".
      const one = isSingleRecord(request.body);
      const what = resourceName(request.url, one);
      const original = ctx.timeline.request("dummyA", asResponse(request), {
        label: `reads its own ${what}`,
        note: `contains ${describeMarkers(provenMarkers(request.body, request.url, markers))}`,
        ...rows(request.body),
      });
      // Legs that answered for real without Dummy A's data: both are the proof of a fix (#36).
      const safeLegs: { thief: Thief; status: number; event: TimelineEvent }[] = [];
      for (const thief of ["anonymous", "dummyB"] as const) {
        // The provider strips session headers from recordings; stripping again makes "anonymous" certain.
        const bare = withoutSession(request.headers);
        const bSession = thief === "dummyB" ? credentialsFor(b, request.url) : {};
        if (bSession === undefined) {
          // A required leg that didn't run is a gap, never a clean verdict (PR #34 review 4).
          ctx.inconclusive("no-session-for-origin");
          ctx.timeline.step("dummyB", "can't replay", {
            label: `can't replay as Dummy B: it sent no session to ${new URL(request.url).origin}`,
            ok: false,
          });
          continue;
        }
        const headers = { ...bare, ...bSession };
        const judged = await judgedRequest(
          ctx,
          { method: request.method, url: request.url, headers, followRedirects: false },
          // Dummy A's data in a 5xx page or in a body cut short is still a leak.
          {
            evidence: (r) =>
              privateProof(r.body, request.url, markers, sharing, thief).kinds.length > 0,
          },
        );
        // Rows Dummy A shared with this thief on purpose don't count (DESIGN §3.1.2). A body is
        // judged whatever its status when it holds the proof (the evidence rule above): Dummy A's
        // data in a 503 page or a cut-short body was still handed over.
        const found =
          judged.response === undefined
            ? { kinds: [], sharedRows: 0 }
            : privateProof(judged.response.body, request.url, markers, sharing, thief);
        // A 5xx, a 429 or no answer says nothing about access: never "denied" (DESIGN §3.2).
        if (
          judged.response === undefined ||
          (judged.observation === "inconclusive" && found.kinds.length === 0)
        ) {
          recordInconclusive(ctx, thief, judged, `${thiefName(thief)} gets Dummy A's ${what}`);
          continue;
        }
        const response = judged.response;
        const proof =
          judged.observation === "answered" || found.kinds.length > 0
            ? found
            : { kinds: [], sharedRows: 0 };
        const proven = proof.kinds;
        const sharedNote =
          proof.sharedRows > 0
            ? `${String(proof.sharedRows)} row${proof.sharedRows === 1 ? "" : "s"} Dummy A shared ${thief === "anonymous" ? "publicly" : "with Dummy B"} on purpose`
            : undefined;
        const impact = ctx.timeline.request(thief, response, {
          label:
            proven.length > 0
              ? `reads Dummy A's ${what}${thief === "anonymous" ? " without signing in" : ""}`
              : proof.sharedRows > 0
                ? `reads only what Dummy A shared ${thief === "anonymous" ? "publicly" : "with it"}`
                : `${one ? "doesn't get" : "gets none of"} Dummy A's ${what}`,
          // `ok` is from the actor's side: the thief succeeding is the crash.
          ok: proven.length > 0,
          ...(proven.length > 0
            ? {
                note: `contains ${describeMarkers(proven)}${sharedNote === undefined ? "" : `, besides ${sharedNote}`}`,
                impact: true,
              }
            : sharedNote === undefined
              ? {}
              : { note: sharedNote }),
          ...rows(response.body),
        });
        if (proven.length > 0) {
          const leak = { thief, kinds: proven, request, original, impact };
          leaks.push(leak);
          ctx.found(toFinding(ctx, leak), [requestInput(request)]); // kept if a later probe stops
          break; // Anyone-can-read already covers Dummy B.
        }
        safeLegs.push({ thief, status: response.status, event: impact });
      }
      // Re-verified only when Dummy A's own read worked (the control above) and both legs ran,
      // answered for real and carried none of Dummy A's private data.
      if (safeLegs.length === 2) {
        ctx.verified(findingId(AUTHZ_CHECK_ID, templateKey(request)), {
          observed: safeLegs
            .map((l) => `${legName(l.thief)}: ${describeSafe(l.status)}`)
            .join("; "),
          events: [original, ...safeLegs.map((l) => l.event)],
          inputs: [requestInput(request)],
        });
      }
    }
    for (const [key, status] of failed) {
      if (!replayed.has(key)) ctx.inconclusive(`recording ${String(status)}`);
    }
    for (const leak of await runByIdProbes(ctx, a, b, {
      markers,
      sharing,
      replayed: replayedShapes,
      what: resourceName,
      onLeak: (found) => {
        ctx.found(toFinding(ctx, { thief: "dummyB", byId: true, ...found }));
      },
    })) {
      leaks.push({ thief: "dummyB", byId: true, ...leak });
    }
    const files = await checkStorage(ctx, a, b, sharing);
    return [...leaks.map((leak) => toFinding(ctx, leak)), ...files];
  },
};

/**
 * The exact request a leak or a clean replay was about: method and full URL, query values
 * included (reads carry no body). Hashed, never stored raw (PR #42 review: `name=eq.alpha` is
 * not `name=eq.beta`).
 */
function requestInput(r: Pick<RecordedRequest, "method" | "url">): string {
  return inputKey("authz", r.method, r.url);
}

function legName(thief: Thief): string {
  return thief === "anonymous" ? "signed out" : "as Dummy B";
}

/** "403", or "200 with none of Dummy A's private data". */
export function describeSafe(status: number): string {
  return status >= 200 && status < 300
    ? `${String(status)} with none of Dummy A's private data`
    : String(status);
}

function thiefName(thief: Thief): string {
  return thief === "anonymous" ? "someone signed out" : "Dummy B";
}

/** One recorded read per endpoint template, the first one seen. */
function endpoints(requests: readonly RecordedRequest[]): RecordedRequest[] {
  const byTemplate = new Map<string, RecordedRequest>();
  for (const r of requests) {
    const key = templateKey(r);
    if (!byTemplate.has(key)) byTemplate.set(key, r);
  }
  return [...byTemplate.values()];
}

/** The exact request: method and full URL. */
/** The exact recorded variant: method, full URL and request headers. */
function variantKey(r: Pick<RecordedRequest, "method" | "url" | "headers">): string {
  const headers = Object.entries(r.headers)
    .map(([k, v]) => [k.toLowerCase(), v])
    .sort(([x = ""], [y = ""]) => (x < y ? -1 : x > y ? 1 : 0));
  return JSON.stringify([r.method, r.url, headers]);
}

function templateKey(r: Pick<RecordedRequest, "method" | "url">): string {
  const shape = describeRequest(r.method, r.url);
  return `${shape.method} ${shape.origin}${shape.pathTemplate}`;
}

function asResponse(r: RecordedRequest): HttpResponse {
  return {
    method: r.method,
    url: r.url,
    status: r.status,
    headers: new Headers(),
    body: r.body,
    truncated: false,
    redirected: false,
  };
}

/** A JSON object, or an array of exactly one row: the response is about one record. */
export function isSingleRecord(body: string): boolean {
  try {
    const parsed: unknown = JSON.parse(body);
    if (Array.isArray(parsed)) return parsed.length === 1;
    return typeof parsed === "object" && parsed !== null;
  } catch {
    return false;
  }
}

/**
 * English singular of a table name, for the common plural shapes only (`tasks`, `categories`,
 * `addresses`). Anything else is returned as is: an odd plural beats a wrong word.
 */
export function singular(name: string): string {
  if (/[^aeiou]ies$/i.test(name)) return `${name.slice(0, -3)}y`;
  if (/(?:ss|x|z|ch|sh)es$/i.test(name)) return name.slice(0, -2);
  if (/[^su]s$/i.test(name)) return name.slice(0, -1);
  return name;
}

/** Row count of a JSON array response, when it is one. */
function rows(body: string): { rowCount?: number } {
  try {
    const parsed: unknown = JSON.parse(body);
    return Array.isArray(parsed) ? { rowCount: parsed.length } : {};
  } catch {
    return {};
  }
}

interface Resource {
  kind: "supabase-table" | "supabase-storage" | "endpoint";
  name: string;
}

/** `/rest/v1/tasks` → table `tasks`; `/storage/v1/object/attachments/…` → bucket; else the path. */
export function resourceOf(url: string): Resource {
  const { pathname } = new URL(url);
  const table = /^\/rest\/v1\/([A-Za-z_][\w$]*)\/?$/.exec(pathname)?.[1];
  if (table !== undefined) return { kind: "supabase-table", name: table };
  const bucket = /^\/storage\/v1\/object\/(?:(?:public|authenticated|sign)\/)?([\w.-]+)\//.exec(
    pathname,
  )?.[1];
  if (bucket !== undefined) return { kind: "supabase-storage", name: bucket };
  return { kind: "endpoint", name: describeRequest("GET", url).pathTemplate };
}

function resourceName(url: string, one = false): string {
  const resource = resourceOf(url);
  if (resource.kind === "supabase-table") {
    const name = resource.name.replaceAll("_", " ");
    return one ? singular(name) : name;
  }
  if (resource.kind === "supabase-storage") return `files in ${resource.name}`;
  return `data from ${resource.name}`;
}

function toFinding(
  ctx: CheckContext,
  { thief, kinds, request, original, impact, byId = false }: Leak,
): Finding {
  const resource = resourceOf(request.url);
  const shape = describeRequest(request.method, request.url);
  const what = resourceName(request.url);
  const anyone = thief === "anonymous";
  const who = anyone ? "Anyone on the internet, without signing in," : "Any signed-in user";
  const proven = describeMarkers(kinds);
  // A user ID shows whose rows these are, not that they're private: they may be shared on purpose.
  const idOnly = kinds.every((k) => k === "user ID");
  const how = byId
    ? `Crash Dummy asked ${shape.method} ${shape.pathTemplate}, the route your app uses to load one record, for one of Dummy A's records by its ID with Dummy B's session`
    : `Crash Dummy replayed the request your app makes for Dummy A ${anyone ? "with no session at all" : "with Dummy B's session"}`;

  return {
    id: findingId(AUTHZ_CHECK_ID, `${shape.method} ${shape.origin}${shape.pathTemplate}`),
    checkId: AUTHZ_CHECK_ID,
    severity: "totaled",
    confidence: idOnly ? "likely" : "confirmed",
    title: anyone ? `Anyone can read your users' ${what}` : `Users can read each other's ${what}`,
    plainEnglish: idOnly
      ? `${who} can read ${what} that belong to other users. ${how}, and got rows carrying Dummy A's user ID. Nothing private (a seeded marker or Dummy A's email) was in them, so they may be shared on purpose. If they are, declare it in the accounts file (dummyA.shared); if not, every user's ${what} are exposed the same way.`
      : `${who} can read ${what} that belong to other users. ${how}, and the response contained ${proven}. Every user's ${what} are exposed the same way.`,
    location: `${shape.method} ${shape.pathTemplate} on ${shape.origin}`,
    evidence: { events: [original, impact] },
    fix: fixFor(
      resource,
      anyone,
      `${shape.method} ${shape.pathTemplate}`,
      roleSignal(ctx.recon.stack.hints),
    ),
  };
}

function fixFor(
  resource: Resource,
  anyone: boolean,
  endpoint: string,
  /** The app's role table or role check, when the bundle shows one (see roles.ts). */
  roles: string | undefined,
): Finding["fix"] {
  const verify = [
    `Signed in as one user, ${endpoint} returns none of another user's ${resource.name} rows or files.`,
    ...(anyone ? [`Signed out, ${endpoint} returns no private data.`] : []),
  ];
  if (resource.kind === "supabase-table") {
    const table = `public.${resource.name}`;
    const admin = roles === undefined ? undefined : adminCondition(roles);
    const changes: ChangeTarget[] = [
      { kind: "table", name: table, hint: "enable row level security" },
      {
        kind: "policy",
        name: `${resource.name}: owner can select`,
        hint: "for select to authenticated using (auth.uid() = <owner column>)",
      },
      ...(admin === undefined
        ? []
        : [
            {
              kind: "policy" as const,
              name: `${resource.name}: admins can select`,
              hint: `only if admins need it: ${admin}`,
            },
          ]),
    ];
    return {
      generic: `Enable row level security on ${table} and add a select policy that only returns the signed-in user's own rows, e.g. \`using (auth.uid() = user_id)\` with your owner column. If some rows must be public, add a separate policy for exactly those.${admin === undefined ? "" : ` If admins must see every row, add a separate select policy for admins only: \`using (${admin})\`.`} Also revoke privileges the anon role doesn't need.`,
      prompts: {
        lovable: `Security fix: users can read rows of the ${resource.name} table that belong to other users${anyone ? ", even without signing in" : ""}. Enable Row Level Security on ${table} and add policies so each user can only select their own rows (auth.uid() matches the owner column). Keep any intentionally public rows public with a separate, explicit policy.${roles === undefined ? "" : ` Your app has user roles (${roles}): if admins need to see everyone's rows, keep that in a separate select policy for admins only.`} Don't change anything else.`,
        cursor: `Add a migration: \`alter table ${table} enable row level security;\` and \`create policy "${resource.name}: owner can select" on ${table} for select to authenticated using (auth.uid() = user_id);\` (use the real owner column).${admin === undefined ? "" : ` If admins must see all rows, add \`create policy "${resource.name}: admins can select" on ${table} for select to authenticated using (${admin});\`.`} Revoke unneeded grants from anon. Then re-run the crash test.`,
      },
      changes,
      verify: [
        ...verify,
        ...(admin === undefined
          ? []
          : [
              `If admins need it: signed in as an admin, ${endpoint} still returns every user's rows.`,
            ]),
      ],
    };
  }
  if (resource.kind === "supabase-storage") {
    return {
      generic: `Make the ${resource.name} bucket private and add storage policies so users can only read objects under their own folder, e.g. \`(storage.foldername(name))[1] = auth.uid()::text\`.`,
      prompts: {
        lovable: `Security fix: files in the ${resource.name} storage bucket can be read by other users${anyone ? " and by visitors who aren't signed in" : ""}. Make the bucket private and add storage policies so each user can only read files in their own folder (the first folder is their user id). Don't change anything else.`,
        cursor: `Set the ${resource.name} bucket to private and add a select policy on storage.objects: bucket_id = '${resource.name}' and (storage.foldername(name))[1] = auth.uid()::text.`,
      },
      changes: [
        { kind: "bucket", name: resource.name, hint: "private" },
        {
          kind: "policy",
          name: `storage.objects: ${resource.name} owner can read`,
          hint: "first folder = auth.uid()",
        },
      ],
      verify,
    };
  }
  return {
    generic: `In the handler for ${endpoint}, load the record and check that it belongs to the signed-in user before returning it (return 404 otherwise). Never trust an ID from the request to decide whose data to return.`,
    prompts: {
      lovable: `Security fix: the endpoint ${endpoint} returns other users' data. In its handler, check that the requested record belongs to the signed-in user before returning it, and return 404 if not. Don't change anything else.`,
      cursor: `Add an ownership check to the ${endpoint} handler: compare the record's owner with the authenticated user and return 404 on mismatch. Add a test where user B requests user A's record.`,
    },
    changes: [
      { kind: "route", name: endpoint, hint: "check the record's owner against the session" },
    ],
    verify,
  };
}
