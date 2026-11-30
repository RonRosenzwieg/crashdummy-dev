import {
  findingId,
  inputKey,
  responseHash,
  type CheckContext,
  type DummySession,
  type Finding,
  type HttpResponse,
  type TimelineEvent,
} from "@crashdummy/core";
import { judgedRequest, recordInconclusive, sample } from "../judge.js";
import { adminCondition, roleSignal } from "./roles.js";
import { credentialsFor, withoutSession } from "./session-headers.js";
import { declaresSharing, isShared, sharingSignal, type Sharing, type Thief } from "./sharing.js";

/**
 * Files Dummy A owns in Supabase Storage (Lovable Cloud included), and whether someone else can
 * download them. Apps usually load files through signed URLs or `<img>` tags, which a read replay
 * can't use: a signed URL bypasses the storage policy by design. So the object is requested again
 * on the policy-checked endpoint, as Dummy A, then as nobody, then as Dummy B. The same bytes
 * (equal response hashes) for an object in Dummy A's own folder prove the leak.
 */

/** Objects checked per scan; each costs at most three reads. */
export const MAX_OBJECTS = 8;
export const REQUESTS_PER_OBJECT = 3;

export interface StorageObject {
  origin: string;
  bucket: string;
  /** Decoded object path, starting with Dummy A's user ID folder. In memory only. */
  path: string;
}

const OBJECT_URL =
  /^\/storage\/v1\/object\/(?:(?:sign|public|authenticated|info)\/)?([\w.-]+)\/(.+)$/;

/**
 * Storage objects in Dummy A's own folder (`<user id>/…`, the Supabase convention its policies
 * use), found in the URLs the app touched. One per bucket and path.
 */
export function ownedObjects(urls: readonly string[], userId: string): StorageObject[] {
  const found = new Map<string, StorageObject>();
  for (const raw of urls) {
    let url: URL;
    try {
      url = new URL(raw);
    } catch {
      continue;
    }
    const m = OBJECT_URL.exec(url.pathname);
    const bucket = m?.[1];
    const rawPath = m?.[2];
    if (bucket === undefined || rawPath === undefined || bucket === "list") continue;
    let path: string;
    try {
      path = decodeURIComponent(rawPath);
    } catch {
      continue;
    }
    if (!path.startsWith(`${userId}/`)) continue;
    const key = `${url.origin} ${bucket} ${path}`;
    if (!found.has(key)) found.set(key, { origin: url.origin, bucket, path });
  }
  return [...found.values()];
}

/** The policy-checked endpoint for an object: `public` when signed out, `authenticated` otherwise. */
export function objectUrl(o: StorageObject, signedIn: boolean): string {
  const encoded = o.path.split("/").map(encodeURIComponent).join("/");
  return `${o.origin}/storage/v1/object/${signedIn ? "authenticated" : "public"}/${o.bucket}/${encoded}`;
}

/** Avatars and logos are often meant to be visible to other users; impact depends on the app. */
export function isDisplayBucket(bucket: string): boolean {
  return /avatar|profile[-_]?(?:pic|photo|image)s?|logo/i.test(bucket);
}

interface Leak {
  thief: Thief;
  object: StorageObject;
  original: TimelineEvent;
  impact: TimelineEvent;
}

export async function checkStorage(
  ctx: CheckContext,
  a: DummySession,
  b: DummySession,
  sharing: Sharing,
): Promise<Finding[]> {
  const userId = a.identity.userId;
  if (userId === undefined) return [];
  const urls = [...(a.references ?? []), ...a.requests.map((r) => r.url)];
  const objects = ownedObjects(urls, userId);
  // The public key the app sends with every Supabase call (`apikey`), never a session.
  const base = (origin: string) =>
    withoutSession(a.requests.find((r) => new URL(r.url).origin === origin)?.headers ?? {});

  const roles = roleSignal(ctx.recon.stack.hints);
  // The app shares data, but the accounts file doesn't say what: Dummy A's file may be shared.
  const undeclared = declaresSharing(a) ? undefined : sharingSignal(ctx.recon.stack.hints);
  const leaks: Leak[] = [];
  const doneBuckets = new Set<string>();
  // Re-verification (#36), per bucket and thief: every one of Dummy A's objects in that bucket
  // (past the cap included) must have been refused to that thief, after Dummy A's own download.
  const refused = new Map<
    string,
    { objects: number; events: TimelineEvent[]; statuses: number[] }
  >();
  const safeKey = (o: StorageObject, thief: Thief) => `${o.origin} ${o.bucket} ${thief}`;
  // Objects past the cap aren't tested: the check is inconclusive then, which voids all of its
  // safe entries (PR #42 review), and the rating is incomplete.
  for (const object of sample(ctx, objects, MAX_OBJECTS, "storage objects")) {
    const bucketKey = `${object.origin} ${object.bucket}`;
    if (doneBuckets.has(bucketKey)) continue; // one proof per bucket is enough
    // A file of a record Dummy A shared (`<A>/<shared task>/…`) is meant to be readable by that thief.
    const thieves = (["anonymous", "dummyB"] as const).filter(
      (t) => !isShared(object.path, sharing, t),
    );
    if (thieves.length === 0) continue;
    const get = (signedIn: boolean, session: Readonly<Record<string, string>>) =>
      judgedRequest(ctx, {
        url: objectUrl(object, signedIn),
        headers: { ...base(object.origin), ...session },
        followRedirects: false,
        maxBodyBytes: 5 * 1024 * 1024,
      });

    const aSession = credentialsFor(a, objectUrl(object, true));
    if (aSession === undefined) {
      ctx.inconclusive("no-session-for-origin"); // the control can't run: a gap
      continue;
    }
    const ownJudged = await get(true, aSession);
    // Dummy A's own download failing on a 5xx means this file wasn't tested: say so.
    if (ownJudged.response === undefined || ownJudged.observation === "inconclusive") {
      recordInconclusive(
        ctx,
        "dummyA",
        ownJudged,
        `Dummy A can download its own file from ${object.bucket}`,
        redacted,
      );
      continue;
    }
    const own = ownJudged.response;
    if (!downloaded(own)) {
      // The control failed: without Dummy A's own copy there's nothing to compare, so this file
      // wasn't tested (PR #35 review). Said in the replay and on the run, never a silent skip.
      ctx.inconclusive(`control ${String(own.status)}`);
      ctx.timeline.request("dummyA", redacted(own), {
        label: `can't download its own file from ${object.bucket}, so that file wasn't tested`,
        ok: false,
      });
      continue;
    }
    const ownHash = responseHash(own.body);
    const original = ctx.timeline.request("dummyA", redacted(own), {
      label: `downloads its own file from ${object.bucket}`,
    });

    for (const thief of thieves) {
      const bSession = thief === "dummyB" ? credentialsFor(b, objectUrl(object, true)) : {};
      if (bSession === undefined) {
        ctx.inconclusive("no-session-for-origin");
        ctx.timeline.step("dummyB", "can't replay", {
          label: `can't try Dummy A's file as Dummy B: it sent no session to ${object.origin}`,
          ok: false,
        });
        continue;
      }
      const judged = await get(thief === "dummyB", bSession);
      if (judged.response === undefined || judged.observation === "inconclusive") {
        recordInconclusive(
          ctx,
          thief,
          judged,
          `${thief === "anonymous" ? "someone signed out" : "Dummy B"} can download Dummy A's file from ${object.bucket}`,
          redacted,
        );
        continue;
      }
      const response = judged.response;
      const same = downloaded(response) && responseHash(response.body) === ownHash;
      const impact = ctx.timeline.request(thief, redacted(response), {
        label: same
          ? `downloads Dummy A's file from ${object.bucket}${thief === "anonymous" ? " without signing in" : ""}`
          : `can't download Dummy A's file from ${object.bucket}`,
        ok: same,
        ...(same ? { note: "the same file Dummy A downloaded (hash match)", impact: true } : {}),
      });
      if (same) {
        const leak = { thief, object, original, impact };
        leaks.push(leak);
        // Kept if stopped later; proven on this object.
        ctx.found(toFinding(ctx.timeline.checkId, leak, roles, undeclared), [objectInput(object)]);
        doneBuckets.add(bucketKey);
        break;
      }
      if (judged.observation === "denied") {
        const entry = refused.get(safeKey(object, thief)) ?? {
          objects: 0,
          events: [],
          statuses: [],
        };
        entry.objects++;
        entry.events.push(original, impact);
        entry.statuses.push(response.status);
        refused.set(safeKey(object, thief), entry);
      }
    }
  }
  for (const thief of ["anonymous", "dummyB"] as const) {
    for (const bucket of new Set(objects.map((o) => `${o.origin} ${o.bucket}`))) {
      const inBucket = objects.filter(
        (o) => `${o.origin} ${o.bucket}` === bucket && !isShared(o.path, sharing, thief),
      );
      const first = inBucket[0];
      if (first === undefined) continue;
      const entry = refused.get(safeKey(first, thief));
      if (entry?.objects !== inBucket.length) continue;
      ctx.verified(findingId(ctx.timeline.checkId, `storage ${bucket} ${thief}`), {
        observed: `${thief === "anonymous" ? "signed out" : "as Dummy B"}: ${String(entry.objects)} of Dummy A's file(s) in the bucket refused (${[...new Set(entry.statuses)].join(", ")})`,
        events: entry.events,
        inputs: inBucket.map(objectInput),
      });
    }
  }
  return leaks.map((leak) => toFinding(ctx.timeline.checkId, leak, roles, undeclared));
}

/** One storage object (hashed: the path is user data). */
function objectInput(o: StorageObject): string {
  return inputKey("storage", o.origin, o.bucket, o.path);
}

function downloaded(r: HttpResponse): boolean {
  return r.status === 200 && r.body.length > 0;
}

/** The object path (file names are user data) never reaches the evidence: only the bucket. */
function redacted(r: HttpResponse): HttpResponse {
  const url = new URL(r.url);
  url.pathname = url.pathname.replace(/^(\/storage\/v1\/object\/[\w-]+\/[\w.-]+)\/.*$/, "$1/:path");
  url.search = "";
  return { ...r, url: url.toString() };
}

function toFinding(
  checkId: string,
  { thief, object, original, impact }: Leak,
  /** The app's role table or role check, when the bundle shows one (see roles.ts). */
  roles: string | undefined,
  /** The app's sharing feature, when it has one the accounts file doesn't describe. */
  undeclaredSharing: string | undefined,
): Finding {
  const anyone = thief === "anonymous";
  const display = isDisplayBucket(object.bucket);
  // Signed-in reads of a file in an app that shares files may be the sharing feature at work.
  const maybeShared = !anyone && undeclaredSharing !== undefined;
  const who = anyone ? "Anyone, without signing in," : "Any signed-in user";
  const bucket = object.bucket;
  const admins =
    roles === undefined
      ? undefined
      : {
          prompt: ` Your app has user roles (${roles}): if admins need to read everyone's files in ${bucket}, keep that in a separate read policy for admins only.`,
          condition: adminCondition(roles),
        };
  const askFirst = display
    ? admins === undefined
      ? "If profile pictures must stay visible to other users, tell me instead of changing it. "
      : "If every signed-in user must see these pictures, tell me instead of changing it. "
    : "";
  return {
    id: findingId(checkId, `storage ${object.origin} ${object.bucket} ${thief}`),
    checkId,
    // Display images are often shared on purpose, so only private-looking buckets are certain.
    severity: display ? "dent" : "crash",
    confidence: display || maybeShared ? "likely" : "confirmed",
    title: anyone
      ? `Anyone can download files from ${object.bucket}`
      : `Users can download each other's files from ${object.bucket}`,
    plainEnglish: display
      ? `${who} can download every user's files in the ${object.bucket} bucket, not just their own: Crash Dummy downloaded Dummy A's file ${anyone ? "without signing in" : "as Dummy B"}. If these are profile pictures that other users are meant to see, this is by design. Make sure nothing private is ever stored in this bucket.`
      : `${who} can download files other users uploaded to the ${object.bucket} bucket: Crash Dummy downloaded Dummy A's file ${anyone ? "without signing in" : "as Dummy B"} and got the exact same bytes.${maybeShared ? ` Your app shares data (${undeclaredSharing}), so this file may be shared on purpose: if Dummy A shared it, declare that in the accounts file (dummyA.shared).` : ""}`,
    location: `${object.bucket} bucket on ${object.origin}`,
    evidence: { events: [original, impact] },
    fix: {
      generic: `Scope the select policy on storage.objects for bucket "${bucket}" to the owner's folder: \`bucket_id = '${bucket}' and (storage.foldername(name))[1] = auth.uid()::text\`${anyone ? `, and make the bucket private` : ""}.${admins === undefined ? "" : ` If admins must read every file, add a separate select policy for admins only: \`bucket_id = '${bucket}' and ${admins.condition}\`.`}${display ? " If other users must see these images, keep the policy but store nothing private here." : ""}`,
      prompts: {
        lovable: `Security fix: ${anyone ? "visitors who aren't signed in" : "any signed-in user"} can download other users' files from the ${bucket} storage bucket. Change the storage read policy for ${bucket} so users can only read files in their own folder (the first folder is their user id)${anyone ? ", and make the bucket private" : ""}.${admins?.prompt ?? ""} ${askFirst}Don't change anything else.`,
        cursor: `Replace the select policy on storage.objects for bucket '${bucket}' with: bucket_id = '${bucket}' and (storage.foldername(name))[1] = auth.uid()::text${anyone ? "; set the bucket to private" : ""}.${admins === undefined ? "" : ` If admins must read all files, add a second select policy: bucket_id = '${bucket}' and ${admins.condition}.`} Then re-run the crash test.`,
      },
      changes: [
        { kind: "bucket", name: object.bucket, ...(anyone ? { hint: "private" } : {}) },
        {
          kind: "policy",
          name: `storage.objects: ${bucket} owner can read`,
          hint: "(storage.foldername(name))[1] = auth.uid()::text",
        },
        ...(admins === undefined
          ? []
          : [
              {
                kind: "policy" as const,
                name: `storage.objects: ${bucket} admins can read`,
                hint: `only if admins need it: ${admins.condition}`,
              },
            ]),
      ],
      verify: [
        `Signed in as one user, downloading another user's file from ${bucket} fails.`,
        ...(anyone ? [`Signed out, files in ${bucket} can't be downloaded.`] : []),
        ...(admins === undefined
          ? []
          : [
              `If admins need it: signed in as an admin, other users' files in ${bucket} still open.`,
            ]),
      ],
    },
  };
}
