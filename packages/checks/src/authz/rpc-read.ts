import {
  findingId,
  inputKey,
  observe,
  rpcGetUrl,
  type Check,
  type CheckContext,
  type Finding,
  type RecordedRpcCall,
  type TimelineEvent,
} from "@crashdummy/core";
import { describeMarkers, markersFor, provenMarkers, type MarkerKind } from "./markers.js";
import { judgedRequest, recordInconclusive, RETRY_ALLOWANCE, sample } from "../judge.js";
import { describeSafe } from "./check.js";
import { credentialsFor, withoutSession } from "./session-headers.js";
import { privateProof, sharingFor, type Thief } from "./sharing.js";

export const RPC_READ_CHECK_ID = "authz.rpc-read";

/** Functions checked per scan. Each costs at most three reads: as Dummy A, nobody, Dummy B. */
export const MAX_FUNCTIONS = 10;
const REQUESTS_PER_FUNCTION = 3;

/**
 * Database functions Dummy A's app called (DESIGN §3.11, check 1). Each is called again with GET,
 * which PostgREST runs in a read-only transaction: a function that tries to write fails there
 * (SQLSTATE 25006, returned as 405) and its database changes roll back. A read function that gives
 * Dummy A its own data is then called as nobody and as Dummy B, and judged like a table: markers,
 * row by row, with what Dummy A shares on purpose excluded (§3.1.2).
 *
 * A GET carries its arguments in the URL, which gateways log. So only calls whose arguments are
 * safe kinds (booleans, numbers, UUIDs, plain enum words) are repeated; one with an email, free
 * text or a token is skipped and the replay says so (DESIGN §2.2.6).
 */
export const rpcReadCheck: Check = {
  id: RPC_READ_CHECK_ID,
  title: "Database functions return other users' data",
  modes: ["full"],
  requiresSessions: true,
  maxRequests: MAX_FUNCTIONS * REQUESTS_PER_FUNCTION + RETRY_ALLOWANCE,
  appliesTo: () => true,
  async run(ctx: CheckContext): Promise<Finding[]> {
    const sessions = ctx.sessions;
    if (sessions === undefined) throw new Error("authz.rpc-read needs Dummy A and Dummy B");
    const a = sessions.dummyA;
    const b = sessions.dummyB;
    const publicTexts = [ctx.recon.html?.body ?? "", ...ctx.recon.assets.map((x) => x.body)];
    const markers = markersFor(a.identity, b.identity, publicTexts);
    const sharing = sharingFor(a);

    const findings: Finding[] = [];
    // Recorded calls the app got a 5xx or a 429 for, by exact variant (URL, argument values,
    // headers). Unless that exact call is replayed below, it's a gap, whatever other calls of the
    // function answered (PR #35 final review: `only_open=false` → 503).
    const failed = new Map<string, number>();
    for (const call of a.rpcCalls ?? []) {
      if (observe({ status: call.status, body: call.body, url: call.url }) === "inconclusive") {
        failed.set(variantKey(call), call.status);
      }
    }
    const replayed = new Set<string>();
    // Re-verification (#36), per function: every call shape the app used must have been replayed,
    // with Dummy A getting its own data and both legs answering without it.
    const shapes = new Map<string, number>();
    for (const call of uniqueCalls(a.rpcCalls ?? [])) {
      shapes.set(functionId(call), (shapes.get(functionId(call)) ?? 0) + 1);
    }
    const clean = new Map<
      string,
      { shapes: number; events: TimelineEvent[]; statuses: string[]; inputs: string[] }
    >();
    for (const call of sample(ctx, uniqueCalls(a.rpcCalls ?? []), MAX_FUNCTIONS, "functions")) {
      // Replayed: a skip or any leg that can't be judged below is its own gap.
      replayed.add(variantKey(call));
      const name = functionName(call.url);
      const url = getUrl(call);
      if (url === undefined) {
        // Not repeated by design (DESIGN §2.2.6), so not tested: a gap, never a clean verdict.
        ctx.inconclusive("arguments unsafe in a URL");
        ctx.timeline.step("dummyA", "skips a function", {
          label: `skips ${name}: its arguments can't be sent in a URL safely`,
          ok: false,
        });
        continue;
      }
      const bare = withoutSession(call.headers);
      const get = (session: Readonly<Record<string, string>>, thief?: Thief) =>
        judgedRequest(
          ctx,
          { url, headers: { ...bare, ...session }, followRedirects: false },
          thief === undefined
            ? {}
            : {
                evidence: (r) =>
                  privateProof(r.body, url, markers, sharing, thief).kinds.length > 0,
              },
        );

      const aSession = credentialsFor(a, url);
      if (aSession === undefined) {
        ctx.inconclusive("no-session-for-origin"); // the control can't run: a gap
        continue;
      }
      const ownJudged = await get(aSession);
      if (ownJudged.response === undefined || ownJudged.observation === "inconclusive") {
        recordInconclusive(ctx, "dummyA", ownJudged, `${name} gives Dummy A its own data`);
        continue;
      }
      const own = ownJudged.response;
      if (own.status === 405) {
        // Only SQLSTATE 25006 means "tried to write in a read-only transaction"; PostgREST uses
        // 405 for other errors too, which say nothing about the function.
        ctx.timeline.request("dummyA", own, {
          label: triedToWrite(own.body)
            ? `finds that ${name} tried to write in a read-only transaction: left for the write checks`
            : `gets a 405 from ${name} and leaves it unclassified`,
          ok: false,
        });
        continue;
      }
      const ownKinds = isOk(own.status) ? provenMarkers(own.body, url, markers) : [];
      if (ownKinds.length === 0) continue; // nothing of Dummy A's to look for
      const original = ctx.timeline.request("dummyA", own, {
        label: `calls ${name} and gets its own data`,
        note: `contains ${describeMarkers(ownKinds)}`,
        ...rows(own.body),
      });

      const safeLegs: { thief: Thief; status: number; event: TimelineEvent }[] = [];
      for (const thief of ["anonymous", "dummyB"] as const) {
        const bSession = thief === "dummyB" ? credentialsFor(b, url) : {};
        if (bSession === undefined) {
          ctx.inconclusive("no-session-for-origin");
          ctx.timeline.step("dummyB", "can't replay", {
            label: `can't call ${name} as Dummy B: it sent no session to ${new URL(url).origin}`,
            ok: false,
          });
          continue;
        }
        const judged = await get(bSession, thief);
        const found =
          judged.response === undefined
            ? { kinds: [], sharedRows: 0 }
            : privateProof(judged.response.body, url, markers, sharing, thief);
        if (
          judged.response === undefined ||
          (judged.observation === "inconclusive" && found.kinds.length === 0)
        ) {
          recordInconclusive(
            ctx,
            thief,
            judged,
            `${thief === "anonymous" ? "someone signed out" : "Dummy B"} gets Dummy A's data from ${name}`,
          );
          continue;
        }
        const response = judged.response;
        // Dummy A's data in an error page or a cut-short body was still handed over.
        const proof =
          judged.observation === "answered" || found.kinds.length > 0
            ? found
            : { kinds: [], sharedRows: 0 };
        const leaked = proof.kinds.length > 0;
        const impact = ctx.timeline.request(thief, response, {
          label: leaked
            ? `calls ${name} and gets Dummy A's data${thief === "anonymous" ? " without signing in" : ""}`
            : proof.sharedRows > 0
              ? `calls ${name} and gets only what Dummy A shared ${thief === "anonymous" ? "publicly" : "with it"}`
              : `calls ${name} and gets none of Dummy A's data`,
          ok: leaked,
          ...(leaked ? { note: `contains ${describeMarkers(proof.kinds)}`, impact: true } : {}),
          ...rows(response.body),
        });
        if (leaked) {
          const finding = toFinding(name, call, thief, proof.kinds, original, impact);
          findings.push(finding);
          ctx.found(finding, [callInput(call)]); // kept even if a later call stops the check
          break; // anyone covers Dummy B
        }
        safeLegs.push({ thief, status: response.status, event: impact });
      }
      if (safeLegs.length === 2) {
        const entry = clean.get(functionId(call)) ?? {
          shapes: 0,
          events: [],
          statuses: [],
          inputs: [],
        };
        entry.shapes++;
        entry.inputs.push(callInput(call));
        entry.events.push(original, ...safeLegs.map((l) => l.event));
        entry.statuses.push(
          safeLegs
            .map(
              (l) =>
                `${l.thief === "anonymous" ? "signed out" : "as Dummy B"}: ${describeSafe(l.status)}`,
            )
            .join("; "),
        );
        clean.set(functionId(call), entry);
      }
    }
    for (const [id, entry] of clean) {
      if (entry.shapes !== shapes.get(id)) continue; // a call shape wasn't re-verified
      ctx.verified(id, {
        observed: entry.statuses.join(" | "),
        events: entry.events,
        inputs: entry.inputs,
      });
    }
    for (const [key, status] of failed) {
      if (!replayed.has(key)) ctx.inconclusive(`recording ${String(status)}`);
    }
    return findings;
  },
};

/**
 * One call per function and argument names, in a stable order (function name, then argument
 * names, then the first call the app made), so coverage never depends on the app's timing.
 */
function uniqueCalls(calls: readonly RecordedRpcCall[]): RecordedRpcCall[] {
  const seen = new Map<string, RecordedRpcCall>();
  for (const call of calls) {
    if (!isOk(call.status)) continue;
    const key = callKey(call);
    if (!seen.has(key)) seen.set(key, call);
  }
  return [...seen.entries()].sort(([x], [y]) => (x < y ? -1 : x > y ? 1 : 0)).map(([, c]) => c);
}

/**
 * The same call as a GET, or undefined when an argument isn't safe to put in a URL (the rule is
 * shared with the browser bridge: `rpcGetUrl` in core).
 */
export function getUrl(call: Pick<RecordedRpcCall, "url" | "args">): string | undefined {
  return rpcGetUrl(call.url, call.args);
}

/** PostgREST's error body for a write attempted in a read-only transaction. */
function triedToWrite(body: string): boolean {
  try {
    const parsed: unknown = JSON.parse(body);
    return (
      typeof parsed === "object" && parsed !== null && "code" in parsed && parsed.code === "25006"
    );
  } catch {
    return false;
  }
}

/** A call's shape: function, argument names and origin (the replay's unit of coverage). */
/** The exact recorded call: URL, argument values and request headers. */
function variantKey(call: Pick<RecordedRpcCall, "url" | "args" | "headers">): string {
  const sorted = (o: Record<string, unknown>) =>
    Object.entries(o).sort(([x], [y]) => (x < y ? -1 : x > y ? 1 : 0));
  return JSON.stringify([call.url, sorted(call.args), sorted(call.headers)]);
}

/** One exact call: method, full URL and argument values (its body). Hashed, never stored raw. */
function callInput(call: Pick<RecordedRpcCall, "url" | "args">): string {
  const args = Object.entries(call.args).sort(([x], [y]) => (x < y ? -1 : x > y ? 1 : 0));
  return inputKey("rpc", "POST", call.url, JSON.stringify(args));
}

/** The finding id a leak from this function gets (`toFinding`). */
function functionId(call: Pick<RecordedRpcCall, "url">): string {
  return findingId(RPC_READ_CHECK_ID, `${new URL(call.url).origin} ${functionName(call.url)}`);
}

function callKey(call: Pick<RecordedRpcCall, "url" | "args">): string {
  return `${functionName(call.url)}\u0000${Object.keys(call.args).sort().join(",")}\u0000${new URL(call.url).origin}`;
}

function functionName(url: string): string {
  return new URL(url).pathname.replace(/^\/rest\/v1\/rpc\//, "");
}

function isOk(status: number): boolean {
  return status >= 200 && status < 300;
}

function rows(body: string): { rowCount?: number } {
  try {
    const parsed: unknown = JSON.parse(body);
    return Array.isArray(parsed) ? { rowCount: parsed.length } : {};
  } catch {
    return {};
  }
}

function toFinding(
  name: string,
  call: RecordedRpcCall,
  thief: Thief,
  kinds: MarkerKind[],
  original: TimelineEvent,
  impact: TimelineEvent,
): Finding {
  const origin = new URL(call.url).origin;
  const anyone = thief === "anonymous";
  const idOnly = kinds.every((k) => k === "user ID");
  const who = anyone ? "Anyone on the internet, without signing in," : "Any signed-in user";
  return {
    id: findingId(RPC_READ_CHECK_ID, `${origin} ${name}`),
    checkId: RPC_READ_CHECK_ID,
    severity: "totaled",
    confidence: idOnly ? "likely" : "confirmed",
    title: anyone
      ? `Anyone can call ${name} and get your users' data`
      : `Users can get each other's data from ${name}`,
    plainEnglish: `${who} can call the database function ${name} and get data that belongs to other users. Crash Dummy called it the way your app does for Dummy A, ${anyone ? "with no session" : "as Dummy B"}, and the result contained ${describeMarkers(kinds)}.${idOnly ? " Only Dummy A's user ID showed, so the rows may be shared on purpose: if they are, declare it in the accounts file (dummyA.shared)." : ""} A function marked SECURITY DEFINER runs with its owner's rights and skips row-level security, so it must filter by the caller itself.`,
    location: `GET /rest/v1/rpc/${name} on ${origin}`,
    evidence: { events: [original, impact] },
    fix: {
      generic: `Make ${name} return only the caller's data: filter by \`auth.uid()\` inside the function, or declare it \`security invoker\` so row-level security applies.${anyone ? ` Revoke execute from anon: \`revoke execute on function public.${name} from public, anon;\`` : ""}`,
      prompts: {
        lovable: `Security fix: the database function ${name} returns other users' data${anyone ? ", even to visitors who aren't signed in" : ""}. Change it so it only returns rows that belong to the signed-in user (auth.uid()), or make it SECURITY INVOKER so the table's row-level security applies.${anyone ? " Also stop anonymous visitors from calling it." : ""} Don't change anything else.`,
        cursor: `Fix the function public.${name}: add \`where <owner column> = auth.uid()\` to its query, or recreate it with \`security invoker\`.${anyone ? ` Run \`revoke execute on function public.${name} from public, anon;\`.` : ""} Then re-run the crash test.`,
      },
      changes: [
        {
          kind: "function",
          name: `public.${name}`,
          hint: "filter by auth.uid(), or security invoker",
        },
      ],
      verify: [
        `Signed in as one user, ${name} returns none of another user's data.`,
        ...(anyone ? [`Signed out, ${name} can't be called or returns nothing private.`] : []),
      ],
    },
  };
}
