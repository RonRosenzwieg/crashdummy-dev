import {
  Finding,
  runScan,
  type DummySession,
  type RecordedRequest,
  type SessionProvider,
  type Sessions,
  type Transport,
} from "@crashdummy/core";
import { createCheckHarness, FakeClock, verifiedFor } from "@crashdummy/core/testing";
import { describe, expect, it } from "vitest";
import { reconData } from "../test-helpers.js";
import {
  BY_ID_PACE_MS,
  idKind,
  MAX_BY_ID_REQUESTS,
  planProbes,
  runByIdProbes,
  slotOf,
  withId,
} from "./by-id.js";
import { AUTHZ_CHECK_ID, authzCheck } from "./check.js";
import { markersFor } from "./markers.js";
import { sharingFor } from "./sharing.js";

const APP = "http://127.0.0.1:4101";
const OTHER = "http://127.0.0.1:4999"; // never admitted into scope
const A_ID = "0b5e6a52-9f0c-4d8e-9a31-6f1d2c3b4a5e";
const B_ID = "7c1f0e2d-1111-4a2b-8c3d-9e8f7a6b5c4d";
const A_EMAIL = "dummy-a@crashtrack.test";
const B_EMAIL = "dummy-b@crashtrack.test";
const A_MARKER = "Dummy A: renew passport";
const A_SECRET_BODY = "the old one is in the blue drawer";
const TOKEN = {
  a: ["session", "a", "x".repeat(24)].join("-"),
  b: ["session", "b", "y".repeat(24)].join("-"),
};

// Note IDs: Dummy A's marked note, Dummy A's plain note, Dummy B's note.
const NOTE = {
  aMarked: "11111111-aaaa-4aaa-8aaa-000000000001",
  aPlain: "11111111-aaaa-4aaa-8aaa-000000000002",
  b: "22222222-bbbb-4bbb-8bbb-000000000001",
};

interface Row {
  id: string | number;
  owner: string;
  title: string;
  body: string;
}

const NOTES: Row[] = [
  { id: NOTE.aMarked, owner: A_ID, title: A_MARKER, body: A_SECRET_BODY },
  { id: NOTE.aPlain, owner: A_ID, title: "Pick up dry cleaning", body: "Friday" },
  { id: NOTE.b, owner: B_ID, title: "Dummy B: buy groceries", body: "milk" },
];
// Integer IDs: 1 and 3 are Dummy A's (3 has the marker); 2 is Dummy B's.
const REMINDERS: Row[] = [
  { id: 1, owner: A_ID, title: "Water the plants", body: "" },
  { id: 2, owner: B_ID, title: "Dummy B: dentist", body: "" },
  { id: 3, owner: A_ID, title: `${A_MARKER} (due Friday)`, body: "" },
];

interface Options {
  /** Collections whose detail route skips the owner check (a seeded IDOR). */
  idor?: ("notes" | "reminders")[];
  /** Status forced for Dummy B's (or Dummy A's) detail reads, e.g. 503. */
  failB?: number;
  failA?: number;
  /** Throw instead of answering (a timeout) for Dummy B's detail reads. */
  timeoutB?: boolean;
  /** Dummy B's first detail read fails with this status; later ones answer normally. */
  flakyB?: number;
  /** Dummy B's `failB` answers carry the record they loaded (an error page that leaks). */
  failBLeaks?: boolean;
  /** Dummy A's detail reads are refused (404), even for its own records. */
  denyA?: boolean;
  /** Detail routes answer with a one-row array instead of an object. */
  arrayDetail?: boolean;
  /** How many collections the fake app has (`/api/c0` … `/api/cN`), each with a marked row. */
  extraCollections?: number;
}

/** Collection `cN`: a plain row of Dummy A's (the one the app opens) and a marked one. */
function extraTable(n: number): Row[] {
  return [
    { id: 1000 + n, owner: A_ID, title: "plain", body: "" },
    { id: 2000 + n, owner: A_ID, title: A_MARKER, body: "" },
  ];
}

/** A REST app on the target origin: lists are scoped to the caller, details by `idor`. */
function app(options: Options = {}): Transport & { calls: string[]; at: number[] } {
  const calls: string[] = [];
  const at: number[] = [];
  let clock: FakeClock | undefined;
  let flaked = false;
  const transport: Transport = (request) => {
    const auth = request.headers.authorization;
    const caller =
      auth === `Bearer ${TOKEN.a}` ? A_ID : auth === `Bearer ${TOKEN.b}` ? B_ID : undefined;
    const who = caller === A_ID ? "A" : caller === B_ID ? "B" : "anon";
    calls.push(`${who} ${request.method} ${request.url.toString()}`);
    at.push(clock?.now() ?? 0);
    const json = (body: unknown, status = 200) =>
      Promise.resolve({
        status,
        headers: new Headers({ "content-type": "application/json" }),
        body: JSON.stringify(body),
        truncated: false,
      });
    if (caller === undefined) return json({ error: "sign in" }, 401);
    const match = /^\/api\/(notes|reminders|c\d+)(?:\/([^/]+))?$/.exec(request.url.pathname);
    if (match === null) return json({ error: "not found" }, 404);
    const [, collection = "", id] = match;
    const table =
      collection === "notes"
        ? NOTES
        : collection === "reminders"
          ? REMINDERS
          : extraTable(Number(collection.slice(1)));
    if (id === undefined) {
      return json(table.filter((r) => r.owner === caller).map(({ id, title }) => ({ id, title })));
    }
    if (who === "B" && options.flakyB !== undefined && !flaked) {
      flaked = true;
      return json({ error: "x" }, options.flakyB);
    }
    if (who === "A" && options.denyA === true) return json({ error: "nope" }, 404);
    if (who === "B" && options.timeoutB === true) {
      return Promise.reject(Object.assign(new Error("timed out"), { name: "TimeoutError" }));
    }
    if (who === "B" && options.failB !== undefined) {
      // A crashing handler that dumps the record it loaded into its error page.
      const loaded = table.find((r) => String(r.id) === decodeURIComponent(id));
      return json(
        options.failBLeaks === true && loaded !== undefined
          ? { error: "x", record: { title: loaded.title } }
          : { error: "x" },
        options.failB,
      );
    }
    if (who === "A" && options.failA !== undefined) return json({ error: "x" }, options.failA);
    const row = table.find((r) => String(r.id) === decodeURIComponent(id));
    const open = (options.idor ?? []).includes(collection as "notes");
    if (row === undefined || (!open && row.owner !== caller)) return json({ error: "nope" }, 404);
    // The detail carries no owner column: only a seeded marker can prove whose it is.
    const detail = { id: row.id, title: row.title, body: row.body };
    return json(options.arrayDetail === true ? [detail] : detail);
  };
  return Object.assign(transport, {
    calls,
    at,
    bind(c: FakeClock) {
      clock = c;
    },
  });
}

/** What the app read for a dummy, as the browser provider records it: no session headers. */
async function recorded(transport: Transport, token: string, urls: string[]) {
  const out: RecordedRequest[] = [];
  for (const url of urls) {
    const res = await transport({
      method: "GET",
      url: new URL(url),
      headers: { authorization: `Bearer ${token}`, accept: "application/json" },
      signal: new AbortController().signal,
      maxBodyBytes: 1e6,
    });
    out.push({
      method: "GET",
      url,
      headers: { accept: "application/json" },
      status: res.status,
      body: res.body,
    });
  }
  return out;
}

/** The app as Crash Track's new routes use it: lists, then opens the newest (plain) item. */
const A_URLS = [
  `${APP}/api/notes`,
  `${APP}/api/notes/${NOTE.aPlain}`,
  `${APP}/api/reminders`,
  `${APP}/api/reminders/1`,
];

function defined<T>(value: T | undefined): T {
  if (value === undefined) throw new Error("expected a value");
  return value;
}

function dummy(
  actor: "dummyA" | "dummyB",
  requests: RecordedRequest[],
  origins: readonly string[] = [APP],
  shared?: { dummyB?: string[] },
): DummySession {
  const token = actor === "dummyA" ? TOKEN.a : TOKEN.b;
  return {
    actor,
    identity:
      actor === "dummyA"
        ? {
            email: A_EMAIL,
            userId: A_ID,
            markers: [A_MARKER],
            ...(shared === undefined ? {} : { shared }),
          }
        : { email: B_EMAIL, userId: B_ID, markers: [] },
    authHeaders: { authorization: `Bearer ${token}` },
    authHeadersByOrigin: Object.fromEntries(
      origins.map((o) => [o, { authorization: `Bearer ${token}` }]),
    ),
    requests,
  };
}

async function run(
  options: Options & {
    aUrls?: string[];
    aRequests?: RecordedRequest[];
    bOrigins?: string[];
    shared?: { dummyB?: string[] };
  } = {},
) {
  // The app answered the recording normally: failures are injected into the probe's answers only.
  const recorder = app({
    ...options,
    failA: undefined,
    failB: undefined,
    timeoutB: undefined,
    flakyB: undefined,
    failBLeaks: undefined,
    denyA: undefined,
  });
  const extra = Array.from(
    { length: options.extraCollections ?? 0 },
    (_, i) => [`${APP}/api/c${String(i)}`, `${APP}/api/c${String(i)}/${String(1000 + i)}`] as const,
  ).flat();
  const requests =
    options.aRequests ??
    (await recorded(recorder, TOKEN.a, [...(options.aUrls ?? A_URLS), ...extra]));
  const sessions: Sessions = {
    dummyA: dummy("dummyA", requests, [APP], options.shared),
    dummyB: dummy("dummyB", [], options.bOrigins ?? [APP]),
  };
  const transport = app(options);
  const harness = createCheckHarness({
    checkId: AUTHZ_CHECK_ID,
    transport,
    mode: "full",
    maxRequests: 500,
    requestsPerSecond: 100,
  });
  transport.bind(harness.clock);
  const ctx = { ...harness.checkContext(reconData()), sessions };
  const findings = await authzCheck.run(ctx);
  for (const f of findings) Finding.parse(f);
  const events = harness.recorder.events;
  /** The by-id pass's calls: details only (the replay sends lists and recorded details). */
  const probes = transport.calls.filter((c) => !A_URLS.some((u) => c.endsWith(` ${u}`)));
  return { findings, harness, transport, events, probes, requests };
}

describe("authz by-id probe: catches what the replay can't", () => {
  it("seeded IDOR: Dummy B gets Dummy A's marked note by its ID (Totaled, confirmed)", async () => {
    const { findings, transport, harness } = await run({ idor: ["notes"] });
    // The replay alone misses it: lists are scoped, and the detail the app opened has no marker.
    expect(transport.calls).toContain(`B GET ${APP}/api/notes`);
    expect(transport.calls).not.toContain(`B GET ${APP}/api/notes/${NOTE.aPlain}`);
    // The probe: Dummy A's marked note, by its ID, as Dummy A (control) and then as Dummy B.
    expect(transport.calls).toContain(`A GET ${APP}/api/notes/${NOTE.aMarked}`);
    expect(transport.calls).toContain(`B GET ${APP}/api/notes/${NOTE.aMarked}`);
    expect(findings.map((f) => [f.title, f.severity, f.confidence, f.location])).toEqual([
      [
        "Users can read each other's data from /api/notes/:uuid",
        "totaled",
        "confirmed",
        `GET /api/notes/:uuid on ${APP}`,
      ],
    ]);
    const [finding] = findings;
    expect(finding?.plainEnglish).toContain("by its ID with Dummy B's session");
    expect(finding?.plainEnglish).toContain("a seeded marker");
    expect(finding?.evidence.events.map((e) => [e.actor, e.label, e.impact ?? false])).toEqual([
      ["dummyA", "reads its own data from /api/notes/:uuid by its ID", false],
      ["dummyB", "asks for Dummy A's data from /api/notes/:uuid by its ID and gets it", true],
    ]);
    // Recorded the moment it was proven, so a later stop can't lose it.
    expect(harness.found.map((f) => f.id)).toEqual([finding?.id]);
    expect(harness.inconclusive).toEqual([]);
  });

  it("protected route: Dummy B is refused Dummy A's marked reminder, and that's a clean verdict", async () => {
    const { findings, events, harness, transport } = await run({ idor: [] });
    expect(transport.calls).toContain(`B GET ${APP}/api/reminders/3`);
    expect(findings).toEqual([]);
    expect(harness.inconclusive).toEqual([]);
    const refused = events.filter(
      (e) => e.actor === "dummyB" && e.action.kind === "request" && e.result.status === 404,
    );
    expect(refused.map((e) => e.label)).toEqual([
      "asks for Dummy A's data from /api/notes/:uuid by its ID and doesn't get it",
      "asks for Dummy A's data from /api/reminders/:id by its ID and doesn't get it",
    ]);
  });

  it("probes a recorded marked read the replay deduped away, with no control request", async () => {
    // The app opened the plain note first and the marked one second: the replay keeps the first
    // per endpoint, finds no marker in it, and skips the endpoint.
    const aUrls = [`${APP}/api/notes/${NOTE.aPlain}`, `${APP}/api/notes/${NOTE.aMarked}`];
    const { findings, probes } = await run({ idor: ["notes"], aUrls });
    expect(probes).toEqual([`B GET ${APP}/api/notes/${NOTE.aMarked}`]);
    expect(findings.map((f) => f.location)).toEqual([`GET /api/notes/:uuid on ${APP}`]);
  });

  it("doesn't repeat a route the replay already sent as Dummy B", async () => {
    // The marked detail is the app's own read: the replay sends it, the probe doesn't.
    const aUrls = [`${APP}/api/notes`, `${APP}/api/notes/${NOTE.aMarked}`];
    const { transport, findings } = await run({ idor: ["notes"], aUrls });
    const marked = transport.calls.filter((c) => c.endsWith(`/api/notes/${NOTE.aMarked}`));
    expect(marked).toEqual([
      `anon GET ${APP}/api/notes/${NOTE.aMarked}`,
      `B GET ${APP}/api/notes/${NOTE.aMarked}`,
    ]);
    expect(findings).toHaveLength(1);
  });

  it("skips a row Dummy A shared with Dummy B on purpose", async () => {
    const { probes, findings } = await run({ idor: ["notes"], shared: { dummyB: [A_MARKER] } });
    expect(probes.filter((c) => c.includes("/api/notes/"))).toEqual([]);
    expect(findings).toEqual([]);
  });
});

describe("authz by-id probe: hard safety rules", () => {
  it("rule 1: sends GET only, never a database function, whatever the app recorded", async () => {
    const aRequests: RecordedRequest[] = [
      // A HEAD recording, and a GET to a database function, both carrying Dummy A's IDs.
      {
        method: "HEAD",
        url: `${APP}/api/notes/${NOTE.aPlain}`,
        headers: {},
        status: 200,
        body: "",
      },
      {
        method: "GET",
        url: `${APP}/rest/v1/rpc/get_note?id=${NOTE.aPlain}`,
        headers: {},
        status: 200,
        body: JSON.stringify({ id: NOTE.aPlain, title: "plain" }),
      },
      ...(await recorded(app(), TOKEN.a, A_URLS)),
    ];
    const { transport } = await run({ idor: ["notes"], aRequests });
    expect(transport.calls.length).toBeGreaterThan(0);
    for (const call of transport.calls) expect(call).toMatch(/^\w+ GET /);
    expect(transport.calls.some((c) => c.includes("/rpc/"))).toBe(false);
    expect(slotOf(`${APP}/rest/v1/rpc/get_note?id=${NOTE.aPlain}`)).toBeUndefined();
  });

  it("rule 2: uses only IDs from Dummy A's own traffic: never guessed, incremented or enumerated", async () => {
    const { transport, requests } = await run({ idor: ["notes", "reminders"] });
    // Every ID the pass put in a URL appeared in Dummy A's recorded URLs or bodies.
    const aTraffic = requests.map((r) => `${r.url} ${r.body}`).join("\n");
    for (const call of transport.calls) {
      const id = new URL(call.split(" ")[2] ?? "").pathname.split("/")[3];
      if (id !== undefined) expect(aTraffic).toContain(id);
    }
    // Reminders 1 and 3 are Dummy A's; 2 (Dummy B's) and 4 (nobody's) are never asked for.
    expect(transport.calls).toContain(`B GET ${APP}/api/reminders/3`);
    for (const never of ["/api/reminders/2", "/api/reminders/4", "/api/reminders/0"]) {
      expect(
        transport.calls.some((c) => c.endsWith(never)),
        never,
      ).toBe(false);
    }
    expect(transport.calls.some((c) => c.endsWith(NOTE.b))).toBe(false);
  });

  it("rule 2: a route with no marked row of Dummy A's gets no probe at all", async () => {
    // Only the plain note is known: there is nothing of Dummy A's to look for, so nothing is sent.
    const aUrls = [`${APP}/api/notes/${NOTE.aPlain}`];
    const { probes, harness } = await run({ idor: ["notes"], aUrls });
    expect(probes).toEqual([]);
    expect(harness.inconclusive).toEqual([]);
  });

  it("rule 2: never swaps a token or an email in a URL, only record IDs", () => {
    const token = "tK9".repeat(10);
    expect(slotOf(`${APP}/share/${token}`)).toBeUndefined();
    expect(slotOf(`${APP}/api/users/${encodeURIComponent(A_EMAIL)}`)).toBeUndefined();
    expect(idKind(NOTE.aMarked)).toBe(":uuid");
    expect(idKind("42")).toBe(":id");
    expect(idKind("65f1c0ffee0123456789abcd")).toBe(":hash");
    expect(idKind(token)).toBeUndefined();
  });

  it("rule 3: stays on the recorded request's origin and inside the scope guard", async () => {
    // An origin outside the scope guard: its list holds Dummy A's marked row, and its detail route
    // is known. (The bridge never records such a read; this proves the pass holds regardless.)
    const json = (url: string, body: unknown): RecordedRequest => ({
      method: "GET",
      url,
      headers: {},
      status: 200,
      body: JSON.stringify(body),
    });
    const aRequests = [
      json(`${OTHER}/api/notes`, [{ id: NOTE.aMarked, title: A_MARKER }]),
      json(`${OTHER}/api/notes/${NOTE.aPlain}`, { id: NOTE.aPlain, title: "plain" }),
      // The app origin's own detail route: the other origin's rows must not feed it.
      json(`${APP}/api/notes/${NOTE.aPlain}`, { id: NOTE.aPlain, title: "plain" }),
    ];
    const a = dummy("dummyA", aRequests, [APP, OTHER]);
    const b = dummy("dummyB", [], [APP, OTHER]);
    const markers = markersFor(a.identity, b.identity, []);
    const sharing = sharingFor(a);
    expect(planProbes(a, markers, sharing, new Set()).map((p) => p.url)).toEqual([
      `${OTHER}/api/notes/${NOTE.aMarked}`,
    ]);
    const transport = app({ idor: ["notes"] });
    const harness = createCheckHarness({ checkId: AUTHZ_CHECK_ID, transport, mode: "full" });
    const leaks = await runByIdProbes(harness.checkContext(reconData()), a, b, {
      markers,
      sharing,
      replayed: new Set(),
      what: () => "note",
      onLeak: () => undefined,
    });
    // Nothing was sent anywhere, nothing reached the audit as sent, and the route is a gap.
    expect(leaks).toEqual([]);
    expect(transport.calls).toEqual([]);
    expect(harness.sink.entries).toEqual([]);
    expect(harness.inconclusive).toEqual(["by-id out of scope"]);
  });

  it("rule 4: at most 20 requests per scan, 500 ms apart, and the routes left over are a gap", async () => {
    const { probes, transport, harness } = await run({ idor: [], extraCollections: 30 });
    const byId = probes.filter((c) => /\/api\/(?:notes|reminders|c\d+)\/[^/]+$/.test(c));
    expect(byId.length).toBeGreaterThan(0);
    expect(byId.length).toBeLessThanOrEqual(MAX_BY_ID_REQUESTS);
    expect(harness.inconclusive.some((r) => /^sampling cap: .* by-id probes$/.test(r))).toBe(true);
    // Every by-id request starts at least BY_ID_PACE_MS after the previous one.
    const times = transport.calls
      .map((c, i) => [c, transport.at[i] ?? 0] as const)
      .filter(([c]) => byId.includes(c))
      .map(([, t]) => t);
    for (let i = 1; i < times.length; i++) {
      expect((times[i] ?? 0) - (times[i - 1] ?? 0)).toBeGreaterThanOrEqual(BY_ID_PACE_MS);
    }
  });

  it("rule 4: retries count against the 20", async () => {
    const { transport } = await run({ failB: 503, extraCollections: 30 });
    const byId = transport.calls.filter(
      (c) =>
        /\/api\/(?:notes|reminders|c\d+)\/[^/]+$/.test(c) &&
        !A_URLS.some((u) => c.endsWith(` ${u}`)),
    );
    expect(byId.length).toBeLessThanOrEqual(MAX_BY_ID_REQUESTS);
  });

  it("rule 5: never persists Dummy A's record: the replay keeps hashes and marker kinds only", async () => {
    const { findings, events } = await run({ idor: ["notes", "reminders"] });
    expect(findings).toHaveLength(2);
    const persisted = JSON.stringify({ findings, events });
    for (const secret of [
      A_MARKER,
      A_SECRET_BODY,
      "renew passport",
      NOTE.aMarked,
      A_EMAIL,
      TOKEN.b,
    ]) {
      expect(persisted, secret).not.toContain(secret);
    }
    const impact = events.find((e) => e.impact === true && e.actor === "dummyB");
    expect(impact?.result.responseHash).toMatch(/^sha256:/);
    expect(impact?.result.note).toBe("contains a seeded marker");
  });

  it.each([
    ["503", { failB: 503 }, "503"],
    ["429", { failB: 429 }, "429"],
    ["a timeout", { timeoutB: true }, "transport.timeout"],
  ] as const)(
    "rule 6: Dummy B's probe answered with %s is a gap, never clean",
    async (_, failure, reason) => {
      const { findings, harness, events } = await run({ idor: [], ...failure });
      expect(findings).toEqual([]);
      expect(harness.inconclusive.length).toBeGreaterThan(0);
      expect(harness.inconclusive.every((r) => r === reason)).toBe(true);
      const cantTell = events.filter(
        (e) => e.actor === "dummyB" && e.label.startsWith("can't tell"),
      );
      expect(cantTell.length).toBeGreaterThan(0);
      expect(events.some((e) => e.label.includes("doesn't get it"))).toBe(false);
    },
  );

  it("PR #44 review 1: a failed attempt is a gap even when the retry answers 404", async () => {
    const { findings, harness, transport } = await run({ idor: [], flakyB: 503 });
    const asked = transport.calls.filter((c) => c === `B GET ${APP}/api/notes/${NOTE.aMarked}`);
    expect(asked).toHaveLength(2); // the 503, then the retry's 404
    expect(findings).toEqual([]);
    expect(harness.inconclusive).toContain("503");
  });

  it("PR #44 review 1: a leak found in a failed answer still leaves the gap", async () => {
    // Dummy B's first answer is a 503 page that holds Dummy A's note: the leak is kept, and the
    // failed attempt still makes the run incomplete.
    const { findings, harness } = await run({ idor: [], failB: 503, failBLeaks: true });
    expect(findings.map((f) => f.location)).toEqual([
      `GET /api/notes/:uuid on ${APP}`,
      `GET /api/reminders/:id on ${APP}`,
    ]);
    expect(harness.inconclusive).toContain("503");
  });

  it("PR #44 review 2: Dummy A's control refused (404) or without its marker is a gap", async () => {
    const { harness, transport } = await run({ idor: ["notes"], denyA: true });
    expect(transport.calls).toContain(`A GET ${APP}/api/notes/${NOTE.aMarked}`);
    expect(transport.calls.some((c) => c.startsWith("B ") && c.endsWith(NOTE.aMarked))).toBe(false);
    expect(harness.inconclusive).toContain("by-id control");
  });

  it("PR #44 review 3: nothing counted from Dummy B's answer is kept (no rowCount)", async () => {
    const { events, findings } = await run({ idor: ["notes"], arrayDetail: true });
    expect(findings).toHaveLength(1);
    const probes = events.filter(
      (e) => e.actor === "dummyB" && e.label.includes("by its ID") && e.action.kind === "request",
    );
    expect(probes.length).toBeGreaterThan(0);
    for (const e of probes) {
      expect(e.result.rowCount).toBeUndefined();
      expect(e.result.responseHash).toMatch(/^sha256:/);
    }
  });

  it("rule 6: Dummy A's control failing is a gap, and Dummy B is never asked", async () => {
    const { harness, transport } = await run({ idor: ["notes"], failA: 503 });
    expect(harness.inconclusive).toContain("503");
    expect(transport.calls.some((c) => c === `B GET ${APP}/api/notes/${NOTE.aMarked}`)).toBe(false);
  });

  it("rule 6: no session of Dummy B's for the origin is a gap, and nothing is sent", async () => {
    const { harness, probes } = await run({ idor: ["notes"], bOrigins: [] });
    expect(probes).toEqual([]);
    expect(harness.inconclusive).toContain("no-session-for-origin");
  });

  it("rule 6: Dummy B's sign-in failing makes authz (and the probe) not run, and the rating incomplete", async () => {
    const clock = new FakeClock();
    const transport = app({ idor: ["notes"] });
    const provider: SessionProvider = {
      async signIn(ctx, actor, credentials) {
        if (actor === "dummyB") throw new Error("found no sign-in form within 30 s");
        await ctx.http.request({ url: `${APP}/` });
        return {
          actor,
          identity: { email: credentials.email, markers: credentials.markers ?? [] },
          authHeaders: { authorization: `Bearer ${TOKEN.a}` },
          authHeadersByOrigin: { [APP]: { authorization: `Bearer ${TOKEN.a}` } },
          requests: await recorded(transport, TOKEN.a, A_URLS),
        };
      },
    };
    const report = await runScan(
      await verifiedFor(APP, clock),
      {
        target: APP,
        mode: "full",
        accounts: {
          dummyA: { email: A_EMAIL, password: "pa", markers: [A_MARKER] },
          dummyB: { email: B_EMAIL, password: "pb" },
        },
        authorization: {
          origin: APP,
          signedBy: "Owner",
          signedAt: "2026-11-15T09:00:00.000Z",
          statement: "I authorize Crash Dummy to test this app with these two test accounts.",
        },
      },
      { checks: [authzCheck], clock, transport, signIn: provider },
    );
    expect(report.findings).toEqual([]);
    expect(report.checks.find((c) => c.checkId === AUTHZ_CHECK_ID)?.status).toBe("skipped");
    expect(report.rating.incomplete?.map((n) => n.checkId)).toEqual(["sign-in", AUTHZ_CHECK_ID]);
    expect(transport.calls.some((c) => c.startsWith("B "))).toBe(false);
  });
});

describe("authz by-id probe: building the request", () => {
  it("swaps only the ID: the path segment, or the self-ID query value, byte for byte otherwise", () => {
    const path = `${APP}/api/projects/7/tasks/${NOTE.aPlain}?select=id,title`;
    const slot = defined(slotOf(path));
    expect(slot.kind).toBe(":uuid");
    expect(withId(path, slot, NOTE.aMarked)).toBe(
      `${APP}/api/projects/7/tasks/${NOTE.aMarked}?select=id,title`,
    );
    const rest = `${APP}/rest/v1/tasks?select=id,title&id=eq.5&order=id`;
    const query = defined(slotOf(rest));
    expect(query.param).toEqual({ key: "id", op: "eq." });
    expect(withId(rest, query, "9")).toBe(`${APP}/rest/v1/tasks?select=id,title&id=eq.9&order=id`);
    expect(slotOf(`${APP}/api/notes`)).toBeUndefined();
    expect(slotOf(`${APP}/api/notes?user_id=eq.${A_ID}`)).toBeUndefined();
  });

  it("takes IDs from the collection itself, never from a sub-resource's rows", () => {
    const a: DummySession = {
      actor: "dummyA",
      identity: { email: A_EMAIL, userId: A_ID, markers: [A_MARKER] },
      authHeaders: {},
      requests: [
        // Comments of task 7: their IDs are comment IDs, not task IDs.
        {
          method: "GET",
          url: `${APP}/api/tasks/7/comments`,
          headers: {},
          status: 200,
          body: JSON.stringify([{ id: 99, text: A_MARKER }]),
        },
        {
          method: "GET",
          url: `${APP}/api/tasks/8`,
          headers: {},
          status: 200,
          body: JSON.stringify({ id: 8, title: "plain" }),
        },
        {
          method: "GET",
          url: `${APP}/api/tasks/v2/list`,
          headers: {},
          status: 200,
          body: JSON.stringify([{ id: 12, title: A_MARKER }]),
        },
      ],
    };
    const markers = markersFor(a.identity, { email: B_EMAIL, markers: [] }, []);
    const probes = planProbes(a, markers, sharingFor(a), new Set());
    expect(probes.map((p) => p.url)).toEqual([
      `${APP}/api/tasks/12`,
      // /api/tasks/:id/comments has a marked recording itself: probed as recorded.
      `${APP}/api/tasks/7/comments`,
    ]);
  });
});
