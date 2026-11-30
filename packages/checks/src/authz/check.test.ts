import {
  Finding,
  type DummySession,
  type RecordedRequest,
  type Sessions,
  type StackFingerprint,
  type Transport,
} from "@crashdummy/core";
import { createCheckHarness } from "@crashdummy/core/testing";
import { describe, expect, it } from "vitest";
import { reconData } from "../test-helpers.js";
import {
  AUTHZ_CHECK_ID,
  authzCheck,
  isSingleRecord,
  MAX_ENDPOINTS,
  resourceOf,
  singular,
  withoutSession,
} from "./check.js";
import { MAX_BY_ID_REQUESTS } from "./by-id.js";
import { MAX_OBJECTS, REQUESTS_PER_OBJECT } from "./storage.js";
import { RETRY_ALLOWANCE } from "../judge.js";

const API = "http://127.0.0.1:54321";
const A_ID = "0b5e6a52-9f0c-4d8e-9a31-6f1d2c3b4a5e";
const B_ID = "7c1f0e2d-1111-4a2b-8c3d-9e8f7a6b5c4d";
const A_EMAIL = "dummy-a@crashtrack.test";
const B_EMAIL = "dummy-b@crashtrack.test";
const A_TASK = "Dummy A: renew passport";
// Session tokens are opaque test strings, assembled so no token-shaped literal lives in the repo.
const TOKEN = {
  a: ["session", "a", "x".repeat(24)].join("-"),
  b: ["session", "b", "y".repeat(24)].join("-"),
};

const TASKS = [
  { id: 1, user_id: A_ID, title: A_TASK },
  { id: 2, user_id: B_ID, title: "Dummy B: buy groceries" },
];
const PROFILES = [
  { id: A_ID, email: A_EMAIL },
  { id: B_ID, email: B_EMAIL },
];

/** How the fake backend decides which rows a caller may read, like Postgres RLS. */
type Policy = "none" | "authenticated" | "owner";

/** A Supabase-like backend. Answers from the rows the caller may see under `policy`. */
function backend(
  policy: Policy,
  extra: Record<string, string> = {},
): Transport & { calls: string[] } {
  const calls: string[] = [];
  const transport: Transport = (request) => {
    const auth = request.headers.authorization;
    const caller =
      auth === `Bearer ${TOKEN.a}` ? A_ID : auth === `Bearer ${TOKEN.b}` ? B_ID : undefined;
    calls.push(
      `${caller === A_ID ? "A" : caller === B_ID ? "B" : "anon"} ${request.method} ${request.url.pathname}${request.url.search}`,
    );
    const visible = <T extends { id: unknown }>(rows: T[], owner: (r: T) => string) =>
      rows.filter((r) =>
        policy === "none"
          ? true
          : policy === "authenticated"
            ? caller !== undefined
            : owner(r) === caller,
      );
    const json = (body: unknown, status = 200) =>
      Promise.resolve({
        status,
        headers: new Headers({ "content-type": "application/json" }),
        body: JSON.stringify(body),
        truncated: false,
      });
    const path = request.url.pathname;
    if (path in extra)
      return Promise.resolve({
        status: 200,
        headers: new Headers(),
        body: extra[path] ?? "",
        truncated: false,
      });
    if (path === "/rest/v1/tasks")
      return json(visible(TASKS, (t) => t.user_id).map(({ id, title }) => ({ id, title })));
    if (path === "/rest/v1/profiles") {
      const id = request.url.searchParams.get("id")?.replace(/^eq\./, "");
      const rows = visible(PROFILES, (p) => p.id).filter((p) => p.id === id);
      return rows.length > 0
        ? json(rows)
        : // PostgREST's real answer when a single row is requested and none is visible.
          json(
            {
              code: "PGRST116",
              details: "The result contains 0 rows",
              message: `JSON object requested, no row for id ${id ?? ""}`,
            },
            406,
          );
    }
    if (path === "/rest/v1/announcements") return json([{ title: "Welcome to Crash Track" }]);
    return json({ message: "not found" }, 404);
  };
  return Object.assign(transport, { calls });
}

/** What the app read for a dummy, as a provider records it: real answers, no session headers. */
function recorded(
  transport: Transport,
  token: string,
  paths: string[],
): Promise<RecordedRequest[]> {
  return Promise.all(
    paths.map(async (path) => {
      const url = `${API}${path}`;
      const res = await transport({
        method: "GET",
        url: new URL(url),
        headers: { authorization: `Bearer ${token}`, apikey: "public-anon-key" },
        signal: new AbortController().signal,
        maxBodyBytes: 1e6,
      });
      return {
        method: "GET" as const,
        url,
        headers: { apikey: "public-anon-key" },
        status: res.status,
        body: res.body,
      };
    }),
  );
}

const A_PATHS = [
  "/rest/v1/announcements",
  "/rest/v1/tasks?select=id,title",
  `/rest/v1/profiles?select=email&id=eq.${A_ID}`,
];

async function run(
  policy: Policy,
  options: {
    aPaths?: string[];
    markers?: string[];
    html?: string;
    extra?: Record<string, string>;
    aRequests?: RecordedRequest[];
    hints?: Partial<StackFingerprint["hints"]>;
  } = {},
) {
  // Record with an owner-only backend, like the dummies see their own app.
  const recorder = backend(policy, options.extra);
  const requests =
    options.aRequests ?? (await recorded(recorder, TOKEN.a, options.aPaths ?? A_PATHS));
  const session = (actor: "dummyA" | "dummyB"): DummySession => ({
    actor,
    identity:
      actor === "dummyA"
        ? { email: A_EMAIL, userId: A_ID, markers: options.markers ?? [A_TASK] }
        : { email: B_EMAIL, userId: B_ID, markers: [] },
    authHeaders: { authorization: `Bearer ${actor === "dummyA" ? TOKEN.a : TOKEN.b}` },
    // Bound to the backend origin, as the provider records it (credentials fail closed).
    authHeadersByOrigin: {
      [API]: { authorization: `Bearer ${actor === "dummyA" ? TOKEN.a : TOKEN.b}` },
    },
    requests: actor === "dummyA" ? requests : [],
  });
  const sessions: Sessions = { dummyA: session("dummyA"), dummyB: session("dummyB") };
  const transport = backend(policy, options.extra);
  const harness = createCheckHarness({
    checkId: AUTHZ_CHECK_ID,
    transport,
    mode: "full",
    maxRequests: 500,
  });
  harness.guard.admitBackend("supabase", API);
  const html =
    options.html === undefined
      ? {}
      : {
          html: {
            url: "http://127.0.0.1:4101/",
            status: 200,
            headers: new Headers(),
            body: options.html,
          },
        };
  const recon = reconData(html);
  recon.stack.hints = { ...recon.stack.hints, ...options.hints };
  const ctx = { ...harness.checkContext(recon), sessions };
  const findings = await authzCheck.run(ctx);
  for (const f of findings) Finding.parse(f);
  return { findings, harness, transport };
}

describe("authz.cross-account: true positives", () => {
  it("no RLS: anyone, signed out, reads Dummy A's tasks and profile (Totaled, confirmed)", async () => {
    const { findings, transport } = await run("none");
    expect(findings.map((f) => [f.title, f.severity, f.confidence, f.location])).toEqual([
      [
        "Anyone can read your users' tasks",
        "totaled",
        "confirmed",
        "GET /rest/v1/tasks on http://127.0.0.1:54321",
      ],
      [
        "Anyone can read your users' profiles",
        "totaled",
        "confirmed",
        "GET /rest/v1/profiles on http://127.0.0.1:54321",
      ],
    ]);
    // Signed-out replay already proves it, so Dummy B isn't needed: one request per endpoint.
    expect(transport.calls).toEqual([
      "anon GET /rest/v1/tasks?select=id,title",
      `anon GET /rest/v1/profiles?select=email&id=eq.${A_ID}`,
    ]);
  });

  it("authenticated-only policy: Dummy B reads Dummy A's data; signed out reads nothing", async () => {
    const { findings, transport } = await run("authenticated");
    expect(findings.map((f) => f.title)).toEqual([
      "Users can read each other's tasks",
      "Users can read each other's profiles",
    ]);
    expect(transport.calls).toEqual([
      "anon GET /rest/v1/tasks?select=id,title",
      "B GET /rest/v1/tasks?select=id,title",
      `anon GET /rest/v1/profiles?select=email&id=eq.${A_ID}`,
      `B GET /rest/v1/profiles?select=email&id=eq.${A_ID}`,
    ]);
  });

  it("replays as a Crash Replay: Dummy A's own read, then the thief's read as the impact frame", async () => {
    const { findings } = await run("authenticated", { aPaths: ["/rest/v1/tasks?select=id,title"] });
    expect(findings[0]?.evidence.events).toMatchObject([
      {
        actor: "dummyA",
        label: "reads its own tasks",
        result: { status: 200, rowCount: 2, note: "contains a seeded marker" },
      },
      {
        actor: "dummyB",
        label: "reads Dummy A's tasks",
        impact: true,
        result: { ok: true, status: 200, rowCount: 2, note: "contains a seeded marker" },
        action: {
          kind: "request",
          method: "GET",
          pathTemplate: "/rest/v1/tasks",
          params: { select: "id,title" },
        },
      },
    ]);
  });

  it("proves a by-ID read through Dummy A's email in the row", async () => {
    const { findings } = await run("authenticated", {
      aPaths: [`/rest/v1/profiles?select=email&id=eq.${A_ID}`],
    });
    expect(findings[0]?.evidence.events[1]?.result.note).toBe("contains Dummy A's email");
  });

  it("names one record in the singular: Dummy B reads Dummy A's profile, not profiles", async () => {
    const { findings } = await run("authenticated", {
      aPaths: [`/rest/v1/profiles?select=email&id=eq.${A_ID}`],
    });
    expect(findings[0]?.evidence.events.map((e) => e.label)).toEqual([
      "reads its own profile",
      "reads Dummy A's profile",
    ]);
    // The finding is about every user's rows, so its title stays plural.
    expect(findings[0]?.title).toBe("Users can read each other's profiles");
  });

  it("offers an admins-only policy when the app has user roles (Lab #1: the admin page)", async () => {
    const { findings } = await run("none", {
      aPaths: ["/rest/v1/tasks?select=id,title"],
      hints: { rpcs: ["has_role"], tables: ["tasks", "user_roles"] },
    });
    const fix = findings[0]?.fix;
    expect(fix?.changes).toContainEqual({
      kind: "policy",
      name: "tasks: admins can select",
      hint: "only if admins need it: has_role(auth.uid(), 'admin')",
    });
    expect(fix?.prompts.lovable).toContain(
      "Your app has user roles (has_role): if admins need to see everyone's rows, keep that in a separate select policy for admins only.",
    );
    expect(fix?.prompts.cursor).toContain("using (has_role(auth.uid(), 'admin'))");
    expect(fix?.verify.at(-1)).toMatch(/^If admins need it: signed in as an admin/);
  });

  it("points the agent at the exact table and policy to change", async () => {
    const { findings } = await run("none", { aPaths: ["/rest/v1/tasks?select=id,title"] });
    expect(findings[0]?.fix.changes).toEqual([
      { kind: "table", name: "public.tasks", hint: "enable row level security" },
      expect.objectContaining({ kind: "policy", name: "tasks: owner can select" }),
    ]);
    expect(findings[0]?.fix.prompts.lovable).toContain("Row Level Security on public.tasks");
  });
});

describe("authz.cross-account: no false positives", () => {
  it("owner-only RLS: neither signed out nor Dummy B gets Dummy A's data", async () => {
    const { findings, harness } = await run("owner");
    expect(findings).toEqual([]);
    const replays = harness.recorder.events.filter((e) => e.actor !== "dummyA");
    // Under the owner policy Dummy A sees only its one task, so it is named in the singular.
    expect(replays.map((e) => [e.actor, e.label, e.result.ok])).toEqual([
      ["anonymous", "doesn't get Dummy A's task", false],
      ["dummyB", "doesn't get Dummy A's task", false],
      ["anonymous", "doesn't get Dummy A's profile", false],
      ["dummyB", "doesn't get Dummy A's profile", false],
    ]);
  });

  it("never replays public data that holds no marker of Dummy A (announcements)", async () => {
    const { transport } = await run("none", { aPaths: ["/rest/v1/announcements"] });
    expect(transport.calls).toEqual([]);
  });

  it("ignores Dummy A's ID echoed back in an error message", async () => {
    // Owner policy: the replay of profiles?id=eq.<A> gets a 406 whose message repeats A's id.
    const { findings } = await run("owner", {
      aPaths: [`/rest/v1/profiles?select=email&id=eq.${A_ID}`],
    });
    expect(findings).toEqual([]);
  });

  it("ignores a 200 response that only echoes the request (no marker beyond the URL)", async () => {
    const echoPath = `/api/echo`;
    const aRequests: RecordedRequest[] = [
      {
        method: "GET",
        url: `${API}${echoPath}?email=${encodeURIComponent(A_EMAIL)}`,
        headers: {},
        status: 200,
        body: `{"you asked for":"${A_EMAIL}"}`,
      },
    ];
    const { findings, transport } = await run("none", {
      aRequests,
      extra: { [echoPath]: `{"you asked for":"${A_EMAIL}"}` },
    });
    expect(findings).toEqual([]);
    expect(transport.calls).toEqual([]); // not even a candidate: A's own response proves nothing
  });

  it("drops a seeded marker that is visible on the public page, so it can't prove anything", async () => {
    const { findings } = await run("none", {
      aPaths: ["/rest/v1/tasks?select=id,title"],
      html: `<p>${A_TASK}</p>`,
    });
    expect(findings).toEqual([]);
  });

  it("says what's missing when Dummy A has no usable marker", async () => {
    const { findings, harness } = await run("none", {
      aPaths: ["/rest/v1/tasks?select=id,title"],
      markers: [],
    });
    expect(findings).toEqual([]);
    expect(harness.recorder.events).toMatchObject([
      {
        actor: "dummyA",
        label: "finds none of its own data in what the app loaded",
        result: { ok: false },
      },
    ]);
  });
});

describe("authz.cross-account: safety", () => {
  it("never writes a marker, an email, a user ID or a session token into findings or the timeline", async () => {
    const { findings, harness } = await run("none");
    const persisted = JSON.stringify({ findings, events: harness.recorder.events });
    for (const secret of [
      A_TASK,
      "renew passport",
      A_ID,
      B_ID,
      TOKEN.a,
      TOKEN.b,
      "Dummy B: buy groceries",
    ]) {
      expect(persisted, secret).not.toContain(secret);
    }
    expect(persisted).not.toContain(A_EMAIL);
  });

  it("replays signed out with no session header, even if a recording kept one by mistake", async () => {
    const leaky = (
      await recorded(backend("owner"), TOKEN.a, ["/rest/v1/tasks?select=id,title"])
    ).map((r) => ({
      ...r,
      headers: { ...r.headers, Authorization: `Bearer ${TOKEN.a}`, Cookie: "sb=1" },
    }));
    const { transport } = await run("owner", { aRequests: leaky });
    expect(transport.calls[0]).toBe("anon GET /rest/v1/tasks?select=id,title");
  });

  it("only replays reads, and stays within its request cap on a big app", async () => {
    // More endpoints than the cap, each a distinct table holding Dummy A's marker.
    const body = JSON.stringify([{ title: A_TASK }]);
    const aRequests: RecordedRequest[] = Array.from({ length: MAX_ENDPOINTS + 5 }, (_, i) => ({
      method: "GET",
      url: `${API}/rest/v1/table_${String(i)}`,
      headers: {},
      status: 200,
      body,
    }));
    const { transport } = await run("authenticated", { aRequests });
    expect(transport.calls).toHaveLength(MAX_ENDPOINTS * 2);
    expect(authzCheck.maxRequests).toBe(
      MAX_ENDPOINTS * 2 + MAX_BY_ID_REQUESTS + MAX_OBJECTS * REQUESTS_PER_OBJECT + RETRY_ALLOWANCE,
    );
    expect(transport.calls.every((c) => c.includes(" GET "))).toBe(true);
    expect(authzCheck.modes).toEqual(["full"]);
    expect(authzCheck.requiresSessions).toBe(true);
  });

  it("dedupes endpoints by template: one replay set per endpoint", async () => {
    const { transport } = await run("authenticated", {
      aPaths: ["/rest/v1/tasks?select=id,title", "/rest/v1/tasks?select=id,title&order=id"],
    });
    expect(transport.calls).toHaveLength(2);
  });
});

describe("helpers", () => {
  it.each([
    [`${API}/rest/v1/tasks`, { kind: "supabase-table", name: "tasks" }],
    [
      `${API}/storage/v1/object/attachments/${A_ID}/notes.txt`,
      { kind: "supabase-storage", name: "attachments" },
    ],
    [
      `${API}/storage/v1/object/authenticated/attachments/x/y.txt`,
      { kind: "supabase-storage", name: "attachments" },
    ],
    [`http://127.0.0.1:4101/api/orders/8812`, { kind: "endpoint", name: "/api/orders/:id" }],
  ])("resourceOf(%s)", (url, expected) => {
    expect(resourceOf(url)).toEqual(expected);
  });

  it.each([
    ["tasks", "task"],
    ["profiles", "profile"],
    ["categories", "category"],
    ["addresses", "address"],
    ["boxes", "box"],
    ["matches", "match"],
    ["wishes", "wish"],
    ["user roles", "user role"],
    // Left alone: an odd plural beats a wrong word.
    ["status", "status"],
    ["access", "access"],
    ["keys", "key"],
    ["inventory", "inventory"],
    ["people", "people"],
  ])("singular(%s) = %s", (plural, one) => {
    expect(singular(plural)).toBe(one);
  });

  it.each([
    ['[{"id":1}]', true],
    ['{"id":1}', true],
    ['[{"id":1},{"id":2}]', false],
    ["[]", false],
    ["null", false],
    ['"text"', false],
    ["<html>", false],
  ])("isSingleRecord(%s) = %s", (body, one) => {
    expect(isSingleRecord(body)).toBe(one);
  });

  it("withoutSession strips session headers in any case and keeps the rest", () => {
    expect(withoutSession({ Authorization: "x", cookie: "y", apikey: "k", accept: "a" })).toEqual({
      apikey: "k",
      accept: "a",
    });
  });
});
