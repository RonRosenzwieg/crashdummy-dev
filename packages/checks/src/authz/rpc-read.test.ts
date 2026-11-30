import {
  Finding,
  type DummySession,
  type RecordedRpcCall,
  type Sessions,
  type Transport,
} from "@crashdummy/core";
import { createCheckHarness } from "@crashdummy/core/testing";
import { describe, expect, it } from "vitest";
import { reconData } from "../test-helpers.js";
import { getUrl, MAX_FUNCTIONS, RPC_READ_CHECK_ID, rpcReadCheck } from "./rpc-read.js";
import { RETRY_ALLOWANCE } from "../judge.js";

const API = "https://abcdefghijklmnopqrst.supabase.co";
const A_ID = "0b5e6a52-9f0c-4d8e-9a31-6f1d2c3b4a5e";
const B_ID = "7c1f0e2d-1111-4a2b-8c3d-9e8f7a6b5c4d";
const A_EMAIL = "dummy-a@lab.test";
const B_EMAIL = "dummy-b@lab.test";
const MARKER = "Dummy A: renew passport";
const SHARED_TITLE = "Dummy A shared task";
const TOKEN = {
  a: ["sess", "a", "x".repeat(24)].join("-"),
  b: ["sess", "b", "y".repeat(24)].join("-"),
};
const TASKS = [
  { id: "11111111-1111-4111-8111-111111111111", owner_id: A_ID, title: MARKER },
  { id: "22222222-2222-4222-8222-222222222222", owner_id: A_ID, title: SHARED_TITLE },
  { id: "44444444-4444-4444-8444-444444444444", owner_id: B_ID, title: "Dummy B: groceries" },
];
const SHARED_ID = "22222222-2222-4222-8222-222222222222";

/**
 * How `task_summary` decides what to return:
 * - `definer-leaky`: SECURITY DEFINER without a filter (every task, to anyone);
 * - `signed-in-leaky`: callable only when signed in, still unfiltered;
 * - `invoker`: row-level security applies (own tasks, plus tasks shared with the caller).
 */
type Fn = "definer-leaky" | "signed-in-leaky" | "invoker";

interface Backend extends Transport {
  calls: string[];
}

/** PostgREST's rules: GET runs read-only and is refused (405) for a function that can write. */
function postgrest(fn: Fn): Backend {
  const calls: string[] = [];
  const transport: Transport = (request) => {
    const auth = request.headers.authorization;
    const caller =
      auth === `Bearer ${TOKEN.a}` ? A_ID : auth === `Bearer ${TOKEN.b}` ? B_ID : undefined;
    const who = caller === A_ID ? "A" : caller === B_ID ? "B" : "anon";
    calls.push(`${who} ${request.method} ${request.url.pathname}${request.url.search}`);
    const reply = (status: number, body: unknown) =>
      Promise.resolve({
        status,
        headers: new Headers({ "content-type": "application/json" }),
        body: JSON.stringify(body),
        truncated: false,
      });
    const path = request.url.pathname;
    if (path === "/rest/v1/rpc/log_visit") {
      // PostgREST runs GET read-only: the function's UPDATE fails with SQLSTATE 25006 → 405.
      return request.method === "GET"
        ? reply(405, { code: "25006", message: "cannot execute UPDATE in a read-only transaction" })
        : reply(204, null);
    }
    // A 405 for another reason (PostgREST's PGRST101: a method the function doesn't accept).
    if (path === "/rest/v1/rpc/odd_fn") return reply(405, { code: "PGRST101", message: "no" });
    if (path === "/rest/v1/rpc/share_contacts") {
      // Who the caller is share-connected to: A shared a task with B.
      if (caller === A_ID) return reply(200, [{ name: "Dummy B", email: B_EMAIL }]);
      if (caller === B_ID) return reply(200, [{ name: "Dummy A", email: A_EMAIL }]);
      return reply(401, { message: "permission denied" });
    }
    if (path === "/rest/v1/rpc/task_summary") {
      if (fn === "signed-in-leaky" && caller === undefined)
        return reply(401, { message: "denied" });
      const visible =
        fn === "invoker"
          ? TASKS.filter((t) => t.owner_id === caller || (caller === B_ID && t.id === SHARED_ID))
          : TASKS;
      const onlyOpen = request.url.searchParams.get("only_open");
      return reply(200, onlyOpen === null && request.method === "GET" ? [] : visible);
    }
    return reply(404, {});
  };
  return Object.assign(transport, { calls });
}

const call = (name: string, args: Record<string, unknown>, body: unknown): RecordedRpcCall => ({
  url: `${API}/rest/v1/rpc/${name}`,
  headers: { apikey: "sb_publishable_test", "content-type": "application/json" },
  args,
  status: 200,
  body: JSON.stringify(body),
});

const A_CALLS = [
  call("task_summary", { only_open: false }, TASKS.slice(0, 2)),
  call("log_visit", {}, null),
  call("share_contacts", {}, [{ name: "Dummy B", email: B_EMAIL }]),
];

async function run(fn: Fn, options: { calls?: RecordedRpcCall[]; shared?: boolean } = {}) {
  const transport = postgrest(fn);
  const session = (actor: "dummyA" | "dummyB"): DummySession => ({
    actor,
    identity:
      actor === "dummyA"
        ? {
            email: A_EMAIL,
            userId: A_ID,
            markers: [MARKER],
            ...(options.shared === false ? {} : { shared: { dummyB: [SHARED_TITLE] } }),
          }
        : { email: B_EMAIL, userId: B_ID, markers: [] },
    authHeaders: { authorization: `Bearer ${actor === "dummyA" ? TOKEN.a : TOKEN.b}` },
    // Bound to the backend origin, as the provider records it (credentials fail closed).
    authHeadersByOrigin: {
      [API]: { authorization: `Bearer ${actor === "dummyA" ? TOKEN.a : TOKEN.b}` },
    },
    // Dummy A's own reads, which sharing learns the shared task's ID from.
    requests:
      actor === "dummyA"
        ? [
            {
              method: "GET",
              url: `${API}/rest/v1/tasks?select=*`,
              headers: {},
              status: 200,
              body: JSON.stringify(TASKS.slice(0, 2)),
            },
          ]
        : [],
    ...(actor === "dummyA" ? { rpcCalls: options.calls ?? A_CALLS } : {}),
  });
  const sessions: Sessions = { dummyA: session("dummyA"), dummyB: session("dummyB") };
  const harness = createCheckHarness({
    checkId: RPC_READ_CHECK_ID,
    transport,
    mode: "full",
    maxRequests: 500,
  });
  harness.guard.admitBackend("supabase", API);
  const findings = await rpcReadCheck.run({ ...harness.checkContext(reconData()), sessions });
  for (const f of findings) Finding.parse(f);
  return { findings, transport, harness };
}

describe("authz.rpc-read: never writes", () => {
  it("only ever sends GET, and a function that can write is refused (405) and set aside", async () => {
    const { transport, harness } = await run("invoker");
    expect(transport.calls.every((c) => c.split(" ")[1] === "GET")).toBe(true);
    expect(transport.calls.filter((c) => c.includes("log_visit"))).toEqual([
      "A GET /rest/v1/rpc/log_visit",
    ]);
    expect(harness.recorder.events.map((e) => e.label)).toContain(
      "finds that log_visit tried to write in a read-only transaction: left for the write checks",
    );
  });
});

describe("authz.rpc-read: true positives", () => {
  it("a SECURITY DEFINER function without a filter: anyone gets Dummy A's tasks (Totaled)", async () => {
    const { findings, transport } = await run("definer-leaky");
    expect(findings.map((f) => [f.title, f.severity, f.confidence, f.location])).toEqual([
      [
        "Anyone can call task_summary and get your users' data",
        "totaled",
        "confirmed",
        `GET /rest/v1/rpc/task_summary on ${API}`,
      ],
    ]);
    // The recorded arguments travel as query parameters.
    expect(transport.calls).toContain("anon GET /rest/v1/rpc/task_summary?only_open=false");
    expect(findings[0]?.fix.changes).toEqual([
      expect.objectContaining({ kind: "function", name: "public.task_summary" }),
    ]);
    expect(findings[0]?.fix.prompts.lovable).toContain("SECURITY INVOKER");
  });

  it("signed-in only, still unfiltered: Dummy B gets the marker task", async () => {
    const { findings, harness } = await run("signed-in-leaky");
    expect(findings.map((f) => f.title)).toEqual([
      "Users can get each other's data from task_summary",
    ]);
    const impact = harness.recorder.events.find((e) => e.impact === true);
    expect(impact?.actor).toBe("dummyB");
    expect(impact?.result.note).toBe("contains Dummy A's user ID and a seeded marker");
  });
});

describe("authz.rpc-read: no false positives", () => {
  it("row-level security applies: Dummy B gets only the task Dummy A shared with it", async () => {
    const { findings, harness } = await run("invoker");
    expect(findings).toEqual([]);
    expect(
      harness.recorder.events
        .filter((e) => e.actor === "dummyB" && e.label.includes("task_summary"))
        .map((e) => e.label),
    ).toEqual(["calls task_summary and gets only what Dummy A shared with it"]);
  });

  it("a function whose result for Dummy A holds none of A's data is only called once", async () => {
    // Dummy A's contacts list Dummy B, not Dummy A: there's nothing of A's to look for.
    const { transport } = await run("invoker", { shared: false });
    expect(transport.calls.filter((c) => c.includes("share_contacts"))).toEqual([
      "A GET /rest/v1/rpc/share_contacts",
    ]);
  });

  it("skips calls whose arguments a GET can't carry, and failed calls", async () => {
    const { transport } = await run("definer-leaky", {
      calls: [
        call("task_summary", { filter: { open: true } }, TASKS),
        { ...call("task_summary", { only_open: false }, TASKS), status: 400 },
      ],
    });
    expect(transport.calls).toEqual([]);
  });
});

describe("authz.rpc-read: cost", () => {
  it(`checks at most ${String(MAX_FUNCTIONS)} functions, three reads each`, async () => {
    const many = Array.from({ length: MAX_FUNCTIONS + 5 }, (_, i) =>
      call(`fn_${String(i)}`, {}, TASKS),
    );
    const { transport } = await run("definer-leaky", { calls: many });
    // Unknown functions 404 for Dummy A, so each costs one read and stops.
    expect(transport.calls).toHaveLength(MAX_FUNCTIONS);
    expect(rpcReadCheck.maxRequests).toBe(MAX_FUNCTIONS * 3 + RETRY_ALLOWANCE);
  });
});

describe("authz.rpc-read: privacy and determinism (PR #28 re-review)", () => {
  it("never sends an argument that could be personal or secret: skips the call and says so", async () => {
    const { transport, harness } = await run("definer-leaky", {
      calls: [call("find_contact", { _email: A_EMAIL }, TASKS)],
    });
    expect(transport.calls).toEqual([]);
    expect(harness.recorder.events.map((e) => e.label)).toEqual([
      "skips find_contact: its arguments can't be sent in a URL safely",
    ]);
    expect(JSON.stringify(harness.recorder.events)).not.toContain(A_EMAIL);
  });

  it("a 405 without SQLSTATE 25006 says nothing about the function: unclassified", async () => {
    const odd = await run("invoker", { calls: [call("odd_fn", {}, TASKS)] });
    expect(odd.harness.recorder.events.map((e) => e.label)).toEqual([
      "can't tell whether odd_fn gives Dummy A its own data: the server answered 405",
    ]);
    // Unclassified: retried once, then inconclusive (PR #35 review), never "unclassified and clean".
    expect(odd.transport.calls).toEqual(["A GET /rest/v1/rpc/odd_fn", "A GET /rest/v1/rpc/odd_fn"]);
    expect(odd.harness.inconclusive).toEqual(["405"]);
    const writer = await run("invoker", { calls: [call("log_visit", {}, null)] });
    expect(writer.harness.recorder.events[0]?.label).toBe(
      "finds that log_visit tried to write in a read-only transaction: left for the write checks",
    );
  });

  it("checks functions in the same order whatever order the app called them in", async () => {
    const calls = [
      call("task_summary", { only_open: false }, TASKS.slice(0, 2)),
      call("log_visit", {}, null),
      call("share_contacts", {}, []),
    ];
    const forward = await run("invoker", { calls });
    const backward = await run("invoker", { calls: [...calls].reverse() });
    expect(backward.transport.calls).toEqual(forward.transport.calls);
    expect(forward.transport.calls[0]).toBe("A GET /rest/v1/rpc/log_visit");
  });
});

describe("getUrl", () => {
  it.each([
    [{}, `${API}/rest/v1/rpc/f`],
    [
      { only_open: false, n: 3, status: "open", id: "0b5e6a52-9f0c-4d8e-9a31-6f1d2c3b4a5e" },
      `${API}/rest/v1/rpc/f?only_open=false&n=3&status=open&id=0b5e6a52-9f0c-4d8e-9a31-6f1d2c3b4a5e`,
    ],
    [{ page: "42" }, `${API}/rest/v1/rpc/f?page=42`],
    // Never in a URL, which gateways log (PR #28 re-review, new blocker a):
    [{ q: "a b" }, undefined],
    [{ _email: "dummy-a@lab.test" }, undefined],
    [{ _name: "Jane" + " Doe" }, undefined],
    [{ _token: "ab".repeat(32) }, undefined],
    [{ code: "x9KfQ2" }, undefined],
    [{ n: Number.NaN }, undefined],
    [{ ids: [1, 2] }, undefined],
    [{ filter: { a: 1 } }, undefined],
    [{ x: null }, undefined],
  ])("%j → %s", (args, expected) => {
    expect(getUrl({ url: `${API}/rest/v1/rpc/f`, args })).toBe(expected);
  });
});
