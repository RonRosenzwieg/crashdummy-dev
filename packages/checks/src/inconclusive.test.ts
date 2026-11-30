import {
  Finding,
  findingId,
  inputKey,
  observe,
  type Check,
  type DummySession,
  type Sessions,
  type Transport,
} from "@crashdummy/core";
import { createCheckHarness } from "@crashdummy/core/testing";
import { describe, expect, it } from "vitest";
import { authzCheck, MAX_ENDPOINTS } from "./authz/check.js";
import { MAX_OBJECTS } from "./authz/storage.js";
import { rpcReadCheck } from "./authz/rpc-read.js";
import { corsCheck, PROBE_ORIGIN } from "./hygiene/cors.js";
import { baselinePath, exposedFilesCheck } from "./hygiene/exposed-files.js";
import { sourceMapsCheck } from "./hygiene/source-maps.js";
import { secretsCheck } from "./secrets/check.js";
import { RETRY_ALLOWANCE, RETRY_DELAY_MS } from "./judge.js";
import { asset, ORIGIN, reconData } from "./test-helpers.js";

/**
 * FALSE-PASS regression (main thread, 20.11; found by the Labs thread on main 97c6379): every
 * check below used to read ANY non-2xx as "denied / not exposed" and show it clean. A server that
 * fails (5xx), rate-limits (429) or doesn't answer has said nothing about access. Such a request
 * is retried once; if it still can't be judged, the replay says "can't tell", the run is marked
 * inconclusive, and the rating goes incomplete (never a clean verdict nobody observed).
 */

const API = "https://abcdefghijklmnopqrstu.supabase.co";
const A_ID = "0b5e6a52-9f0c-4d8e-9a31-6f1d2c3b4a5e";
const B_ID = "7c1f0e2d-1111-4a2b-8c3d-9e8f7a6b5c4d";
const MARKER = "Dummy A: renew passport";
const TOKEN = {
  a: ["sess", "a", "x".repeat(24)].join("-"),
  b: ["sess", "b", "y".repeat(24)].join("-"),
};

type Answer =
  | number
  | "timeout"
  | { status: number; body: string; headers?: Record<string, string>; truncated?: boolean };

/**
 * A transport whose answers are scripted per request key ("anon GET /path"): a list is consumed
 * in order (the last answer repeats), so "first 503, then 200" tests the retry.
 */
function scripted(
  script: Record<string, Answer[]>,
  fallback: Answer = 404,
): Transport & { calls: string[] } {
  const calls: string[] = [];
  const used = new Map<string, number>();
  const transport: Transport = (request) => {
    const auth = request.headers.authorization;
    const who = auth === `Bearer ${TOKEN.a}` ? "A" : auth === `Bearer ${TOKEN.b}` ? "B" : "anon";
    const key = `${who} ${request.method} ${request.url.pathname}`;
    calls.push(key);
    const answers = script[key] ?? [fallback];
    const n = used.get(key) ?? 0;
    used.set(key, n + 1);
    const answer = answers[Math.min(n, answers.length - 1)] ?? fallback;
    if (answer === "timeout") {
      return Promise.reject(
        Object.assign(new Error("The operation timed out"), { name: "TimeoutError" }),
      );
    }
    const { status, body, headers, truncated } =
      typeof answer === "number" ? { status: answer, body: "" } : answer;
    return Promise.resolve({
      status,
      headers: new Headers(headers),
      body,
      truncated: truncated ?? false,
    });
  };
  return Object.assign(transport, { calls });
}

const TASKS_OF_A = JSON.stringify([{ id: 1, owner_id: A_ID, title: MARKER }]);
const NOT_FOUND = {
  status: 400,
  body: '{"statusCode":"404","error":"not_found","message":"Object not found"}',
};
const NO_ROW = {
  status: 406,
  body: '{"code":"PGRST116","details":"The result contains 0 rows","message":"x"}',
};
const FILE = `task-files/${A_ID}/scan.pdf`;
/** Dummy A's file downloads (the control) and is refused to the others: lets table tests focus. */
const STORAGE_OK: Record<string, Answer[]> = {
  [`A GET /storage/v1/object/authenticated/${FILE}`]: [{ status: 200, body: "%PDF" }],
  [`anon GET /storage/v1/object/public/${FILE}`]: [NOT_FOUND],
  [`B GET /storage/v1/object/authenticated/${FILE}`]: [NOT_FOUND],
};

function sessions(): Sessions {
  const session = (actor: "dummyA" | "dummyB"): DummySession => ({
    actor,
    identity:
      actor === "dummyA"
        ? { email: "dummy-a@lab.test", userId: A_ID, markers: [MARKER] }
        : { email: "dummy-b@lab.test", userId: B_ID, markers: [] },
    authHeaders: { authorization: `Bearer ${actor === "dummyA" ? TOKEN.a : TOKEN.b}` },
    authHeadersByOrigin: {
      [API]: { authorization: `Bearer ${actor === "dummyA" ? TOKEN.a : TOKEN.b}` },
    },
    requests:
      actor === "dummyA"
        ? [
            {
              method: "GET",
              url: `${API}/rest/v1/tasks?select=*`,
              headers: {},
              status: 200,
              body: TASKS_OF_A,
            },
          ]
        : [],
    references:
      actor === "dummyA"
        ? [`${API}/storage/v1/object/sign/task-files/${A_ID}/scan.pdf?token=t`]
        : [],
    rpcCalls:
      actor === "dummyA"
        ? [
            {
              url: `${API}/rest/v1/rpc/my_tasks`,
              headers: {},
              args: {},
              status: 200,
              body: TASKS_OF_A,
            },
          ]
        : [],
  });
  return { dummyA: session("dummyA"), dummyB: session("dummyB") };
}

async function runCheck(
  check: Check,
  transport: Transport,
  recon = reconData(),
  dummies: Sessions = sessions(),
) {
  const harness = createCheckHarness({
    checkId: check.id,
    transport,
    mode: "full",
    maxRequests: 500,
  });
  harness.guard.admitBackend("supabase", API);
  const findings = await check.run({ ...harness.checkContext(recon), sessions: dummies });
  for (const f of findings) Finding.parse(f);
  const labels = harness.recorder.events.map((e) => e.label);
  return { findings, inconclusive: harness.inconclusive, labels, harness };
}

describe("observe: what a response lets a check conclude", () => {
  const at = (
    status: number,
    body = "",
    url = `${API}/rest/v1/tasks`,
    headers: Record<string, string> = {},
  ) => observe({ status, body, url, headers: new Headers(headers) });
  it.each([200, 204, 206])("%i → answered", (status) => {
    expect(at(status)).toBe("answered");
  });
  it.each([401, 403, 404, 410])("%i → denied", (status) => {
    expect(at(status)).toBe("denied");
  });
  it.each([500, 502, 503, 504, 429, 408, 400, 409, 422, 418])("%i → inconclusive", (status) => {
    expect(at(status)).toBe("inconclusive");
  });

  // PR #35 review (rounds 1 and 2): a redirect isn't followed, so where it leads is unknown, and
  // a destination named "auth" or "login" proves nothing (a static file can live under /auth/).
  it.each([301, 302, 303, 307, 308])("%i is inconclusive, wherever it points", (status) => {
    expect(at(status, "", `${ORIGIN}/.env`, { location: "/login?next=/.env" })).toBe(
      "inconclusive",
    );
    expect(at(status, "", `${ORIGIN}/.env`, { location: "/assets/auth/env.txt" })).toBe(
      "inconclusive",
    );
    expect(at(status, "", `${ORIGIN}/.env`, { location: "/.env/" })).toBe("inconclusive");
    expect(at(status, "", `${ORIGIN}/.env`)).toBe("inconclusive"); // no Location
  });
  it("406: only PostgREST's 'no row visible' is a denial", () => {
    const pgrst = (code: string, details: string) =>
      JSON.stringify({ code, details, message: "x" });
    expect(at(406, pgrst("PGRST116", "The result contains 0 rows"))).toBe("denied");
    expect(at(406, pgrst("PGRST116", "The result contains 2 rows"))).toBe("inconclusive");
    expect(at(406, pgrst("PGRST106", "The schema must be one of the following: api"))).toBe(
      "inconclusive",
    );
    expect(at(406, pgrst("PGRST116", "The result contains 0 rows"), `${ORIGIN}/api/x`)).toBe(
      "inconclusive",
    );
    expect(at(406, "")).toBe("inconclusive");
  });
  it("405: only a database function's read-only refusal (25006) is an answer", () => {
    expect(at(405, '{"code":"25006"}', `${API}/rest/v1/rpc/log_visit`)).toBe("denied");
    expect(at(405, '{"code":"PGRST101"}', `${API}/rest/v1/rpc/log_visit`)).toBe("inconclusive");
    expect(at(405, '{"code":"25006"}', `${API}/rest/v1/tasks`)).toBe("inconclusive");
    expect(at(405, "")).toBe("inconclusive");
  });
  it("Supabase Storage's 400 for a refused or missing object → denied; any other 400 → inconclusive", () => {
    const storage = `${API}/storage/v1/object/public/task-files/x`;
    expect(
      at(400, '{"statusCode":"404","error":"not_found","message":"Object not found"}', storage),
    ).toBe("denied");
    expect(at(400, '{"error":"Object not found"}', storage)).toBe("denied");
    expect(at(400, '{"statusCode":"403","error":"Unauthorized"}', storage)).toBe("denied");
    expect(at(400, '{"statusCode":"400","error":"InvalidRequest"}', storage)).toBe("inconclusive");
    expect(at(400, '{"error":"Object not found"}', `${API}/rest/v1/tasks`)).toBe("inconclusive");
  });
});

describe.each([
  ["503", 503, "the server failed (503)"],
  ["429", 429, "the server was rate-limiting (429)"],
  ["a timeout", "timeout" as const, "no answer (timeout)"],
])("a %s is never a clean verdict", (_name, answer, reason) => {
  it("authz.cross-account: the thief's replay is 'can't tell', not 'gets none'", async () => {
    const { findings, inconclusive, labels } = await runCheck(
      authzCheck,
      scripted({
        ...STORAGE_OK,
        "anon GET /rest/v1/tasks": [answer],
        "B GET /rest/v1/tasks": [answer],
      }),
    );
    expect(findings).toEqual([]);
    expect(inconclusive).toHaveLength(2);
    expect(labels).toContain(
      `can't tell whether someone signed out gets Dummy A's task: ${reason}`,
    );
    expect(labels.some((l) => l.includes("gets none"))).toBe(false);
  });

  it("authz storage: Dummy A's own download failing means the file wasn't tested", async () => {
    const { inconclusive, labels } = await runCheck(
      authzCheck,
      scripted({
        [`A GET /storage/v1/object/authenticated/task-files/${A_ID}/scan.pdf`]: [answer],
      }),
    );
    expect(inconclusive.length).toBeGreaterThan(0);
    expect(labels).toContain(
      `can't tell whether Dummy A can download its own file from task-files: ${reason}`,
    );
  });

  it("authz.rpc-read: the thief's call is 'can't tell', not 'gets none'", async () => {
    const transport = scripted({
      "A GET /rest/v1/rpc/my_tasks": [{ status: 200, body: TASKS_OF_A }],
      "anon GET /rest/v1/rpc/my_tasks": [answer],
      "B GET /rest/v1/rpc/my_tasks": [401],
    });
    const { findings, inconclusive, labels } = await runCheck(rpcReadCheck, transport);
    expect(findings).toEqual([]);
    expect(inconclusive).toHaveLength(1);
    expect(labels).toContain(
      `can't tell whether someone signed out gets Dummy A's data from my_tasks: ${reason}`,
    );
    expect(labels).toContain("calls my_tasks and gets none of Dummy A's data"); // B's 401 is a real denial
  });

  it("hygiene.exposed-files: /.env is 'can't tell', not 'gets nothing'", async () => {
    const { findings, inconclusive, labels } = await runCheck(
      exposedFilesCheck,
      scripted({ "anon GET /.env": [answer] }),
    );
    expect(findings).toEqual([]);
    expect(inconclusive).toHaveLength(1);
    expect(labels).toContain(`can't tell whether /.env is public: ${reason}`);
    expect(labels).toContain("asks for /.git/HEAD and gets nothing"); // its 404 is a real answer
  });

  it("hygiene.source-maps: an unanswered map is 'can't tell', not 'none'", async () => {
    const recon = reconData({ assets: [asset("x;\n//# sourceMappingURL=index.js.map\n")] });
    const { findings, inconclusive } = await runCheck(
      sourceMapsCheck,
      scripted({ "anon GET /assets/index.js.map": [answer] }),
      recon,
    );
    expect(findings).toEqual([]);
    expect(inconclusive).toHaveLength(1);
  });

  it("hygiene.cors: an error page without CORS headers is 'can't tell', not 'not trusted'", async () => {
    const { findings, inconclusive, labels } = await runCheck(
      corsCheck,
      scripted({ "anon GET /": [answer] }),
    );
    expect(findings).toEqual([]);
    expect(inconclusive).toHaveLength(1);
    expect(labels.some((l) => l.includes("is not trusted"))).toBe(false);
  });
});

describe("one bounded retry", () => {
  it("a 503 then a real answer is judged on the real answer (and a leak is still found)", async () => {
    const { findings, inconclusive, harness } = await runCheck(
      authzCheck,
      scripted({
        ...STORAGE_OK,
        "anon GET /rest/v1/tasks": [503, { status: 200, body: TASKS_OF_A }],
      }),
    );
    expect(inconclusive).toEqual([]);
    expect(findings.map((f) => f.title)).toEqual(["Anyone can read your users' tasks"]);
    expect(harness.clock.sleeps).toContain(RETRY_DELAY_MS);
  });

  it("retries exactly once: two requests, then 'can't tell'", async () => {
    const transport = scripted({ "anon GET /.env": [503] });
    await runCheck(exposedFilesCheck, transport);
    expect(transport.calls.filter((c) => c === "anon GET /.env")).toHaveLength(2);
  });

  it("a real denial is never retried", async () => {
    const transport = scripted({ "anon GET /.env": [403] });
    const { inconclusive } = await runCheck(exposedFilesCheck, transport);
    expect(transport.calls.filter((c) => c === "anon GET /.env")).toHaveLength(1);
    expect(inconclusive).toEqual([]);
  });
});

describe("real denials stay clean, as in Lab #1 (401 / 403 / 406 / storage 400)", () => {
  it("401 signed out, 406 for Dummy B, storage 400 'not found': clean and conclusive", async () => {
    const { findings, inconclusive } = await runCheck(
      authzCheck,
      scripted({
        "anon GET /rest/v1/tasks": [401],
        "B GET /rest/v1/tasks": [NO_ROW],
        ["A GET /storage/v1/object/authenticated/task-files/" + A_ID + "/scan.pdf"]: [
          { status: 200, body: "%PDF" },
        ],
        ["anon GET /storage/v1/object/public/task-files/" + A_ID + "/scan.pdf"]: [
          {
            status: 400,
            body: '{"statusCode":"404","error":"not_found","message":"Object not found"}',
          },
        ],
        ["B GET /storage/v1/object/authenticated/task-files/" + A_ID + "/scan.pdf"]: [
          {
            status: 400,
            body: '{"statusCode":"404","error":"not_found","message":"Object not found"}',
          },
        ],
      }),
    );
    expect(findings).toEqual([]);
    expect(inconclusive).toEqual([]);
  });
});

describe("PR #35 review, blocker 1: a retry never erases a confirmed finding", () => {
  const ENV = { status: 200, body: "SUPABASE_SERVICE_ROLE_KEY=abc\nDATABASE_URL=postgres://x" };

  it("exposed-files at the scan cap: the confirmed .env survives a later 503 that can't be retried", async () => {
    // Three requests in all: the control, /.env (exposed), /.git/HEAD (503). No room to retry.
    const transport = scripted({ "anon GET /.env": [ENV], "anon GET /.git/HEAD": [503] });
    const harness = createCheckHarness({
      checkId: exposedFilesCheck.id,
      transport,
      maxRequests: 3,
    });
    const findings = await exposedFilesCheck.run(harness.checkContext(reconData()));
    expect(findings.map((f) => f.title)).toEqual(["Your .env file is public"]);
    expect(harness.inconclusive).toEqual(["503"]);
    expect(transport.calls.filter((c) => c.endsWith("/.git/HEAD"))).toHaveLength(1); // not retried
  });

  it("rpc-read at its own cap: retries come from their allowance, and the first finding stays", async () => {
    // Ten functions: the first (by name) leaks; the nine others keep failing with 503.
    const calls = Array.from({ length: 10 }, (_, i) => `fn_${String(i)}`);
    const script: Record<string, Answer[]> = {
      "A GET /rest/v1/rpc/fn_0": [{ status: 200, body: TASKS_OF_A }],
      "anon GET /rest/v1/rpc/fn_0": [{ status: 200, body: TASKS_OF_A }],
    };
    for (const name of calls.slice(1)) script[`A GET /rest/v1/rpc/${name}`] = [503];
    const transport = scripted(script);
    const harness = createCheckHarness({
      checkId: rpcReadCheck.id,
      transport,
      mode: "full",
      maxRequests: rpcReadCheck.maxRequests ?? 0, // the check's own production cap
    });
    harness.guard.admitBackend("supabase", API);
    const s = sessions();
    const withCalls: Sessions = {
      ...s,
      dummyA: {
        ...s.dummyA,
        rpcCalls: calls.map((name) => ({
          url: `${API}/rest/v1/rpc/${name}`,
          headers: {},
          args: {},
          status: 200,
          body: TASKS_OF_A,
        })),
      },
    };
    const findings = await rpcReadCheck.run({
      ...harness.checkContext(reconData()),
      sessions: withCalls,
    });
    expect(findings.map((f) => f.location)).toEqual([`GET /rest/v1/rpc/fn_0 on ${API}`]);
    // Every function got its first probe; only six of the nine failures were retried.
    for (const name of calls) {
      expect(
        transport.calls.filter((c) => c === `A GET /rest/v1/rpc/${name}`).length,
      ).toBeGreaterThan(0);
    }
    expect(transport.calls.length).toBeLessThanOrEqual(rpcReadCheck.maxRequests ?? 0);
    expect(harness.inconclusive).toHaveLength(9);
    // Retries come only from the allowance: exactly RETRY_ALLOWANCE of the nine got a second try.
    const failingCalls = transport.calls.filter((c) => /^A GET \/rest\/v1\/rpc\/fn_[1-9]$/.test(c));
    expect(failingCalls.length - 9).toBe(RETRY_ALLOWANCE);
  });

  it("a check that stops on its budget still hands over what it proved (ctx.found)", async () => {
    const transport = scripted({ "anon GET /.env": [ENV] });
    const harness = createCheckHarness({
      checkId: exposedFilesCheck.id,
      transport,
      maxRequests: 2,
    });
    // The control and /.env fit; /.git/HEAD hits the cap and stops the check.
    await expect(exposedFilesCheck.run(harness.checkContext(reconData()))).rejects.toThrow(
      /budget/i,
    );
    expect(harness.found.map((f) => f.title)).toEqual(["Your .env file is public"]);
  });
});

describe("PR #35 review, blocker 2: a redirect or a 405/406 is clean only when it proves denial", () => {
  const redirect = (location: string) => ({
    status: 301,
    headers: new Headers({ location }),
    body: "",
    truncated: false,
  });
  const via =
    (routes: Record<string, ReturnType<typeof redirect>>): Transport =>
    (req) =>
      Promise.resolve(
        routes[req.url.pathname] ?? {
          status: 404,
          headers: new Headers(),
          body: "",
          truncated: false,
        },
      );

  it("round 2 repro: /.env → a static file under /assets/auth/ is 'can't tell', and the rating isn't complete", async () => {
    const harness = createCheckHarness({
      checkId: exposedFilesCheck.id,
      transport: via({ "/.env": redirect("/assets/auth/env.txt") }),
    });
    await exposedFilesCheck.run(harness.checkContext(reconData()));
    expect(harness.inconclusive).toEqual(["301"]);
  });

  it("/.env → its canonical URL (/.env/) is 'can't tell'", async () => {
    const harness = createCheckHarness({
      checkId: exposedFilesCheck.id,
      transport: via({ "/.env": redirect("/.env/") }),
    });
    await exposedFilesCheck.run(harness.checkContext(reconData()));
    expect(harness.inconclusive).toEqual(["301"]);
  });

  it("a redirect identical to the control's (every unknown path goes to /login) is clean", async () => {
    const harness = createCheckHarness({
      checkId: exposedFilesCheck.id,
      transport: (req) =>
        Promise.resolve(redirect(`/login?next=${encodeURIComponent(req.url.pathname)}`)),
    });
    await exposedFilesCheck.run(harness.checkContext(reconData()));
    expect(harness.inconclusive).toEqual([]);
  });
});

describe("PR #35 review, should-fix", () => {
  it("storage: Dummy B's download answering 503 is 'can't tell', not 'can't download'", async () => {
    const { inconclusive, labels } = await runCheck(
      authzCheck,
      scripted({
        ...STORAGE_OK,
        [`B GET /storage/v1/object/authenticated/${FILE}`]: [503],
        "anon GET /rest/v1/tasks": [401],
        "B GET /rest/v1/tasks": [NO_ROW],
      }),
    );
    expect(inconclusive).toEqual(["503"]);
    expect(labels).toContain(
      "can't tell whether Dummy B can download Dummy A's file from task-files: the server failed (503)",
    );
  });

  it("storage: Dummy A's own download failing (the control) leaves that file untested, on the record", async () => {
    const { inconclusive, labels } = await runCheck(
      authzCheck,
      scripted({
        [`A GET /storage/v1/object/authenticated/${FILE}`]: [NOT_FOUND],
        "anon GET /rest/v1/tasks": [401],
        "B GET /rest/v1/tasks": [NO_ROW],
      }),
    );
    expect(inconclusive).toEqual(["control 400"]);
    expect(labels).toContain(
      "can't download its own file from task-files, so that file wasn't tested",
    );
  });

  it("CORS: a 503 that still reflects the origin with credentials is a finding", async () => {
    const transport: Transport = () =>
      Promise.resolve({
        status: 503,
        headers: new Headers({
          "access-control-allow-origin": "https://cors-probe.crashdummy.invalid",
          "access-control-allow-credentials": "true",
        }),
        body: "",
        truncated: false,
      });
    const { findings, inconclusive } = await runCheck(corsCheck, transport);
    expect(findings.map((f) => f.checkId)).toEqual(["hygiene.cors"]);
    expect(inconclusive).toEqual([]);
  });

  it("authz: a first recording that failed (429) doesn't hide a later one that worked", async () => {
    const s = sessions();
    const recorded = s.dummyA.requests[0];
    if (recorded === undefined) throw new Error("fixture");
    const withRetry: Sessions = {
      ...s,
      dummyA: { ...s.dummyA, requests: [{ ...recorded, status: 429, body: "" }, recorded] },
    };
    const transport = scripted({
      ...STORAGE_OK,
      "anon GET /rest/v1/tasks": [{ status: 200, body: TASKS_OF_A }],
    });
    const harness = createCheckHarness({
      checkId: authzCheck.id,
      transport,
      mode: "full",
      maxRequests: 500,
    });
    harness.guard.admitBackend("supabase", API);
    const findings = await authzCheck.run({
      ...harness.checkContext(reconData()),
      sessions: withRetry,
    });
    expect(findings.map((f) => f.title)).toEqual(["Anyone can read your users' tasks"]);
  });

  it("authz: an endpoint the app only ever got a 5xx from is on the record as unseen", async () => {
    const s = sessions();
    const recorded = s.dummyA.requests[0];
    if (recorded === undefined) throw new Error("fixture");
    const failedOnly: Sessions = {
      ...s,
      dummyA: { ...s.dummyA, requests: [{ ...recorded, status: 503, body: "" }] },
    };
    const harness = createCheckHarness({
      checkId: authzCheck.id,
      transport: scripted(STORAGE_OK),
      mode: "full",
    });
    harness.guard.admitBackend("supabase", API);
    await authzCheck.run({ ...harness.checkContext(reconData()), sessions: failedOnly });
    expect(harness.inconclusive).toContain("recording 503");
  });

  it("retry recovery beyond authz: exposed-files 503 then the real file is still found", async () => {
    const { findings, inconclusive } = await runCheck(
      exposedFilesCheck,
      scripted({ "anon GET /.env": [503, { status: 200, body: "SECRET_KEY=abc\nAPI_URL=x" }] }),
    );
    expect(findings.map((f) => f.title)).toEqual(["Your .env file is public"]);
    expect(inconclusive).toEqual([]);
  });
});

describe("PR #35 review round 2, blocker 3: an inline source map survives a later stop", () => {
  it("recorded before the first linked-map request, so a budget stop can't erase it", async () => {
    const recon = reconData({
      assets: [
        asset("x;\n//# sourceMappingURL=data:application/json;base64,e30=\n", "/assets/inline.js"),
        asset("y;\n//# sourceMappingURL=linked.js.map\n", "/assets/linked.js"),
      ],
    });
    // No request left at all: the linked-map request hits the budget and stops the check.
    const harness = createCheckHarness({
      checkId: sourceMapsCheck.id,
      transport: scripted({}),
      maxRequests: 0,
    });
    await expect(sourceMapsCheck.run(harness.checkContext(recon))).rejects.toThrow(/budget/i);
    expect(harness.found.map((f) => f.title)).toEqual([
      "Your source code is public through source maps",
    ]);
  });
});

describe("PR #35 review round 3: every leg that didn't run is a gap; evidence is kept", () => {
  /** Dummy A's recordings replaced, everything else as in `sessions()`. */
  const withRecordings = (
    requests: DummySession["requests"],
    rpcCalls: DummySession["rpcCalls"] = [],
  ): Sessions => {
    const s = sessions();
    return { ...s, dummyA: { ...s.dummyA, requests, rpcCalls } };
  };
  const tasks = (query: string, status: number, body = TASKS_OF_A) => ({
    method: "GET" as const,
    url: `${API}/rest/v1/tasks?${query}`,
    headers: {},
    status,
    body,
  });

  it("blocker 2: exposed-files compares the whole redirect destination, query included", async () => {
    const control = baselinePath("00000000-0000-4000-8000-000000000000");
    const to = (location: string) => ({
      status: 302,
      headers: new Headers({ location }),
      body: "",
      truncated: false,
    });
    const harness = createCheckHarness({
      checkId: exposedFilesCheck.id,
      transport: (req) =>
        Promise.resolve(
          req.url.pathname === "/.env"
            ? to("/download?file=prod-env") // a different destination than the control's
            : to("/download?file=default"), // the control and /.git/HEAD
        ),
    });
    expect(control).toBe("/crashdummy-not-found-00000000");
    await exposedFilesCheck.run(harness.checkContext(reconData()));
    expect(harness.inconclusive).toEqual(["302"]); // /.env only; /.git/HEAD matches the control
  });

  it("blocker 3: a 503 for one exact request isn't hidden by a 200 for another (authz and rpc)", async () => {
    const dummies = withRecordings(
      [tasks("id=eq.1", 200), tasks("id=eq.2", 503, "")],
      [
        {
          url: `${API}/rest/v1/rpc/my_tasks`,
          headers: {},
          args: {},
          status: 200,
          body: TASKS_OF_A,
        },
        {
          url: `${API}/rest/v1/rpc/my_tasks`,
          headers: {},
          args: { only_open: true },
          status: 503,
          body: "",
        },
      ],
    );
    const script = {
      "anon GET /rest/v1/tasks": [401],
      "B GET /rest/v1/tasks": [NO_ROW],
      "A GET /rest/v1/rpc/my_tasks": [{ status: 200, body: TASKS_OF_A }],
      "anon GET /rest/v1/rpc/my_tasks": [401],
      "B GET /rest/v1/rpc/my_tasks": [{ status: 200, body: "[]" }],
      ...STORAGE_OK,
    };
    const authz = await runCheck(authzCheck, scripted(script), reconData(), dummies);
    expect(authz.inconclusive).toContain("recording 503");
    const rpc = await runCheck(rpcReadCheck, scripted(script), reconData(), dummies);
    expect(rpc.inconclusive).toContain("recording 503");
  });

  it("final review, blocker 3 (rpc): only_open=true → 200 is replayed, only_open=false → 503 is a gap", async () => {
    const call = (only_open: boolean, status: number, body: string) => ({
      url: `${API}/rest/v1/rpc/my_tasks`,
      headers: {},
      args: { only_open },
      status,
      body,
    });
    const { inconclusive } = await runCheck(
      rpcReadCheck,
      scripted({
        "A GET /rest/v1/rpc/my_tasks": [{ status: 200, body: TASKS_OF_A }],
        "anon GET /rest/v1/rpc/my_tasks": [401],
        "B GET /rest/v1/rpc/my_tasks": [{ status: 200, body: "[]" }],
      }),
      reconData(),
      withRecordings([], [call(true, 200, TASKS_OF_A), call(false, 503, "")]),
    );
    expect(inconclusive).toEqual(["recording 503"]);
  });

  it("final review, blocker 3 (authz): the same GET with Accept …object+json → 503 is a gap", async () => {
    const get = (accept: string, status: number, body: string) => ({
      method: "GET" as const,
      url: `${API}/rest/v1/tasks?select=*`,
      headers: { accept },
      status,
      body,
    });
    const { inconclusive } = await runCheck(
      authzCheck,
      scripted({
        "anon GET /rest/v1/tasks": [401],
        "B GET /rest/v1/tasks": [NO_ROW],
        ...STORAGE_OK,
      }),
      reconData(),
      withRecordings([
        get("application/json", 200, TASKS_OF_A),
        get("application/vnd.pgrst.object+json", 503, ""),
      ]),
    );
    expect(inconclusive).toEqual(["recording 503"]);
  });

  it("blocker 5: CORS evidence on a 503 is final: not retried away by a later timeout", async () => {
    const calls: string[] = [];
    let n = 0;
    const transport: Transport = (req) => {
      calls.push(req.url.pathname);
      if (n++ > 0) return Promise.reject(Object.assign(new Error("t"), { name: "TimeoutError" }));
      return Promise.resolve({
        status: 503,
        headers: new Headers({
          "access-control-allow-origin": PROBE_ORIGIN,
          "access-control-allow-credentials": "true",
        }),
        body: "",
        truncated: false,
      });
    };
    const { findings, inconclusive } = await runCheck(corsCheck, transport);
    expect(findings.map((f) => f.title)).toEqual(["CORS trusts any website, with credentials"]);
    expect(calls).toEqual(["/"]); // no retry
    expect(inconclusive).toEqual([]);
  });

  it("blocker 6: a truncated body is never read as absence; one holding the proof is a leak", async () => {
    const cut = { status: 200, body: '[{"id":1,"title":"some', truncated: true };
    const absent = await runCheck(
      authzCheck,
      scripted({
        "anon GET /rest/v1/tasks": [cut],
        "B GET /rest/v1/tasks": [NO_ROW],
        ...STORAGE_OK,
      }),
    );
    expect(absent.inconclusive).toEqual(["truncated"]);
    expect(absent.labels.some((l) => l.startsWith("can't tell whether someone signed out"))).toBe(
      true,
    );
    const proof = { status: 200, body: `[{"id":1,"title":"${MARKER}", "more`, truncated: true };
    const leak = await runCheck(
      authzCheck,
      scripted({ "anon GET /rest/v1/tasks": [proof], ...STORAGE_OK }),
    );
    expect(leak.findings.map((f) => f.confidence)).toEqual(["confirmed"]);
  });

  it("blocker 7: inputs past a sampling cap aren't tested, so the run is incomplete", async () => {
    const many = Array.from({ length: MAX_ENDPOINTS + 1 }, (_, i) => ({
      method: "GET" as const,
      url: `${API}/rest/v1/table_${String(i)}?select=*`,
      headers: {},
      status: 200,
      body: TASKS_OF_A,
    }));
    const { findings, inconclusive } = await runCheck(
      authzCheck,
      scripted({ ...STORAGE_OK }, 401),
      reconData(),
      withRecordings(many),
    );
    expect(findings).toEqual([]);
    expect(inconclusive).toContain(
      `sampling cap: ${String(MAX_ENDPOINTS)} of ${String(MAX_ENDPOINTS + 1)} endpoints`,
    );
  });
});

describe("#36: a check re-verifies a finding only when its preconditions held and it saw the safe answer", () => {
  const tableId = findingId("authz.cross-account", `GET ${API}/rest/v1/tasks`);
  const clean = {
    "anon GET /rest/v1/tasks": [401],
    "B GET /rest/v1/tasks": [NO_ROW],
    ...STORAGE_OK,
  };

  it("authz: both legs refused after Dummy A's own read: the endpoint is re-verified", async () => {
    const { harness } = await runCheck(authzCheck, scripted(clean));
    expect(harness.verified).toContainEqual(
      expect.objectContaining({
        findingId: tableId,
        observed: "signed out: 401; as Dummy B: 406",
        events: 3,
      }),
    );
  });

  it("authz: the Dummy B leg didn't run (no session for that origin): never re-verified", async () => {
    const s = sessions();
    const dummies = { ...s, dummyB: { ...s.dummyB, authHeadersByOrigin: {} } };
    const { harness } = await runCheck(authzCheck, scripted(clean), reconData(), dummies);
    expect(harness.verified.map((v) => v.findingId)).not.toContain(tableId);
  });

  it("authz: the route unreachable (503) for a leg: never re-verified", async () => {
    const { harness } = await runCheck(
      authzCheck,
      scripted({ ...clean, "anon GET /rest/v1/tasks": [503] }),
    );
    expect(harness.verified.map((v) => v.findingId)).not.toContain(tableId);
  });

  it("exposed-files: a 404 for /.env is re-verified; a 503 isn't", async () => {
    const env = findingId("hygiene.exposed-files", "/.env");
    const ok = await runCheck(exposedFilesCheck, scripted({}, 404));
    expect(ok.harness.verified.map((v) => v.findingId)).toContain(env);
    const down = await runCheck(exposedFilesCheck, scripted({ "anon GET /.env": [503] }, 404));
    expect(down.harness.verified.map((v) => v.findingId)).not.toContain(env);
  });
});

describe("PR #42 review, round 2: fail closed", () => {
  const key = (path: string) => inputKey("asset", path);

  it("item 3: secrets and source maps never record a safe observation (never 'fixed' yet, #46)", async () => {
    for (const check of [secretsCheck, sourceMapsCheck]) {
      const harness = createCheckHarness({ checkId: check.id });
      await check.run(harness.checkContext(reconData({ assets: [asset("const ok = 1;")] })));
      expect(harness.verified, check.id).toEqual([]);
    }
    // What they found is still keyed to the script it was in.
    const live = ["sk", "live", "x".repeat(24)].join("_");
    const harness = createCheckHarness({ checkId: secretsCheck.id });
    await secretsCheck.run(
      harness.checkContext(reconData({ assets: [asset(`const k="${live}";`, "/assets/a.js")] })),
    );
    expect([...harness.foundInputs.values()]).toEqual([[key("/assets/a.js")]]);
  });

  it("item 1: storage objects past the cap make the check inconclusive (which voids its safe entries)", async () => {
    const s = sessions();
    const files = Array.from(
      { length: MAX_OBJECTS + 1 },
      (_, i) => `${API}/storage/v1/object/sign/task-files/${A_ID}/f${String(i)}.pdf?token=t`,
    );
    const dummies = { ...s, dummyA: { ...s.dummyA, references: files } };
    const { inconclusive } = await runCheck(authzCheck, scripted({}, 404), reconData(), dummies);
    expect(inconclusive).toContain(
      `sampling cap: ${String(MAX_OBJECTS)} of ${String(MAX_OBJECTS + 1)} storage objects`,
    );
  });

  it("item 2: authz keys the exact request, query values included (name=eq.alpha is not name=eq.beta)", async () => {
    const keyFor = async (query: string) => {
      const s = sessions();
      const request = {
        method: "GET" as const,
        url: `${API}/rest/v1/tasks?name=eq.${query}`,
        headers: {},
        status: 200,
        body: TASKS_OF_A,
      };
      const dummies = { ...s, dummyA: { ...s.dummyA, requests: [request] } };
      const { harness } = await runCheck(
        authzCheck,
        scripted({
          "anon GET /rest/v1/tasks": [401],
          "B GET /rest/v1/tasks": [NO_ROW],
          ...STORAGE_OK,
        }),
        reconData(),
        dummies,
      );
      return harness.verified.find((v) => v.findingId.startsWith("authz.cross-account"))?.inputs;
    };
    const alpha = await keyFor("alpha");
    const beta = await keyFor("beta");
    expect(alpha).toHaveLength(1);
    expect(beta).toHaveLength(1);
    expect(alpha).not.toEqual(beta);
  });
});
