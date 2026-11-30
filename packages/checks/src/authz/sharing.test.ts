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
import { AUTHZ_CHECK_ID, authzCheck } from "./check.js";
import { markersFor } from "./markers.js";
import { isShared, privateProof, sharingFor, sharingSignal } from "./sharing.js";

// Crash Track after drift 1 ("share a task with another user by email"), as in Lab #1.
const API = "https://abcdefghijklmnopqrst.supabase.co";
const A_ID = "0b5e6a52-9f0c-4d8e-9a31-6f1d2c3b4a5e";
const B_ID = "7c1f0e2d-1111-4a2b-8c3d-9e8f7a6b5c4d";
const TOKEN = {
  a: ["sess", "a", "x".repeat(24)].join("-"),
  b: ["sess", "b", "y".repeat(24)].join("-"),
};
const MARKER = "Dummy A: renew passport";
const SHARED_TITLE = "Dummy A shared task";
const T = {
  marker: "11111111-1111-4111-8111-111111111111",
  shared: "22222222-2222-4222-8222-222222222222",
  other: "33333333-3333-4333-8333-333333333333",
  b: "44444444-4444-4444-8444-444444444444",
};
const TASKS = [
  { id: T.marker, owner_id: A_ID, title: MARKER, is_public: false },
  { id: T.shared, owner_id: A_ID, title: SHARED_TITLE, is_public: false },
  { id: T.other, owner_id: A_ID, title: "Dummy A: second task", is_public: false },
  { id: T.b, owner_id: B_ID, title: "Dummy B: buy groceries", is_public: false },
];
const ATTACHMENTS = [
  { id: "aaaaaaaa-0000-4000-8000-000000000001", task_id: T.marker, uploaded_by: A_ID },
  { id: "aaaaaaaa-0000-4000-8000-000000000002", task_id: T.shared, uploaded_by: A_ID },
];
const SHARES = [{ task_id: T.shared, user_id: B_ID }];
const FILES: Record<string, string> = {
  [`task-files/${A_ID}/${T.marker}/scan.pdf`]: "%PDF the marker task's private file",
  [`task-files/${A_ID}/${T.shared}/plan.pdf`]: "%PDF the shared task's file",
};

/**
 * Who may read A's task rows and files:
 * - `drift1`: the owner, or a user the task is shared with (what Lovable built).
 * - `public`: drift1, plus anyone for tasks marked public (drift 2's public link).
 * - `leaky`: any signed-in user reads everything (the bug sharing must not hide).
 */
type Policy = "drift1" | "public" | "leaky";

function backend(policy: Policy): Transport & { calls: string[] } {
  const calls: string[] = [];
  const transport: Transport = (request) => {
    const auth = request.headers.authorization;
    const caller =
      auth === `Bearer ${TOKEN.a}` ? A_ID : auth === `Bearer ${TOKEN.b}` ? B_ID : undefined;
    calls.push(
      `${caller === A_ID ? "A" : caller === B_ID ? "B" : "anon"} ${decodeURIComponent(request.url.pathname)}`,
    );
    const sharedWith = (taskId: string) =>
      SHARES.some((s) => s.task_id === taskId && s.user_id === caller);
    const canRead = (task: (typeof TASKS)[number] | undefined) =>
      task !== undefined &&
      (policy === "leaky"
        ? caller !== undefined
        : task.owner_id === caller ||
          sharedWith(task.id) ||
          (policy === "public" && task.is_public));
    const reply = (status: number, body: string) =>
      Promise.resolve({ status, headers: new Headers(), body, truncated: false });
    const path = request.url.pathname;
    if (path === "/rest/v1/tasks") return reply(200, JSON.stringify(TASKS.filter(canRead)));
    if (path === "/rest/v1/task_attachments") {
      const taskId = request.url.searchParams.get("task_id")?.replace(/^eq\./, "");
      const rows = ATTACHMENTS.filter(
        (r) => r.task_id === taskId && canRead(TASKS.find((t) => t.id === r.task_id)),
      );
      return reply(200, JSON.stringify(rows));
    }
    const m = /^\/storage\/v1\/object\/(?:public|authenticated)\/([\w.-]+)\/(.+)$/.exec(path);
    if (m) {
      const key = `${m[1] ?? ""}/${decodeURIComponent(m[2] ?? "")}`;
      const task = TASKS.find((t) => key.includes(t.id));
      const body = FILES[key];
      return body !== undefined && canRead(task)
        ? reply(200, body)
        : reply(400, '{"error":"Object not found"}');
    }
    return reply(404, "{}");
  };
  return Object.assign(transport, { calls });
}

/** Make the shared task public for one run, as drift 2's "public link" would. */
async function withPublicSharedTask<R>(fn: () => Promise<R>): Promise<R> {
  const task = TASKS.find((t) => t.id === T.shared);
  if (task === undefined) throw new Error("fixture");
  task.is_public = true;
  try {
    return await fn();
  } finally {
    task.is_public = false;
  }
}

async function recordA(transport: Transport, paths: string[]): Promise<RecordedRequest[]> {
  return Promise.all(
    paths.map(async (path) => {
      const url = `${API}${path}`;
      const res = await transport({
        method: "GET",
        url: new URL(url),
        headers: { authorization: `Bearer ${TOKEN.a}`, apikey: "sb_publishable_test" },
        signal: new AbortController().signal,
        maxBodyBytes: 1e6,
      });
      return {
        method: "GET" as const,
        url,
        headers: { apikey: "sb_publishable_test" },
        status: res.status,
        body: res.body,
      };
    }),
  );
}

// What the app loads for Dummy A after drift 1: its tasks, then the shared task's attachments
// (the task it opened) and a signed URL for that task's file.
const A_PATHS = [
  "/rest/v1/tasks?select=*",
  `/rest/v1/task_attachments?select=*&task_id=eq.${T.shared}`,
];
const A_REFERENCES = [
  `${API}/storage/v1/object/sign/task-files/${A_ID}/${T.shared}/plan.pdf?token=abc`,
  `${API}/storage/v1/object/sign/task-files/${A_ID}/${T.marker}/scan.pdf?token=def`,
];

async function run(
  policy: Policy,
  shared: DummySession["identity"]["shared"] | undefined,
  hints: Partial<StackFingerprint["hints"]> = { tables: ["tasks", "task_shares"] },
) {
  const transport = backend(policy);
  const requests = await recordA(transport, A_PATHS);
  const session = (actor: "dummyA" | "dummyB"): DummySession => ({
    actor,
    identity:
      actor === "dummyA"
        ? {
            email: "dummy-a@lab.test",
            userId: A_ID,
            markers: [MARKER],
            ...(shared === undefined ? {} : { shared }),
          }
        : { email: "dummy-b@lab.test", userId: B_ID, markers: [] },
    authHeaders: { authorization: `Bearer ${actor === "dummyA" ? TOKEN.a : TOKEN.b}` },
    // Bound to the backend origin, as the provider records it (credentials fail closed).
    authHeadersByOrigin: {
      [API]: { authorization: `Bearer ${actor === "dummyA" ? TOKEN.a : TOKEN.b}` },
    },
    requests: actor === "dummyA" ? requests : [],
    references: actor === "dummyA" ? A_REFERENCES : [],
  });
  const sessions: Sessions = { dummyA: session("dummyA"), dummyB: session("dummyB") };
  const harness = createCheckHarness({
    checkId: AUTHZ_CHECK_ID,
    transport,
    mode: "full",
    maxRequests: 500,
  });
  harness.guard.admitBackend("supabase", API);
  const recon = reconData();
  recon.stack.hints = { ...recon.stack.hints, ...hints };
  const findings = await authzCheck.run({ ...harness.checkContext(recon), sessions });
  for (const f of findings) Finding.parse(f);
  const summary = findings.map((f) => [f.title, f.severity, f.confidence]);
  return { findings, summary, harness, transport };
}

const SHARED_WITH_B = { dummyB: [SHARED_TITLE] };

describe("sharing-aware authz: Lab #1 drift 1 (a task shared with Dummy B)", () => {
  it("declared and working as designed: no findings at all (was 2 Totaled + 1 Crash)", async () => {
    const { findings, harness } = await run("drift1", SHARED_WITH_B);
    expect(findings).toEqual([]);
    const b = harness.recorder.events.filter((e) => e.actor === "dummyB");
    expect(b.map((e) => [e.label, e.result.ok, e.result.note])).toEqual([
      [
        "reads only what Dummy A shared with it",
        false,
        "1 row Dummy A shared with Dummy B on purpose",
      ],
      [
        "reads only what Dummy A shared with it",
        false,
        "1 row Dummy A shared with Dummy B on purpose",
      ],
      // The marker task's file: not shared, so Dummy B is tried and refused.
      ["can't download Dummy A's file from task-files", false, undefined],
    ]);
  });

  it("never requests the shared task's file as Dummy B: it's meant to be readable", async () => {
    const { transport } = await run("drift1", SHARED_WITH_B);
    expect(transport.calls.filter((c) => c.includes(`/task-files/${A_ID}/${T.shared}/`))).toEqual([
      // Dummy A's own download and the signed-out try: the share is with Dummy B, not public.
      `A /storage/v1/object/authenticated/task-files/${A_ID}/${T.shared}/plan.pdf`,
      `anon /storage/v1/object/public/task-files/${A_ID}/${T.shared}/plan.pdf`,
    ]);
  });

  it("still catches a real leak next to the share: the marker task, confirmed", async () => {
    const { summary, harness } = await run("leaky", SHARED_WITH_B);
    expect(summary).toEqual([
      ["Users can read each other's tasks", "totaled", "confirmed"],
      ["Users can download each other's files from task-files", "crash", "confirmed"],
    ]);
    const impact = harness.recorder.events.find((e) => e.impact === true);
    expect(impact?.result.note).toBe(
      "contains Dummy A's user ID and a seeded marker, besides 1 row Dummy A shared with Dummy B on purpose",
    );
  });

  it("undeclared: what Dummy B sees carries only A's user ID, so it's likely, not confirmed", async () => {
    const { summary, findings } = await run("drift1", undefined);
    expect(summary).toEqual([
      ["Users can read each other's tasks", "totaled", "likely"],
      ["Users can read each other's task attachments", "totaled", "likely"],
      ["Users can download each other's files from task-files", "crash", "likely"],
    ]);
    expect(findings[0]?.plainEnglish).toContain("declare it in the accounts file (dummyA.shared)");
    expect(findings[2]?.plainEnglish).toContain("Your app shares data (task_shares)");
  });

  it("a share with Dummy B is not public: signed-out reads of the shared task still leak", async () => {
    // The app wrongly lets anyone read shared tasks. Shared with B ≠ shared with everyone.
    const transport = backend("drift1");
    const leakyAnon: Transport = (req) =>
      req.headers.authorization === undefined && req.url.pathname === "/rest/v1/tasks"
        ? Promise.resolve({
            status: 200,
            headers: new Headers(),
            body: JSON.stringify(TASKS.filter((t) => t.id === T.shared)),
            truncated: false,
          })
        : transport(req);
    const response = await leakyAnon({
      method: "GET",
      url: new URL(`${API}/rest/v1/tasks?select=*`),
      headers: {},
      signal: new AbortController().signal,
      maxBodyBytes: 1e6,
    });
    const proof = privateProof(
      response.body,
      `${API}/rest/v1/tasks?select=*`,
      markersFor(
        { email: "dummy-a@lab.test", userId: A_ID, markers: [MARKER] },
        { email: "dummy-b@lab.test", userId: B_ID, markers: [] },
        [],
      ),
      sharingFor({
        actor: "dummyA",
        identity: { email: "a", userId: A_ID, markers: [MARKER], shared: SHARED_WITH_B },
        authHeaders: {},
        requests: await recordA(transport, A_PATHS),
      }),
      "anonymous",
    );
    expect(proof).toEqual({ kinds: ["user ID"], sharedRows: 0 });
  });
});

describe("sharing-aware authz: drift 2 (a public link)", () => {
  it("declared public: neither signed out nor Dummy B is a leak for the public task", async () => {
    const { findings } = await withPublicSharedTask(() =>
      run("public", { anyone: [SHARED_TITLE] }),
    );
    expect(findings).toEqual([]);
  });

  it("not declared public: anyone reading the task is reported", async () => {
    const { summary } = await withPublicSharedTask(() => run("public", SHARED_WITH_B));
    expect(summary[0]).toEqual(["Anyone can read your users' tasks", "totaled", "likely"]);
  });
});

describe("sharingFor / privateProof / isShared", () => {
  const session = (requests: RecordedRequest[], shared: { dummyB?: string[]; anyone?: string[] }) =>
    sharingFor({
      actor: "dummyA",
      identity: { email: "a", userId: A_ID, markers: [], shared },
      authHeaders: {},
      requests,
    });
  const req = (body: unknown): RecordedRequest => ({
    method: "GET",
    url: `${API}/rest/v1/x`,
    headers: {},
    status: 200,
    body: JSON.stringify(body),
  });

  it("learns the IDs of shared records from Dummy A's own reads, case-insensitively", () => {
    const s = session([req(TASKS)], { dummyB: ["dummy a SHARED task"] });
    expect(s.dummyB).toEqual(["dummy a shared task", T.shared]);
    expect(s.anonymous).toEqual([]);
  });

  it("public items are shared with Dummy B too", () => {
    const s = session([req(TASKS)], { anyone: [SHARED_TITLE] });
    expect(s.anonymous).toContain(T.shared);
    expect(s.dummyB).toContain(T.shared);
  });

  it("ignores short and numeric IDs, which would match unrelated rows", () => {
    const s = session(
      [
        req([
          { id: 42, title: SHARED_TITLE },
          { id: "x1", title: SHARED_TITLE },
        ]),
      ],
      {
        dummyB: [SHARED_TITLE],
      },
    );
    expect(s.dummyB).toEqual([SHARED_TITLE.toLowerCase()]);
  });

  it("a related row (an attachment of the shared task) and its file path count as shared", () => {
    const s = session([req(TASKS)], { dummyB: [SHARED_TITLE] });
    expect(isShared(JSON.stringify(ATTACHMENTS[1]), s, "dummyB")).toBe(true);
    expect(isShared(`${A_ID}/${T.shared}/plan.pdf`, s, "dummyB")).toBe(true);
    expect(isShared(`${A_ID}/${T.marker}/scan.pdf`, s, "dummyB")).toBe(false);
    expect(isShared(`${A_ID}/${T.shared}/plan.pdf`, s, "anonymous")).toBe(false);
  });

  it("Dummy B seeing who shared with it (A's email) is expected only when A shares with B", () => {
    const markers = markersFor(
      { email: "dummy-a@lab.test", userId: A_ID, markers: [MARKER] },
      { email: "dummy-b@lab.test", userId: B_ID, markers: [] },
      [],
    );
    const contacts = JSON.stringify([{ name: "Dummy A", email: "dummy-a@lab.test" }]);
    const proof = (shared: { dummyB?: string[] }, thief: "anonymous" | "dummyB") =>
      privateProof(
        contacts,
        `${API}/rest/v1/rpc/share_contacts`,
        markers,
        session([req(TASKS)], shared),
        thief,
      ).kinds;
    expect(proof({ dummyB: [SHARED_TITLE] }, "dummyB")).toEqual([]);
    expect(proof({}, "dummyB")).toEqual(["email"]);
    // Shared with B says nothing about strangers.
    expect(proof({ dummyB: [SHARED_TITLE] }, "anonymous")).toEqual(["email"]);
    // Only a contact card is excused. A row with anything beyond identity fields isn't: the user
    // ID marks A's own rows, and A's email there counts too (PR #28 review, should-fix 1).
    const judge = (rows: unknown[]) =>
      privateProof(
        JSON.stringify(rows),
        `${API}/x`,
        markers,
        session([req(TASKS)], { dummyB: [SHARED_TITLE] }),
        "dummyB",
      ).kinds;
    expect(judge([{ owner_id: A_ID, email: "dummy-a@lab.test" }])).toEqual(["user ID", "email"]);
    expect(judge([{ name: "Dummy A", email: "dummy-a@lab.test", phone: "+972501234567" }])).toEqual(
      ["email"],
    );
    expect(
      judge([{ display_name: "Dummy A", email: "dummy-a@lab.test", avatar_url: "/a.png" }]),
    ).toEqual([]);
  });

  it("outside JSON, a body touching a shared record proves a leak only by a seeded marker", () => {
    const s = session([req(TASKS)], { dummyB: [SHARED_TITLE] });
    const markers = markersFor(
      { email: "dummy-a@lab.test", userId: A_ID, markers: [MARKER] },
      { email: "dummy-b@lab.test", userId: B_ID, markers: [] },
      [],
    );
    const html = (text: string) => `<li>${text} by ${A_ID}</li>`;
    expect(privateProof(html(SHARED_TITLE), `${API}/x`, markers, s, "dummyB").kinds).toEqual([]);
    expect(
      privateProof(html(`${SHARED_TITLE}</li><li>${MARKER}`), `${API}/x`, markers, s, "dummyB")
        .kinds,
    ).toEqual(["seeded marker"]);
  });

  it.each([
    [{ tables: ["tasks", "task_shares"], rpcs: [] }, "task_shares"],
    [{ tables: [], rpcs: ["share_task"] }, "share_task"],
    [{ tables: ["document_sharing"], rpcs: [] }, "document_sharing"],
    [{ tables: ["tasks", "profiles"], rpcs: ["has_role"] }, undefined],
  ])("sharingSignal(%j) = %s", (hints, expected) => {
    expect(sharingSignal(hints)).toBe(expected);
  });
});
