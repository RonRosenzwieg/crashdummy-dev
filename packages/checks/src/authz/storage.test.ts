import {
  Finding,
  type DummySession,
  type Sessions,
  type StackFingerprint,
  type Transport,
} from "@crashdummy/core";
import { createCheckHarness } from "@crashdummy/core/testing";
import { describe, expect, it } from "vitest";
import { reconData } from "../test-helpers.js";
import { AUTHZ_CHECK_ID, authzCheck } from "./check.js";
import { isDisplayBucket, objectUrl, ownedObjects } from "./storage.js";

// A hosted Supabase project. Lovable Cloud hosts behave the same once admitted (PR #20).
const API = "https://abcdefghijklmnopqrst.supabase.co";
const A_ID = "0b5e6a52-9f0c-4d8e-9a31-6f1d2c3b4a5e";
const B_ID = "7c1f0e2d-1111-4a2b-8c3d-9e8f7a6b5c4d";
const TOKEN = {
  a: ["sess", "a", "x".repeat(24)].join("-"),
  b: ["sess", "b", "y".repeat(24)].join("-"),
};
const FILE_NAME = "passport scan.pdf";
const FILES: Record<string, string> = {
  [`task-files/${A_ID}/${FILE_NAME}`]: "%PDF Dummy A's private document",
  [`avatars/${A_ID}/me.png`]: "PNG Dummy A's face",
  [`task-files/${B_ID}/b.pdf`]: "%PDF Dummy B's document",
};

/** Who may read a bucket: everyone (public bucket), any signed-in user, or only the owner. */
type Policy = "public" | "authenticated" | "owner";

function storage(policies: Record<string, Policy>): Transport & { calls: string[] } {
  const calls: string[] = [];
  const transport: Transport = (request) => {
    const auth = request.headers.authorization;
    const caller =
      auth === `Bearer ${TOKEN.a}` ? A_ID : auth === `Bearer ${TOKEN.b}` ? B_ID : undefined;
    const m = /^\/storage\/v1\/object\/(public|authenticated)\/([\w.-]+)\/(.+)$/.exec(
      request.url.pathname,
    );
    calls.push(
      `${caller === A_ID ? "A" : caller === B_ID ? "B" : "anon"} ${m?.[1] ?? "?"} ${m?.[2] ?? "?"}`,
    );
    const deny = () =>
      Promise.resolve({
        status: 400,
        headers: new Headers(),
        body: '{"error":"Object not found"}',
        truncated: false,
      });
    if (!m) return deny();
    const [, endpoint = "", bucket = "", rawPath = ""] = m;
    const path = decodeURIComponent(rawPath);
    const body = FILES[`${bucket}/${path}`];
    const policy = policies[bucket] ?? "owner";
    const owner = path.split("/")[0];
    const allowed =
      endpoint === "public"
        ? policy === "public"
        : caller !== undefined && (policy !== "owner" || owner === caller);
    if (body === undefined || !allowed) return deny();
    return Promise.resolve({
      status: 200,
      headers: new Headers({ "content-type": "application/octet-stream" }),
      body,
      truncated: false,
    });
  };
  return Object.assign(transport, { calls });
}

const signUrl = (bucket: string, path: string) =>
  `${API}/storage/v1/object/sign/${bucket}/${path.split("/").map(encodeURIComponent).join("/")}`;

async function run(
  policies: Record<string, Policy>,
  references: string[],
  /** `null` = the session has no user ID (an opaque token or a cookie session). */
  userId: string | null = A_ID,
  hints: Partial<StackFingerprint["hints"]> = {},
) {
  const session = (actor: "dummyA" | "dummyB"): DummySession => ({
    actor,
    identity: {
      email: actor === "dummyA" ? "dummy-a@lab.test" : "dummy-b@lab.test",
      markers: [],
      ...(actor === "dummyA" ? (userId === null ? {} : { userId }) : { userId: B_ID }),
    },
    authHeaders: { authorization: `Bearer ${actor === "dummyA" ? TOKEN.a : TOKEN.b}` },
    // Bound to the backend origin, as the provider records it (credentials fail closed).
    authHeadersByOrigin: {
      [API]: { authorization: `Bearer ${actor === "dummyA" ? TOKEN.a : TOKEN.b}` },
    },
    requests:
      actor === "dummyA"
        ? [
            {
              method: "GET",
              url: `${API}/rest/v1/profiles?select=plan`,
              headers: { apikey: "sb_publishable_test" },
              status: 200,
              body: "[]",
            },
          ]
        : [],
    references: actor === "dummyA" ? references : [],
  });
  const sessions: Sessions = { dummyA: session("dummyA"), dummyB: session("dummyB") };
  const transport = storage(policies);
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
  return { findings, harness, transport };
}

const DOC = signUrl("task-files", `${A_ID}/${FILE_NAME}`);
const AVATAR = `${API}/storage/v1/object/sign/avatars/${A_ID}/me.png?token=abc`;

describe("ownedObjects", () => {
  it("finds Dummy A's objects from signed, public and authenticated URLs, decoding the path", () => {
    expect(
      ownedObjects(
        [
          DOC,
          AVATAR,
          `${API}/storage/v1/object/public/avatars/${A_ID}/me.png`,
          `${API}/storage/v1/object/authenticated/task-files/${A_ID}/x.txt`,
        ],
        A_ID,
      ),
    ).toEqual([
      { origin: API, bucket: "task-files", path: `${A_ID}/${FILE_NAME}` },
      { origin: API, bucket: "avatars", path: `${A_ID}/me.png` },
      { origin: API, bucket: "task-files", path: `${A_ID}/x.txt` },
    ]);
  });

  it("ignores other users' folders, listing calls, non-storage URLs and broken encodings", () => {
    expect(
      ownedObjects(
        [
          signUrl("task-files", `${B_ID}/b.pdf`),
          `${API}/storage/v1/object/list/task-files`,
          `${API}/rest/v1/tasks?user_id=eq.${A_ID}`,
          `${API}/storage/v1/object/sign/task-files/${A_ID}/%E0%A4%A`,
          "not a url",
        ],
        A_ID,
      ),
    ).toEqual([]);
  });

  it("builds the policy-checked endpoint, encoding each path segment", () => {
    const o = { origin: API, bucket: "task-files", path: `${A_ID}/${FILE_NAME}` };
    expect(objectUrl(o, true)).toBe(
      `${API}/storage/v1/object/authenticated/task-files/${A_ID}/passport%20scan.pdf`,
    );
    expect(objectUrl(o, false)).toBe(
      `${API}/storage/v1/object/public/task-files/${A_ID}/passport%20scan.pdf`,
    );
  });

  it.each([
    ["avatars", true],
    ["profile-pics", true],
    ["logos", true],
    ["task-files", false],
    ["documents", false],
  ])("isDisplayBucket(%s) = %s", (bucket, display) => {
    expect(isDisplayBucket(bucket)).toBe(display);
  });
});

describe("authz storage: true positives", () => {
  it("a private-files bucket any signed-in user can read: Crash, confirmed, Dummy B", async () => {
    const { findings, transport } = await run({ "task-files": "authenticated" }, [DOC]);
    expect(transport.calls).toEqual([
      "A authenticated task-files",
      "anon public task-files",
      "B authenticated task-files",
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      severity: "crash",
      confidence: "confirmed",
      title: "Users can download each other's files from task-files",
      location: `task-files bucket on ${API}`,
    });
    expect(findings[0]?.evidence.events).toMatchObject([
      { actor: "dummyA", label: "downloads its own file from task-files" },
      {
        actor: "dummyB",
        impact: true,
        result: { ok: true, status: 200, note: "the same file Dummy A downloaded (hash match)" },
      },
    ]);
    expect(findings[0]?.fix.changes).toEqual([
      { kind: "bucket", name: "task-files" },
      expect.objectContaining({
        kind: "policy",
        name: "storage.objects: task-files owner can read",
      }),
    ]);
  });

  it("a public bucket: anyone downloads it signed out, and Dummy B isn't needed", async () => {
    const { findings, transport } = await run({ "task-files": "public" }, [DOC]);
    expect(transport.calls).toEqual(["A authenticated task-files", "anon public task-files"]);
    expect(findings[0]).toMatchObject({
      severity: "crash",
      title: "Anyone can download files from task-files",
    });
    expect(findings[0]?.fix.changes[0]).toEqual({
      kind: "bucket",
      name: "task-files",
      hint: "private",
    });
  });

  it("Lab #1 calibration: avatars readable by any signed-in user are reported, as a likely Dent", async () => {
    const { findings } = await run({ avatars: "authenticated" }, [AVATAR]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      severity: "dent",
      confidence: "likely",
      title: "Users can download each other's files from avatars",
    });
    expect(findings[0]?.plainEnglish).toContain("by design");
  });
});

describe("authz storage: repair prompts", () => {
  // Pinned word for word: Lab #1 sends these to Lovable verbatim and counts the round-trips.
  it("no roles in the app: own folder only, and ask first if pictures are shared on purpose", async () => {
    const { findings } = await run({ avatars: "authenticated" }, [AVATAR]);
    expect(findings[0]?.fix.prompts.lovable).toBe(
      "Security fix: any signed-in user can download other users' files from the avatars storage bucket. Change the storage read policy for avatars so users can only read files in their own folder (the first folder is their user id). If profile pictures must stay visible to other users, tell me instead of changing it. Don't change anything else.",
    );
    expect(findings[0]?.fix.changes.map((c) => c.name)).toEqual([
      "avatars",
      "storage.objects: avatars owner can read",
    ]);
  });

  it("Lab #1 calibration: with user roles, offers own folder plus admins in one prompt", async () => {
    // Crash Track's admin page shows every avatar, so own-folder-only cost a second prompt.
    const { findings } = await run({ avatars: "authenticated" }, [AVATAR], A_ID, {
      tables: ["profiles", "tasks", "user_roles"],
    });
    const fix = findings[0]?.fix;
    expect(fix?.prompts.lovable).toBe(
      "Security fix: any signed-in user can download other users' files from the avatars storage bucket. Change the storage read policy for avatars so users can only read files in their own folder (the first folder is their user id). Your app has user roles (user_roles): if admins need to read everyone's files in avatars, keep that in a separate read policy for admins only. If every signed-in user must see these pictures, tell me instead of changing it. Don't change anything else.",
    );
    expect(fix?.changes).toContainEqual({
      kind: "policy",
      name: "storage.objects: avatars admins can read",
      hint: "only if admins need it: the signed-in user has the admin role in user_roles",
    });
    expect(fix?.verify).toContain(
      "If admins need it: signed in as an admin, other users' files in avatars still open.",
    );
  });

  it("names the app's own role check in the policy when it calls one", async () => {
    const { findings } = await run({ "task-files": "authenticated" }, [DOC], A_ID, {
      rpcs: ["has_role"],
      tables: ["user_roles"],
    });
    const fix = findings[0]?.fix;
    expect(fix?.prompts.cursor).toContain(
      "add a second select policy: bucket_id = 'task-files' and has_role(auth.uid(), 'admin')",
    );
    expect(fix?.generic).toContain("bucket_id = 'task-files' and has_role(auth.uid(), 'admin')");
    // Private files: no "ask first" clause, only the admin option.
    expect(fix?.prompts.lovable).not.toContain("tell me instead");
  });
});

describe("authz storage: no false positives", () => {
  it("owner-only buckets: neither signed out nor Dummy B gets the file", async () => {
    const { findings, harness } = await run({ "task-files": "owner", avatars: "owner" }, [
      DOC,
      AVATAR,
    ]);
    expect(findings).toEqual([]);
    expect(
      harness.recorder.events
        .filter(
          (e) =>
            e.actor !== "dummyA" && e.checkId === AUTHZ_CHECK_ID && e.action.kind === "request",
        )
        .map((e) => [e.actor, e.label, e.result.ok]),
    ).toEqual([
      ["anonymous", "can't download Dummy A's file from task-files", false],
      ["dummyB", "can't download Dummy A's file from task-files", false],
      ["anonymous", "can't download Dummy A's file from avatars", false],
      ["dummyB", "can't download Dummy A's file from avatars", false],
    ]);
  });

  it("a 200 with different bytes is not Dummy A's file", async () => {
    const placeholder: Transport = (request) =>
      Promise.resolve({
        status: 200,
        headers: new Headers(),
        body:
          request.headers.authorization === `Bearer ${TOKEN.a}`
            ? "PNG Dummy A's face"
            : "PNG default avatar",
        truncated: false,
      });
    const harness = createCheckHarness({
      checkId: AUTHZ_CHECK_ID,
      transport: placeholder,
      mode: "full",
      maxRequests: 50,
    });
    harness.guard.admitBackend("supabase", API);
    const sessions: Sessions = {
      dummyA: {
        actor: "dummyA",
        identity: { email: "a@x.test", userId: A_ID, markers: [] },
        authHeaders: { authorization: `Bearer ${TOKEN.a}` },
        authHeadersByOrigin: { [API]: { authorization: `Bearer ${TOKEN.a}` } },
        requests: [],
        references: [AVATAR],
      },
      dummyB: {
        actor: "dummyB",
        identity: { email: "b@x.test", userId: B_ID, markers: [] },
        authHeaders: { authorization: `Bearer ${TOKEN.b}` },
        authHeadersByOrigin: { [API]: { authorization: `Bearer ${TOKEN.b}` } },
        requests: [],
      },
    };
    expect(await authzCheck.run({ ...harness.checkContext(reconData()), sessions })).toEqual([]);
  });

  it("skips an object Dummy A can't download itself (no proof possible)", async () => {
    const { findings, transport } = await run({}, [signUrl("task-files", `${A_ID}/gone.pdf`)]);
    expect(findings).toEqual([]);
    expect(transport.calls).toEqual(["A authenticated task-files"]);
  });

  it("needs Dummy A's user ID to know which folder is Dummy A's", async () => {
    const { transport } = await run({ "task-files": "public" }, [DOC], null);
    expect(transport.calls).toEqual([]);
  });
});

describe("authz storage: safety and cost", () => {
  it("never writes the file name, the user ID, the file content or a token into evidence", async () => {
    const { findings, harness } = await run({ "task-files": "authenticated" }, [DOC]);
    const persisted = JSON.stringify({ findings, events: harness.recorder.events });
    for (const secret of [FILE_NAME, "passport", A_ID, "private document", TOKEN.a, TOKEN.b]) {
      expect(persisted, secret).not.toContain(secret);
    }
    expect(findings[0]?.evidence.events[1]?.action).toMatchObject({
      pathTemplate: "/storage/v1/object/authenticated/task-files/:path",
    });
  });

  it("proves each bucket once, then moves on", async () => {
    const second = signUrl("task-files", `${A_ID}/other.pdf`);
    const { transport } = await run({ "task-files": "authenticated" }, [DOC, second]);
    expect(transport.calls).toHaveLength(3);
  });

  it("only sends reads", async () => {
    const { harness } = await run({ "task-files": "authenticated" }, [DOC, AVATAR]);
    expect(harness.sink.entries.every((e) => e.method === "GET")).toBe(true);
  });
});
