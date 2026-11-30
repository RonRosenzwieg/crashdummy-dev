import { type DummySession, type Sessions, type Transport } from "@crashdummy/core";
import { createCheckHarness } from "@crashdummy/core/testing";
import { describe, expect, it } from "vitest";
import { reconData } from "../test-helpers.js";
import { authzCheck } from "./check.js";
import { credentialsFor } from "./session-headers.js";

/**
 * PR #34 re-review, finding 4: replay credentials must be bound to the origin the browser sent them
 * to. An app-origin session cookie must never be attached to a request for a separate API origin.
 */

const APP = "http://127.0.0.1:4101";
const API = "https://abcdefghijklmnopqrstu.supabase.co";
const A_ID = "0b5e6a52-9f0c-4d8e-9a31-6f1d2c3b4a5e";
const B_ID = "7c1f0e2d-1111-4a2b-8c3d-9e8f7a6b5c4d";
const MARKER = "Dummy A: renew passport";

describe("credentialsFor", () => {
  const session = (byOrigin?: Record<string, Record<string, string>>): DummySession => ({
    actor: "dummyB",
    identity: { email: "b@lab.test", markers: [] },
    authHeaders: { cookie: "sid=b" },
    requests: [],
    ...(byOrigin === undefined ? {} : { authHeadersByOrigin: byOrigin }),
  });

  it("returns only what was sent to the URL's origin", () => {
    const s = session({ [APP]: { cookie: "sid=b" }, [API]: { authorization: "Bearer b" } });
    expect(credentialsFor(s, `${API}/rest/v1/tasks`)).toEqual({ authorization: "Bearer b" });
    expect(credentialsFor(s, `${APP}/api/me`)).toEqual({ cookie: "sid=b" });
  });

  it("returns nothing for an origin the dummy sent no session to", () => {
    const s = session({ [APP]: { cookie: "sid=b" } });
    expect(credentialsFor(s, `${API}/rest/v1/tasks`)).toBeUndefined();
  });

  it("fails closed for a session without an origin map: no credential is attached", () => {
    // PR #34 review, round 3: without knowing where a credential belongs, it goes nowhere.
    expect(credentialsFor(session(), `${API}/x`)).toBeUndefined();
  });
});

describe("authz.cross-account: an app-origin cookie never reaches the API origin", () => {
  it("doesn't replay as Dummy B on an origin B sent no session to, and says so", async () => {
    const seen: { origin: string; cookie?: string; authorization?: string }[] = [];
    const transport: Transport = (request) => {
      seen.push({
        origin: request.url.origin,
        ...(request.headers.cookie === undefined ? {} : { cookie: request.headers.cookie }),
        ...(request.headers.authorization === undefined
          ? {}
          : { authorization: request.headers.authorization }),
      });
      return Promise.resolve({ status: 401, headers: new Headers(), body: "", truncated: false });
    };
    const session = (actor: "dummyA" | "dummyB"): DummySession => ({
      actor,
      identity:
        actor === "dummyA"
          ? { email: "a@lab.test", userId: A_ID, markers: [MARKER] }
          : { email: "b@lab.test", userId: B_ID, markers: [] },
      // Both dummies' sessions live on the app origin only (a cookie app).
      authHeaders: { cookie: `sid=${actor}` },
      authHeadersByOrigin: { [APP]: { cookie: `sid=${actor}` } },
      requests:
        actor === "dummyA"
          ? [
              {
                method: "GET",
                url: `${API}/rest/v1/tasks?select=*`,
                headers: {},
                status: 200,
                body: JSON.stringify([{ id: 1, owner_id: A_ID, title: MARKER }]),
              },
            ]
          : [],
    });
    const sessions: Sessions = { dummyA: session("dummyA"), dummyB: session("dummyB") };
    const harness = createCheckHarness({ checkId: "authz.cross-account", transport, mode: "full" });
    harness.guard.admitBackend("supabase", API);
    await authzCheck.run({ ...harness.checkContext(reconData()), sessions });

    // Only the signed-out replay reached the API, with no session at all.
    expect(seen).toEqual([{ origin: API }]);
    expect(harness.recorder.events.map((e) => e.label)).toContain(
      `can't replay as Dummy B: it sent no session to ${API}`,
    );
    // PR #34 review 4, blocker 2: the skipped leg is a gap, so the rating can't be complete.
    expect(harness.inconclusive).toContain("no-session-for-origin");
  });
});
