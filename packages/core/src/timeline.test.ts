import { describe, expect, it } from "vitest";
import type { HttpResponse } from "./http/scoped-http.js";
import { FakeClock } from "./testing/index.js";
import { narrate, TimelineRecorder } from "./timeline.js";

const response = (overrides: Partial<HttpResponse> = {}): HttpResponse => ({
  method: "HEAD",
  url: "http://127.0.0.1:54321/rest/v1/tasks?select=*&user_id=eq.8812",
  status: 200,
  headers: new Headers(),
  body: "",
  truncated: false,
  redirected: false,
  ...overrides,
});

describe("TimelineRecorder", () => {
  it("stamps seq, t (ms since start) and checkId, and stores only the request shape", () => {
    const clock = new FakeClock(1_000);
    const recorder = new TimelineRecorder(clock, clock.now());
    const timeline = recorder.forCheck("supabase.anon-readable-tables");

    clock.advance(212);
    const event = timeline.request("anonymous", response(), {
      label: "can read every task",
      rowCount: 3,
      impact: true,
    });

    expect(event).toEqual({
      seq: 0,
      t: 212,
      actor: "anonymous",
      checkId: "supabase.anon-readable-tables",
      action: {
        kind: "request",
        method: "HEAD",
        origin: "http://127.0.0.1:54321",
        pathTemplate: "/rest/v1/tasks",
        params: { select: "*", user_id: "eq.:id" },
      },
      result: { ok: true, status: 200, rowCount: 3 },
      label: "can read every task",
      impact: true,
    });
    expect(recorder.events).toEqual([event]);
  });

  it("hashes the body instead of storing it", () => {
    const recorder = new TimelineRecorder(new FakeClock(), 0);
    const body = JSON.stringify([{ email: "victim@example.test" }]);
    const event = recorder
      .forCheck("x")
      .request("dummyB", response({ method: "GET", body }), { label: "read it" });

    expect(event.result.responseHash).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(JSON.stringify(event)).not.toContain("victim");
  });

  it("can skip the hash, and marks non-2xx responses as not ok", () => {
    const recorder = new TimelineRecorder(new FakeClock(), 0);
    const event = recorder
      .forCheck("x")
      .request("anonymous", response({ status: 401, body: "denied" }), {
        label: "is refused",
        hashBody: false,
      });
    expect(event.result).toEqual({ ok: false, status: 401 });
  });

  it("records steps and scrubs secrets out of labels and notes", () => {
    const recorder = new TimelineRecorder(new FakeClock(), 0);
    const jwt = ["eyJ", "hbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.sig"].join("");
    const event = recorder
      .forCheck("secrets.leaked-keys")
      .step("anonymous", "inspects the bundle", {
        label: `finds ${jwt}`,
        note: `key ${jwt} for owner@app.test`,
        impact: true,
      });
    expect(event.label).toBe("finds eyJhbGc…");
    expect(event.result.note).toBe("key eyJhbGc… for :email");
  });

  it("keeps replay order even if the injected clock goes backwards", () => {
    const clock = new FakeClock(500);
    const recorder = new TimelineRecorder(clock, 0);
    const t = recorder.forCheck("x");
    t.step("anonymous", "a", { label: "a" });
    clock.advance(-100);
    const second = t.step("anonymous", "b", { label: "b" });
    expect(second).toMatchObject({ seq: 1, t: 500 });
  });

  it("narrates events with the dummy's name", () => {
    const recorder = new TimelineRecorder(new FakeClock(), 0);
    const event = recorder
      .forCheck("authz.cross-account")
      .step("dummyB", "replays", { label: "read Dummy A's task" });
    expect(narrate(event)).toBe("Dummy B read Dummy A's task");
  });
});
